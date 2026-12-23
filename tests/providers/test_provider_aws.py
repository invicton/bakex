# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Vamshi Krishna Santhapuri
"""AWS provider unit tests — functions tested with mocked boto3.

No live AWS credentials required. boto3 is injected via sys.modules before import
so the provider module never calls real AWS endpoints.
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import importlib.util
import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call, patch

import pytest

# ---------------------------------------------------------------------------
# Load aws.py as a module with boto3 mocked before import
# ---------------------------------------------------------------------------

_AWS_PATH = Path(__file__).parent.parent.parent / "plugins" / "providers" / "aws.py"


def _load_aws_module():
    """Import aws.py with a mocked boto3 in sys.modules."""
    mock_boto3 = MagicMock()
    with patch.dict(sys.modules, {"boto3": mock_boto3}):
        spec = importlib.util.spec_from_file_location("aws_provider", _AWS_PATH)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    return mod, mock_boto3


@pytest.fixture(scope="module")
def aws():
    """Return (aws_module, mock_boto3). Module-scoped to avoid re-importing."""
    mod, _ = _load_aws_module()
    return mod


# ===========================================================================
# Module structure
# ===========================================================================


def test_provider_name_is_aws(aws):
    assert aws.PROVIDER_NAME == "aws"


def test_dispatch_contains_required_methods(aws):
    required = {
        "test_connection",
        "execute_build",
        "execute_audit",
        "execute_scan_image",
        "list_images",
        "resolve_image",
    }
    assert required <= set(aws._DISPATCH), f"Missing dispatch methods: {required - set(aws._DISPATCH)}"


def test_all_dispatch_values_are_callable(aws):
    for name, fn in aws._DISPATCH.items():
        assert callable(fn), f"Dispatch entry '{name}' must be callable"


# ===========================================================================
# _lockdown_role_for_os — pure lookup inside aws.py
# ===========================================================================


def test_aws_lockdown_role_ubuntu22(aws):
    role = aws._lockdown_role_for_os("ubuntu22.04")
    assert "UBUNTU22" in role.upper()


def test_aws_lockdown_role_rocky9(aws):
    role = aws._lockdown_role_for_os("rocky9")
    assert "RHEL9" in role.upper()


def test_aws_lockdown_role_unknown_defaults_to_ubuntu22(aws):
    """Unknown OS should not raise — it logs a warning and falls back."""
    role = aws._lockdown_role_for_os("unknownos")
    assert role == "UBUNTU22-CIS"


# ===========================================================================
# test_connection — mocked STS
# ===========================================================================


def test_test_connection_success():
    mod, mock_boto3 = _load_aws_module()

    mock_session = MagicMock()
    mock_boto3.Session.return_value = mock_session
    mock_sts = MagicMock()
    mock_session.client.return_value = mock_sts
    mock_sts.get_caller_identity.return_value = {
        "Account": "123456789012",
        "Arn": "arn:aws:iam::123456789012:user/bakex",
    }

    with patch.dict(sys.modules, {"boto3": mock_boto3}):
        result = mod.test_connection(
            {
                "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
                "aws_secret_access_key": "secret",
                "region": "us-east-1",
            }
        )

    assert result["status"] == "ok"
    assert result["account"] == "123456789012"


def test_test_connection_raises_on_sts_failure():
    mod, mock_boto3 = _load_aws_module()

    mock_session = MagicMock()
    mock_boto3.Session.return_value = mock_session
    mock_sts = MagicMock()
    mock_session.client.return_value = mock_sts
    mock_sts.get_caller_identity.side_effect = Exception("InvalidClientTokenId")

    with patch.dict(sys.modules, {"boto3": mock_boto3}):
        with pytest.raises(ValueError, match="Connection test failed"):
            mod.test_connection({"region": "us-east-1"})


def test_assume_role_uses_external_id():
    mod, mock_boto3 = _load_aws_module()

    base_session = MagicMock()
    assumed_session = MagicMock()
    mock_boto3.Session.side_effect = [base_session, assumed_session]
    mock_sts = MagicMock()
    base_session.client.return_value = mock_sts
    mock_sts.assume_role.return_value = {
        "Credentials": {
            "AccessKeyId": "ASIAEXAMPLE",
            "SecretAccessKey": "secret",
            "SessionToken": "token",
        }
    }

    with patch.dict(sys.modules, {"boto3": mock_boto3}):
        session = mod._get_boto_session(
            {
                "role_arn": "arn:aws:iam::123456789012:role/BakeXBuilderRole",
                "external_id": "bakex-test-external-id",
                "region": "us-east-1",
            }
        )

    assert session is assumed_session
    mock_sts.assume_role.assert_called_once_with(
        RoleArn="arn:aws:iam::123456789012:role/BakeXBuilderRole",
        RoleSessionName="BakeXSession",
        DurationSeconds=3600,
        ExternalId="bakex-test-external-id",
    )


# ===========================================================================
# _resolve_ami — mocked ec2.describe_images
# ===========================================================================


def test_resolve_ami_returns_latest(aws):
    mock_ec2 = MagicMock()
    mock_ec2.describe_images.return_value = {
        "Images": [
            {"ImageId": "ami-newer", "CreationDate": "2026-01-02T00:00:00.000Z", "Name": "ubuntu22-newer"},
            {"ImageId": "ami-older", "CreationDate": "2026-01-01T00:00:00.000Z", "Name": "ubuntu22-older"},
        ]
    }
    result = aws._resolve_ami(mock_ec2, "ubuntu22.04", "ami-fallback")
    assert result == "ami-newer"


def test_resolve_ami_falls_back_on_empty_results(aws):
    mock_ec2 = MagicMock()
    mock_ec2.describe_images.return_value = {"Images": []}
    result = aws._resolve_ami(mock_ec2, "ubuntu22.04", "ami-fallback")
    assert result == "ami-fallback"


def test_resolve_ami_falls_back_on_exception(aws):
    mock_ec2 = MagicMock()
    mock_ec2.describe_images.side_effect = Exception("AuthFailure")
    result = aws._resolve_ami(mock_ec2, "ubuntu22.04", "ami-fallback")
    assert result == "ami-fallback"


def test_resolve_ami_unknown_os_returns_fallback(aws):
    """OS with no catalog entry must return fallback immediately."""
    mock_ec2 = MagicMock()
    result = aws._resolve_ami(mock_ec2, "archlinux-custom", "ami-fallback-00")
    assert result == "ami-fallback-00"
    mock_ec2.describe_images.assert_not_called()


# ===========================================================================
# execute_scan_image — missing image_id raises ValueError
# ===========================================================================


def test_execute_scan_image_missing_image_id_raises():
    mod, mock_boto3 = _load_aws_module()
    with patch.dict(sys.modules, {"boto3": mock_boto3}):
        with pytest.raises((ValueError, RuntimeError)):
            mod.execute_scan_image({"region": "us-east-1", "credentials": {}})


# ===========================================================================
# execute_audit — missing target_id raises ValueError
# ===========================================================================


def test_execute_audit_missing_target_id_raises():
    mod, mock_boto3 = _load_aws_module()
    with patch.dict(sys.modules, {"boto3": mock_boto3}):
        with pytest.raises(ValueError, match="target_id"):
            mod.execute_audit({"credentials": {}, "profile": "p", "datastream": "ds"})


# ===========================================================================
# main() JSON-RPC dispatch — unknown method returns error, does not raise
# ===========================================================================


def test_main_unknown_method_returns_jsonrpc_error(capsys):
    mod, mock_boto3 = _load_aws_module()

    rpc_input = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "nonexistent_method", "params": {}})

    with patch.dict(sys.modules, {"boto3": mock_boto3}):
        with patch("sys.stdin") as mock_stdin:
            mock_stdin.read.return_value = rpc_input
            with pytest.raises(SystemExit) as exc_info:
                mod.main()

    assert exc_info.value.code == 1
    captured = capsys.readouterr()
    response = json.loads(captured.out)
    assert "error" in response
    assert response["error"]["code"] == -32601  # Method not found


def test_main_malformed_json_returns_parse_error(capsys):
    mod, mock_boto3 = _load_aws_module()

    with patch.dict(sys.modules, {"boto3": mock_boto3}):
        with patch("sys.stdin") as mock_stdin:
            mock_stdin.read.return_value = "not valid json {"
            with pytest.raises(SystemExit) as exc_info:
                mod.main()

    assert exc_info.value.code == 1
    captured = capsys.readouterr()
    response = json.loads(captured.out)
    assert "error" in response
    assert response["error"]["code"] == -32700  # Parse error


# ===========================================================================
# _poll_ssm_command — timeout and status transitions
# ===========================================================================


def test_poll_ssm_command_success_on_first_poll(aws):
    mock_ssm = MagicMock()
    mock_ssm.get_command_invocation.return_value = {
        "Status": "Success",
        "StandardOutputContent": "<xml/>",
    }
    with patch("time.time", side_effect=[0, 1]):
        result = aws._poll_ssm_command(mock_ssm, "cmd-001", "i-001", timeout=60)
    assert result["Status"] == "Success"


def test_poll_ssm_command_failed_status_raises(aws):
    mock_ssm = MagicMock()
    mock_ssm.get_command_invocation.return_value = {
        "Status": "Failed",
        "StandardErrorContent": "Something went wrong",
    }
    with patch("time.time", side_effect=[0, 1, 999]):
        with patch("time.sleep"):
            with pytest.raises(RuntimeError, match="Failed"):
                aws._poll_ssm_command(mock_ssm, "cmd-001", "i-001", timeout=300)


def test_poll_ssm_command_timeout_raises(aws):
    mock_ssm = MagicMock()
    mock_ssm.get_command_invocation.return_value = {"Status": "InProgress"}

    # time.time always returns past deadline
    with patch("time.time", side_effect=[0, 9999]):
        with patch("time.sleep"):
            with pytest.raises(TimeoutError, match="did not complete"):
                aws._poll_ssm_command(mock_ssm, "cmd-001", "i-001", timeout=1)


@pytest.fixture
def build_clients(aws, monkeypatch):
    """Use the provider's real polling loop against an in-memory EC2/SSM session."""

    def unexpected_io(*args, **kwargs):
        pytest.fail("Unexpected external I/O in the offline AWS build")

    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setitem(sys.modules, "boto3", None)
    monkeypatch.setattr(socket, "getaddrinfo", unexpected_io)
    monkeypatch.setattr(socket.socket, "connect", unexpected_io)
    monkeypatch.setattr(subprocess, "Popen", unexpected_io)
    monkeypatch.setattr(aws, "time", SimpleNamespace(time=lambda: 0, sleep=lambda seconds: None))

    events = Mock()
    ec2 = Mock(spec_set=["run_instances", "get_waiter", "create_image", "terminate_instances"])
    ssm = Mock(spec_set=["send_command", "get_command_invocation"])
    events.attach_mock(ec2, "ec2")
    events.attach_mock(ssm, "ssm")
    ec2.run_instances.return_value = {"Instances": [{"InstanceId": "i-test"}]}
    ec2.create_image.return_value = {"ImageId": "ami-output"}
    waiters = {name: Mock(spec_set=["wait"]) for name in ("instance_running", "image_available")}
    for name, waiter in waiters.items():
        events.attach_mock(waiter, name)
    ec2.get_waiter.side_effect = waiters.__getitem__

    def client(name, *, region_name):
        assert region_name == "us-east-1"
        return {"ec2": ec2, "ssm": ssm}[name]

    monkeypatch.setattr(aws, "_get_boto_session", lambda credentials: SimpleNamespace(client=client))
    ssm.send_command.side_effect = [{"Command": {"CommandId": phase}} for phase in ("scan", "cleanup")]
    return events


_BUILD = {
    "base_image": "ami-input",
    "hardening": {"strategy": "none"},
    "profile": "xccdf_org.example_profile_build",
    "datastream": "/opt/example.xml",
}
_SAMPLES = Path(__file__).parent / "fixtures" / "aws"


def _success(**changes):
    receipt = {
        "profile": _BUILD["profile"],
        "benchmark": None,
        "counts": {"pass": 2},
        "failures": {},
        "sha256": "a" * 64,
        "exit_code": 0,
        **changes,
    }
    return {"Status": "Success", "ResponseCode": 0, "StandardOutputContent": json.dumps(receipt)}


def test_arm_build_rejected_before_aws_session(aws):
    with patch.object(aws, "_get_boto_session") as session, pytest.raises(ValueError, match="x86_64"):
        aws.execute_build({**_BUILD, "arch": "arm64"})
    session.assert_not_called()


@pytest.mark.parametrize("status", ["Success", "Failed", "TimedOut", "Cancelled"])
def test_execute_build_snapshot_order_and_cleanup(aws, build_clients, status):
    events = build_clients
    params = _BUILD
    events.ssm.get_command_invocation.side_effect = [
        {"Status": "InProgress"},
        _success() if status == "Success" else {"Status": status},
        {"Status": "Success"},
    ]
    if status == "Success":
        result = aws.execute_build(params)
        assert result["artifact_id"] == "ami-output"
    else:
        with pytest.raises(RuntimeError, match=f"SSM command scan ended with status {status}"):
            aws.execute_build(params)
        events.ec2.create_image.assert_not_called()

    scan = events.ssm.send_command.call_args_list[0].kwargs
    assert scan["InstanceIds"] == ["i-test"]
    assert scan["DocumentName"] == "AWS-RunShellScript"
    command = scan["Parameters"]["commands"][0]
    config = json.loads(base64.b64decode(command.split()[3]))
    assert config["profile"] == params["profile"]
    assert config["datastream"] == params["datastream"]
    assert "|| true" not in command
    launch = events.ec2.run_instances.call_args.kwargs
    assert launch["ImageId"] == "ami-input"
    assert launch["MinCount"] == launch["MaxCount"] == 1
    expected = [
        call.ec2.run_instances(**launch),
        call.ec2.get_waiter("instance_running"),
        call.instance_running.wait(InstanceIds=["i-test"]),
        call.ssm.send_command(**scan),
        call.ssm.get_command_invocation(CommandId="scan", InstanceId="i-test"),
        call.ssm.get_command_invocation(CommandId="scan", InstanceId="i-test"),
    ]
    if status == "Success":
        cleanup = events.ssm.send_command.call_args_list[1].kwargs
        assert cleanup["InstanceIds"] == ["i-test"]
        assert "oscap" not in " ".join(cleanup["Parameters"]["commands"])
        assert events.ec2.create_image.call_args.kwargs["InstanceId"] == "i-test"
        expected.extend(
            [
                call.ssm.send_command(**cleanup),
                call.ssm.get_command_invocation(CommandId="cleanup", InstanceId="i-test"),
                call.ec2.create_image(**events.ec2.create_image.call_args.kwargs),
                call.ec2.get_waiter("image_available"),
                call.image_available.wait(ImageIds=["ami-output"]),
            ]
        )
    expected.append(call.ec2.terminate_instances(InstanceIds=["i-test"]))
    assert events.mock_calls == expected


@pytest.mark.parametrize(
    ("sample", "result", "outcome"),
    [("pass", "pass", "pass"), ("high-failure", "fail", "findings"), ("incomplete", "notchecked", "incomplete")],
)
def test_saved_build_evidence(sample, result, outcome, tmp_path, capsys):
    """Exercise the CLI against the same samples as the guest scan."""
    from bakex.cli import main

    xml = Path(__file__).parent / "fixtures" / "aws" / f"{sample}.xml"
    code = main(["scan", "--results", str(xml), "--output-dir", str(tmp_path), "--strict", "--json"])
    report = json.loads(capsys.readouterr().out)
    assert report["profile_id"] == "xccdf_org.example_profile_build"
    assert report["rules"][1]["severity"] == "high"
    assert report["rules"][1]["result"] == result
    assert report["outcome"] == outcome
    assert report["incomplete"] is (outcome == "incomplete")
    assert code == int(outcome != "pass")


@pytest.mark.parametrize(
    "change",
    [
        {"profile": ""},
        {"datastream": ""},
        {"datastream": "relative.xml"},
        {"benchmark": ""},
        {"controls": {"rule": True}},
        {"severity_threshold": "bad"},
        {"fail_on_findings": "false"},
    ],
)
def test_invalid_policy_rejected_before_aws(aws, monkeypatch, change):
    monkeypatch.setattr(aws, "_get_boto_session", lambda _: pytest.fail("Unexpected AWS session"))
    with pytest.raises(ValueError):
        aws.execute_build({**_BUILD, **change})


@pytest.mark.parametrize(
    "invocation",
    [
        {"Status": "Success"},
        {**_success(), "ResponseCode": 1},
        {**_success(), "StandardOutputContent": '{"profile":'},
        _success(profile="different"),
        _success(sha256="bad"),
        _success(counts={"notapplicable": 2}),
        _success(counts={"pass": 1, "notchecked": 1}),
        _success(counts={"pass": True}),
        _success(counts={"fail": 1}, exit_code=2, failures={}),
        _success(counts={"fail": 1}, exit_code=0, failures={"medium": 1}),
    ],
)
def test_report_only_still_requires_valid_evidence(aws, build_clients, invocation):
    build_clients.ssm.get_command_invocation.side_effect = [invocation]
    with pytest.raises(RuntimeError, match="invalid scan evidence"):
        aws.execute_build({**_BUILD, "fail_on_findings": False})
    build_clients.ec2.create_image.assert_not_called()
    build_clients.ec2.terminate_instances.assert_called_once_with(InstanceIds=["i-test"])


@pytest.mark.parametrize(
    ("level", "policy", "blocked"),
    [
        ("high", {}, True),
        ("medium", {}, True),
        ("low", {}, False),
        ("unknown", {"severity_threshold": "critical"}, True),
        ("high", {"severity_threshold": "critical"}, False),
        ("high", {"fail_on_findings": False}, False),
    ],
)
def test_snapshot_decision(aws, build_clients, level, policy, blocked):
    build_clients.ssm.get_command_invocation.side_effect = [
        _success(counts={"fail": 1}, exit_code=2, failures={level: 1}),
        {"Status": "Success"},
    ]
    params = {**_BUILD, **policy}
    if blocked:
        with pytest.raises(RuntimeError, match="blocked AMI creation"):
            aws.execute_build(params)
        build_clients.ec2.create_image.assert_not_called()
    else:
        compliance = aws.execute_build(params)["metadata"]["compliance"]
        assert compliance["failures"] == {level: 1}
        assert compliance["fail_on_findings"] is policy.get("fail_on_findings", True)
        build_clients.ec2.create_image.assert_called_once()
    build_clients.ec2.terminate_instances.assert_called_once_with(InstanceIds=["i-test"])


def _run_guest(aws, tmp_path, params, xml, rc):
    """Run only the provider's scan command locally with a fake oscap executable."""
    fake = tmp_path / "oscap"
    fake.write_text("""#!/usr/bin/env python3
import os, sys
from pathlib import Path
args = sys.argv[1:]
assert args[:3] == ["xccdf", "eval", "--profile"]
assert args[-1] == os.environ["EXPECTED_STREAM"]
if "--tailoring-file" in args:
    assert Path(args[args.index("--tailoring-file")+1]).read_text() == os.environ["EXPECTED_XML"]
    assert args[3] == "xccdf_com.bakex_profile_tailored"
else:
    assert args[3] == "xccdf_org.example_profile_build"
results = Path(args[args.index("--results")+1])
assert not results.exists()
if os.environ["XML"]:
    results.write_text(os.environ["XML"])
print("progress must not appear in the receipt")
sys.exit(int(os.environ["STATUS"]))
""")
    fake.chmod(0o700)
    command, config = aws._scan_command(params)
    env = dict(
        os.environ,
        PATH=f"{tmp_path}:{os.environ['PATH']}",
        XML=xml,
        STATUS=str(rc),
        EXPECTED_STREAM=params["datastream"],
        EXPECTED_XML=params.get("tailoring_xml", ""),
        TMPDIR=str(tmp_path),
    )
    result = subprocess.run(
        ["/bin/sh", "-c", command], env=env, cwd=tmp_path, capture_output=True, text=True, timeout=10
    )
    assert not list(tmp_path.glob("bakex-scan-*"))
    return result, config


@pytest.mark.parametrize(
    ("sample", "rc", "expected"),
    [
        ("pass", 0, True),
        ("high-failure", 2, True),
        ("incomplete", 0, False),
        ("pass", 1, False),
        ("pass", 2, False),
        ("high-failure", 0, False),
    ],
)
def test_guest_scan_program(aws, tmp_path, sample, rc, expected):
    xml = (_SAMPLES / f"{sample}.xml").read_text()
    params = {**_BUILD, "datastream": "/tmp/a path ' with special $characters.xml"}
    process, config = _run_guest(aws, tmp_path, params, xml, rc)
    if not expected:
        assert process.returncode != 0 and not process.stdout
        return
    assert process.returncode == 0, process.stderr
    receipt = json.loads(process.stdout)
    assert receipt["sha256"] == hashlib.sha256(xml.encode()).hexdigest()
    invocation = {**_success(), "StandardOutputContent": process.stdout}
    if rc == 2:
        with pytest.raises(RuntimeError, match="blocked AMI creation"):
            aws._check_receipt(invocation, config, params)
    else:
        assert aws._check_receipt(invocation, config, params)["counts"] == {"pass": 2}


@pytest.mark.parametrize("corrupt", ["missing", "truncated", "multiple", "profile", "no_measured", "benchmark"])
def test_guest_rejects_unusable_results(aws, tmp_path, corrupt):
    xml = (_SAMPLES / "pass.xml").read_text()
    params = _BUILD.copy()
    if corrupt == "missing":
        xml = ""
    elif corrupt == "truncated":
        xml = xml[:-18]
    elif corrupt == "multiple":
        xml = f'<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2">{xml}{xml}</Benchmark>'
    elif corrupt == "profile":
        xml = xml.replace("profile_build", "profile_other")
    elif corrupt == "no_measured":
        xml = xml.replace(">pass<", ">notselected<")
    else:
        params["benchmark"] = "different"
    result, _ = _run_guest(aws, tmp_path, params, xml, 0)
    assert result.returncode != 0 and not result.stdout


def test_aws_blueprint_tailoring_reaches_guest(aws, tmp_path):
    from bakex.core.blueprint import ComplianceProfile
    from bakex.plugins.subprocess_provider import _build_params

    profile = ComplianceProfile.model_validate(
        {
            "kind": "HardeningBlueprint",
            "bakex_version": "0.9.0",
            "metadata": {"name": "example", "version": "1.0.0"},
            "target": {"provider": "aws", "os": "ubuntu22.04", "base_image": "ami-input"},
            "compliance": {
                "benchmark": "example",
                "profile": _BUILD["profile"],
                "datastream": _BUILD["datastream"],
                "fail_on_findings": False,
                "severity_threshold": "high",
            },
            "controls": {
                "xccdf_org.example_rule_required": True,
                "xccdf_org.example_rule_baseline": {"enabled": False, "justification": "test exception"},
            },
        }
    )
    params = _build_params(profile)
    assert params["fail_on_findings"] is False and params["severity_threshold"] == "high"
    xml = (_SAMPLES / "pass.xml").read_text().replace(_BUILD["profile"], "xccdf_com.bakex_profile_tailored")
    xml = xml.replace("<profile ", '<benchmark id="example"/><profile ')
    xml = xml.replace(">pass<", ">notselected<", 1)
    result, config = _run_guest(aws, tmp_path, params, xml, 0)
    assert result.returncode == 0, result.stderr
    receipt = aws._check_receipt({**_success(), "StandardOutputContent": result.stdout}, config, params)
    assert receipt["benchmark"] == "example"
    assert receipt["counts"] == {"pass": 1, "notselected": 1}
    for invalid in (xml.replace("rule_required", "other"), xml.replace(">notselected<", ">pass<")):
        result, _ = _run_guest(aws, tmp_path, params, invalid, 0)
        assert result.returncode != 0
