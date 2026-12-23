# SPDX-License-Identifier: Apache-2.0
"""Synthetic releases, hostile metadata and the actual limited worker."""

import json
import shutil
import stat
import subprocess
import sys
from datetime import date
from pathlib import Path
from types import SimpleNamespace

import pytest

from bakex.cli import main
from bakex.core import linux_baseline as baseline

TODAY = date(2026, 12, 22)
CANARIES = (
    "192.0.2.44",
    "2001:db8::42",
    "canary-user",
    "node.invalid",
    "BEGIN OPENSSH PRIVATE KEY",
    "ssh-ed25519",
    "SECRET_KEY=canary",
    "postgres://canary",
)


def put(path, data):
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(data)


@pytest.fixture
def guest(tmp_path, monkeypatch):
    root = tmp_path / "test-root"
    put(root / "etc/os-release", 'ID=ubuntu\nVERSION_ID="22.10"\nPRETTY_NAME="' + " ".join(CANARIES) + '"\n')
    put(root / "proc/self/uid_map", "0 0 4294967295\n")
    for key, expected, *_ in baseline._SYSCTLS:
        put(root / "proc/sys" / key, expected + "\n")
    for name in ("shadow", "passwd", "hostname", "ssh/ssh_host_ed25519_key", ".env"):
        put(root / "etc" / name, "\n".join(CANARIES))
    original = Path.lstat

    def lstat(path):
        if path in (root / "etc/passwd", root / "etc/shadow"):
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0)
        return original(path)

    monkeypatch.setattr(Path, "lstat", lstat)
    monkeypatch.setattr(baseline, "run_probe", lambda: baseline.assess(root, TODAY))
    return root


@pytest.mark.parametrize(
    "distro,version,day,expected",
    [
        ("ubuntu", "22.10", "2023-07-19", "in-window"),
        ("ubuntu", "22.10", "2023-07-20", "eol"),
        ("ubuntu", "20.04", "2026-12-01", "standard-support-ended"),
        ("ubuntu", "22.04", "2027-04-30", "in-window"),
        ("ubuntu", "22.04", "2027-05-04", "unknown"),
        ("ubuntu", "22.04", "2027-06-01", "standard-support-ended"),
        ("ubuntu", "24.04", "2026-12-01", "in-window"),
        ("almalinux", "9.9", "2026-12-01", "in-window"),
        ("almalinux", "10.0", "2035-06-01", "standard-support-ended"),
        ("almalinux", "8.node.invalid", "2026-12-01", "unknown"),
        ("ubuntu", "192.0.2.44", "2026-12-01", "unknown"),
        ("node.invalid", "22.10", "2026-12-01", "unknown"),
    ],
)
def test_support_windows(distro, version, day, expected):
    name, lifecycle = baseline.lifecycle(distro, version, date.fromisoformat(day))
    assert lifecycle["status"] == expected
    assert "node.invalid" not in name and "192.0.2.44" not in name


def test_missing_or_unverifiable_checks(guest):
    put(guest / "etc/os-release", "ID=unknown\nVERSION_ID=canary-user")
    put(guest / "proc/self/uid_map", "1000 0 1")
    put(guest / "proc/sys/fs/protected_hardlinks", "0")
    put(guest / "proc/sys/fs/protected_symlinks", "canary-user")
    (guest / "proc/sys/kernel/randomize_va_space").unlink()
    report = baseline.assess(guest, TODAY)
    assert report["counts"] == {"notchecked": 5, "fail": 1}
    assert "canary-user" not in json.dumps(report)
    assert report["rules"][3]["result"] == "fail"


def test_permission_checks(tmp_path, monkeypatch):
    f = tmp_path / "file"
    assert baseline._permissions(f, 0o022, True) == "notchecked"
    f.touch()
    f.chmod(0o666)
    assert baseline._permissions(f, 0o022, False) == "fail"
    monkeypatch.setattr(Path, "lstat", lambda _: SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=123))
    assert baseline._permissions(f, 0o022, True) == "fail"
    assert baseline._permissions(f, 0o022, False) == "notchecked"


@pytest.mark.parametrize("options", [["--private"], ["--production-safe"], ["--private", "--production-safe"]])
def test_private_artifacts(guest, tmp_path, capsys, monkeypatch, options):
    parent = tmp_path / "canary-user" / "node.invalid"

    def unexpected(*args, **kwargs):
        pytest.fail("unexpected command, elevation or hostname lookup")

    with monkeypatch.context() as patch:
        patch.setattr("socket.gethostname", unexpected)
        patch.setattr("bakex.core.scan.scan_local_datastream", unexpected)
        patch.setattr("bakex.core.local_assessment.elevate_probe", unexpected)
        patch.setattr("subprocess.run", unexpected)
        original = Path.open

        def guarded(path, *args, **kwargs):
            if path.is_relative_to(guest / "etc") and path.name != "os-release":
                pytest.fail("sensitive contents opened")
            return original(path, *args, **kwargs)

        patch.setattr(Path, "open", guarded)
        assert (
            main(["scan", "local", *options, "--strict", "--output-dir", str(parent), "--json", "--label", "vm-01"])
            == 1
        )
    stdout, stderr = capsys.readouterr()
    data = json.loads(stdout)
    assert not stderr
    assert data["counts"] == {"pass": 5, "fail": 1}
    assert data["scan_duration_seconds"] >= 0 and "target_ip" not in data
    assert data["lifecycle"]["status"] == "eol" and data["os"] == "Ubuntu 22.10"
    assert data["outcome"] == "findings" and not data["incomplete"]
    assert not {"source", "privileges", "hostname"} & data.keys()
    directory = parent / data["report_dir"]
    pdf = parent / data["pdf"]
    assert pdf.parent == directory and pdf.name.startswith("vm-01-")
    assert directory.stat().st_mode & 0o777 == 0o700
    assert sorted(p.suffix for p in directory.iterdir()) == [".json", ".pdf", ".txt"]
    assert json.loads(pdf.with_suffix(".json").read_text()) == data
    contents = stdout + stderr
    for p in directory.iterdir():
        assert p.stat().st_mode & 0o777 == 0o600
        contents += p.name + p.read_bytes().decode("latin1")
    for tool in ("pdftotext", "pdfinfo"):
        if shutil.which(tool):
            args = [tool, str(pdf)] + (["-"] if tool == "pdftotext" else [])
            extracted = subprocess.check_output(args, text=True)
            if tool == "pdftotext":
                assert "Ubuntu 22.10" in extracted and "2023-07-20" in extracted and "No CIS" in extracted
            contents += extracted
    for secret in CANARIES:
        assert secret not in contents


@pytest.mark.parametrize("identity,code,outcome", [("ubuntu", 0, "pass"), ("unknown", 1, "incomplete")])
def test_strict_scope(guest, tmp_path, capsys, identity, code, outcome):
    put(guest / "etc/os-release", f"ID={identity}\nVERSION_ID=24.04")
    assert main(["scan", "local", "--private", "--output-dir", str(tmp_path / "canary-user"), "--strict"]) == code
    text = capsys.readouterr().out
    assert outcome in text and "canary-user" not in text and "guest-" in text


@pytest.mark.parametrize(
    "args",
    [
        ["--results", "node.invalid"],
        ["--image", "node.invalid", "--format", "raw"],
        ["local", "--profile", "node.invalid"],
        ["local", "--datastream", "node.invalid"],
        ["local", "--output", "node.invalid.pdf"],
        ["local", "--label", "node.invalid"],
        ["local", "--privilege", "require"],
    ],
)
def test_private_options_fail_closed(tmp_path, capsys, args):
    assert main(["scan", *args, "--private", "--json", "--output-dir", str(tmp_path)]) == 2
    out, err = capsys.readouterr()
    assert json.loads(out)["outcome"] == "error" and "node.invalid" not in out + err
    assert not list(tmp_path.iterdir())


def test_parse_error_is_private(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["scan", "local", "--production-safe", "--privilege", "node.invalid"])
    assert exc.value.code == 2
    assert "node.invalid" not in capsys.readouterr().err


@pytest.mark.parametrize("failure", [OSError("/home/canary-user"), subprocess.TimeoutExpired("canary-user", 5)])
def test_probe_errors(tmp_path, capsys, monkeypatch, failure):
    def fail():
        raise failure

    monkeypatch.setattr(baseline, "run_probe", fail)
    assert main(["scan", "local", "--production-safe", "--output-dir", str(tmp_path)]) == 2
    out, err = capsys.readouterr()
    assert "failed" in err and "canary-user" not in out + err
    assert not list(tmp_path.iterdir())


@pytest.mark.skipif(sys.platform != "linux", reason="Linux probe")
def test_isolated_worker(monkeypatch):
    real_run = subprocess.run

    def verify(cmd, **kwargs):
        assert cmd[1:4] == ["-I", "-S", "-B"]
        assert kwargs["env"] == {} and kwargs["timeout"] == 5 and kwargs["stderr"] == subprocess.DEVNULL
        return real_run(cmd, **kwargs)

    monkeypatch.setattr(subprocess, "run", verify)
    monkeypatch.setenv("SECRET_KEY", "canary-user")
    report = baseline.run_probe()
    assert len(report["rules"]) == 6 and "canary-user" not in json.dumps(report)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux process limits")
def test_worker_enforces_caps_in_child():
    # Use a disposable interpreter so reducing hard limits cannot affect pytest.
    code = """
import os, resource, runpy, sys
before = os.nice(0)
runpy.run_path(sys.argv[1], run_name="__main__")
assert os.nice(0) >= min(19, before + 10)
for kind, cap in ((resource.RLIMIT_CPU, 2), (resource.RLIMIT_AS, 128 * 1024**2),
                  (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_CORE, 0)):
    soft, hard = resource.getrlimit(kind)
    assert 0 <= soft <= hard <= cap
"""
    subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", code, baseline.__file__], capture_output=True, timeout=5, check=True
    )


def test_partial_render_is_discarded(guest, tmp_path, monkeypatch, capsys):
    def fail(report, path):
        path.write_text("canary-user")
        raise OSError("canary-user")

    monkeypatch.setattr("bakex.core.local_assessment.render_pdf", fail)
    parent = tmp_path / "canary-user"
    assert main(["scan", "local", "--private", "--json", "--output-dir", str(parent)]) == 2
    out, err = capsys.readouterr()
    assert "canary-user" not in out + err
    assert not list(parent.iterdir())
