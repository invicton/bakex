# SPDX-License-Identifier: Apache-2.0
"""The public index must be stricter than schema validation for private projects."""

import json
from pathlib import Path

import pytest
import yaml

from bakex.core.blueprint import ComplianceProfile, load_profile
from bakex.core.os_catalog import OS_CATALOG
from scripts.check_blueprint_library import compatibility_errors, main

LIBRARY = Path(__file__).resolve().parents[1] / "blueprints"
UBUNTU = "ubuntu/22.04/cis-l1-aws.yaml"
ROCKY = "rocky/9/cis-l1-aws.yaml"
ALMA = "alma/9/cis-l1-aws.yaml"
GENERIC = "generic/hardening-blueprint.yaml"


def test_repository_library_passes():
    assert main(LIBRARY) == 0


@pytest.mark.parametrize(
    ("source", "new_os"),
    [(UBUNTU, "ubuntu26.04"), (UBUNTU, "ubuntu26.10"), (ROCKY, "rocky10"), (ALMA, "alma10")],
)
def test_os_only_edits_fail_library_check(source, new_os, tmp_path, capsys):
    data = yaml.safe_load((LIBRARY / source).read_text())
    data["target"]["os"] = new_os
    path = tmp_path / "proposal.yaml"
    path.write_text(yaml.safe_dump(data))
    (tmp_path / "index.json").write_text(json.dumps([path.name]))
    assert load_profile(path).target.os == new_os  # private extensions still parse
    assert main(tmp_path) == 1
    message = capsys.readouterr().err
    assert path.name in message and "target.os" in message and new_os in message


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("target.provider", "private-plugin"),
        ("hardening.profile_tier", "stig"),
        ("hardening.profile_tier", "custom"),
        ("hardening.strategy", "none"),
        ("hardening.strategy", "git"),
        ("hardening.role", "ansible-lockdown.rhel9_cis"),
        ("compliance.benchmark", "xccdf_org.ssgproject.content_benchmark_UBUNTU2204"),
        ("compliance.profile", "xccdf_org.ssgproject.content_profile_cis_server_l1"),
        ("compliance.datastream", "/tmp/ssg-ubuntu2204-ds.xml"),
    ],
)
def test_mismatched_field_is_identified(field, value):
    data = load_profile(LIBRARY / UBUNTU).model_dump()
    section, key = field.split(".")
    data[section][key] = value
    profile = ComplianceProfile.model_validate(data)
    assert field in compatibility_errors(profile)[0]


def test_known_but_incompatible_provider():
    profile = load_profile(LIBRARY / ROCKY)
    profile.target.provider = "kvm"
    assert "target.provider" in compatibility_errors(profile)[0]


def test_catalog_requires_role(monkeypatch):
    monkeypatch.delitem(OS_CATALOG["rocky9"]["lockdown_roles"], "cis-l1")
    assert "missing catalog remediation role" in compatibility_errors(load_profile(LIBRARY / ROCKY))[0]


def test_rocky_l2_and_stig_require_matching_roles_and_profiles():
    profile = load_profile(LIBRARY / ROCKY)
    profile.hardening.profile_tier = "cis-l2"
    assert "compliance.profile" in compatibility_errors(profile)[0]
    profile.compliance.profile = "xccdf_org.ssgproject.content_profile_cis"
    assert not compatibility_errors(profile)
    profile.hardening.profile_tier = "stig"
    profile.compliance.profile = "xccdf_org.ssgproject.content_profile_stig"
    assert "hardening.role" in compatibility_errors(profile)[0]
    profile.hardening.role = "ansible-lockdown.rhel9_stig"
    assert not compatibility_errors(profile)


def test_starter_exception_is_path_specific(tmp_path, capsys):
    (tmp_path / "copy.yaml").write_bytes((LIBRARY / GENERIC).read_bytes())
    (tmp_path / "index.json").write_text('["copy.yaml"]')
    assert main(tmp_path) == 1
    assert "generic-linux" in capsys.readouterr().err


def test_index_and_duplicate_names(tmp_path, capsys):
    for name in ["first.yaml", "second.yaml"]:
        (tmp_path / name).write_bytes((LIBRARY / UBUNTU).read_bytes())
    (tmp_path / "index.json").write_text('["first.yaml", "first.yaml", "missing.yaml"]')
    assert main(tmp_path) == 1
    errors = capsys.readouterr().err
    assert "duplicate paths" in errors and "metadata.name" in errors
    assert "missing.yaml: listed" in errors and "second.yaml: missing" in errors


@pytest.mark.parametrize("index", ["{", "[]", "{}", "[null]"])
def test_invalid_index_fails_with_context(tmp_path, capsys, index):
    (tmp_path / "index.json").write_text(index)
    assert main(tmp_path) == 1
    assert "index.json" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("os_slug", "benchmark"),
    [
        ("amazon-linux-2023", "AL-2023"),
        ("debian12", "DEBIAN-12"),
        ("ubuntu22.04", "UBUNTU_22-04"),
        ("ubuntu24.04", "UBUNTU_24-04"),
    ],
)
def test_catalog_matches_ssg_0_1_81_benchmark_ids(os_slug, benchmark):
    assert OS_CATALOG[os_slug]["scap_benchmark"] == f"xccdf_org.ssgproject.content_benchmark_{benchmark}"


@pytest.mark.parametrize("name", ["alma", "ubuntu"])
def test_local_examples_match_catalog_and_architecture(name):
    profile = load_profile(LIBRARY.parent / "examples/images" / f"{name}-kvm.yaml")
    assert not compatibility_errors(profile)
    assert profile.compliance.fail_on_findings
    for provider in ["aws", "kvm"]:
        target = profile.target.model_dump()
        target.update(provider=provider, arch="arm64", output_format=None)
        with pytest.raises(ValueError, match="target.arch"):
            type(profile.target).model_validate(target)
    profile.target.provider = "gcp"
    profile.target.arch = "arm64"
    assert "target.arch" in compatibility_errors(profile)[0]


def test_alma_kvm_rejects_rhel9_mapping():
    profile = load_profile(LIBRARY / ALMA)
    profile.target.provider = "kvm"
    errors = compatibility_errors(profile)
    assert any("ALMALINUX-9" in e for e in errors)
    assert any("ssg-almalinux9" in e for e in errors)


def test_alma_wizard_uses_native_benchmark_only_for_kvm():
    from bakex.api.builder import _build_profile_from_wizard

    for provider in ("aws", "kvm"):
        profile = _build_profile_from_wizard({"wizard_os": "alma9", "wizard_provider": provider})
        assert compatibility_errors(profile) == []
        if provider == "kvm":
            assert profile.target.base_image == "alma9"
            assert profile.compliance.benchmark.endswith("_ALMALINUX-9")
        else:
            assert profile.compliance.benchmark.endswith("_RHEL-9")
