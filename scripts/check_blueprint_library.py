# SPDX-License-Identifier: Apache-2.0
"""Check the indexed community library offline without constraining user plugins."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

from bakex.core.blueprint import ComplianceProfile, HardeningStrategy, load_profile
from bakex.core.os_catalog import OS_CATALOG, PROVIDER_CATALOG
from bakex.openscap.content import resolve_scan_spec
from plugins.providers._provider_utils import lockdown_role_for_os

_STARTER = "generic/hardening-blueprint.yaml"


def compatibility_errors(blueprint: ComplianceProfile) -> list[str]:
    target = blueprint.target
    if target.arch not in ("x86_64", "amd64"):
        return [f"target.arch {target.arch!r} is unsupported in the x86_64 library"]
    entry = OS_CATALOG.get(target.os)
    if entry is None:
        return [f"target.os {target.os!r} has no built-in catalog entry"]
    if target.provider not in PROVIDER_CATALOG or target.provider not in entry["providers"]:
        return [f"target.provider {target.provider!r} is unsupported for {target.os}"]

    hardening = blueprint.hardening
    tier = hardening.profile_tier
    if tier not in entry["supported_tiers"]:
        return [f"hardening.profile_tier {tier!r} is unsupported for {target.os}"]
    expected_role = entry["lockdown_roles"].get(tier)
    if not expected_role:
        return [f"missing catalog remediation role for {target.os} {tier}"]

    errors = []
    if hardening.strategy != HardeningStrategy.GALAXY:
        errors.append("hardening.strategy must be ansible-galaxy for catalog roles")
    else:
        role = hardening.role
        if role == "auto":
            role = f"ansible-lockdown.{lockdown_role_for_os(target.os)}"
        if role != expected_role:
            errors.append(f"hardening.role resolves to {role!r}, expected {expected_role!r}")

    if tier == "stig":
        benchmark = entry["scap_benchmark"]
        profile = entry["scap_profile_prefix"] + "stig"
        datastream = entry["scap_datastream"]
    else:
        benchmark, profile, datastream = resolve_scan_spec(target.os, tier)

    expected = {
        "benchmark": benchmark,
        "profile": profile,
        "datastream": entry.get("blueprint_datastream", datastream),
    }
    if target.provider == "kvm":
        expected.update(entry.get("kvm_scap", {}))
    for field, value in expected.items():
        actual = getattr(blueprint.compliance, field)
        if actual != value:
            errors.append(f"compliance.{field} is {actual!r}, expected {value!r} for {target.os} {tier}")
    return errors


def main(root: Path = Path("blueprints")) -> int:
    try:
        index = json.loads((root / "index.json").read_text())
    except (OSError, ValueError) as exc:
        print(f"Cannot read {root / 'index.json'}: {exc}", file=sys.stderr)
        return 1
    if not isinstance(index, list) or not index or not all(isinstance(path, str) for path in index):
        print("index.json must be a nonempty array of relative paths", file=sys.stderr)
        return 1
    files = {path.relative_to(root).as_posix(): path for path in root.rglob("*.yaml")}
    errors = []
    indexed = set(index)
    if len(indexed) != len(index):
        errors.append("index.json contains duplicate paths")
    for missing in sorted(indexed - files.keys()):
        errors.append(f"{missing}: listed in index.json but missing on disk")
    for extra in sorted(files.keys() - indexed):
        errors.append(f"{extra}: missing from index.json")

    names = {}
    for relative, path in sorted(files.items()):
        try:
            blueprint = load_profile(path)
            name = blueprint.metadata.name
            if name in names:
                errors.append(f"{path}: metadata.name {name!r} already used by {names[name]}")
            names[name] = path
            if relative == _STARTER:
                if (name, blueprint.target.os, blueprint.target.provider) != (
                    "generic-custom-blueprint",
                    "generic-linux",
                    "local",
                ):
                    errors.append(f"{path}: reserved for the generic starter")
                continue
            errors.extend(f"{path}: {message}" for message in compatibility_errors(blueprint))
        except (ValueError, yaml.YAMLError) as exc:
            errors.append(f"{path}: {exc}")

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(
        f"{len(files)} indexed files. Catalog compatibility passed for {len(files) - int(_STARTER in files)} targets."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
