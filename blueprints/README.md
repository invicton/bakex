# BakeX Community Blueprints

This folder is the public contribution library for `HardeningBlueprint` YAML files.

BakeX keeps built-in runtime templates in `profiles/templates/`. Community contributions
start here in `blueprints/`, where each file is organized by operating system, OS version,
framework, level, and provider.

## Available now

17 CIS Level 1 blueprints across five OS families, plus one generic starter.

| OS | Providers | Framework/Level |
|---|---|---|
| AlmaLinux 9 | AWS | CIS L1 |
| Amazon Linux 2023 | AWS | CIS L1 |
| Debian 12 | AWS, DigitalOcean, GCP | CIS L1 |
| Rocky Linux 9 | AWS, Azure, DigitalOcean, GCP, Linode, Proxmox | CIS L1 |
| Ubuntu 22.04 LTS | AWS, Azure, DigitalOcean, GCP, Linode, Proxmox | CIS L1 |
| Generic | — | Unopinionated starting template |

This is an early library, not a complete one — see [Good First Contributions](#good-first-contributions)
below for the concrete gaps we'd like filled in next.

## Layout

```text
blueprints/
  index.json
  amazon-linux/2023/cis-l1-aws.yaml
  ubuntu/22.04/cis-l1-aws.yaml
  rocky/9/cis-l1-proxmox.yaml
  debian/12/cis-l1-gcp.yaml
```

Use this path convention:

```text
blueprints/<os-family>/<os-version>/<framework>-<level>-<provider>.yaml
```

Examples:

- `blueprints/ubuntu/22.04/cis-l1-aws.yaml`
- `blueprints/rocky/9/cis-l1-proxmox.yaml`
- `blueprints/debian/12/cis-l1-gcp.yaml`

See [CONTRIBUTING.md](CONTRIBUTING.md) for a full field-by-field blueprint walkthrough,
naming convention, and SCAP profile reference table.

## For AI agents

Blueprints are designed to be machine-generated. Two artifacts make that reliable:

- **[JSON Schema](../docs/schema/hardening-blueprint.schema.json)** (`docs/schema/hardening-blueprint.schema.json`) — the authoritative field reference, generated from the Pydantic model BakeX validates against, so it can't drift from the real rules.
- **`bakex validate FILE --json`** — machine-readable pass/fail (exit `0`/`1`). Always validate a generated blueprint before opening a PR or triggering a build.

`blueprints/index.json` is the machine-readable inventory of what already exists.

## Contribution Checklist

- Start from an existing blueprint for the closest OS/provider.
- Keep `bakex_version` and `kind: HardeningBlueprint`.
- Use a unique `metadata.name` and accurate `metadata.tags`.
- Set the correct provider-specific `target.base_image`, `instance_type`, and region assumptions.
- Point `compliance.datastream` and `compliance.profile` to a valid OpenSCAP/SSG profile for that OS
  — verify it's a real profile ID against the actual datastream, not just a plausible-looking one
  (`oscap info <datastream>` on a real target, or check the SCAP profile reference in CONTRIBUTING.md).
- Add documented `controls` overrides only when the exception or enabling rationale is clear.
- Add the new file path to `blueprints/index.json`.
- Run schema validation and tests before opening a PR.

## Validation

From the repository root with [uv](https://docs.astral.sh/uv/) installed, run

```bash
uv sync --locked
uv run bakex validate $(find blueprints -name '*.yaml' | sort)
uv run python scripts/check_blueprint_library.py
```

The first check validates the schema. The second checks the index, unique names and catalog
compatibility for public targets. The generic starter only needs schema, identity and index
checks. CI also compares each paired runtime template with its community copy.

These checks run offline once dependencies are installed. They cannot establish that a cloud
image exists, a remediation role runs successfully or the rules apply to a guest.

## Good First Contributions

Choose one provider and comment on the issue before opening a PR.

- [Ubuntu 24.04 CIS L1](https://github.com/invicton/bakex/issues/4)
- [AlmaLinux 9 CIS L1 on another provider](https://github.com/invicton/bakex/issues/48)
- [Rocky Linux 9 or AlmaLinux 9 CIS L2](https://github.com/invicton/bakex/issues/2)

For a new OS, start with a [proposal in #141](https://github.com/invicton/bakex/issues/141).
See [OS readiness](CONTRIBUTING.md#before-you-start-is-the-os-ready) before adding to the index.
