# BakeX

**Inspect a Linux template before cloning it, assess a running guest and build images from version-controlled YAML blueprints.**

> **Formerly Stratum.** This project was released as **Stratum** (`pip install stratumoss`)
> through v0.5.2 and renamed to **BakeX** at v0.6.0 — same project, same team, same
> license. If you came here looking for `stratumoss`, you're in the right place:
> `pip install bakex`. See [Project history](#project-history).

[![PyPI](https://img.shields.io/pypi/v/bakex?color=brightgreen)](https://pypi.org/project/bakex/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![CI](https://github.com/invicton/bakex/actions/workflows/ci.yml/badge.svg)](https://github.com/invicton/bakex/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/invicton/bakex/badge)](https://scorecard.dev/viewer/?uri=github.com/invicton/bakex)
[![Invigil doctrine grade](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/invigil/invigil/main/badges/bakex.json)](https://github.com/invigil/invigil)
[![Release](https://img.shields.io/github/v/release/invicton/bakex)](https://github.com/invicton/bakex/releases)

<p align="center">
  <img src="docs/assets/scan-demo.gif" alt="BakeX sample scan and Ubuntu KVM export evidence" width="900">
</p>

The demo reads a sample assessment with one failed SSH rule, then inspects a report-only Ubuntu KVM export. [Reproduce the scan](docs/scan-first.md) or [build a disk](docs/build-images.md).

## Scan a Linux image with BakeX 0.10.0

Use an activated Python 3.11+ virtual environment on Linux with `guestfish` and `qemu-img`. Choose a trusted, powered-off standalone image and replace the filename below.

```sh
python -m pip install 'bakex==0.10.0'
bakex version
bakex scan --image ubuntu.qcow2 --format qcow2 --verify-source --strict --json
```

For RAW disks, use `--format raw`. The [offline guide](docs/scan-first.md#offline-linux-templates) covers Ubuntu (DEB) and AlmaLinux (RPM). Review the PDF, JSON and text reports for SSH host key filenames, machine identity and a saved random seed. These three checks do not establish CIS compliance. With `--strict`, findings return 1 and inspection errors return 2. [Share a sanitized test result](https://github.com/invicton/bakex/issues/133).

**Offline CIS Level 1 Server preview.** For Ubuntu 22.04 and AlmaLinux 9, install the [additional scanner tools and matching SCAP content](docs/scan-first.md#offline-cis-preview). Replace the filename with your own.

```sh
bakex scan --image ubuntu.qcow2 --format qcow2 --profile cis-l1 --verify-source --json
```

Open the path in `pdf`. Follow a failed CIS number to its rule, then check the same rule inside a running guest. Offline coverage is always incomplete, so `--strict` returns 1 for every completed offline CIS assessment.

**Guest reports in 0.10.0.** PDFs show scan duration. To include a VM address recorded by OpenSCAP, run `bakex scan local --include-target-ip` inside the guest. Private scans and offline images reject this option. The address is hidden by default. [Guest report options and privacy](docs/scan-first.md#scan-duration-and-target-ip).

**Want to help without a VM?** [Review the sample PDF](https://github.com/invicton/bakex/issues/127) or [try the quick start](#quick-start). A single observation is welcome. [Find a contribution that fits](#contributing).

## Why BakeX

Hardened image builds are usually manual, non-reproducible, and audited in a
scramble: someone runs a checklist against a VM, someone else screenshots the
scanner output, and six months later nobody can say why a rule was disabled.
BakeX collapses that into one version-controlled YAML file — the blueprint —
so teams can review hardening settings and repeat builds. Scan coverage and
export controls depend on the provider. In 0.10.0 BakeX checks OpenSCAP evidence
before creating an AWS AMI. Review the build receipt for the chosen policy
and any findings it allowed.
See [AWS verification limits](docs/build-images.md#aws-verification-limits).

## How It Works

```
HardeningBlueprint (YAML)  ──or──  5-Step Guided Wizard
        │
        ▼
  ┌─────────────────────────────────────────────────────┐
  │  BakeX Engine                                      │
  │                                                      │
  │  1. Provision  →  Spin up a temporary VM             │
  │  2. Harden     →  Apply Ansible-Lockdown CIS/STIG    │
  │  3. Scan       →  Run OpenSCAP, assert compliance    │
  │  4. Snapshot   →  Capture as reusable golden image   │
  │  5. Teardown   →  Remove the ephemeral build VM      │
  └─────────────────────────────────────────────────────┘
        │
        ▼
  Golden Image  (AMI · GCP Custom Image · Azure Managed Image · Snapshot · qcow2)
        │
        ▼
  ┌─────────────────────────────────────────────────────┐
  │  Compliance Scanner                                  │
  │                                                      │
  │  Scan any image or running VM at any time            │
  │  A–F grade  ·  SARIF export  ·  Drift analysis       │
  │  CI/CD pipeline gate  ·  Webhook notifications       │
  └─────────────────────────────────────────────────────┘
```

## Quick Start

**Start with a free PDF.** This example reads three synthetic results from the 0.10.0 source tree. It needs Python 3.11 or later and no VM, OpenSCAP installation or cloud account. [Try a BakeX scan](docs/scan-first.md).

```bash
git clone --depth 1 --branch v0.10.0 https://github.com/invicton/bakex.git
cd bakex
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
bakex scan --results examples/scans/sample-cis-mapping.xml --pdf --label demo
```

Open the printed PDF path. Two rules pass and one fails. CIS 1.4.1 has a passing and a failing rule, so the index counts it as one failed recommendation. CIS 7.1.11 passes. The illustrative timestamps give a scan duration of 16 seconds. Use `bakex scan --help` to list all scan options. The clone supplies the example XML, blueprints and Containerfile. With your own input files, only the installed CLI is needed for the archive and XML scans. To check the runtime identity in your own Docker archive, run `bakex scan --archive app.tar`.

Use `bakex scan --local "$DATASTREAM" --profile "$PROFILE_ID"` to assess a Linux system with OpenSCAP. Each run saves text and JSON reports under `data/scans/`. Add `--json` for machine-readable output or `--strict` to return exit code 1 when findings or incomplete checks remain. The container archive check covers the configured runtime UID and GID.

**CIS reports** — [Inspect a saved assessment](docs/scan-first.md#cis-reports) with `bakex scan --results assessment.xml --pdf` in this checkout. With matching benchmark references the PDF includes a linked contents page, failure chart, numbered CIS index and individual XCCDF results. See the [Ubuntu 22.04 example PDF](docs/assets/ubuntu-22.04-sample-assessment.pdf).

**Private Linux baseline** — `bakex scan local --private --production-safe` runs six checks without OpenSCAP or sudo. The [private baseline guide](docs/scan-first.md#private-linux-baseline) explains the limits, anonymous PDF and incomplete results.

Since BakeX 0.8.0, `bakex scan local` assesses a running Linux guest and saves a hostname-timestamp PDF. See [guest prerequisites and options](docs/scan-first.md#local-guest-pdf).

### Docker Compose (recommended — everything preinstalled)

```bash
git clone https://github.com/invicton/bakex.git
cd bakex
docker compose up
```

Open **http://localhost:8001**. Log in with any username and your admin token
as the password — it's auto-generated on first start and saved to
`data/.admin_token` (set `BAKEX_ADMIN_TOKEN` and `BAKEX_SECRET_KEY` in
`docker-compose.yml` for stable logins and credentials that survive rebuilds).

Compose mounts `~/.aws`, `~/.config/gcloud`, and `~/.ssh` read paths plus
persistent `./data`, `./profiles`, and `./plugins/providers` automatically.

### Published image

```bash
docker run -p 8000:8000 ghcr.io/invicton/bakex:0.10.0
```

### PyPI

BakeX includes the scan and build CLI and the Linux desktop launcher. Choose the extras for the providers you use.

```bash
pip install "bakex[all-providers]"   # or pick extras: aws, gcp, azure, linode, digitalocean, proxmox
bakex serve --port 8000              # or: uvicorn bakex.main:app --port 8000
```

`bakex version` prints the build; `bakex serve --help` lists options.

For AWS builds, install `python -m pip install ".[aws]"` from this 0.10.0 checkout.
Review [guest prerequisites](docs/build-images.md#aws-verification-limits) first.
Validation is local. Building provisions AWS resources and can incur charges.

```bash
bakex validate blueprints/ubuntu/22.04/cis-l1-aws.yaml   # schema-check (exit 0/1, --json available)
bakex build    blueprints/ubuntu/22.04/cis-l1-aws.yaml   # build the golden image from the blueprint
```

`bakex build` also accepts a bundled profile name (e.g. `bakex build ubuntu22-cis-l1-aws`);
`bakex blueprints` lists the names it knows.

Pre-configuring an image at build time is *baking* (configuring at boot is *frying*), so the
CLI answers to that vocabulary too — **`bake`**, **`proof`**, and **`pantry`** are aliases for
`build`, `validate`, and `blueprints`. Nothing is renamed; the plain verbs stay canonical.

Built-in blueprint templates and the provider catalog ship inside the package,
so this works from any directory; runtime state (`data/`, `profiles/user/`) is
created where you launch. Ansible and OpenSCAP must be on the host for real
builds — see [Configuration](docs/configuration.md).

### From source (contributors)

```bash
git clone https://github.com/invicton/bakex.git && cd bakex
uv sync --extra all-providers --group dev
cp .env.example .env
uv run uvicorn bakex.main:app --reload --port 8000
```

**No cloud account?** The `kvm` provider builds hardened qcow2/raw images
entirely on your machine (QEMU/KVM + `cloud-image-utils` required). Full
first-run walkthrough: [Getting Started](docs/getting-started.md).

### Build from a scan finding

The scan report can guide an OS blueprint or a Containerfile. With a configured [Buildx worker](docs/build-images.md#build-a-container-image) and jq installed, build and rescan a Linux container archive:

```bash
bakex build examples/images/nonroot-linux/Containerfile --output-dir ./artifacts --json > build.json &&
  bakex scan --archive "$(jq -er .artifact_id build.json)" --strict
```

For hardened qcow2 or raw OS disks, see the [single-command build guide](docs/build-images.md). The desktop app and Kubernetes Job examples are documented there.

## Validate blueprints in CI

Blueprint validation is offline — no cloud credentials, no build instance, no network
calls — so it belongs on every pull request that touches a blueprint:

```yaml
- uses: actions/checkout@v7
- uses: invicton/bakex@v0.10.0
  with:
    version: "==0.10.0"
    blueprints: "blueprints/**/*.yaml"
```

Invalid blueprints are annotated on the offending file, so they surface in the PR diff
rather than only in the log. Outputs — `valid`, `total`, `passed`, `failed`, and the full
`report` JSON — let you gate a later job or post a comment:

```yaml
- id: bakex
  uses: invicton/bakex@v0.10.0
- run: echo "${{ steps.bakex.outputs.passed }}/${{ steps.bakex.outputs.total }} valid"
```

| Input | Default | Purpose |
|---|---|---|
| `blueprints` | `blueprints/**/*.yaml` | Paths or globs to check |
| `version` | latest | Pip specifier suffix, e.g. `==0.10.0` — pin for reproducible CI |
| `python-version` | `3.12` | Runner Python (BakeX needs 3.11+) |
| `working-directory` | `.` | Directory to resolve `blueprints` against |
| `fail-on-invalid` | `true` | Set `false` to report without failing while adopting BakeX |
| `install` | `true` | Set `false` when the workflow already put a suitable `bakex` on PATH |

**For supply-chain-conscious repos, pin the SHA rather than a branch or tag** — a branch
moves with every push and a tag can be repointed, a SHA cannot:

```yaml
- uses: invicton/bakex@<commit-sha>
```

Note that `version` pins the *BakeX package* installed by the action, while the `uses:` ref
pins the *action definition*. Pin both for reproducible CI.

This is the same validation `bakex validate` runs locally, including the cross-field checks
that a plain JSON Schema cannot express — an OS/provider pair the catalog rejects fails here,
before a build instance is ever launched.

## Features

- **Declarative blueprints** — one YAML file captures OS, provider, compliance
  tier, per-rule overrides *with justifications*, filesystem, and users;
  version-controllable, diffable, reviewable
- **Three build paths** — 5-step wizard (UI), blueprint file (GitOps), or
  **AI Builder** (plain English → the agent writes the blueprint, builds, and
  iterates until the grade passes; Anthropic/OpenAI/Ollama/Bedrock backends)
- **CIS L1, CIS L2, and STIG** — via Ansible-Lockdown roles with pinned
  known-good versions, scanned natively by `oscap xccdf eval`
- **A–F compliance grade** — weighted findings, configurable pass threshold,
  embeddable SVG badge per scan
- **Evidence exports** — printable HTML, SARIF 2.1.0 (GitHub Advanced
  Security, Azure DevOps), JSON; drift analysis between any two scans
- **Pipeline-first API** — API keys (SHA-256 at rest), HMAC-signed webhooks,
  CI gate examples for GitHub Actions/GitLab/Jenkins in the
  [Pipeline Guide](docs/pipeline.md)
- **18 ready-to-use templates** across 6 OSes and 6 providers, plus a
  growing [community blueprint library](blueprints/)

## Supported Platforms

### Operating Systems

| OS | CIS L1 | CIS L2 | STIG | Benchmark ID |
|---|---|---|---|---|
| Amazon Linux 2023 | ✓ | ✓ | — | `AMAZON_LINUX_2023` |
| Ubuntu 22.04 LTS | ✓ | ✓ | — | `UBUNTU2204` |
| Ubuntu 24.04 LTS | ✓ | ✓ | — | `UBUNTU2404` |
| Rocky Linux 9 | ✓ | ✓ | ✓ | `RHEL-9` |
| RHEL 9 | ✓ | ✓ | ✓ | `RHEL-9` |
| AlmaLinux 9 | ✓ | ✓ | — | `RHEL-9` |
| Debian 12 | ✓ | ✓ | — | `DEBIAN12` |

### Providers

| Provider | Artifact | Auth |
|---|---|---|
| AWS | AMI | IAM role, `~/.aws/credentials`, or env vars |
| GCP | Custom Image | Application Default Credentials |
| Azure | Managed Image | Service Principal or Managed Identity |
| DigitalOcean | Snapshot | API token |
| Linode | Private Image | API token |
| Proxmox | VM Template | API token or username/password |
| KVM (local) | qcow2 / raw | none — runs on the BakeX host |

Cloud onboarding uses reviewable least-privilege templates
(CloudFormation / ARM / `gcloud` scripts) — see
[Cloud Onboarding](docs/cloud-onboarding.md).

## Screenshots

| Sample OpenSCAP assessment | Ubuntu 22.04 KVM build artifact |
|---|---|
| ![Sample scan reporting one failed SSH rule](docs/assets/sample-scan.png) | ![Metadata and qemu-img inspection of the exported disk](docs/assets/kvm-export.png) |

The disk shown here came from a report-only build. The separate enforced run blocked export with 108 failed rules.

## Documentation

| Guide | Purpose |
|---|---|
| [Getting Started](docs/getting-started.md) | Zero → hardened golden image with compliance evidence |
| [Blueprint Guide](docs/blueprint-guide.md) | `HardeningBlueprint` schema, examples, templates |
| [Configuration](docs/configuration.md) | Environment variables, LLM backends, system dependencies |
| [Cloud Onboarding](docs/cloud-onboarding.md) | AWS, Azure, GCP admin permission model |
| [Pipeline Guide](docs/pipeline.md) | CI/CD integration, SARIF export, Blueprint-as-Code |
| [API Reference](docs/api.md) | Core REST endpoints and payloads |
| [Plugin Guide](docs/plugin-guide.md) | Writing and distributing provider plugins |
| [Architecture](docs/architecture.md) | Pipeline state machine, source tree, design decisions |
| [Blueprint Library Guide](blueprints/CONTRIBUTING.md) | Contributing community blueprints |
| [Roadmap](ROADMAP.md) | Where BakeX is headed and how to influence it |

## Contributing

Choose one way to help. No cloud account is required.

| What you have | Where to start |
|---|---|
| A PDF reader | [Review the Ubuntu report in #127](https://github.com/invicton/bakex/issues/127). Which page helped you decide what to fix first? |
| Python 3.11+ | Try the [quick start](#quick-start) yourself or with an AI assistant. [Share first-run feedback](https://github.com/invicton/bakex/issues/new?template=first_run.yml), including successful runs. |
| A powered-off test image | [Try one RAW or QCOW2 scan in #133](https://github.com/invicton/bakex/issues/133). Tell us whether the reports agree. |
| Time for a PR | Browse [good first issues](https://github.com/invicton/bakex/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) or [help wanted](https://github.com/invicton/bakex/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22). Comment with the part you want to tackle and follow the [contributor guide](CONTRIBUTING.md). |

Reply on the matching issue when one exists. Share the version, OS, exit code and a sanitized observation. Keep reports, logs, identifiers and credentials private. Follow the [Code of Conduct](CODE_OF_CONDUCT.md) and [report vulnerabilities privately](SECURITY.md).

## Project history

BakeX was released as **Stratum** — PyPI distribution `stratumoss`, GitHub org
`StratumOSS` — through v0.5.2, and renamed to **BakeX** at v0.6.0. "Stratum" is a common
word and collided with existing projects, including an unrelated `stratum` package on
PyPI; the current name is the DevOps metaphor for what the tool actually does, which is
*bake* a declarative blueprint into a rigid, ready-to-deploy golden image. It is published
under the **Invicton** org. The rename happened pre-launch.

Same project, same maintainers, same Apache-2.0 license — the work continues here.

| Was | Now |
|---|---|
| `pip install stratumoss` | `pip install bakex` |
| `import stratum` | `import bakex` |
| `STRATUM_*` environment variables | `BAKEX_*` |
| `stratum_version:` in a blueprint | `bakex_version:` |
| `github.com/StratumOSS/Stratum` | `github.com/invicton/bakex` (old URLs redirect) |

The [`stratumoss`](https://pypi.org/project/stratumoss/) package on PyPI is a tombstone
that installs `bakex` for you; depend on `bakex` directly. Full rationale is in the
[changelog](CHANGELOG.md).

## License

Apache 2.0 — see [LICENSE](LICENSE).

Built by [Vamshi Krishna Santhapuri](https://linuxcent.com).
