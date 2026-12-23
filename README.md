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

## Scan a Linux image with BakeX 0.11.0

Use an activated Python 3.11+ virtual environment on Linux with `guestfish` and `qemu-img`. Choose a trusted, powered-off standalone image and replace the filename below.

```sh
python -m pip install 'bakex==0.11.0'
bakex version
bakex scan --image ubuntu.qcow2 --format qcow2 --verify-source --strict --json
```

For RAW disks, use `--format raw`. The [offline guide](docs/scan-first.md#offline-linux-templates) covers Ubuntu (DEB) and AlmaLinux (RPM). Review the PDF, JSON and text reports for SSH host key filenames, machine identity and a saved random seed. These three checks do not establish CIS compliance. With `--strict`, findings return 1 and inspection errors return 2. [Share a sanitized test result](https://github.com/invicton/bakex/issues/133).

**Offline CIS Level 1 Server preview.** For Ubuntu 22.04 and AlmaLinux 9, install the [additional scanner tools and matching SCAP content](docs/scan-first.md#offline-cis-preview). Replace the filename with your own.

```sh
bakex scan --image ubuntu.qcow2 --format qcow2 --profile cis-l1 --verify-source --json
```

Open the path in `pdf`. Follow a failed CIS number to its rule, then check the same rule inside a running guest. Offline coverage is always incomplete, so `--strict` returns 1 for every completed offline CIS assessment.

**Guest reports in 0.11.0.** PDFs show scan duration. To include a VM address recorded by OpenSCAP, run `bakex scan local --include-target-ip` inside the guest. Private scans and offline images reject this option. The address is hidden by default. [Guest report options and privacy](docs/scan-first.md#scan-duration-and-target-ip).

**Want to help without a VM?** [Review the sample PDF](https://github.com/invicton/bakex/issues/127) or [try the quick start](#quick-start). A single observation is welcome. [Find a contribution that fits](#contributing).

## Why BakeX

A BakeX blueprint records the OS, hardening profile and justified exceptions in version-controlled YAML. Review a change once, then use the same recipe to rebuild a replacement image.

## How It Works

1. Scan a trusted disk or running guest. Identify the rule IDs that need attention.
2. Review the corresponding YAML changes and run `bakex validate` before provisioning resources.
3. Build a disposable image with a supported provider. Review its evidence and any exceptions. [Export checks vary by provider](docs/build-images.md#aws-verification-limits).
4. Boot a test copy and verify access, applications and the same rule IDs before rollout.

## Quick Start

**Start with a free PDF.** This example reads three synthetic results from the 0.11.0 source tree. It needs Python 3.11 or later and no VM, OpenSCAP installation or cloud account. [Try a BakeX scan](docs/scan-first.md).

```bash
git clone --depth 1 --branch v0.11.0 https://github.com/invicton/bakex.git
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

### Docker Compose for the web application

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
docker run -p 8000:8000 ghcr.io/invicton/bakex:0.11.0
```

### PyPI

BakeX includes the scan and build CLI and the Linux desktop launcher. Choose the extras for the providers you use.

```bash
pip install "bakex[all-providers]"   # or pick extras: aws, gcp, azure, linode, digitalocean, proxmox
bakex serve --port 8000              # or: uvicorn bakex.main:app --port 8000
```

`bakex version` prints the build; `bakex serve --help` lists options.

For AWS builds, install `python -m pip install ".[aws]"` from this 0.11.0 checkout.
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

**KVM preview in 0.11.0** — the [x86_64 KVM workflow](docs/build-images.md#build-a-hardened-os-disk) takes a baseline, applies a reviewed blueprint, boots the working disk again and compares rule outcomes before export. Try the [Ubuntu 22.04](examples/images/ubuntu-kvm.yaml) or [AlmaLinux 9](examples/images/alma-kvm.yaml) recipe on a disposable worker. Both enforce the gate by default. A build with blocking findings exits 1 and keeps the comparison for review without exporting a disk. The guide also covers desktop and Kubernetes builds.

## Validate blueprints in CI

Run `bakex validate` on each blueprint change. The [GitHub Action guide](docs/github-action.md) covers version pins, glob patterns, PR annotations and JSON output. Validation needs no cloud account.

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

These are build catalog mappings. Check the exact datastream and rule applicability
on your target. [Offline image scanning](docs/scan-first.md) has separate coverage.

| OS | CIS L1 | CIS L2 | STIG | Benchmark ID |
|---|---|---|---|---|
| Amazon Linux 2023 | ✓ | ✓ | — | `AL-2023` |
| Ubuntu 22.04 LTS | ✓ | ✓ | — | `UBUNTU_22-04` |
| Ubuntu 24.04 LTS | ✓ | ✓ | — | `UBUNTU_24-04` |
| Rocky Linux 9 | ✓ | ✓ | ✓ | `RHEL-9` |
| RHEL 9 | ✓ | ✓ | ✓ | `RHEL-9` |
| AlmaLinux 9 | ✓ | ✓ | — | `ALMALINUX-9` (KVM), `RHEL-9` (other catalog mappings) |
| Debian 12 | ✓ | ✓ | — | `DEBIAN-12` |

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
| YAML experience | [Propose a new OS in #141](https://github.com/invicton/bakex/issues/141) or [check a community blueprint against the catalog](blueprints/CONTRIBUTING.md#step-6--validate-locally). |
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
