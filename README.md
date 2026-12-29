# BakeX

**Scan a Linux VM. Review the findings in a PDF. Rebuild from a YAML blueprint.**

Run `bakex scan local` inside a Linux guest with OpenSCAP and matching profile content.
Review failed rule IDs and incomplete checks before changing a replacement image.
[Try the sample without a VM](#quick-start) · [Scan a guest](#scan-a-running-linux-vm) · [Build from a finding](#build-from-a-scan-finding)

[![PyPI](https://img.shields.io/pypi/v/bakex?color=brightgreen)](https://pypi.org/project/bakex/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![CI](https://github.com/invicton/bakex/actions/workflows/ci.yml/badge.svg)](https://github.com/invicton/bakex/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/invicton/bakex/badge)](https://scorecard.dev/viewer/?uri=github.com/invicton/bakex)
[![Invigil doctrine grade](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/invigil/invigil/main/badges/bakex.json)](https://github.com/invigil/invigil)
[![Release](https://img.shields.io/github/v/release/invicton/bakex)](https://github.com/invicton/bakex/releases)

## Quick Start

**Try the sample PDF with Python 3.11 or later.** The example uses three synthetic rule
results from the 0.11.0 checkout. You can run it without a VM, OpenSCAP or a cloud account.
To assess a machine, [scan a running guest](#scan-a-running-linux-vm) instead.

```bash
git clone --depth 1 --branch v0.11.0 https://github.com/invicton/bakex.git
cd bakex
python3 -m venv .venv
. .venv/bin/activate
python -m pip install 'bakex==0.11.0'
bakex scan --results examples/scans/sample-cis-mapping.xml --pdf --label demo
```

```text
CIS recommendations: fail=1, pass=1
Rule results: fail=1, pass=2
```

Open the printed PDF path. In the CIS control index, follow **1.4.1** to the failed UEFI
check. The other rule for 1.4.1 passes, but a single failure marks the recommendation
failed. CIS 7.1.11 passes. The 16 seconds shown belong to the saved assessment.
[Read the report guide](docs/scan-first.md#cis-reports) or
[share where you got stuck](https://github.com/invicton/bakex/issues/new?template=first_run.yml).

<p align="center">
  <img src="docs/assets/scan-demo.gif" alt="BakeX sample scan and Ubuntu KVM export evidence" width="900">
</p>

The GIF uses a [second sample](docs/scan-first.md#try-a-second-example-with-text-output) with one failed SSH rule, then inspects a report-only [Ubuntu KVM export](docs/build-images.md).

## Scan a running Linux VM

On an authorized **x86_64 Ubuntu 22.04 or AlmaLinux 9** test guest, follow the
[OpenSCAP and content setup](docs/scan-first.md#local-guest-pdf). With the matching
CIS Level 1 Server profile available and BakeX installed, run inside the guest

```bash
bakex scan local
```

Open the hostname-timestamp PDF and review the profile, failed recommendations and
incomplete checks. The guest scan also saves text, JSON and native XML. Keep these files
private. The IP address is hidden by default. [Report options](docs/scan-first.md#scan-duration-and-target-ip)

No OpenSCAP installed? [The private baseline](docs/scan-first.md#private-linux-baseline)
runs six limited checks without sudo. It cannot establish CIS compliance.

**Try one scan and [tell us where you got stuck](https://github.com/invicton/bakex/issues/new?template=first_run.yml).**
Could you identify a rule to investigate? Include the BakeX version, OS release, exit code and a sanitized observation. Keep hostnames,
addresses, usernames, keys and raw reports out of public issues.

## Why BakeX

Keep your existing builder if it works for you. BakeX can turn a saved XCCDF assessment
into a PDF with a linked CIS index when the benchmark supplies matching references.
For a new KVM build, the preview compares rules before hardening and after a cold boot.

| Task | BakeX 0.11.0 | Packer + Ansible | EC2 Image Builder |
|---|---|---|---|
| Start with an existing guest | Run a local profile scan | Run a scanning playbook against the guest | Run a test component with AWSTOE |
| Define the build | YAML blueprint | Packer template and playbook | Image recipe and components |
| Build locally | x86_64 KVM preview | QEMU builder for KVM | Test components locally, run the managed pipeline on AWS |
| Review results | CLI PDF, JSON and text | Choose the scanner and report tasks in the playbook | Review build and test logs and component output |
| Choose a fit | Trace Linux checks into a replacement build | Customize an existing provisioning pipeline | Manage AMI builds and distribution in AWS |

See the [Packer Ansible provisioner](https://developer.hashicorp.com/packer/integrations/hashicorp/ansible/latest/components/provisioner/ansible),
[QEMU builder](https://developer.hashicorp.com/packer/integrations/hashicorp/qemu/latest/components/builder/qemu),
[EC2 Image Builder overview](https://docs.aws.amazon.com/imagebuilder/latest/userguide/what-is-image-builder.html)
and [AWSTOE components](https://docs.aws.amazon.com/imagebuilder/latest/userguide/toe-component-manager.html).
Each workflow requires its own scanner setup for equivalent CIS coverage.

## How It Works

1. Scan a trusted disk or running guest. Identify the rule IDs that need attention.
2. Review the corresponding YAML changes and run `bakex validate` before provisioning resources.
3. Build a disposable image with a supported provider. Review its evidence and any exceptions. [Export checks vary by provider](docs/build-images.md#aws-verification-limits).
4. Boot a test copy and verify access, applications and the same rule IDs before rollout.

### Build from a scan finding

Review a failed rule and the intended hardening settings. From this checkout, validate
both example recipes without provisioning resources.

```bash
bakex validate examples/images/ubuntu-kvm.yaml examples/images/alma-kvm.yaml
```

**KVM preview in 0.11.0** — the [x86_64 KVM workflow](docs/build-images.md#build-a-hardened-os-disk) takes a baseline, applies a reviewed blueprint, boots the working disk again and compares rule outcomes before export. Try the [Ubuntu 22.04](examples/images/ubuntu-kvm.yaml) or [AlmaLinux 9](examples/images/alma-kvm.yaml) recipe on a disposable worker. Both enforce the gate by default. A build with blocking findings exits 1 and keeps the comparison for review without exporting a disk. The guide also covers desktop and Kubernetes builds.

Both 0.11.0 lab builds retained blocking findings. A valid blueprint alone cannot predict
the result of an enforced build. Check a disposable guest before any rollout.

## Validate blueprints in CI

Run `bakex validate` on each blueprint change. The [GitHub Action guide](docs/github-action.md) covers version pins, glob patterns, PR annotations and JSON output. Validation needs no cloud account.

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

## More ways to use BakeX

The [desktop launcher and Kubernetes examples](docs/build-images.md) run builds from
existing recipes. The [audit API](docs/api.md) offers SARIF for supported audit jobs.
Use [the pipeline guide](docs/pipeline.md) for programmatic integrations.
The local guest CLI saves its own reports separately.

### Container archives

`bakex scan --archive app.tar` checks the configured Linux runtime UID and GID.
With a configured [Buildx worker](docs/build-images.md#build-a-container-image) and jq installed, build and rescan a Linux container archive:

```bash
bakex build examples/images/nonroot-linux/Containerfile --output-dir ./artifacts --json > build.json &&
  bakex scan --archive "$(jq -er .artifact_id build.json)" --strict
```

### Docker Compose for the web application

```bash
git clone --depth 1 --branch v0.11.0 https://github.com/invicton/bakex.git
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
docker run -p 127.0.0.1:8000:8000 ghcr.io/invicton/bakex:0.11.0
```

### PyPI

BakeX includes the scan and build CLI and the Linux desktop launcher. Choose the extras for the providers you use.

```bash
pip install "bakex[all-providers]==0.11.0"   # or pick extras: aws, gcp, azure, linode, digitalocean, proxmox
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

The aliases `bake`, `proof` and `pantry` map to `build`, `validate` and `blueprints`.
The package includes templates and the provider catalog. See [host dependencies](docs/configuration.md).

### From source (contributors)

```bash
git clone https://github.com/invicton/bakex.git && cd bakex
uv sync --extra all-providers --group dev
cp .env.example .env
uv run uvicorn bakex.main:app --reload --port 8000
```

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

BakeX was called **Stratum** through v0.5.2. The Python package changed from
`stratumoss` to `bakex` in v0.6.0. See the [changelog](CHANGELOG.md).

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
