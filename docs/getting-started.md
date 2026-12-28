# Getting Started

For a first run without cloud credentials, start with the [sample scan](scan-first.md). For a five-page PDF with synthetic checks, try the [CIS example](scan-first.md#cis-reports) in the 0.11.0 checkout. [Open a full Ubuntu lab report](assets/ubuntu-22.04-sample-assessment.pdf) to see the linked index and category breakdown. To build a container archive or a local KVM disk from a recipe, follow the [image build guide](build-images.md). It covers the host CLI, container runner, Kubernetes Jobs, Linux desktop launcher, and JSON receipts for applications.

For a running Linux guest without a matching OpenSCAP profile, BakeX 0.11.0 offers a [private six-check baseline](scan-first.md#private-linux-baseline). Start in a disposable guest. The ordinary local scan retains native evidence and can include machine identifiers.

To check a powered-off RAW or QCOW2 Linux disk without a cloud account, install BakeX 0.11.0 and follow the [offline image guide](scan-first.md#offline-linux-templates). The default checks reusable template identity. For Ubuntu 22.04 and AlmaLinux 9, the [offline CIS preview](scan-first.md#offline-cis-preview) adds Level 1 Server checks. Confirm runtime settings inside a running guest. See [scan duration and optional IP disclosure](scan-first.md#scan-duration-and-target-ip).

The five steps below walk through a cloud image build with the web application. Review [AWS verification limits](build-images.md#aws-verification-limits) before relying on the result.

## 1. Start BakeX

Pick one:

```bash
# Docker Compose (recommended — all system tools preinstalled)
git clone https://github.com/invicton/bakex.git && cd bakex
docker compose up
# → http://localhost:8001

# Published image
docker run -p 8000:8000 ghcr.io/invicton/bakex:0.11.0
# → http://localhost:8000

# PyPI (host must provide Ansible + OpenSCAP for real builds)
pip install "bakex[all-providers]"
bakex serve --port 8000              # or: uvicorn bakex.main:app --port 8000
# → http://localhost:8000
```

For the blueprint CLI, install the current checkout into an activated Python 3.11+ virtual environment with `python -m pip install ".[aws]"`. Run these commands from that checkout. Validation runs locally. The AWS build requires configured credentials and creates cloud resources:

```bash
bakex validate blueprints/ubuntu/22.04/cis-l1-aws.yaml   # schema-check (exit 0/1, --json available)
bakex build    blueprints/ubuntu/22.04/cis-l1-aws.yaml   # or: bakex build ubuntu22-cis-l1-aws
bakex blueprints                                         # list the bundled names build accepts
```

**First login:** any username + your admin token as the password. If you didn't
set `BAKEX_ADMIN_TOKEN`, a token was generated on first startup and saved to
`data/.admin_token` (also printed in the startup logs).

## 2. Onboard a provider

Go to **Integrations**, select a provider, and use its onboarding card.

| Provider | Admin action | BakeX input |
|---|---|---|
| AWS | Launch CloudFormation stack or manually create the equivalent IAM role | Role ARN, External ID, Instance Profile Name, Region |
| Azure | Deploy ARM template or manually create the equivalent custom RBAC role | Tenant ID, Client ID, Client Secret, Subscription ID, Resource Group, Region |
| GCP | Run native `gcloud` onboarding script or manually create the equivalent IAM bindings | Project ID, Zone, Network, Subnetwork, optional Service Account Email |
| KVM (local) | none — builds run on the BakeX host itself | nothing; no cloud account required |

The onboarding user must have admin-level permission to create and assign the
required cloud permissions. BakeX shows the full permission set so security
teams can review it or reproduce it manually — details in
[Cloud Onboarding](cloud-onboarding.md).

> **No cloud account?** The `kvm` provider builds hardened qcow2/raw images
> locally with QEMU/KVM — download of the official upstream cloud image,
> hardening, scanning, and snapshot all happen on your machine.

## 3. Test connectivity

After saving provider fields, click **Test Connectivity**. A successful test
means BakeX can authenticate and make a low-risk read call to the provider.

## 4. Build a golden image

Open **Builder** and choose your path:

- **5-step wizard** — pick OS/provider, storage, network/users, compliance
  controls, review and launch.
- **Blueprint file** — upload or paste a `HardeningBlueprint` YAML
  (see the [Blueprint Guide](blueprint-guide.md)); the GitOps-friendly path.
- **AI Builder** — describe the target in plain English
  (`"Amazon Linux 2023 on AWS, CIS Level 2, us-east-1, t3.medium"`); the agent
  writes the blueprint, runs the build, and iterates until the grade passes.

For the [x86_64 KVM preview](build-images.md#build-a-hardened-os-disk) in this checkout, choose an Ubuntu 22.04 or AlmaLinux 9 recipe. The worker saves a baseline scan, applies the role and boots the guest again for verification. Review `comparison.json` and the two XML files even when the policy blocks export. Other providers have different verification capabilities.

## 5. Scan and export evidence

Open **Auditor** to scan any image or running target — independent of the
builder. Results include a 0–100 % score with an A–F grade, findings by
severity, and per-rule status. Export as HTML (printable), SARIF 2.1.0
(GitHub Advanced Security, Azure DevOps), or JSON. Drift analysis compares any
two scans and flags rules that regressed or improved.

For CI/CD gating — trigger builds and scans by API and fail pipelines on
grade — see the [Pipeline Guide](pipeline.md).

## Worked example

A complete end-to-end walkthrough — CIS Level 2 Amazon Linux 2023 AMI on AWS,
with real screenshots of every wizard step, all three build paths, each
pipeline stage's log output, and the final compliance report — lives in
[ux-flow-cis-l2-amazon-linux-2023.md](ux-flow-cis-l2-amazon-linux-2023.md).

## Offline template checks

For standalone RAW or QCOW2 Linux templates, see the [read-only identity checks and PDF report](scan-first.md#offline-linux-templates).
