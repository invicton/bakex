# Contributing a Blueprint

A field-by-field guide to writing and submitting a `HardeningBlueprint` YAML file for the
`blueprints/` community library. See [README.md](README.md) for the current inventory and
the naming/layout convention.

## Before you start: is the OS ready?

Check the [OS catalog](../bakex/core/os_catalog.py) for the exact OS, provider, tier,
SCAP content and remediation role. Check the official image source and verify rule
applicability on an isolated guest before describing a build as verified.

As of 23 December 2026, BakeX 0.10.0 has catalog entries for Ubuntu 24.04, Rocky 9
and AlmaLinux 9. For Ubuntu 26.04, Rocky 10, AlmaLinux 10 or another uncatalogued OS,
[propose a target in #141](https://github.com/invicton/bakex/issues/141) before indexing it.
Include public image and checksum references, architecture and any profile or role evidence.
A sanitized comment is enough to start. Maintainers can then review provider support,
datastream applicability and hardening behavior.

## Step 1 — Fork and clone

```bash
git clone https://github.com/<your-handle>/bakex.git
cd bakex
```

## Step 2 — Install dependencies

```bash
uv sync --extra all-providers --group dev
```

## Step 3 — Create a branch

Use the naming convention `<os>/<os-version>/<framework>-<level>-<provider>`:

```bash
git checkout -b rocky/9/cis-l2-aws
```

## Step 4 — Copy the closest existing blueprint

Start from whichever existing file in `blueprints/` is closest to what you're adding (same OS
if possible, otherwise same OS family) rather than writing from scratch.

```bash
mkdir -p blueprints/rocky/9
cp blueprints/rocky/9/cis-l1-aws.yaml blueprints/rocky/9/cis-l2-aws.yaml
```

## Step 5 — Fill in the blueprint

See [Blueprint Anatomy](#blueprint-anatomy) below for a field-by-field explanation and
[SCAP Profile Reference](#scap-profile-reference) for valid `compliance.benchmark`/`profile` values.

Key things to get right:

- `metadata.name` must be unique across the entire library
- Every `controls` entry that sets `enabled: false` **must** have a non-empty `justification`
- Every `controls` entry that sets `enabled: true` for a rule that is off by default **must**
  have a `justification` stating which framework requirement it satisfies
- `compliance.benchmark` and `compliance.profile` must be valid SCAP Security Guide
  identifiers — see the [SCAP Profile Reference](#scap-profile-reference) table. **Verify
  against a real datastream** (`oscap info <datastream>`), don't guess from a similar OS —
  profile ID conventions are not consistent across OS families (see the table; RHEL-family
  and Ubuntu/Debian-family use genuinely different naming schemes for the same tier).
- `target.base_image` must be the real, current image ID for the provider and region — add a
  comment with the canonical source (AWS SSM parameter path, GCP image family, etc.)

## Step 6 — Validate locally

Run the schema check on the file you created. For the Rocky example, run

```bash
uv run bakex validate blueprints/rocky/9/cis-l2-aws.yaml
```

The CLI accepts unknown OS and provider names for private extensions. A successful
schema check alone cannot establish catalog compatibility. Add `--json` for structured results.

## Step 7 — Update index.json

```bash
jq '. += ["rocky/9/cis-l2-aws.yaml"] | sort' blueprints/index.json > /tmp/index.json.tmp \
  && mv /tmp/index.json.tmp blueprints/index.json
```

Now run the repository check from the checkout root.

```bash
uv run python scripts/check_blueprint_library.py
```

Expect exit 0 and a count of indexed files and compatible targets. On failure, correct
the reported path or field and rerun. The check compares OS, provider, tier, Galaxy
role, benchmark, profile and datastream with the catalog. Only the generic starter
at `generic/hardening-blueprint.yaml` may use placeholder targets. Each blueprint
needs a unique name. Keep any existing paired file in `profiles/templates/` identical.

Use `target.arch: x86_64` (or `amd64`) for the current community library. KVM and AWS also check this in the CLI.

For CIS, `role: auto` uses the shared CIS mapping in this check. For STIG, specify
`role: ansible-lockdown.rhel9_stig` explicitly on Rocky 9 or RHEL 9. The index requires
a catalogued Galaxy role. Private projects can still use custom strategies and providers.
CI does not install the role, contact a provider, verify an image or scan a guest.

## Step 8 — Open a pull request

```bash
git add blueprints/rocky/9/cis-l2-aws.yaml blueprints/index.json
git commit -s -m "feat(rocky/9): add CIS L2 blueprint for AWS"
git push origin rocky/9/cis-l2-aws
```

PR checklist:
- [ ] Blueprint validates against the BakeX schema
- [ ] `index.json` is updated and sorted
- [ ] Every control override has a non-empty justification
- [ ] `target.base_image` has a source comment
- [ ] `metadata.author` is set to your name or GitHub handle

---

## Blueprint Anatomy

A fully commented walk-through of every field.

```yaml
# bakex_version: The BakeX schema version this blueprint targets.
bakex_version: "0.5.1"

# kind: Must be "HardeningBlueprint". ("ComplianceProfile" is a legacy alias.)
kind: HardeningBlueprint

metadata:
  # name: Unique identifier across the library. Use the file path slug.
  name: rocky9-cis-l2-aws

  # version: SemVer of this blueprint. Increment MINOR for new controls,
  # PATCH for corrections, MAJOR for breaking changes (e.g., OS EOL migration).
  version: "1.0.0"

  # description: One-paragraph explanation of scope and any notable decisions.
  description: >
    CIS Rocky Linux 9 Benchmark — Level 2 Server profile for AWS. SELinux enforcing.

  # author: Your name or GitHub handle. Required.
  author: "your-github-handle"

  # tags: Used for filtering. Include OS family, framework, level, provider.
  tags: [rocky, rocky9, cis, level2, server, aws, selinux]

target:
  # os: BakeX OS identifier. Must match a key in bakex/core/os_catalog.py's OS_CATALOG.
  os: rocky9
  arch: x86_64
  # provider: aws | gcp | azure | digitalocean | linode | proxmox | kvm
  provider: aws
  # base_image: always add a comment with the canonical source so maintainers can update it
  base_image: ami-078448b73f6313465  # Rocky 9, us-east-1 — check rockylinux.org/cloud-images
  instance_type: t3.medium
  root_volume_size_gb: 20

system:
  hostname: hardened-node
  timezone: UTC
  locale: en_US.UTF-8
  # selinux_mode: enforcing | permissive | disabled | null
  # RHEL-family: "enforcing". Ubuntu/Debian: null (AppArmor is used instead).
  selinux_mode: enforcing

filesystem:
  # CIS L2 requires separate partitions for /var, /var/log, /home, sometimes /var/log/audit.
  # CIS L1 with tmpfs-only layout can omit disk-backed mounts.
  - device: tmpfs
    mountpoint: /tmp
    fstype: tmpfs
    options: [rw, nosuid, nodev, noexec, relatime]
    size: 2G

users:
  root:
    lock: true  # Required by CIS. Disables direct root login and SSH as root.
  accounts:
    - name: bakex-admin
      groups: [wheel]  # RHEL-family: wheel. Ubuntu/Debian: sudo.
      shell: /bin/bash
      # Leave ssh_authorized_keys empty; inject at launch time, never bake into the image.
      ssh_authorized_keys: []

compliance:
  # benchmark: full SCAP benchmark ID — see SCAP Profile Reference below
  benchmark: xccdf_org.ssgproject.content_benchmark_RHEL-9
  # profile: full SCAP profile ID — see SCAP Profile Reference below
  profile: xccdf_org.ssgproject.content_profile_cis
  # datastream: path to the SCAP XML datastream on the target instance
  datastream: /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml
  # fail_on_findings: abort the build if the grade is below threshold
  fail_on_findings: true
  severity_threshold: medium
  # aide: initialise the AIDE file-integrity database after hardening
  aide: true
  fips: false

hardening:
  strategy: ansible-galaxy    # ansible-galaxy | git | none
  # profile_tier: cis-l1 | cis-l2 | stig | custom
  profile_tier: cis-l2

controls:
  # Full format, required when overriding a rule's default:
  xccdf_org.ssgproject.content_rule_package_aide_installed:
    enabled: true
    justification: >
      CIS Rocky Linux 9 Benchmark Section 6.1.2 — file integrity monitoring required at L2.
```

---

## Naming Convention

```
<os-slug>-<os-version>-<framework>[-<level>]-<provider>.yaml
```

| Segment | Examples |
|---|---|
| `os-slug` | `amazon-linux`, `ubuntu`, `rocky`, `rhel`, `alma`, `debian` |
| `os-version` | `2023`, `22.04`, `24.04`, `9`, `12` |
| `framework` | `cis`, `stig` |
| `level` | `l1`, `l2` — omit for STIG |
| `provider` | `aws`, `gcp`, `azure`, `digitalocean`, `linode`, `proxmox`, `kvm` |

**File path:** `blueprints/<os-slug>/<os-version>/<framework>[-<level>]-<provider>.yaml`

> **Not every OS runs on every provider.** `bakex validate` rejects a `target.provider`
> that the chosen `target.os` does not support, and names the ones that are valid — for
> example Amazon Linux 2023 is AWS-only. The per-OS provider lists live in
> `bakex/core/os_catalog.py`. If your OS genuinely runs somewhere the catalog does not
> list yet, add it there in the same PR with a verified base-image locator.

---

## Controls Reference

Rule IDs follow the pattern `xccdf_org.ssgproject.content_rule_<rule_name>`.

To list all rules for an OS and profile, on a target with the datastream installed:

```bash
oscap xccdf show --profile xccdf_org.ssgproject.content_profile_cis_server_l1 \
  /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml \
  | grep "xccdf_org.ssgproject.content_rule"
```

Or browse the [SCAP Security Guide HTML guides](https://static.open-scap.org/ssg-guides/).

### SCAP Profile Reference

The table lists catalog ID suffixes checked against the BakeX fallback datastreams
in ComplianceAsCode 0.1.81. Prefix benchmark IDs with `xccdf_org.ssgproject.content_benchmark_`
and profile IDs with `xccdf_org.ssgproject.content_profile_`.

| OS | Benchmark | CIS L1 profile | CIS L2 profile |
|---|---|---|---|
| RHEL 9, Rocky 9, AlmaLinux 9 library blueprints | `RHEL-9` | `cis_server_l1` | `cis` |
| Amazon Linux 2023 | `AL-2023` | `cis_server_l1` | `cis` |
| Ubuntu 22.04 / 24.04 | `UBUNTU_22-04` / `UBUNTU_24-04` | `cis_level1_server` | `cis_level2_server` |
| Debian 12 | `DEBIAN-12` | `cis_level1_server` | `cis_level2_server` |

The Rocky 9 library uses `ssg-rhel9-ds.xml` from the fallback archive. Its host scan
default remains `ssg-rl9-ds.xml`. The AlmaLinux 9 AWS blueprint uses RHEL 9 content. The [AlmaLinux KVM example](../examples/images/alma-kvm.yaml) uses the native `ALMALINUX-9` benchmark and `ssg-almalinux9-ds.xml`.
A matching ID alone cannot establish applicability on either derivative. Use
`oscap info <datastream>` and check actual applicable rule counts on a test guest.
Keep offline image scan coverage separate.

### Framework control justification language

| Framework | Justification pattern |
|---|---|
| CIS | `CIS <OS> Benchmark v<version> Section <x.y.z>` |
| DISA STIG | `STIG <OS> STIG v<version> Rule ID <RHEL-09-xxxxxx>` |

---

## PR Review Criteria

**Schema and structure:**
- Blueprint validates without errors
- `index.json` is updated and sorted
- File is in the correct `blueprints/<os>/<version>/` directory
- Filename follows the naming convention

**Controls quality:**
- Every `enabled: false` override has a non-empty justification
- Every `enabled: true` override for a default-off rule has a justification citing the framework clause
- No rules are disabled without documented reason

**Accuracy:**
- `compliance.benchmark` and `compliance.profile` match the OS's actual SCAP Security Guide
  output (see the readiness note and profile reference table above — this is where most
  first-PR mistakes happen)
- `target.base_image` is a real, current image ID with a source comment
- `hardening.profile_tier` matches the SCAP profile tier

**Metadata completeness:**
- `metadata.author` is set
- `metadata.tags` includes the OS family, framework, provider, and version
