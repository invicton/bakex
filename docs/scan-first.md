# Try a BakeX scan

Choose the task that matches your input. The [quick start](../README.md#quick-start) uses the released 0.11.0 package and the matching example files.

| Input | First command | What the result means |
|---|---|---|
| Synthetic XML from the checkout | `bakex scan --results examples/scans/sample-cis-mapping.xml --pdf --label demo` | Replays two CIS recommendations. No live scan occurs. |
| Authorized test guest | [`bakex scan local`](#local-guest-pdf) | Assesses the current guest with OpenSCAP and matching content. Review incomplete checks. |
| Guest without OpenSCAP | [`bakex scan local --private --production-safe`](#private-linux-baseline) | Runs six baseline checks with limited scope. |
| Powered-off disk | [`bakex scan --image disk.qcow2 --format qcow2`](#offline-linux-templates) | Three template checks by default. The separate offline CIS preview always has incomplete coverage. |

**If you see “one of the arguments … is required”**, choose an input from the table.
Running `bakex scan` alone exits 2 without assessing your machine. For the sample,
run the first command from the repository root. Installing the package alone does
not put the example XML in your working directory.

[Share a first-run result](https://github.com/invicton/bakex/issues/new?template=first_run.yml).
For the sample, tell us whether you could trace CIS 1.4.1 to the failed UEFI check.
For a guest, tell us whether the report helped you choose what to investigate next.

Local scan reports are distinct from the [audit API’s SARIF export](api.md). Review the profile, evidence scope and result counts before relying on any report. For feedback, share only the OS version, BakeX version, command with placeholders, exit status and first confusing step. Avoid uploading reports or machine details.

### Try a second example with text output

From the v0.11.0 repository checkout, install BakeX in a Python 3.11+ virtual environment with `python -m pip install 'bakex==0.11.0'`. Start by reading a small illustrative assessment. This path works offline after installation and needs neither a cloud account nor an OpenSCAP installation.

```sh
bakex scan --results examples/scans/sample-xccdf.xml
```

Look for one passing rule and one high-severity failure about SSH empty passwords. Open `report.txt` in the printed directory for the findings in severity order. `report.json` includes every rule, its outcome and its ID. Each invocation creates a new private subdirectory under data/scans. Use `--output-dir DIR` to keep the evidence elsewhere. Reading the sample demonstrates the report format. Choose one of the following commands to assess your own target.

### Why zero failures can still be incomplete

From a checkout containing this example, with BakeX 0.9.0 or later installed, run the following command from the repository root.

```sh
bakex scan --results examples/scans/incomplete-xccdf.xml --strict --json
```

One rule passed and the other returned `notchecked`. The report shows
`"counts": {"pass": 1, "notchecked": 1}`, `"outcome": "incomplete"` and
`"incomplete": true`. Strict mode returns 1. Check why the second rule
was skipped and repeat the assessment before approving the image.

## Assess a Linux system

### CIS reports

From this checkout, try a five-page synthetic example without a live scan.

```sh
bakex scan --results examples/scans/sample-cis-mapping.xml --pdf --label demo --json
```

Open the path in `pdf`. Two of three rules pass. The two checks for CIS 1.4.1 disagree, so the control index shows one failed and one passed recommendation. These results, timestamps and the documentation address are illustrative. The synthetic scan lasts 16 seconds. Repeat with `--include-target-ip` to display `192.0.2.10` on page one. Omit the flag to hide the address.

This feature requires BakeX 0.9.0 or later. Check `bakex scan --help` for PDF support with saved results. To use existing evidence without rescanning or elevating, supply XML containing a single XCCDF 1.2 assessment.

```sh
bakex scan --results assessment.xml --pdf --label lab-01 --output-dir ./reports --json
```

The same layout is used for `bakex scan local` with suitable CIS content. Preserve the assessment's matching benchmark and profile definitions. A standalone TestResult may lack these. For a live scan BakeX can use the datastream it just evaluated. Saved XML uses only embedded content. BakeX requires a matching CIS profile reference to a benchmark URL and reads numeric recommendations from the same URL on each rule. General CIS Controls references are a different numbering scheme. Missing mappings stay unnumbered. Without a matching profile definition the PDF uses XCCDF results alone.

Start on the contents page. Counts and the failure chart refer to **rule results**. Each selected rule contributes once, under its lowest numbered referenced section or the unmapped group. N/A, other outcomes and rules outside the profile are separate. Section names are available for Ubuntu 22.04 and AlmaLinux 9 CIS v2.0.0. Other editions use numbered sections. Follow the links to each category or use the **CIS control index** to jump to the first failed rule for a recommendation. Each detail row keeps its XCCDF ID, result, severity and any matching recommendation numbers.

The index combines the selected rules for each number. One failed rule marks that number failed. Otherwise an unresolved, fixed or unexpected result is Other. A pass with only additional inapplicable checks remains a pass. Numbers with only inapplicable results are N/A. A rule tied to two numbers contributes to both index entries. The index covers the mappings present in this content, so it cannot establish that the entire benchmark was tested.

The report identifies its renderer, scan completion time as recorded, UTC generation time, profile and available benchmark and content versions. Rendering a saved result does not run a new assessment. These PDFs, XML and companion JSON can include identifying details. A label changes only the display name. Use a disposable lab and review all files before sharing. The private baseline is separate and cannot generate CIS evidence.

### Private Linux baseline

Use a test guest and a trusted local output directory outside the web root. Install this checkout into a Python 3.11+ environment. Confirm both flags appear in `bakex scan --help` before running. The private baseline requires 0.9.0 or later.

```sh
bakex scan local --private --production-safe --label vm-01 --output-dir ./private-reports --strict --json
```

Either flag selects the same limited baseline. BakeX always applies resource limits to the private probe. It never elevates, runs OpenSCAP, installs software, remediates, connects to applications or queries databases. Run as an ordinary user. The guest's visible filesystem and kernel settings determine the results. In a container these may differ from the host.

| Check | What BakeX measures |
|---|---|
| Security window | Release from local os-release metadata and UTC date against the bundled table below |
| Address space randomization | Live `kernel.randomize_va_space` equals 2 |
| Symbolic link restriction | Live `fs.protected_symlinks` equals 1 |
| Hard link restriction | Live `fs.protected_hardlinks` equals 1 |
| Account file | `/etc/passwd` owned by UID 0 and no group or other write bits |
| Shadow file | `/etc/shadow` owned by UID 0, no group write bit and no access bits for others |

Only file metadata is inspected for the last two checks. ACLs, group membership, packages, application configuration, SSH keys and CIS compliance are outside scope. For kernel semantics see [kernel settings](https://docs.kernel.org/admin-guide/sysctl/kernel.html#randomize-va-space) and [filesystem settings](https://docs.kernel.org/admin-guide/sysctl/fs.html).

The offline table covers [Ubuntu standard security maintenance](https://ubuntu.com/about/release-cycle) for 20.04, 22.04, 24.04 and 26.04, the [Ubuntu 22.10 end-of-life notice](https://lists.ubuntu.com/archives/ubuntu-announce/2023-July/000293.html), and [AlmaLinux major releases](https://wiki.almalinux.org/release-notes/) 8, 9 and 10. AlmaLinux minor release status, installed updates and paid extended support are unverified. Recheck vendor schedules before migration. An unknown release or a deadline given only to the month during that month yields `unknown`. An expired window produces a finding. The table requires a BakeX update when schedules change.

Missing or unreadable inputs, unexpected kernel values and indeterminate ownership yield `notchecked`. A confirmed failure can coexist with `incomplete: true`. Review both fields. With `--strict`, any failure or unassessed check returns 1. Without it a completed assessment returns 0. Errors return 2. A pass applies only to these six checks.

**Privacy and operations.** The only output files are a PDF, JSON and text (mode 0600) in a randomly named directory (0700). Resolve both reported paths relative to `--output-dir` (default `data/scans`). The default label is `guest`. Optional aliases must match `vm-` followed by two to four ASCII digits. Custom PDF paths, profiles, datastreams and elevation requests are rejected. Keep the directory local and access-controlled. The OS family or recognized version, scan time, BakeX version and findings remain visible. Avoid secrets in shell arguments or directory names. Shell history and external logs are outside BakeX's control.

The probe runs in an isolated Python process with an empty environment, lower scheduling priority, a five-second subprocess timeout, two CPU seconds, 128 MiB address space and zero regular file growth. Limits apply to the probe only. The parent CLI renders and writes reports separately. There is no host-wide CPU or disk bandwidth guarantee. Test in staging before scheduling a quiet production window.

The ordinary OpenSCAP workflow below remains separate and may save identifiers in native XML, paths and reports. Never fall back to it automatically if private scanning fails.

### Local guest PDF

[View the 0.11.0 sample PDF](assets/ubuntu-22.04-sample-assessment.pdf) from an Ubuntu 22.04.5 test VM. The profile ran on December 14, 2026. BakeX 0.11.0 rendered the saved results with a generic label. The original scan took 16 seconds. The target IP is omitted. The 639 saved rule IDs and titles matched the Ubuntu 22.04 datastream in ComplianceAsCode 0.1.81. Page 2 groups 108 failed rules across seven sections. Pages 3–7 index 225 distinct CIS recommendation numbers.

On a fresh Ubuntu 22.04 x86-64 VM, run these steps **inside the guest**. The stock Python is 3.10; BakeX requires 3.11 or newer. The bootstrap environment installs uv, which supplies a separate Python 3.11 environment. No BakeX checkout or cloud credentials are required.

```bash
sudo apt-get update
sudo apt-get install -y libopenscap8 python3-venv curl unzip
python3 -m venv "$HOME/bakex-bootstrap"
"$HOME/bakex-bootstrap/bin/pip" install uv
"$HOME/bakex-bootstrap/bin/uv" venv --python 3.11 "$HOME/bakex-env"
"$HOME/bakex-bootstrap/bin/uv" pip install --python "$HOME/bakex-env/bin/python" 'bakex==0.11.0'
. "$HOME/bakex-env/bin/activate"
bakex version
```

Install matching benchmark content once. This downloads the ComplianceAsCode 0.1.81 archive, checks its upstream SHA-512, and extracts just the Ubuntu 22.04 datastream. If your guest already has this content, start with the profile check below.

```bash
(
  set -eu
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  cd "$work"
  archive=scap-security-guide-0.1.81.zip
  base=https://github.com/ComplianceAsCode/content/releases/download/v0.1.81
  curl -fLsSO "$base/$archive"
  curl -fLsSO "$base/$archive.sha512"
  sha512sum -c "$archive.sha512"
  member=scap-security-guide-0.1.81/ssg-ubuntu2204-ds.xml
  unzip -q "$archive" "$member"
  sudo install -D -m 0644 "$member" /usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml
)
oscap info /usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml | grep cis_level1_server
```

Run `bakex scan local` inside the Linux guest you want to assess. On Ubuntu 22.04 the default uses the CIS Level 1 Server profile and expects `oscap` plus matching content at `/usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml`. Supply `--datastream FILE --profile ID` for another compatible guest/content pair. The command scans the environment where it runs.

```bash
bakex scan local
bakex scan local --output audit.pdf --label staging-web
bakex scan local --non-interactive --strict --json
```

**AlmaLinux 9 on x86_64** — install the guest OpenSCAP scanner and native datastream. Check that the profile exists. BakeX 0.11.0 selects this profile automatically on AlmaLinux 9. The explicit flags below also work with 0.10.0.

```bash
sudo dnf install -y openscap-scanner scap-security-guide
stream=/usr/share/xml/scap/ssg/content/ssg-almalinux9-ds.xml
oscap info "$stream" | grep cis_server_l1
bakex scan local --datastream "$stream" --profile xccdf_org.ssgproject.content_profile_cis_server_l1
```

Use the [KVM build workflow](build-images.md#build-a-hardened-os-disk) to apply a blueprint to an isolated working disk and compare the baseline with the result after reboot.

Each scan writes a PDF, text, JSON and native XML under a private run directory. The summary records the PDF generation time in UTC and the BakeX renderer version, also available as `report_metadata.generated_at` and `report_metadata.bakex_version` in JSON. The scan completion time comes from the original assessment. These metadata fields are unsigned. Each PDF page carries the BakeX header, page number, and links to GitHub and PyPI. Rule outcomes use both text and color so printed copies remain readable. The PDF defaults to hostname-UTCtimestamp.pdf. With `--output FILE.pdf` the PDF is also available at that exact path; existing files are protected. Interactive users can elevate the OpenSCAP probe with sudo, continue with reduced access, or quit. Machine mode never prompts. Use `--privilege never` to skip elevation or `--privilege require` to require root access. Inspect incomplete rule counts alongside failures. For existing installations the explicit datastream workflow below remains available.

Install the OpenSCAP CLI and obtain a trusted SCAP datastream for that distribution and OS release. Run `oscap info "$DATASTREAM"` to see the profile IDs the file contains. For example, set DATASTREAM to the path of ssg-ubuntu2204-ds.xml on an Ubuntu 22.04 test machine, then run:

```sh
bakex scan --local "$DATASTREAM" \
  --profile xccdf_org.ssgproject.content_profile_cis_level1_server \
  --output-dir ./scan-reports
```

The scan evaluates the system where the command runs. Inside a container it sees that container. Some rules need elevated read access. Check error, unknown, and notchecked counts before trusting a clean result. A live scan also saves the native results-arf.xml and report.html. It applies no remediation. If you already have one OpenSCAP ARF or XCCDF assessment, use `bakex scan --results /path/to/scan.xml` to read it.

### Scan duration and target IP

BakeX 0.11.0 shows **Scan duration** on the first page of each scan PDF. OpenSCAP timing comes from the original XCCDF start and end timestamps, including when you replay XML. It excludes VM boot, disk mounting and PDF generation. Missing, incompatible or reversed timestamps give `Unavailable`. For private baselines and three-check template inspections, BakeX measures elapsed probe time directly.

To include **Target VM IP** in the PDF, JSON and text summaries for an internal assessment, opt in explicitly.

```sh
bakex scan local --include-target-ip --output guest-review.pdf
bakex scan --results assessment.xml --pdf --include-target-ip --output saved-review.pdf
```

BakeX uses the first usable IPv4 address recorded in the selected XCCDF result, falling back to IPv6. A guest with multiple interfaces may have a different management address. Loopback, link-local, multicast and unspecified addresses are skipped. If no usable address was recorded, the field reads `Unavailable`. BakeX never substitutes an address from the machine rendering the PDF.

Omit the flag when sharing a report. The flag is rejected for private or production-safe scans and offline images, including saved chroot assessments. Native XML may already contain addresses, and labels, paths and hostnames can identify a system. Review all artifacts before sharing.

## Check a Linux container image

Use a single-platform local image, such as one you already built. Export it with Docker and check its final runtime configuration:

```sh
docker image save --output app.tar my-app:local
bakex scan --archive app.tar
```

The archive check reads the configured user without starting the image or extracting layers. It passes when the final image declares a positive numeric UID and GID. An omitted user, root, a name alone, or an unspecified group produces a finding. This check covers runtime identity only. Package vulnerabilities and filesystem compliance need separate scans.

## Go from a finding to a recipe

For an OS finding, look up its rule ID in the selected benchmark and review the recommended change for your environment. Record the change in the hardening role or playbook used by the BakeX OS blueprint. Build a disposable image, boot it, and repeat the same assessment with the same content and profile. Compare that rule's outcome and check whether other rules regressed.

For the container identity finding, select an application UID and GID, grant that identity access to the files it needs, and add the corresponding `USER` instruction to the final Containerfile stage. Rebuild, verify the application starts, export the new archive and repeat the check. A change to the Containerfile alone leaves previously built images untouched.

With the Buildx worker configured as described in the [image build guide](build-images.md), try the included non-root example:

```sh
bakex build examples/images/nonroot-linux/Containerfile --output-dir ./artifacts --json > build.json
bakex scan --archive "$(jq -er '.artifact_id' build.json)" --strict
```

The scan reports the configured UID and GID. For an OS build, use `bakex scan --results` on the scan.xml from the KVM build directory to see which controls passed and which still block export.

## Share a test result

[Review the sample PDF](https://github.com/invicton/bakex/issues/127), [reply to the offline image call](https://github.com/invicton/bakex/issues/133) or [share a first-run result](https://github.com/invicton/bakex/issues/new?template=first_run.yml). A sanitized comment with the BakeX version, OS or image format, exit code, counts and one observation is enough. Keep reports, private paths, hostnames, IP addresses and credentials local.

For automation, add `--json` to print the complete machine-readable report. By default a completed assessment returns 0 even with findings. Add `--strict` to return 1 for findings or incomplete evidence. An invalid input, missing scanner, or failed assessment returns 2. See the [CLI exit codes](api.md#cli-exit-status-codes).

## Offline Linux templates

Use BakeX 0.11.0 in an activated virtual environment. Confirm that `bakex version` reports `0.11.0`.

Install guestfish and qemu-img on Linux. Use a trusted, powered-off standalone disk with one detectable Linux root. Choose its actual disk format explicitly.

```sh
bakex scan --image ubuntu-22.04.qcow2 --format qcow2 --verify-source --json --strict
bakex scan --image alma9.qcow2 --format qcow2 --verify-source --json --strict
bakex scan --image alma9.raw --format raw --verify-source --json --strict
```

BakeX inspects the template read-only. It asks libguestfs for the guest distribution, version, CPU architecture and package format. These describe the disk, even when the host runs another distribution. Replace the example filenames with your local files.

| Guest | Expected `package_format` | Disk `--format` |
|---|---|---|
| Ubuntu 22.04 | `deb` | `qcow2` or `raw` |
| AlmaLinux 9 | `rpm` | `qcow2` or `raw` |

Use the same command for both distributions. For an RPM example, download and verify an [AlmaLinux 9 Generic Cloud image](https://wiki.almalinux.org/cloud/Generic-cloud.html) and use its actual filename. BakeX records the guest package format in the PDF, JSON and text summary. Undetected metadata can appear as `unknown`. The three rules below inspect files and leave installed packages alone. They do not assess RPM or DEB vulnerabilities.

Use this mode on a reusable Linux image before cloning it. A running or already personalized guest can legitimately contain these files.

| Rule | What triggers a finding |
|---|---|
| `template-ssh-host-keys` | A conventional SSH private host key filename in `/etc/ssh`, even if empty. Public key files alone or an absent SSH directory pass. |
| `template-machine-id` | A regular file at `/etc/machine-id` or `/var/lib/dbus/machine-id` with content other than an empty file or the systemd `uninitialized` marker. The report records paths only. |
| `template-random-seed` | A saved `/var/lib/systemd/random-seed` path. |

### Verify the source disk

BakeX checks the disk file’s identity, size and change timestamps on every run. Add `--verify-source` for two full reads of the file, one before guest inspection and one after. This can take time on large RAW images. When the hashes match, the reports record the SHA-256 of the exact image file. The JSON field `source_sha256` is `null` when the flag is omitted. RAW and QCOW2 files containing the same filesystem have different hashes.

If BakeX detects a change, it exits 2 without publishing reports. Stop writers and retry with a stable offline copy. Matching hashes do not authenticate the publisher or prove the disk stayed unchanged between reads.

Each run writes `report.json`, `report.txt` and an image-name/UTC-timestamp PDF in a private run directory. Use `--output review.pdf` to choose a new filename or `--output-dir DIR` to choose the parent directory. Existing PDF paths are protected. Use `--label NAME` for a display name.

```sh
bakex scan --image template.raw --format raw --label staging-web --output review.pdf
```

Exit 0 means the inspection completed. With `--strict`, findings return 1.
Exit 2 indicates an inspection or input error, including ambiguous roots, non-Linux guests, unreadable SSH directories and unsupported backing chains. Keep the disk offline and stable throughout the inspection. The checks measure template hygiene. For an OpenSCAP profile assessment use [the running guest workflow](#local-guest-pdf).

Review the image build procedure before changing a template. Check that two fresh clones generate different identities and host keys. See [systemd machine ID semantics](https://www.freedesktop.org/software/systemd/man/249/machine-id.html).

### Offline CIS preview

Install `python -m pip install 'bakex==0.11.0'` in a Python 3.11+ virtual environment on Linux. Check `bakex scan --help` for `cis-l1`. This feature is a preview in 0.11.0.

Use an isolated Linux test machine with a working libguestfs appliance, `guestfish`, `qemu-img`, `guestmount`, `guestunmount`, FUSE access, `oscap` and `oscap-chroot`. Use a scanner account that can access its own FUSE mount and perform chroot. BakeX never requests sudo in this mode. Use only trusted local SCAP content and a powered-off, standalone lab copy with one Linux root. Keep sensitive data off the test machine.

| Guest | Default file under `/usr/share/xml/scap/ssg/content/` | Level 1 Server profile |
| --- | --- | --- |
| Ubuntu 22.04 (DEB) | `ssg-ubuntu2204-ds.xml` | `xccdf_org.ssgproject.content_profile_cis_level1_server` |
| AlmaLinux 9 (RPM) | `ssg-almalinux9-ds.xml` | `xccdf_org.ssgproject.content_profile_cis_server_l1` |

Use `cis-l1` to select the matching profile or pass the full ID in the table. Both guests support both formats. Replace the paths with your own files. Omit `--datastream` to use the default location.

```sh
bakex scan --image ubuntu-22.04.qcow2 --format qcow2 --profile cis-l1 \
  --datastream ./ssg-ubuntu2204-ds.xml --verify-source --json
bakex scan --image alma9.raw --format raw --profile cis-l1 \
  --datastream ./ssg-almalinux9-ds.xml --verify-source --json
```

The profile replaces the template checks for this run. BakeX mounts the disk read-only, runs OpenSCAP without requesting remote resources or remediation, then unmounts it. The preview was tested with SCAP Security Guide 0.1.81 and OpenSCAP 1.4.6. It requires a matching benchmark, a single assessment of the mounted target, one result per benchmark rule and at least one pass or failure. Unsupported guests, mismatched content, missing tools and failed scans return 2. There is no fallback to scanning the host.

Open the PDF from `pdf` and follow a failed CIS number to its rule. Compare `counts` (individual XCCDF rules) with `control_counts` (distinct mapped CIS recommendations). Unmapped rules remain visible. Use the rule ID to review the image recipe, rebuild a disposable copy, and compare scans using the same profile and content digest. Keep `results-arf.xml`, JSON, text and PDF private. They can contain paths, identifiers and system details. A label does not redact native evidence.

**Offline coverage is always incomplete.** A stored configuration cannot confirm the running kernel, services or listening sockets. Review unknown and unchecked results separately. Compare rule IDs as well as totals. Two assessments can report the same failure count while flagging different rules. This scan neither establishes compliance nor checks for exploits. A finished report exits 0 by default. With `--strict` it exits 1 even if every measured rule passed. Boot an authorized copy and [scan inside the guest](#local-guest-pdf) with the same content and full profile ID before making an approval decision. Replaying the native XML retains the offline warning when its chroot identifier is present.

### Reproduce the disk smoke test

On Linux, put the BakeX CLI installed from this checkout or its wheel on your `PATH`. Install pytest, guestfish with a working libguestfs appliance, qemu-img, mkfs.ext4 and pdftotext. Run from the checkout.

```sh
BAKEX_RUN_DISK_TESTS=1 python -m pytest -q tests/test_offline_disk_smoke.py
```

The test creates clean and personalized filesystems with Ubuntu, Debian and AlmaLinux release metadata. It scans each as RAW and QCOW2 from a temporary directory and checks the guest package format. It checks strict exit codes, independent before/after digests and the PDF, JSON and text results. These are synthetic fixtures. For a pilot with your own disk, share only sanitized counts, format, detected OS, BakeX revision and any unclear steps through the [feedback form](https://github.com/invicton/bakex/issues/new?template=first_run.yml).
