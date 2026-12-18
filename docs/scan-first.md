# Try a BakeX scan

From the repository checkout, install BakeX in a Python 3.11+ virtual environment with `python -m pip install .`. Start by reading a small illustrative assessment. This path works offline after installation and needs neither a cloud account nor an OpenSCAP installation.

```sh
bakex scan --results examples/scans/sample-xccdf.xml
```

Look for one passing rule and one high-severity failure about SSH empty passwords. Open report.txt in the printed directory for the findings in severity order. Report.json includes every rule, its outcome and its ID. Each invocation creates a new private subdirectory under data/scans. Use `--output-dir DIR` to keep the evidence elsewhere. Reading the sample demonstrates the report format. Choose one of the following commands to assess your own target.

## Assess a Linux system

### Local guest PDF

On a fresh Ubuntu 22.04 x86-64 VM, run these steps **inside the guest**. The stock Python is 3.10; BakeX requires 3.11 or newer. The bootstrap environment installs uv, which supplies a separate Python 3.11 environment. No BakeX checkout or cloud credentials are required.

```bash
sudo apt-get update
sudo apt-get install -y libopenscap8 python3-venv curl unzip
python3 -m venv "$HOME/bakex-bootstrap"
"$HOME/bakex-bootstrap/bin/pip" install uv
"$HOME/bakex-bootstrap/bin/uv" venv --python 3.11 "$HOME/bakex-env"
"$HOME/bakex-bootstrap/bin/uv" pip install --python "$HOME/bakex-env/bin/python" 'bakex==0.8.0'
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

Each scan writes a PDF, text, JSON and native XML under a private run directory. The summary records the PDF generation time in UTC and the BakeX renderer version, also available as `report_metadata.generated_at` and `report_metadata.bakex_version` in JSON. The scan completion time comes from the original assessment. These metadata fields are unsigned. Each PDF page carries the BakeX header, page number, and links to GitHub and PyPI. Rule outcomes use both text and color so printed copies remain readable. The PDF defaults to hostname-UTCtimestamp.pdf. With `--output FILE.pdf` the PDF is also available at that exact path; existing files are protected. Interactive users can elevate the OpenSCAP probe with sudo, continue with reduced access, or quit. Machine mode never prompts. Use `--privilege never` to skip elevation or `--privilege require` to require root access. Inspect incomplete rule counts alongside failures. For existing installations the explicit datastream workflow below remains available.

Install the OpenSCAP CLI and obtain a trusted SCAP datastream for that distribution and OS release. Run `oscap info "$DATASTREAM"` to see the profile IDs the file contains. For example, set DATASTREAM to the path of ssg-ubuntu2204-ds.xml on an Ubuntu 22.04 test machine, then run:

```sh
bakex scan --local "$DATASTREAM" \
  --profile xccdf_org.ssgproject.content_profile_cis_level1_server \
  --output-dir ./scan-reports
```

The scan evaluates the system where the command runs. Inside a container it sees that container. Some rules need elevated read access. Check error, unknown, and notchecked counts before trusting a clean result. A live scan also saves the native results-arf.xml and report.html. It applies no remediation. If you already have one OpenSCAP ARF or XCCDF assessment, use `bakex scan --results /path/to/scan.xml` to read it.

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

For a first trial, share the BakeX revision, target OS or image type, profile ID, result counts and one unexpected rule ID. Full OpenSCAP evidence may contain host-specific information. Keep it local unless you have reviewed it for sharing.

For automation, add `--json` to print the complete machine-readable report. By default a completed assessment returns 0 even with findings. Add `--strict` to return 1 for findings or incomplete evidence. An invalid input, missing scanner, or failed assessment returns 2. See the [CLI exit codes](api.md#cli-exit-status-codes).

## Offline Linux template preview (source branch)

Install guestfish and qemu-img on Linux. Use a trusted, powered-off standalone disk with one detectable Linux root. Choose its actual disk format explicitly.

```sh
bakex scan --image template.qcow2 --format qcow2 --json --strict
bakex scan --image template.raw --format raw --json --strict
```

BakeX inspects the template read-only. Use this preview on a reusable Linux image before cloning it. A running or already personalized guest can legitimately contain these files.

| Rule | What triggers a finding |
|---|---|
| `template-ssh-host-keys` | A conventional SSH private host key filename in `/etc/ssh`, even if empty. Public key files alone pass. |
| `template-machine-id` | A regular file at `/etc/machine-id` or `/var/lib/dbus/machine-id` with content other than an empty file or the systemd `uninitialized` marker. The report records paths only. |
| `template-random-seed` | A saved `/var/lib/systemd/random-seed` path. |

Each run writes `report.json`, `report.txt` and an image-name/UTC-timestamp PDF in a private run directory. Use `--output review.pdf` to choose a new filename or `--output-dir DIR` to choose the parent directory. Existing PDF paths are protected. Use `--label NAME` for a display name.

```sh
bakex scan --image template.raw --format raw --label staging-web --output review.pdf
```

Exit 0 means the inspection completed. With `--strict`, findings return 1.
Exit 2 indicates an inspection or input error, including unreadable SSH directories and unsupported backing chains. Keep the disk offline and stable throughout the inspection. The checks measure template hygiene. For an OpenSCAP profile assessment use [the running guest workflow](#local-guest-pdf).

Review the image build procedure before changing a template. Check that two fresh clones generate different identities and host keys. See [systemd machine ID semantics](https://www.freedesktop.org/software/systemd/man/249/machine-id.html).
