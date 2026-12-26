# Build a Linux image with BakeX

Run these commands from this checkout. Install the local package into a Python 3.11+ virtual environment with `python -m pip install .`, or build the runner with `docker build -t bakex-single-command:local .`. The runner includes Buildx and x86 QEMU. Its default command still starts the web application.

| Input | Build engine | Artifact | Enforced checks |
| --- | --- | --- | --- |
| Containerfile or Dockerfile | Docker Buildx and a BuildKit worker | Single-platform Docker image archive | The exported image config must declare Linux and an explicit nonzero numeric UID and GID |
| KVM HardeningBlueprint | QEMU, cloud-init, Ansible and OpenSCAP | Standalone qcow2 or raw disk, checksum, metadata and scan XML | The guest must complete a scan with evaluated controls and shut down before export. By default, findings at or above the configured threshold block export |

## Build a container image

Configure a worker once. For example, with a local Docker Engine, run `docker buildx create --name bakex-worker --driver docker-container --bootstrap` and `export BUILDX_BUILDER=bakex-worker`. This leaves your existing default builder selection intact. Then run:

```sh
bakex build examples/images/nonroot-linux/Containerfile --tag example/app:local --output-dir ./artifacts --json
```

BakeX sends the recipe's parent directory as the build context. Place application files there, use a `.dockerignore` for files outside the image, and keep the artifact directory outside the context. Customise packages, files, ownership, and startup commands in the recipe. In a multi-stage build the final stage's user determines whether the artifact passes. For example, `USER 65532:65532` passes the identity check. This check covers runtime identity only. Vulnerability scanning, signing, SBOMs, and additional compliance controls require separate tooling.

The result contains an `artifact_id` path. Run `docker load --input <artifact_id>` and then `docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges example/app:local`. The example prints its runtime identity. Use `--platform linux/arm64` for a single ARM64 archive when the worker supports that architecture. Each supported Linux base and application needs a compatible recipe.

## Build a hardened OS disk

**BakeX 0.11.0 preview for x86_64.** Use the v0.11.0 checkout in a Python 3.11+ environment. The KVM worker operates on a temporary copy of a disk. Running `bakex scan local` alone never applies these changes to a live system.

On a Linux build host, install QEMU for x86, qemu-img, OpenSSH clients and either cloud-localds or genisoimage. Enable access to /dev/kvm for hardware acceleration. Allow space for the cached base, working overlay, reports and exported disk. Guest package repositories and Ansible Galaxy need outbound access. Use trusted images, recipes and a dedicated worker.

Choose one recipe. Both have the compliance gate enabled. Both test guests retained blocking findings after hardening. Expect exit 1 when the gate blocks export. Open the comparison file in the error message and review the remaining rules before changing the policy. A successful validation checks the YAML only.

| Recipe | Guest | CIS Level 1 Server profile suffix |
|---|---|---|
| [ubuntu-kvm.yaml](../examples/images/ubuntu-kvm.yaml) | Ubuntu 22.04, DEB | `cis_level1_server` |
| [alma-kvm.yaml](../examples/images/alma-kvm.yaml) | AlmaLinux 9, RPM | `cis_server_l1` |

```sh
uv sync --locked
uv run bakex validate examples/images/ubuntu-kvm.yaml examples/images/alma-kvm.yaml
uv run bakex build examples/images/ubuntu-kvm.yaml --output-dir ./ubuntu-build --json
# Or run the RPM example
uv run bakex build examples/images/alma-kvm.yaml --output-dir ./alma-build --json
```

### What the KVM worker checks

1. Resolve the x86_64 base. The default Ubuntu recipe uses the Ubuntu 22.04 cloud image. The AlmaLinux recipe pins the [9.9 Generic Cloud image](https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/AlmaLinux-9-GenericCloud-9.9-20261130.x86_64.qcow2) and its SHA-256. For your own image, verify its provenance and set `target.base_image` to an existing path to a compatible cloud-init QCOW2. Set `target.output_format` to `qcow2` or `raw`.
2. Boot a temporary overlay, check the guest OS and CPU, install OpenSCAP and obtain the matching content. The baseline is taken **after scanner setup**. These runtime scans differ from read-only offline filesystem scans.
3. Save `before.xml`, apply the declared pre-hardening tasks and Ansible role, power off and boot the same overlay again. Verify the boot ID changed and the datastream digest stayed the same.
4. Save `scan.xml` and compare the benchmark, profile, inventory and per-rule outcomes. Inspect `comparison.json` for changed rules, the content hash, counts and blockers. Identical totals can hide regressions.
5. Enforce the configured threshold before export. Clean cloud-init state and the machine ID. Stop the random seed service before deleting its saved seed. Remove SSH host keys and the temporary build key, then require a clean shutdown. A successful build writes the standalone disk, checksum and metadata. A blocked build has no artifact. Earlier failures may leave only partial evidence.

The example roles use the server Level 1 settings for the pinned versions. Both examples leave the password-based sudo change out of remediation because the temporary cloud account uses key-only access. The Ubuntu example also leaves bootloader credentials to the operator. The AlmaLinux example names a dedicated authselect profile. These YAML choices do **not** waive the corresponding scan findings. Review your access policy and bootloader requirements before promoting an image.

### Review a build

Use the per-build directory under your output path. For a completed comparison, replace the example path below with that directory.

```sh
run=./ubuntu-build/REPLACE_WITH_BUILD_DIRECTORY
jq '{before, after, enforced, blocking_rules}' "$run/comparison.json"
# Review regressions separately from newly applicable rules
jq -r '.changes[] | select(.after == "fail") | [.before, .rule] | @tsv' "$run/comparison.json"
uv run bakex scan --results "$run/before.xml" --pdf --label baseline --output-dir "$run/reports"
uv run bakex scan --results "$run/scan.xml" --pdf --label post-boot --output-dir "$run/reports"
```

Compare individual rules even when the total improves. A rule moving from `pass` to `fail` needs investigation. A rule moving from `notapplicable` to `fail` may reflect a newly installed package or enabled service. The PDFs map rules to numbered controls when the benchmark supplies them. One control can depend on several rules.

The default threshold blocks medium and higher failures and failed rules of unknown severity. Incomplete results such as `notchecked`, `error` and `unknown` also block enforced export. A reviewed lab copy with `compliance.fail_on_findings: false` can export a disk with findings. Keep that disk isolated. This option cannot override a failed hardening process, a wrong profile, an empty assessment or a failed reboot. The final scan describes the running guest before image cleanup. Verify a fresh deployment separately.

For a successful QCOW2 export, use a host with libguestfs and run the following check before booting a disposable copy.

```sh
uv run bakex scan --image "$run/image.qcow2" --format qcow2 --verify-source --strict --output-dir "$run/template-check"
```

On Ubuntu 22.04 and AlmaLinux 9 this checks the offline template for SSH host keys, a populated machine ID and a saved random seed. Expect three passes and an unchanged source digest. These checks cover clone hygiene only. Use the guest reports above for CIS results. Boot a copy with fresh cloud-init data and verify that the new access key works and the build key is gone. Run the [local guest scan](scan-first.md) with the same content and profile on the deployed copy. Compare its rule IDs against `scan.xml` to catch changes introduced by cleanup or first boot.

Keep the build directory private. XML, serial logs, comparisons and PDFs may reveal machine details. The AlmaLinux KVM recipe uses the native `ssg-almalinux9-ds.xml` content. Other providers and OS versions need their own tests. Ubuntu 24.04 and Debian 12 have base download mappings. This workflow does not establish Arm support.

## Run the command inside the BakeX container

For an OS build with local KVM, allow access to the device and persist the output. The recipe directory is mounted read-only. The image contains a bakex account with UID/GID 1000. Grant it write access to the build state and output mounts. Add a separate mount if the blueprint names a local base outside that directory.

```sh
mkdir -p artifacts data
docker run --rm --user bakex --device /dev/kvm --group-add "$(stat -c %g /dev/kvm)" \
  -v "$PWD/examples/images:/recipes:ro" -v "$PWD/data:/app/data" \
  -v "$PWD/artifacts:/out" bakex-single-command:local \
  bakex build /recipes/ubuntu-kvm.yaml --output-dir /out --json
```

For a container build, connect to a BuildKit worker. For example, if you have a local worker listening on a Unix socket, set `WORKER_DIR` to its directory. This example assumes the socket is named buildkitd.sock. Register the address the runner sees once:

```sh
mkdir -p .bakex-builder artifacts
docker --config "$PWD/.bakex-builder" buildx create --driver remote \
  --name image-worker unix:///builder/buildkitd.sock
```

Then invoke the runner with one command:

```sh
docker run --rm --user "$(id -u):$(id -g)" --group-add "$(stat -c %g "$WORKER_DIR/buildkitd.sock")" \
  --cap-drop=ALL --security-opt=no-new-privileges -e HOME=/tmp \
  -e DOCKER_CONFIG=/config -e BUILDX_BUILDER=image-worker \
  -v "$PWD/.bakex-builder:/config" -v "$WORKER_DIR:/builder:ro" \
  -v "$PWD/examples/images/nonroot-linux:/recipes:ro" -v "$PWD/artifacts:/out" \
  bakex-single-command:local bakex build /recipes/Containerfile --output-dir /out --json
```

The Unix socket must allow the runner's UID or groups to connect. On SELinux hosts, shared test volumes may need the shared container label (`:z`). Give the output and Buildx config directories write access for the runner. Use a dedicated worker for trusted recipes. The runner needs no host Docker administration socket.

## Run in Kubernetes

The example Job connects to an existing BuildKit Service over mutual TLS and writes the image to a PVC. Prepare these resources in the Job namespace:

1. Load the runner image into your local cluster or publish it to your own registry and update both image references. For kind use `kind load docker-image bakex-single-command:local --name <cluster>`.
2. Supply a BuildKit worker named buildkitd on port 1234, configured to require client certificates. Its server certificate must cover the configured server name. Create the bakex-buildkit-client Secret with ca.pem, cert.pem and key.pem. Restrict access to the worker and its credentials.
3. Provision a writable PVC named bakex-artifacts. Create the example recipe with `kubectl create configmap bakex-recipe --from-file=Containerfile=examples/images/nonroot-linux/Containerfile`. For larger contexts, mount a prepared source volume at /recipes.
4. Submit one Job per build. The generated name allows concurrent submissions. Read the result from the build container and retrieve the archive from the PVC.

```sh
job=$(kubectl create -f examples/kubernetes/image-build-job.yaml -o name)
kubectl wait --for=condition=complete --timeout=15m "$job"
kubectl logs "$job" -c build
```

On failure, inspect the Job status, build logs, and select-worker init-container logs. The JSON artifact path is relative to the container's filesystem namespace. Mount the same PVC to access it from another pod. For KVM disks, a separate Job mounts writable build state and requests one KVM device. The example uses the KubeVirt device resource name. Check which device plugin and device group your cluster exposes, adapt the resource name or supplemental groups as needed, and use an x86 node pool. Allow enough space for the base, overlay and final disk. Prepare the OS recipe once and submit a Job per image:

```sh
kubectl create configmap bakex-os-recipe --from-file=blueprint.yaml=examples/images/ubuntu-kvm.yaml
kubectl create -f examples/kubernetes/os-build-job.yaml
```

The OS Job stays pending until its device and resource requests can be satisfied. The container-image Job only needs ordinary pod permissions. A managed cluster may charge for nodes, disks, registry storage and network use. Local builds can run without a cloud account.

## Linux desktop

Install Tk for the Python interpreter used to install BakeX (often python3-tk on Debian/Ubuntu). Launch `bakex-desktop`, select the same recipe and an output directory, then click **Build image**. The desktop app shows the exported path or the failure and diagnostics. It uses the installed CLI and inherits its worker settings. Start it from a directory writable by your account for OS build state. This release path is a Python desktop application for Linux.

## Invoke BakeX from another application

Pass arguments as a list and consume standard output as JSON. Progress and builder diagnostics go to standard error. The command runs synchronously, so allow time for the selected build. Each invocation creates a fresh job. Exit code 0 means the artifact is ready, 1 means the build failed, and 2 indicates CLI usage errors, which argparse prints to standard error.

```python
import json
import subprocess

result = subprocess.run(
    ["bakex", "build", recipe_path, "--output-dir", output_dir, "--json"],
    capture_output=True, text=True,
)
if result.returncode == 2:
    raise ValueError(result.stderr)
job = json.loads(result.stdout)
if result.returncode or job["status"] != "complete":
    raise RuntimeError(job.get("error") or result.stderr)
artifact_path = job["artifact_id"]
```

Successful receipts include id, profile_name, provider_name, status, artifact_id and artifact_type. Container receipts also include the image config digest in image_id, the tag, and the final user. Failed jobs return status failed, a null artifact_id and an error. Pin base images and supply reviewed recipes when another application generates or selects them. A Containerfile or Ansible playbook executes build instructions with the permissions of its worker. The CLI and receipt format work independently of an AI model or SDK.

See the [blueprint schema](schema/hardening-blueprint.schema.json), [Docker remote builder reference](https://docs.docker.com/build/builders/drivers/remote/), and [Docker image archive exporters](https://docs.docker.com/build/exporters/oci-docker/).

## AWS verification limits

### Migrating an AWS build to 0.9.0

Use a trusted, SSM-managed Linux base image with Python 3, `oscap` and the
SCAP datastream already installed. Confirm that the configured file is
readable and that the benchmark and profile IDs match your installed
content. An Ubuntu 22.04 example from a guest using ComplianceAsCode 0.1.81
reports `xccdf_org.ssgproject.content_benchmark_UBUNTU_22-04`. IDs may vary
by release. The AWS provider does not install missing scanner content.
Use reviewed blueprints and roles. Running a cloud build can incur charges.

1. BakeX checks the profile, absolute guest datastream path, threshold and
   control selections before allocating EC2 resources. If controls are set,
   it compiles XCCDF tailoring and scans the generated profile.
2. The SSM guest command writes fresh XML in a temporary directory. It
   requires one assessment for the requested benchmark and effective profile.
   Explicitly enabled controls must be measured. Disabled controls must be
   omitted or unselected. At least one rule must pass or fail.
3. Scanner exit 0 must agree with zero failures. Exit 2 requires matching
   failed rules. Other exit codes, unknown rule outcomes, unchecked rules,
   missing or malformed evidence and inconsistent summaries stop the build.
4. BakeX checks the returned counts before requesting an AMI. The default
   threshold is `medium`. Failed rules at or above the threshold, and failed
   rules of unknown severity, block export. Setting
   `compliance.fail_on_findings: false` permits findings only when the
   assessment itself is complete. The provider attempts instance termination
   on both success and failure.

Inspect `compliance` in the successful [CLI receipt](api.md#cli-exit-status-codes).
SSM returns a summary and the SHA-256 of the XML. The temporary XML is removed.
This is evidence reported by the guest before capture. It cannot authenticate
the guest or establish the state of a later clone. Verify the finished image
independently. Live EC2 builds have not been qualified for this change.

Run the provider tests with development dependencies and no AWS account.

```sh
AWS_EC2_METADATA_DISABLED=true python -m pytest -q tests/providers/test_provider_aws.py --no-cov
```

Tests use mocked EC2 and SSM clients and run the guest program against a
stand-in scanner with saved XCCDF samples. The optional live AWS smoke test
requires a prepared Ubuntu AMI supplied in `BAKEX_AWS_TEST_AMI`. It uses
report-only mode and can create a billable AMI.
