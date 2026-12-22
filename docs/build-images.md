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

On a Linux host, install QEMU for x86, qemu-img, OpenSSH clients, and either cloud-localds or genisoimage. The guest needs outbound access to its packages, hardening role and scan content. Hardware acceleration requires access to /dev/kvm. Software emulation is slower. The host needs space for the base, working overlay and final disk.

```sh
bakex build examples/images/ubuntu-kvm.yaml --output-dir ./artifacts --json
```

The example targets Ubuntu 22.04 and uses the CIS Level 1 Server profile, with enforcement enabled. A failed gate leaves scan.xml for review and returns a failed job. The hardening role and scanner are independent, and applying the role does not guarantee every rule passes. `compliance.severity_threshold` selects the lowest blocking severity. Unknown severity on a failed rule is treated conservatively. An explicitly report-only blueprint uses `compliance.fail_on_findings: false` and can export a disk with findings. Review its XML before promoting that disk.

Set `target.output_format` to `qcow2` or `raw`. The KVM provider boots x86-64 guests and has base download mappings for Ubuntu 22.04, Ubuntu 24.04, and Debian 12. Another Linux distribution requires a compatible cloud-init qcow2 base, SSH user, hardening content and matching scanner profile. Use an absolute path in `target.base_image` for a supplied local image. Verify its provenance yourself. The downloadable OS list describes base-image support, not tested compliance for every combination. The format field applies only to KVM. Cloud-native builds use the selected cloud provider's image format and credentials.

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
