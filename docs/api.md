# BakeX API Reference

BakeX exposes a FastAPI application for CI/CD and automation. Interactive Swagger documentation is available at `/docs` when the server is running.

## Authentication

Pipeline endpoints require an API key.

```http
X-API-Key: str_<token>
```

API keys are created in **Settings -> API Keys** or through the API key endpoints.

## Core Endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Health check and registered provider list |
| `POST` | `/api/integrations/{provider}` | Save provider credentials/configuration |
| `GET` | `/api/integrations/{provider}` | Read stored provider configuration |
| `POST` | `/api/integrations/{provider}/test` | Test provider connectivity |
| `POST` | `/api/pipeline/scan` | Start a pipeline image scan |
| `GET` | `/api/pipeline/scan/{id}` | Read scan status |
| `POST` | `/api/pipeline/verify/{id}` | Evaluate scan result against a threshold |
| `GET` | `/api/auditor/scan-image/{id}/report?fmt=json` | Export scan report as JSON |
| `GET` | `/api/auditor/scan-image/{id}/report?fmt=sarif` | Export SARIF evidence |
| `POST` | `/api/api-keys` | Create an API key |
| `GET` | `/api/api-keys` | List API keys |
| `DELETE` | `/api/api-keys/{id}` | Revoke an API key |

## The pipeline gate — read this before wiring CI

The three verdict endpoints (`POST /api/pipeline/scan`, `GET /api/pipeline/scan/{id}`,
`POST /api/pipeline/verify/{id}`) return **HTTP 200 by default even when the gate fails**.
The verdict lives in the `passed` field, not the status code. That means the wiring most
people reach for first silently does nothing:

```bash
# WRONG — never fails. `-f` only reacts to HTTP >= 400, and a failed gate returns 200.
curl -sf -X POST "$BAKEX_URL/api/pipeline/scan" -d '...' || exit 1
```

Two correct options. **Parse `.passed`** — works under every version:

```bash
RESULT=$(curl -s -X POST "$BAKEX_URL/api/pipeline/scan" \
  -H "X-API-Key: $BAKEX_TOKEN" -H "Content-Type: application/json" \
  -d "{\"image_id\": \"$AMI\", \"pass_threshold\": 75.0, \"severity_threshold\": \"high\"}")

if [ "$(echo "$RESULT" | jq -r '.passed')" != "true" ]; then
  echo "gate failed: $(echo "$RESULT" | jq -c '.threshold_violations')"
  exit 1
fi
```

**Or set `strict`**, which makes the endpoint answer `422` when the gate fails, so `-f` and
`set -e` behave as written. The 422 body is the same verdict object, so `jq` still works:

```bash
curl -sf -X POST "$BAKEX_URL/api/pipeline/scan" \
  -H "X-API-Key: $BAKEX_TOKEN" -H "Content-Type: application/json" \
  -d "{\"image_id\": \"$AMI\", \"strict\": true}" || exit 1
```

`strict` is a body field on `POST /scan` and a query parameter on the two others
(`?strict=true`). It is **opt-in** because the always-200 contract is what v0.6 shipped and
documented; the default is expected to flip in a future minor with a changelog entry. Code
that reads `.passed` is correct either way — prefer it if you want to write this once.

A gate that reports failure and exits 0 is worse than no gate: it produces a green pipeline
and the belief that something was checked.

## Integration Payloads

### AWS

```json
{
  "region": "us-east-1",
  "role_arn": "arn:aws:iam::123456789012:role/BakeXBuilderRole",
  "external_id": "bakex-test-20260503",
  "iam_profile_name": "BakeXBuilderInstanceProfile"
}
```

### Azure

```json
{
  "tenant_id": "00000000-0000-0000-0000-000000000000",
  "client_id": "00000000-0000-0000-0000-000000000000",
  "client_secret": "stored-securely-in-bakex",
  "subscription_id": "00000000-0000-0000-0000-000000000000",
  "resource_group": "bakex-builds",
  "location": "eastus"
}
```

### GCP

```json
{
  "project_id": "my-gcp-project",
  "zone": "us-central1-a",
  "network": "default",
  "subnetwork": "",
  "service_account_email": "bakex-builder@my-gcp-project.iam.gserviceaccount.com"
}
```

Prefer Application Default Credentials or impersonation for GCP. Use `service_account_json` only when user-managed keys are allowed by policy.

## CLI Commands

| Command | Purpose |
|---|---|
| `bakex serve` | Run the web app + API |
| `bakex version` | Print the build version |
| `bakex validate FILE...` | Validate blueprint YAML against the `HardeningBlueprint` schema. `--json` for machine-readable results. Alias: `proof`. |
| `bakex scan` | Read an assessment XML, scan a local Linux system with OpenSCAP, inspect an offline Linux template from source, or check the runtime identity of a Docker archive. See [scan modes and exit codes](#cli-exit-status-codes). |
| `bakex build FILE\|NAME` | Build an OS image from a blueprint file or bundled profile, or export a Containerfile/Dockerfile through Buildx. `--output-dir DIR`, `--json`. Alias: `bake`. |
| `bakex blueprints` | List the bundled blueprint names `build` accepts. `--json`. Alias: `pantry`. |

### Command aliases

Pre-configuring an image at build time is *baking* (configuring at boot is *frying*), so the
CLI answers to that vocabulary as well as the plain verbs:

| Canonical | Alias |
|---|---|
| `build` | `bake` |
| `validate` | `proof` |
| `blueprints` | `pantry` |

Nothing is renamed — the canonical names are what the docs use and what generated code
should emit. An alias is exactly equivalent: same arguments, same output, same exit code.

In 0.10.0, `bakex scan --image FILE --format raw|qcow2` checks reusable Linux templates and saves PDF, JSON and text evidence. The scope is `offline-linux-template`. The JSON fields `os`, `architecture` and `package_format` describe the guest. For example, an AlmaLinux disk can have `package_format: rpm` and `format: qcow2`. An undetected package format returns `unknown`. See `key_filenames`, `populated_identity_paths` and `random_seed_present` for findings. With `--verify-source`, `source_sha256` contains the matching before/after file digest. Otherwise it is `null`. Detected source changes return 2 without reports. Exit 0 for completed inspection, 1 for strict-mode findings and 2 for input or inspection errors. [Offline guide](scan-first.md#offline-linux-templates).

The [offline CIS preview in 0.10.0](scan-first.md#offline-cis-preview) adds `--profile cis-l1` and optional `--datastream FILE` to `scan --image FILE --format raw|qcow2`. JSON includes `scope=offline-cis`, `offline=true`, `incomplete=true`, `coverage`, `scanner_version`, `datastream_sha256`, `profile_id` and CIS report fields. The native evidence is `results-arf.xml` in `report_dir`. Replaying XML with a chroot target identifier preserves the offline warning and incomplete status under `scope=openscap-configuration`. A completed offline CIS scan exits 0 in report mode or 1 with `--strict`, even with zero failed rules. Invalid content, unsupported guests, scanner failures and unusable results exit 2.

Since 0.8.0, `bakex scan local` writes a PDF and the usual evidence. JSON output adds `pdf`, `label`, `os`, and `privileges`. See the [local guest options](scan-first.md#local-guest-pdf).

In [BakeX 0.10.0](scan-first.md#scan-duration-and-target-ip), scans producing PDFs include `scan_duration_seconds` in JSON. The value is a number or `null` when timing is unavailable. For `scan local` and `scan --results XML --pdf`, `--include-target-ip` adds `target_ip` (a recorded address or `null`). Without that flag the field is absent. Private, production-safe, offline and non-PDF modes reject the flag with exit 2.

The [CIS report guide](scan-first.md#cis-reports) adds `--pdf` for `scan --results XML`. Use `--output FILE.pdf` or `--output-dir DIR` with this option. For matched CIS profiles, JSON adds `benchmark_profile`, `rules[].control_ids`, `category` on selected rows, `control_results`, `control_counts` and `category_counts`. The original `counts` and strict outcome remain rule-based. The CIS PDF page count is in `report_metadata.pages`. Exit codes remain 0 for success, 1 for strict findings or incomplete evidence, 2 for invalid input or processing errors.

In the [private Linux baseline](scan-first.md#private-linux-baseline), `bakex scan local --private --production-safe --json` returns `scope=linux-baseline`, `profile_id=bakex-linux-baseline-v1`, `lifecycle` (status, scope, end and as_of), `coverage`, `rules`, `counts`, `incomplete`, `outcome` and PDF metadata. Both `report_dir` and `pdf` are relative to the output parent. No source path or privilege field is emitted. Exit 0 means the scan completed. With `--strict`, findings or incomplete coverage return 1. Exit 2 indicates invalid options or scan failure. Argument syntax errors go to stderr.

For AWS builds in 0.10.0, `bakex build --json` includes a `compliance` object on success. Review its effective `profile`, `benchmark`, result `counts`, `failures` by severity, scanner `exit_code`, XML `sha256`, `fail_on_findings`, `severity_threshold` and `blocking_findings`. A report-only build can have blocking findings. A blocked build exits 1 with no AMI ID. See [AWS verification limits](build-images.md#aws-verification-limits).

### KVM build evidence in the source checkout

The [x86_64 KVM preview](build-images.md#build-a-hardened-os-disk) adds a
`compliance` object to a successful `bakex build --json` receipt. It contains
`comparison` (the path to comparison.json), `before` and `after` (counts by
status), `enforced` (boolean), and `blocking_rules` (count). The comparison
file includes the actual rule IDs. Treat an unenforced artifact as a lab
result even when the command exits successfully.

A failed gate returns exit 1, a null artifact ID and the comparison path in
the error. Look under the output directory for private `before.xml` and
`scan.xml` evidence. A failure before verification can leave only a baseline.

## CLI Exit Status Codes

`bakex scan` supports `local`, `--image FILE --format raw|qcow2`, `--local DATASTREAM --profile ID`, `--archive IMAGE.tar`, or `--results REPORT.xml`. Use `--output-dir DIR` for per-run evidence and `--json` for machine output. See the [scan walkthrough](scan-first.md).

| Scan exit code | Meaning |
| --- | --- |
| 0 | Completed in report mode, or strict mode passed. Read the outcome and counts. |
| 1 | Strict mode found failures or incomplete evidence. The report is saved. |
| 2 | Invalid arguments, unreadable input, scanner error, or report write failure. |

The `bakex` command-line interface uses the following exit codes. Aliases share the exit
codes of the command they resolve to.

| Exit Code | Meaning / Reason |
|---|---|
| `0` | Success — `bakex version`; `bakex serve` graceful termination; `bakex validate` all files valid; `bakex build` job completed; `bakex blueprints` listing produced |
| `1` | Runtime failure — `bakex validate` one or more files invalid; `bakex build` blueprint not found or job failed |
| `2` | Usage error or invalid arguments |

## More Pipeline Examples

See [`docs/pipeline.md`](pipeline.md) for GitHub Actions, GitLab CI, Jenkins, SARIF upload, and Blueprint-as-Code examples.
