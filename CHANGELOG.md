# Changelog

All notable changes to BakeX are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Note:** BakeX was released as **Stratum** (PyPI distribution `stratumoss`,
> GitHub org `StratumOSS`) through v0.5.2. Entries dated before the 0.6.0 rename
> describe the project under its former name.

---

## [Unreleased]

### Changed

- The [quick start](README.md#quick-start) and [scan guide](docs/scan-first.md) now explain how to trace a failed CIS recommendation to a rule in the sample PDF. The first-run form asks whether you replayed saved results or assessed a guest.

## [0.11.0] — 2026-12-24

The [x86_64 KVM preview](docs/build-images.md#build-a-hardened-os-disk) covers Ubuntu 22.04 and AlmaLinux 9. Both retained blocking findings in local tests. Review the per-rule changes before deploying an image. The example blueprints keep enforcement enabled.

- Add an x86_64 AlmaLinux 9 KVM example and native AlmaLinux 9 profile selection for local scans. Compare guest evidence before hardening and after a verified cold boot. Save per-rule changes and block incomplete enforced builds.
- Correct Ubuntu 22.04 and RHEL 9 role tier variables, reject nonzero hardening exits and check downloaded base images before use. Require x86_64 or amd64 on the built-in KVM and AWS paths.
- Remove SSH host keys and the saved systemd random seed before exporting KVM templates. Avoid creating empty shell history files during image cleanup. Restrict the build SSH port to loopback.
- Check indexed community blueprints against the OS catalog in CI. Private CLI validation still accepts custom OS and provider names.
- Align Ubuntu 22.04 and 24.04, Debian 12 and Amazon Linux 2023 benchmark IDs with ComplianceAsCode 0.1.81. Update the affected library files and bundled templates.

## [0.10.0] — 2026-12-23

- Show scan duration in PDF, JSON and text summaries for PDF scans. Opt in to recorded guest addresses with `--include-target-ip` for local or saved guest assessments. Private and offline scans reject this option.
- Preview read-only CIS Level 1 Server scans for Ubuntu 22.04 and AlmaLinux 9 RAW and QCOW2 disks with `--profile cis-l1`. Save native OpenSCAP XML and linked PDF, JSON and text evidence. Mark offline coverage incomplete even when replaying a chroot assessment. The default image scan still checks three template hygiene rules.

## [0.9.0] — 2026-12-22

- Add linked contents, a category chart, a numbered CIS index and XCCDF rule details to reports with matching CIS definitions. Render saved XML with `bakex scan --results FILE --pdf`. Preserve original scan times and distinguish individual rule totals from distinct recommendation counts.
- Add an opt-in private baseline for running Linux guests. It checks release support, three kernel settings and two file modes with a bounded probe. PDF, text and JSON use an anonymous label and relative paths. No raw XML is produced.
- Check XCCDF evidence before creating an AWS AMI. Apply blueprint control selections and severity thresholds. Stop on missing, incomplete, inconsistent or mismatched results even in report-only mode. AWS builds now require Python 3, OpenSCAP and matching SCAP content on the guest. See the [migration guidance](docs/build-images.md#aws-verification-limits).
- Include a compact compliance summary in successful AWS build receipts.
- Restore the Apache License 2.0 text and application appendix in the source tree and distributions.
- Require `BAKEX_RUN_UI=1` for browser tests and support a dedicated local port and disposable token.
- Inspect powered-off RAW and standalone QCOW2 Linux templates read-only with
  `bakex scan --image FILE --format raw|qcow2`. The preview checks SSH host
  key filenames, populated machine IDs and saved systemd random seeds.
  It now writes a timestamped PDF alongside the JSON and text reports.
  Reports include guest OS, architecture and package format (for example,
  `deb` on Ubuntu and `rpm` on AlmaLinux). Use `--verify-source` to compare
  the image file’s SHA-256 before and after inspection. BakeX rejects changed
  disks and ambiguous or non-Linux roots. Templates without an SSH directory
  can complete the filename check.
  The offline JSON scope changes from `offline-template-ssh-host-keys` to
  `offline-linux-template` to reflect the three checks.

## [0.8.0] — 2026-12-14

- Run `bakex scan local` inside a Linux guest to generate a private PDF, text, JSON and native OpenSCAP evidence. Ubuntu 22.04 supports automatic profile selection when matching SCAP content is installed.
- Select probe privileges, customize the report filename, and inspect coverage, generation time and renderer version.

## [0.7.0] — 2026-12-09

### Added

- Build a Linux container archive or a standalone KVM disk from the BakeX CLI or Linux desktop application. Example Kubernetes Jobs and a scan-to-build walkthrough are included.

- `bakex scan` runs a local OpenSCAP assessment, reads saved XML results, or checks the configured user in a Docker image archive. Each run produces text and JSON reports with optional strict exit codes.

- **Blueprint `controls` overrides now reach the scanner.** The `controls` block is
  compiled into an XCCDF 1.2 tailoring file (`bakex/openscap/tailoring.py`) and passed to
  `oscap` via `--tailoring-file`, so a rule the blueprint waives is genuinely not
  evaluated.

  **Why it matters:** the block was previously inert — read by the UI, never sent to the
  scanner. A waived rule was still evaluated, still failed, and still counted against the
  grade, which meant *documenting* a non-applicable rule cost you score while staying
  silent did not. That is the opposite of the incentive an auditable-exceptions feature
  should create.

  Justifications ride along as XML comments beside each `select` and are summarised in
  the tailored profile's `<description>`, so the reason a rule was waived lives in the
  artifact an auditor reads. Blueprints with no `controls` are unaffected — no tailoring
  file is generated and the scan command is byte-identical to before.

  Note that `--profile` must name the *tailored* profile when a tailoring file is used;
  passing the original ID is accepted by `oscap` and silently ignores every override.
  ([#60](https://github.com/invicton/bakex/issues/60))
- **Pipeline gate can now fail closed** (`strict`) — the three verdict endpoints
  (`POST /api/pipeline/scan`, `GET /api/pipeline/scan/{id}`,
  `POST /api/pipeline/verify/{id}`) accept `strict`, which returns **422** when the
  gate fails instead of 200. The 422 body is the same verdict object, so `jq` still
  works. `strict` is a body field on `POST /scan` and a query parameter on the other
  two.

  **Why:** the endpoints have always answered 200 with the verdict in `passed`, which
  means the wiring everyone reaches for first — `curl -sf … || exit 1` — never fires,
  because `-f` only reacts to HTTP >= 400. A compliance gate that reports failure and
  exits 0 is worse than no gate: it yields a green pipeline and the belief that
  something was checked.

  **Default unchanged** (always 200) because that is the contract v0.6 shipped and
  documented; the default is expected to flip in a future minor, with a changelog
  entry. Reading `.passed` is correct under both and remains the portable form.
  See `docs/api.md` → "The pipeline gate". ([#58](https://github.com/invicton/bakex/issues/58))
- **GitHub Action for blueprint validation** (`action.yml` at the repo root, so
  `uses: invicton/bakex@main` — a tagged ref becomes available with the next release).
  Composite action: sets up Python, installs BakeX, and runs `bakex validate` over a glob.
  Fully offline — no cloud credentials, no build instance.

  Invalid blueprints are emitted as `::error file=…` annotations so they land on the
  offending file in the PR diff instead of only in the log, and a run summary is written to
  `$GITHUB_STEP_SUMMARY`. Outputs: `valid`, `total`, `passed`, `failed`, and the full
  `report` JSON. Inputs: `blueprints`, `version`, `python-version`, `working-directory`,
  and `fail-on-invalid` (set `false` to report without failing while adopting BakeX on an
  existing repo).

  A glob that matches nothing **fails** rather than silently passing — a green check that
  validated zero files is worse than no check. Dogfooded by
  `.github/workflows/test-action.yml`, which exercises all four paths (valid library,
  invalid blueprint, report-only mode, no matches) against this repo's own blueprints.

  **Requires a release that ships `bakex validate`.** PyPI 0.6.0 predates that command, so
  `pip install bakex` is not yet sufficient — the action's own dogfood workflow therefore
  installs the checked-out code and passes `install: false`. The action fails fast with an
  explicit message if it finds a build without `validate`, instead of an argparse usage dump.

  Note: `bakex validate` imports none of the server dependencies (fastapi, uvicorn,
  anthropic, cryptography) — only pyyaml, pydantic and pydantic-settings — but
  `pip install bakex` still fetches them all. A validate-only extra would make this action
  meaningfully faster; tracked as a follow-up.
- **`bakex blueprints`** — lists the bundled blueprint names that `bakex build` accepts.
  `build` has always taken a profile name as well as a path, but there was no way to
  discover those names; you had to already know one. Walks the same directory the build
  resolver searches, so the two cannot drift. `--json` for CI and agents.
- **Baking vocabulary — command aliases.** `bake`, `proof`, and `pantry` now resolve to
  `build`, `validate`, and `blueprints`. Pre-configuring an image at build time is *baking*
  (configuring at boot is *frying*), which is the industry's own term for what BakeX does.

  **Nothing is renamed.** The plain verbs remain canonical and are what the docs, the
  blueprint headers, and the published content use — a command in someone's CI log should
  not require knowing the metaphor. Aliases are exactly equivalent and appear in `--help`
  as `build (bake)`, so they are discovered by reading rather than memorised.
- **`bakex` CLI** — a first-class command: `bakex serve [--host --port --reload]`
  runs the app, `bakex version` prints the build. `pip install bakex` → `bakex`.
- **Container image scanning** — `POST /api/auditor/scan-container` runs an
  OS-level OpenSCAP compliance scan of a local container image's filesystem via
  `oscap-podman`/`oscap-docker` (`bakex/openscap/container_scanner.py`,
  `content.py`), reusing the existing grade/report/SARIF/badge pipeline. Scope:
  config compliance of the image *contents* — not the CIS Docker Benchmark, not CVEs.

- **System-dependency diagnostics**: `GET /health?deep=1` and
  `GET /api/system/deps` report each required host tool (ansible, ssh,
  oscap, qemu, cloud-localds/genisoimage) with presence, path, what it's
  needed for, and an install hint; the dashboard shows a banner when
  something a build/scan needs is missing (`bakex/core/sysdeps.py`).
- Global exception handler: unhandled errors now return a structured
  500 with a short `error_id` that appears next to the full traceback
  in the server log — no internals leak, and bug reports are
  correlatable. HTMX requests get an inline error fragment instead.

### Fixed

- **`BAKEX_LLM_THINKING=0` silently stopped disabling thinking.** The Anthropic backend
  opted out by *omitting* the `thinking` parameter, which meant "off" on Claude Opus
  4.6/4.7/4.8 — but on Claude Opus 5 thinking is on by default, so omission became a
  no-op and the setting kept paying for thinking tokens. The backend now always states
  its intent explicitly: `{"type": "adaptive"}` or `{"type": "disabled"}`.
- Missing host tools now fail fast with actionable messages instead of
  mid-build subprocess noise: kvm builds preflight their binaries at
  start (previously only "Test Connection" checked), and a missing
  `ansible-playbook` raises an install-hint error instead of a raw
  `FileNotFoundError`.
- The Builder job page now shows a dedicated "Failure Reason" panel
  (`job.error`) on failed builds — previously the reason was only
  buried in the log stream (the Auditor already did this right).
- Blueprint upload/validate no longer swallow unexpected internal
  errors as 422 "validation" responses; they reach the global handler.

### Changed

- **Default LLM model is now `claude-opus-5`** (was `claude-opus-4-6`) for the
  `anthropic` backend and the factory. Override with `BAKEX_LLM_MODEL`.

  The `bedrock` backend default is **unchanged**
  (`us.anthropic.claude-opus-4-5-20251101-v1:0`) and still valid. Its IDs are not
  interchangeable with the first-party ones: that backend calls
  `bedrock-runtime.converse_stream`, whose model IDs are ARN-versioned and carry a
  cross-region inference-profile prefix. Upgrading it needs the correct Converse-API
  ID from the AWS Bedrock model catalogue — not a bare `claude-opus-5`.
- README restructured as a ≤200-line landing page; reference content moved
  into `docs/` (new: getting-started, blueprint-guide, plugin-guide,
  configuration, architecture, and a docs index). Version badge is now the
  live PyPI badge; Quick Start covers Compose, the published Docker image,
  PyPI, and source. `docs/test_plan.md` moved to `docs/dev/`.

## [0.6.0] — 2026-07-16

### Changed

- **Renamed the project from Stratum to BakeX.** The common word "Stratum"
  collided with an existing project; the hardening tool is now **BakeX** — you
  *bake* a declarative blueprint into a rigid, ready-to-deploy golden image
  (the canonical DevOps metaphor for immutable images). Published under the
  **Invicton** org (Latin *invictus*, "unconquered"). Done pre-launch. Concretely:
  - PyPI distribution `stratumoss` → **`bakex`**; Python module
    `import stratum` → `import bakex`.
  - GitHub `StratumOSS/Stratum` → **`invicton/bakex`** (old URLs redirect);
    images `ghcr.io/invicton/bakex` + `rrskris/bakex`.
  - Environment prefix `STRATUM_*` → **`BAKEX_*`**; blueprint schema field
    `stratum_version` → **`bakex_version`**.
  - The old `stratumoss` PyPI package (v0.5.2) remains as a tombstone.

## [0.5.2] — 2026-07-11

First release published to PyPI (as `pip install stratumoss`, the project's
name at the time) with a container image on GHCR and Docker Hub.

### Added

- `ROADMAP.md` — public milestones (v0.6 launch, v0.7 blueprint depth,
  v0.8 AI-agent-friendly surface, v1.0 criteria) and the ecosystem
  integration track.
- Dependabot configuration (pip, GitHub Actions, Docker — weekly) and
  repository security updates enabled.
- GitHub Discussions enabled.

### Fixed

**`pip install bakex` now works from any directory — previously the app only ran from a repo checkout**

- Jinja2 templates and static assets were loaded from CWD-relative paths
  (`bakex/templates`, `bakex/static`), so every UI page 500'd with
  `TemplateNotFound` and CSS/JS never mounted unless the server was started
  from the repo root. All paths are now anchored to the installed package
  (`bakex/paths.py`).
- Built-in blueprint templates (`profiles/templates/`) and the provider
  catalog (`plugins/catalog/`) now ship inside the wheel; `Settings` falls
  back to the bundled copies when the CWD-relative directories are missing.
  Explicitly configured dirs (env var or kwarg) are never overridden.
- Community registry sync failed to cache blueprints with nested index
  paths (e.g. `rocky/9/cis-l1-aws.yaml`) because parent directories were
  never created.
- Playwright UI tests (`tests/ui/`) errored instead of skipping on any
  machine without browsers installed (e.g. CI), because the opt-in
  guard was a function-scoped autouse fixture but pytest-playwright's
  `browser` fixture is session-scoped and instantiated first. Replaced
  with a collection-time `skipif` marker. This had been failing
  `Tests (pytest)` on `main` silently before branch protection made it
  a hard gate.
- Docker image build broke after the wheel began bundling data files:
  the dependency-caching layer installs the project before `profiles/`
  and `plugins/` are copied, so hatchling's force-include failed.
  The Dockerfile now copies those two directories into that layer.

### Changed

- Dropped the "open-core" label from all public copy (README, repo
  description, package metadata, CONTRIBUTING). BakeX is straight
  Apache-2.0; a commercial story, if one ever exists, will be additive
  rather than a carve-out of the core.
- Repo hygiene: SECURITY.md supported-versions table now says 0.5.x,
  CONTRIBUTING line-length matches ruff (120), blueprint
  `bakex_version` pins normalized, stale `docs/bakex-blueprints-repo-readme.md`
  stub removed, 0.1.0 changelog date fixed.

- Default `registry_url` now points at the real community blueprint
  library (then `StratumOSS/Stratum` `blueprints/`) instead of the
  never-created `stratum-community/profiles` repo.
- Releases are published to PyPI via GitHub Actions trusted publishing
  on version tags (`.github/workflows/release.yml`).
- Project moved from `github.com/rrskris/Stratum` to a dedicated org,
  `github.com/StratumOSS/Stratum` (old URL redirects automatically).
- PyPI distribution name became `stratumoss` (the plain `stratum` name was
  an unrelated, long-abandoned package). The importable module was
  unchanged at the time — still `import stratum` (later renamed in 0.6.0).

### Added

- Branch protection on `main`: required CI checks, one required review,
  stale-review dismissal, no force-pushes.
- DCO enforcement (`.github/workflows/dco.yml`) — every PR commit must
  carry a `Signed-off-by` line.
- `CODEOWNERS` and an expanded PR template checklist.
- Seven curated `good first issue`/`help wanted` issues covering CIS L2
  blueprints (Ubuntu 22.04, Rocky/Alma 9, Debian 12), first blueprints
  for Ubuntu 24.04, Blueprint Studio validation feedback, a light theme
  toggle, and a Rocky 9 STIG blueprint.

---

## [0.5.1] — 2026-07-05

### Fixed

**OpenSCAP scans were silently no-ops when SCAP content was missing — affects every provider**

- `run_oscap_remote` previously logged a warning and returned an empty string when `oscap` produced no output (e.g. the binary or SCAP content is missing on the target) instead of raising — a build could report `COMPLETE` despite the compliance scan never actually running. Now raises, so this failure mode is loud rather than silently accepted. This was caught by re-verifying a build that had appeared to succeed in the previous release.
- `install_oscap_on_remote` now checks whether the target's SCAP datastream actually exists after the package-manager install attempt, and if not, downloads the matching content directly from a [ComplianceAsCode/content](https://github.com/ComplianceAsCode/content) GitHub release (checksum-verified, cached locally) and uploads it to the expected path. This is the same workaround a real user independently arrived at for the identical Ubuntu 22.04 gap (documented in a public Launchpad question) — not a guess. `scap-security-guide` (the package that would normally provide this content) turns out to be missing from **both** Ubuntu 22.04 and 24.04's archives, not just 22.04 as first thought, so this fix benefits every OS/provider combination, not only the one originally suspected.
- Ubuntu 22.04 still cannot run OpenSCAP scans end-to-end even with this fix, since `openscap-scanner` itself has no apt package on that release in any channel — only the content-availability half of the problem is fixed there. Tracked in `CONTRIBUTING.md`.

---

## [0.5.0] — 2026-07-05

### Added

**Local / on-prem image building (no cloud account required)**

- New `kvm` provider (`plugins/providers/kvm.py` + `plugins/providers/_qemu_utils.py`) — builds hardened images on the machine running BakeX using `qemu-system-x86_64` (KVM-accelerated when `/dev/kvm` is available, falling back to slower TCG emulation). Reuses the existing Ansible-Lockdown hardening and OpenSCAP scanning flow unchanged.
- Base images: pass a downloadable OS slug (`ubuntu22.04`, `ubuntu24.04`, `debian12`) to auto-download and checksum-verify the official upstream cloud image, or a path to a qcow2 you already have.
- Output format: qcow2 (default) or raw, selectable via `output_format` in the build request. Every artifact ships with a `.sha256` checksum sidecar and a `metadata.json` provenance file.
- Guest access via a per-build ephemeral SSH keypair injected through a cloud-init NoCloud seed ISO — key-only auth, no password ever set.
- `GET /api/builder/jobs/{job_id}/artifact` and `.../artifact.sha256` — download routes for the built image (the first downloadable-file artifact type; every other provider's artifact is a cloud-native reference like an AMI ID).
- Requires system packages (not pip): `qemu-system-x86`, `qemu-utils`, and either `cloud-image-utils` (`cloud-localds`) or `genisoimage`.

### Fixed

**Ansible-Lockdown integration — affects every provider, not just the new `kvm` one:**

- Galaxy role identifiers in `_provider_utils.py`'s OS→role map used the ansible-lockdown GitHub repo name/casing (e.g. `UBUNTU22-CIS`) instead of the actual installable Galaxy package name (`ubuntu22_cis`) — `ansible-galaxy install` was failing with "role not found" for every OS. Debian 12 is a particularly non-obvious case: the Galaxy name is `deb12_cis`, not `debian12_cis`. `os_catalog.py`'s `lockdown_roles` field (used by the Builder wizard UI) had the same bug.
- Several ansible-lockdown roles mix git tag formats (`V1.0.0` alongside `1.1.0`), which made `ansible-galaxy install <role>` with no version qualifier fail outright trying to resolve "latest". Now pins a known-good version for each auto-resolved role.
- `_provider_utils.run_remote_cmd`'s error message only included the command's stderr, but most callers redirect stderr into stdout (`... 2>&1`) — failures were reported with an empty, useless message. Now includes both streams.
- `install_oscap_on_remote` bundled `openscap-scanner` with `scap-security-guide` (the RHEL/Fedora package name — doesn't exist for Debian/Ubuntu) and `ssg-debderived` (doesn't exist at all) into the same `apt-get install` call, failing the entire install even where `openscap-scanner` itself is available (Debian 12, Ubuntu 24.04+). Now installs it alone on Debian-family targets.

All four were found by actually running a full build end-to-end against a local KVM guest rather than relying on mocked tests alone.

**Known gap, not yet fixed:** Ubuntu 22.04 has no `openscap-scanner` package via apt in any channel (it first appears in 24.04), and getting real SCAP content (the XCCDF datastream files) onto any Debian-family target still needs a separate fix (no distro package reliably provides it) — tracked in `CONTRIBUTING.md`. Ansible-Lockdown hardening itself is unaffected on any OS; only the OpenSCAP scan step is.

---

## [0.4.0] — 2026-07-05

### Added

**Cloud Onboarding**

- AWS: `POST /api/integrations/aws/import-stack` imports a CloudFormation
  stack's outputs (role ARN, ExternalId, instance profile) directly into the
  credential store — no manual copy-paste of onboarding template outputs.
  Onboarding CloudFormation templates are served locally at
  `GET /api/integrations/aws/templates/{template_name}` instead of linking out.
- Azure and GCP onboarding flows (role/service-account templates, onboarding
  scripts under `deploy/azure/`, `deploy/gcp/`).
- Default `ExternalId` and trusted-principal handling for AWS onboarding.
- Community blueprint library (`blueprints/`) covering Alma, Rocky, Debian,
  Ubuntu, and Amazon Linux across CIS profiles and providers.

### Fixed

- Public-facing docs, the README, and generated SARIF compliance reports no
  longer reference the private development repository — all point at
  `github.com/invicton/bakex`.
- `POST /api/pipeline/build` no longer 500s when a `region` override is
  supplied (`TargetSpec` has no `region` field; the value is now recorded on
  the job for display instead of an invalid attribute assignment).
- AI Builder agent: `start_build` now updates the job it already created
  instead of silently starting an unrelated one under a different id.

### Security

- Every API/UI router now requires authentication (an admin token via HTTP
  Basic, or an API key) except `/health` and the already-authenticated
  `/api/pipeline` — previously most routes, including the one returning raw
  stored cloud credentials, had none.
- Fixed a path-traversal bug in blueprint upload that allowed writing
  attacker-controlled file content to an arbitrary path on disk.
- Added SSRF protection for webhook registration and delivery (blocks
  loopback/private/link-local/metadata addresses).
- The credential store's encryption key is now derived with a random,
  per-install salt instead of a fixed constant shared by every deployment;
  existing installs migrate automatically on next load.
- Proxmox TLS certificate verification is now a visible, configurable option
  instead of being silently hardcoded off.
- Added a request size cap on blueprint YAML uploads.
- The AI Builder agent now requires explicit confirmation before provisioning
  real cloud infrastructure by default (`BAKEX_AGENT_REQUIRE_CONFIRMATION`).

### Community

- Added `CODE_OF_CONDUCT.md`, `SECURITY.md`, issue templates, and a PR
  template.
- Added `authors`, `classifiers`, and `[project.urls]` to `pyproject.toml`.

---

## [0.3.0] — 2026-04-16

### Added

**Pluggable LLM backends for the AI Builder**

The AI Builder is no longer tied to Anthropic. A new `bakex/core/llm/` package
provides a `LLMBackend` protocol with four production-ready implementations:

- **Anthropic** (default) — `claude-opus-4-6` with adaptive extended thinking.
  Controlled by `ANTHROPIC_API_KEY`.
- **OpenAI-compatible** — any endpoint that speaks the OpenAI Chat Completions
  protocol: OpenAI, Groq, Together AI, Fireworks, vLLM, LiteLLM. Controlled by
  `BAKEX_LLM_API_KEY` / `OPENAI_API_KEY` + optional `BAKEX_LLM_BASE_URL`.
  Requires `uv add openai` (or `uv sync --extra llm-openai`).
- **Ollama** — local open-weight models (llama3.3:70b, qwen2.5:72b, etc.) via
  Ollama's OpenAI-compatible endpoint. No API key needed. Good for air-gapped /
  on-prem deployments.
- **AWS Bedrock** — Bedrock Converse API using existing AWS credentials (same
  creds BakeX uses for EC2/AMI operations). No separate key required.
  Requires `uv add boto3` (or `uv sync --extra llm-bedrock`).

Backend selection and model override via env vars:

```
BAKEX_LLM_PROVIDER=anthropic | openai | ollama | bedrock
BAKEX_LLM_MODEL=<model-name>
BAKEX_LLM_API_KEY=<key>
BAKEX_LLM_BASE_URL=<url>
BAKEX_LLM_THINKING=0   # disable extended thinking
```

**Other additions**

- `.env.example` — documented reference for all BakeX env vars with per-backend
  LLM examples.
- `pyproject.toml`: new optional dep groups `llm-openai`, `llm-bedrock`, `llm-all`.

### Fixed

- `docker-compose.yml`: `./profiles/templates` volume mount changed to `./profiles`
  so user-uploaded blueprints (`profiles/user/`) survive container restarts.
- `docker-compose.yml`: added commented-out LLM backend env var blocks for each
  supported provider.

### Tests

- 30 new unit tests in `tests/test_llm_backends.py` covering format converters
  (OpenAI + Bedrock tool schemas and message translation), factory routing, and
  `provider_status()`. All offline — no API calls.
- Suite: 755 passed (CI gate: 80%).

---

## [0.2.0] — 2026-04-14

### Added

**Blueprint-as-Code**

- `POST /api/blueprints/upload` — upload a `ComplianceProfile` YAML via API or UI. Schema-validated on receipt; `409` on name collision; saved to a dedicated `profiles/user/` directory separate from built-in templates.
- `POST /api/blueprints/validate` — validate YAML against the `ComplianceProfile` schema without saving. Returns `{"valid": bool, "errors": [...]}`. Use as a pre-commit hook or CI lint step.
- `DELETE /api/blueprints/{name}` — delete a user-uploaded blueprint. Built-in templates return `403`; unknown names return `404`.
- `PipelineBuildRequest.blueprint_yaml` — pass a full blueprint YAML inline in the build request body. Skips the upload step entirely; takes precedence over `profile_name` when both are supplied. Either field is required — `422` if neither is present.
- `settings.user_profiles_dir` — new config key (`BAKEX_USER_PROFILES_DIR`, default `profiles/user/`). All blueprint list, get, download, delete, and preview endpoints now search both `profiles_dir` and `user_profiles_dir`.

**Compliance Badge**

- `GET /api/auditor/scan-image/{job_id}/badge.svg` — Shields.io-style flat SVG badge showing grade and score percentage. Returns `202` with a "scanning…" badge while the job is in progress, `404` for unknown jobs. Colours: A=green, B=teal, C=yellow, D=orange, F=red. Embeddable in READMEs and dashboards.

**Build Pipeline**

- `POST /api/pipeline/build` — new endpoint to trigger a full hardened image build (provision → harden → scan → snapshot). Supports `wait=true` (blocking) and `wait=false` + polling via `GET /api/pipeline/build/{id}`.
- `GET /api/pipeline/build/{id}` — poll a build job; returns `status`, `artifact_id`, and a 10-line `log_tail`.

**UI**

- Blueprint index: "Upload Blueprint" button opens a drag-and-drop modal with client-side YAML validation feedback. Per-card Download YAML and Build buttons visible on hover.
- Blueprint Studio: "Download YAML" button wired to `GET /api/blueprints/{name}/download`. "Build" button sends the current preview YAML as `blueprint_yaml` to the pipeline API and shows a result toast.

**Docs**

- `docs/pipeline.md` — added Build Pipeline, Blueprint-as-Code API, and Compliance Badge sections. Endpoint reference tables updated for all new routes.

**Tests**

- 23 new tests across `test_api_blueprints.py`, `test_api_pipeline.py`, and `test_api_auditor.py`.
- Suite: 688 passed, 22 skipped. Coverage: 82% (CI gate: 80%).

**Config**

- `pytest` markers registered in `pyproject.toml`: `integration`, `aws_fast`, `aws_smoke`, `aws_full`.

---

## [0.1.0] — 2026-03-15

Initial open-core release.

- Blueprint-driven hardened OS image pipeline (AWS, GCP, Azure, DigitalOcean, Linode, Proxmox).
- Declarative `ComplianceProfile` YAML — OS, provider, CIS benchmark, control overrides.
- Ansible-Lockdown hardening roles + OpenSCAP compliance scanning.
- FastAPI + HTMX UI: Blueprint Studio, Image Builder wizard, Auditor, Integrations.
- Pipeline API with API key auth and webhook notifications.
- Compliance scan reports: HTML, JSON, SARIF 2.1.0.
- Dynamic plugin system: providers installed on-demand from `plugins/catalog/`.
- Runtime AMI resolution — always pulls the latest image for the target region.
- Community blueprint registry sync.
