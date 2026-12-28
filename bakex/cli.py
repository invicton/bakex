# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Vamshi Krishna Santhapuri
"""The `bakex` command-line interface.

A thin, dependency-light (stdlib argparse) entry point so operators — and AI
agents driving BakeX over a shell — have a first-class command:

    bakex serve                 Run the app + API
    bakex version               Print the build
    bakex validate <file...>    Validate blueprint YAML against the schema
    bakex build <file|name>     Build a hardened image from a blueprint
    bakex blueprints            List the bundled blueprints `build` accepts by name

`validate` is deliberately cheap (pydantic + YAML only, no server deps) so it is
safe to run in CI and fast for agents to poll. `build` defers its heavier imports
until invoked.

Baking vocabulary
-----------------
Pre-configuring an image at build time is *baking*; configuring it at boot is
*frying*. That is the industry's own term for what BakeX does, so the CLI answers
to it — `bake`, `proof`, and `pantry` are aliases for `build`, `validate`, and
`blueprints`. Nothing is renamed: the plain verbs stay canonical and are what the
docs use, because a name in someone's CI log should not require knowing the
metaphor. The aliases appear in `--help` as `build (bake)`, so they are found by
reading, not by memorising a glossary.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from bakex import __version__

#: Memorable alias -> canonical command. argparse reports the string the user
#: actually typed, so dispatch must resolve through this or an aliased invocation
#: falls through to the help text and exits 2.
_ALIASES = {"bake": "build", "proof": "validate", "pantry": "blueprints"}


_PRIVATE_OPTIONS = ("--private", "--production-safe")


class _ScanParser(argparse.ArgumentParser):
    """Avoid echoing raw values from invalid private invocations."""

    private_errors = False

    def error(self, message):
        if self.private_errors:
            self.exit(2, "bakex scan: invalid private scan options. See bakex scan --help.\n")
        super().error(message)


def _build_parser(*, private_errors: bool = False) -> argparse.ArgumentParser:
    parser = _ScanParser(
        prog="bakex",
        description="BakeX — bake a hardened, CIS/STIG-benchmarked golden image from a YAML blueprint.",
    )
    parser.private_errors = private_errors
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p_serve = sub.add_parser("serve", help="Run the BakeX web app + API")
    p_serve.add_argument("--host", default="0.0.0.0", help="Bind host (default: 0.0.0.0)")
    p_serve.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    p_serve.add_argument("--reload", action="store_true", help="Auto-reload on code changes (dev)")

    sub.add_parser("version", help="Print the BakeX version")

    p_blueprints = sub.add_parser(
        "blueprints",
        aliases=["pantry"],
        help="List the bundled blueprints that `build` accepts by name",
    )
    p_blueprints.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON (for CI / agents)",
    )

    p_validate = sub.add_parser(
        "validate",
        aliases=["proof"],
        help="Validate one or more blueprint YAML files against the schema",
    )
    p_validate.add_argument("files", nargs="+", metavar="FILE", help="Blueprint YAML file(s)")
    p_validate.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON results (for CI / agents)",
    )

    scan = sub.add_parser(
        "scan", allow_abbrev=False, help="Assess this Linux system, a saved image, or OpenSCAP results"
    )
    scan.private_errors = private_errors
    target = scan.add_mutually_exclusive_group(required=True)
    target.add_argument("target", nargs="?", choices=["local"], help="Assess this Linux guest and save a PDF")
    scan.add_argument("--private", action="store_true", help="Run only the private Linux baseline (local, no XML)")
    scan.add_argument(
        "--production-safe", action="store_true", help="Use the resource-limited private baseline (implies --private)"
    )
    scan.add_argument("--datastream", type=Path, help="Local SCAP content for scan local or --image --profile cis-l1")
    scan.add_argument(
        "--include-target-ip",
        action="store_true",
        help="Show the recorded VM IP in scan local or --results --pdf reports (off by default)",
    )
    scan.add_argument("--label", help="Display name for local, saved XML or offline image assessments")
    scan.add_argument("--output", type=Path, help="Exact PDF path for local, saved XML or offline image assessments")
    scan.add_argument(
        "--pdf", action="store_true", help="Write a PDF from --results XML (automatic for scan local or --image)"
    )
    scan.add_argument("--privilege", choices=["ask", "never", "require"], help="Local probe elevation policy")
    scan.add_argument("--non-interactive", action="store_true", help="Disable prompts")
    target.add_argument("--local", type=Path, metavar="DATASTREAM", help="Run OpenSCAP on this machine")
    target.add_argument("--results", type=Path, metavar="XML", help="Read one saved ARF or XCCDF assessment")
    target.add_argument("--image", type=Path, help="Inspect a standalone Linux template read-only")
    scan.add_argument("--format", choices=["raw", "qcow2"], help="Required disk format for --image")
    scan.add_argument(
        "--verify-source", action="store_true", help="Compare source SHA-256 before and after --image inspection"
    )
    target.add_argument("--archive", type=Path, metavar="TAR", help="Check the final user in a Docker image archive")
    scan.add_argument(
        "--profile", help="XCCDF profile ID for --local, or cis-l1 for local/offline Ubuntu 22.04 / AlmaLinux 9"
    )
    scan.add_argument("--output-dir", type=Path, default=None, help="Parent for per-run reports (default data/scans)")
    scan.add_argument("--json", action="store_true", help="Print the complete JSON report")
    scan.add_argument("--strict", action="store_true", help="Exit 1 for findings or incomplete assessments")

    p_build = sub.add_parser(
        "build",
        aliases=["bake"],
        help="Build an OS blueprint or export a Linux Containerfile / Dockerfile",
    )
    p_build.add_argument(
        "blueprint",
        metavar="FILE|NAME",
        help="OS blueprint file or bundled name, or a Containerfile / Dockerfile path",
    )
    p_build.add_argument(
        "--output-dir",
        type=Path,
        default=Path("data/builds"),
        help="Directory for build artefacts (default: data/builds)",
    )
    p_build.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit the final job record as JSON",
    )

    p_build.add_argument("--tag", help="Tag for an exported container image")
    p_build.add_argument("--platform", help="Container target such as linux/amd64 (default: builder native)")

    return parser


def _cmd_validate(files: list[str], as_json: bool) -> int:
    """Validate blueprint files. Exit 0 if all valid, 1 if any fail."""
    # Local imports keep `bakex version` free of pydantic/yaml import cost.
    import yaml  # noqa: PLC0415
    from pydantic import ValidationError  # noqa: PLC0415

    from bakex.core.blueprint import load_profile  # noqa: PLC0415

    results: list[dict[str, object]] = []
    ok = True
    for f in files:
        path = Path(f)
        entry: dict[str, object] = {"file": str(path), "valid": False, "error": None}
        try:
            profile = load_profile(path)
            entry["valid"] = True
            entry["name"] = profile.metadata.name
            entry["kind"] = profile.kind
        except FileNotFoundError:
            entry["error"] = "file not found"
            ok = False
        except (yaml.YAMLError, ValidationError, ValueError, TypeError) as exc:
            entry["error"] = str(exc)
            ok = False
        results.append(entry)

    if as_json:
        import json  # noqa: PLC0415

        print(json.dumps(results, indent=2))
    else:
        for entry in results:
            if entry["valid"]:
                print(f"OK    {entry['file']}  ({entry.get('kind')} '{entry.get('name')}')")
            else:
                print(f"ERROR {entry['file']}: {entry['error']}")
        total, passed = len(results), sum(1 for e in results if e["valid"])
        print(f"\n{passed}/{total} blueprint(s) valid.")

    return 0 if ok else 1


def _resolve_blueprint(blueprint: str):
    """Resolve a build target to a loaded profile.

    Accepts either a path to a YAML file or the ``metadata.name`` of a profile
    bundled under ``settings.profiles_dir`` — mirroring the web API's lookup so
    both ``bakex build ./my.yaml`` and ``bakex build ubuntu22-cis-l1-aws`` work.
    """
    from bakex.core.blueprint import list_profiles, load_profile  # noqa: PLC0415

    path = Path(blueprint)
    if path.is_file():
        return load_profile(path)

    from bakex.config import settings  # noqa: PLC0415

    for p in list_profiles(settings.profiles_dir):
        try:
            profile = load_profile(p)
        except Exception:  # noqa: BLE001 — skip unparseable neighbours, keep searching
            continue
        if profile.metadata.name == blueprint:
            return profile
    return None


def _cmd_blueprints(as_json: bool) -> int:
    """List the bundled blueprints that ``build`` accepts by name.

    ``bakex build`` has always taken a bundled blueprint name as well as a path, but
    there was no way to discover those names — you had to already know one. This
    walks the same directory ``_resolve_blueprint`` searches, so the two cannot
    drift: every name printed here is a name ``build`` will accept.
    """
    import json  # noqa: PLC0415

    from bakex.config import settings  # noqa: PLC0415
    from bakex.core.blueprint import list_profiles, load_profile  # noqa: PLC0415

    entries: list[dict] = []
    for path in list_profiles(settings.profiles_dir):
        try:
            profile = load_profile(path)
        except Exception:  # noqa: BLE001 — mirror _resolve_blueprint: skip, keep going
            continue
        entries.append(
            {
                "name": profile.metadata.name,
                "os": profile.target.os,
                "provider": profile.target.provider,
                "description": (profile.metadata.description or "").strip().splitlines()[0]
                if profile.metadata.description
                else "",
                "path": str(path),
            }
        )

    entries.sort(key=lambda e: e["name"])

    if as_json:
        print(json.dumps(entries, indent=2))
        return 0

    if not entries:
        print(f"No bundled blueprints found under {settings.profiles_dir}")
        return 0

    width = max(len(e["name"]) for e in entries)
    for e in entries:
        print(f"{e['name']:<{width}}  {e['os']:<18} {e['provider']}")
    print(f"\n{len(entries)} bundled blueprint(s). Build one with: bakex build <name>")
    return 0


def _cmd_build(args: argparse.Namespace) -> int:
    import asyncio
    import json
    import subprocess
    import tarfile
    import uuid

    import yaml

    from bakex.core.container_build import build_container, is_containerfile

    path = Path(args.blueprint)
    container = is_containerfile(path)
    record = {
        "id": str(uuid.uuid4()),
        "profile_name": args.blueprint,
        "provider_name": "buildx" if container else None,
        "status": "failed",
        "artifact_id": None,
        "error": None,
    }
    try:
        if container:
            record.update(build_container(path, args.output_dir, record["id"], args.tag, args.platform))
            record["status"] = "complete"
        else:
            from bakex.config import settings
            from bakex.core import builder
            from bakex.plugins.registry import registry

            if args.tag or args.platform:
                raise ValueError("--tag and --platform apply to container builds")
            profile = _resolve_blueprint(args.blueprint)
            if profile is None:
                raise ValueError(f"blueprint '{args.blueprint}' not found (not a file or bundled blueprint)")
            record.update(profile_name=profile.metadata.name, provider_name=profile.target.provider)
            # A standalone CLI process does not run FastAPI's lifespan hook.
            registry.load(settings.plugins_dir_absolute, strict=settings.strict_plugins)
            from bakex.api.integrations import credential_store

            credential_store.load()
            args.output_dir.mkdir(parents=True, exist_ok=True)
            job = builder.BuildJob(
                id=record["id"], profile_name=profile.metadata.name, provider_name=profile.target.provider
            )
            asyncio.run(builder.run_build(profile, args.output_dir, job))
            record.update(status=job.status.value, error=job.error)
            if job.result:
                record.update(artifact_id=job.result.artifact_id, artifact_type=job.result.artifact_type)
                if (
                    profile.target.provider in {"aws", "kvm"}
                    and isinstance(job.result.metadata, dict)
                    and "compliance" in job.result.metadata
                ):
                    record["compliance"] = job.result.metadata["compliance"]
            if not args.as_json:
                for line in job.log:
                    print(line)
    except (
        OSError,
        ValueError,
        RuntimeError,
        KeyError,
        yaml.YAMLError,
        tarfile.TarError,
        subprocess.CalledProcessError,
    ) as exc:
        record["error"] = str(exc)

    if args.as_json:
        print(json.dumps(record, indent=2))
    elif record["error"]:
        print(f"bakex build: {record['error']}", file=sys.stderr)
    else:
        print(f"Status: {record['status']}")
        if record["artifact_id"]:
            print(f"Artifact: {record['artifact_id']}")
    return 0 if record["status"] == "complete" else 1


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    private_errors = any(item.partition("=")[0] in _PRIVATE_OPTIONS for item in argv)
    parser = _build_parser(private_errors=private_errors)
    args = parser.parse_args(argv)

    # argparse reports the spelling the user typed, so `bakex bake` arrives as
    # "bake". Resolve to the canonical name once, here, rather than teaching every
    # branch below about aliases.
    command = _ALIASES.get(args.command, args.command)

    if command == "version":
        print(f"bakex {__version__}")
        return 0

    if command == "serve":
        import uvicorn  # noqa: PLC0415 — deferred so `bakex version` needs no server deps

        uvicorn.run("bakex.main:app", host=args.host, port=args.port, reload=args.reload)
        return 0

    if command == "blueprints":
        return _cmd_blueprints(args.as_json)

    if command == "validate":
        return _cmd_validate(args.files, args.as_json)

    if command == "scan":
        from bakex.core.scan import scan_command

        return scan_command(args)

    if command == "build":
        return _cmd_build(args)

    # No command given: show help, signal misuse.
    parser.print_help()
    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
