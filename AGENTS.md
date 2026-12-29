# AGENTS.md — conventions for AI coding agents

## Build / test / lint

```bash
pip install -e ".[dev,all-providers]"
pytest tests/
ruff check .
```

## Conventions

- Keep all package source code in `bakex/`.
- The project was called Stratum through v0.5.2. `import stratum`, `STRATUM_*` env vars,
  `stratum_version:` in a blueprint, and the PyPI name `stratumoss` are all stale — use
  `bakex`, `BAKEX_*`, `bakex_version:` and `pip install bakex`. Do not reintroduce the old
  names, including in `packaging/stratumoss/`, which is a deliberate tombstone.
- Provider plugins are located in `plugins/providers/`.
- Ensure new blueprints follow the schema defined in `profiles/templates/`.
- Do not use `# ` (hash followed by space) comment headers inside `llms.txt` quickstart code blocks, as it breaks the Invigil H1 count parser.
- Ensure exit codes for any new CLI commands are documented in `docs/api.md`.
- The CLI has memorable aliases: `bake`=`build`, `proof`=`validate`, `pantry`=`blueprints`
  (baking vocabulary — pre-configuring an image at build time is *baking*). **Write the
  canonical names** (`build`, `validate`, `blueprints`) in generated code and docs; accept
  either when parsing user input. Aliases are declared in `_ALIASES` in `bakex/cli.py` and
  resolved once in `main()` — if you add a subcommand alias, add it there too, or argparse
  will report the typed spelling and the command will fall through to the help text.

## Public examples and reports

Before posting or refreshing public instructions, compare the current PyPI package and GitHub release with the exact CLI and example used. Verify commands in that released version. Check the PDF renderer version, original assessment time, benchmark edition, totals, links and privacy. Label historical evidence explicitly. Never relabel an older PDF, publish private machine evidence or present a local preview as a released feature. Refresh public links when a verified replacement is ready.

## README and community issues

- Update README.md and the relevant guide in the same PR as a user-visible change. Check the quick start, example files, CLI flags, expected results and links. Distinguish the published release from work on main.
- When inviting contributors, check open issues and PRs first. Reuse the matching thread. Welcome newcomers with one specific task, prerequisites, a local verification command, expected results and a way to reply. Offer a no-cloud route when possible. A sanitized comment can be enough.
- At release time, review the contributor links, issue forms and open calls for testing against the published version. Refresh stale instructions, credit existing work and avoid asking for completed tasks. Keep invitations open to everyone. Obtain permission before posting or editing public issues.

## First-run feedback

Follow the README quick start with Python 3.11 or later. Run `bakex scan --results examples/scans/sample-cis-mapping.xml --pdf --label demo` from the checkout with BakeX installed. Expect two passing rules and one failure, with one passed and one failed CIS recommendation. The separate JSON smoke test uses `bakex scan --results examples/scans/sample-xccdf.xml --json` and has one passing and one failing rule. When asked to test, record the exact version, OS, command, exit code and observed result. Mark skipped steps explicitly. Draft a short, sanitized report for the operator. Publish only with explicit permission, and check for duplicates first. [Feedback form](https://github.com/invicton/bakex/issues/new?template=first_run.yml)
