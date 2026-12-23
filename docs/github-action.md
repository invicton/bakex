# Validate blueprints in CI

Validate blueprint changes on each pull request. After installation, validation runs locally without cloud credentials or a build instance. By default the action downloads the package from PyPI. Include these steps in a GitHub Actions job.

```yaml
- uses: actions/checkout@v7
- uses: invicton/bakex@v0.10.0
  with:
    version: "==0.10.0"
    blueprints: "blueprints/**/*.yaml"
```

BakeX annotates invalid files in the PR diff. The outputs are `valid`, `total`, `passed`, `failed` and the full `report` JSON. To print a summary after checkout, use a step ID.

```yaml
- id: bakex
  uses: invicton/bakex@v0.10.0
  with:
    version: "==0.10.0"
- run: echo "${{ steps.bakex.outputs.passed }}/${{ steps.bakex.outputs.total }} valid"
```

| Input | Default | Purpose |
|---|---|---|
| `blueprints` | `blueprints/**/*.yaml` | Paths or globs to check |
| `version` | latest | Pip specifier suffix, e.g. `==0.10.0` — pin for reproducible CI |
| `python-version` | `3.12` | Runner Python (BakeX needs 3.11+) |
| `working-directory` | `.` | Directory to resolve `blueprints` against |
| `fail-on-invalid` | `true` | Set `false` to report without failing while adopting BakeX |
| `install` | `true` | Set `false` when the workflow already put a suitable `bakex` on PATH |

For reproducible CI, replace the action tag in `uses` with the reviewed full commit SHA and pin the package separately with `version`. The action runs the same validation as `bakex validate`, including checks for incompatible OS and provider combinations.

See the [CLI reference](api.md#cli-exit-status-codes) and the [pipeline guide](pipeline.md).
