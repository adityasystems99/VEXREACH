# Python lockfiles

Hash-pinned, cross-platform (`--universal`) lockfiles for Python >= 3.12, generated from
`pyproject.toml` with uv and installable with plain pip:

| File | Contents | Used by |
|------|----------|---------|
| `runtime.lock` | `[project.dependencies]` | `deploy/docker/Dockerfile` |
| `dev.lock` | runtime + `[dev]` extra | CI (`ci.yml`, `security.yml`), local development |

Install (any OS, Python 3.12 or 3.13):

```bash
python -m pip install --require-hashes -r requirements/dev.lock
python -m pip install --no-deps -e .
python -m pip check
```

Regenerate after changing dependencies in `pyproject.toml`. The existing pins are kept as
preferences, so only what the change requires moves:

```bash
uv pip compile pyproject.toml --universal --python-version 3.12 --generate-hashes \
  --no-header --annotation-style line -o requirements/runtime.lock
uv pip compile pyproject.toml --extra dev --universal --python-version 3.12 --generate-hashes \
  --no-header --annotation-style line -o requirements/dev.lock
```

To take security updates, add `--upgrade-package <name>`. Commit both files together with the
`pyproject.toml` change.
