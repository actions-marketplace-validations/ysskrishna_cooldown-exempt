# AGENTS.md

Operating manual for AI agents working in this repository.

## Scope

`cooldown-exempt` is a Python CLI and composite GitHub Action. It reads a uv lockfile (or a pinned `requirements.txt`) and the uv dependency cooldown (`exclude-newer`), finds locked versions with known vulnerabilities whose fixed release the cooldown hides, and proposes the narrowest `exclude-newer-package` timestamp for each. It is read-only unless `--write` is passed, and it never applies an exemption on its own.

## Architecture

All code lives in `src/cooldown_exempt/`:

| Module | Role |
|--------|------|
| `cli.py` | Argument parsing, output selection, exit codes (`main()` is the console script) |
| `lockfiles.py` | `uv.lock` and `requirements.txt` readers |
| `config.py`, `durations.py` | Find and parse the cooldown and per-package entries, as uv does |
| `osv.py`, `pypi.py`, `client.py` | OSV `querybatch` and advisory records, PyPI JSON upload times, HTTP with retries |
| `analysis.py`, `models.py` | Decide the fixed version, whether the cooldown hides it, and the exemption timestamp |
| `render.py` | Text, JSON, Markdown, SARIF, TOML and GitHub annotation output |
| `tomledit.py`, `_toml.py` | Comment-preserving `--write` / `--prune` and the TOML reader |

`action.yml` installs the package from the action path and only calls the CLI. `examples/demo` is a fixed-cutoff project with a known blocked certifi fix, used by CI and the README.

## Checks

| Command | Purpose |
|---------|---------|
| `uv sync --locked --dev` | Install from the lockfile |
| `uv run pytest` | Unit and CLI tests, offline (OSV and PyPI are mocked) |
| `COOLDOWN_EXEMPT_LIVE=1 uv run pytest tests/test_live.py tests/test_live_uv.py` | Read-only tests against real OSV, PyPI and uv |
| `uv build && uvx twine check --strict dist/*` | Build and check the distributions |

CI (`.github/workflows/ci.yml`) runs the tests on Python 3.9 to 3.14, the live tests (allowed to fail), a clean wheel install, and the Action itself (`uses: ./`) on `examples/demo`.

## Always

- Run `uv run pytest` before committing; add a test for every behaviour change or bug fix.
- Keep Python 3.9 support and the runtime dependencies to `packaging` (and `tomli` before 3.11).
- Keep the tool read-only by default; any network or HTTP failure must surface as exit code 3, never as a clean result.
- Match uv's behaviour for cooldown values and per-package entries; check against uv when in doubt.
- Keep the `action.yml` description under 125 characters (GitHub Marketplace limit).

## Ask first

- Adding a runtime dependency.
- Changing exit codes, output formats or Action inputs and outputs.
- Publishing or changing the package name.

## Never

- Commit secrets, tokens or `.env` files. Publishing uses PyPI trusted publishing only.
- Apply an exemption automatically in the Action or open pull requests from it.

## Releases

1. Bump `__version__` in `src/cooldown_exempt/__init__.py`.
2. Move the `[Unreleased]` notes in `CHANGELOG.md` to a `## [x.y.z] - YYYY-MM-DD` section and add its link at the bottom.
3. Run the checks above and merge to `main`.
4. Tag `vX.Y.Z` on `main` and push it. `.github/workflows/publish.yml` builds, publishes to PyPI (environment `pypi`, trusted publishing) and creates the GitHub Release from the changelog.
5. Move the `v1` tag to the new release so `ysskrishna/cooldown-exempt@v1` picks it up.
