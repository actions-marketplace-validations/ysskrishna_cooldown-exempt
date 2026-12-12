# Contributing to Cooldown Exempt

Thank you for your interest in contributing to `cooldown-exempt`! This document explains how to set up the project and submit changes.

## Getting Started

### Prerequisites

- Python 3.9 or higher
- [uv](https://github.com/astral-sh/uv)

### Setting Up the Development Environment

1. **Clone the repository**:
   ```bash
   git clone https://github.com/ysskrishna/cooldown-exempt.git
   cd cooldown-exempt
   ```

2. **Install dependencies**:
   ```bash
   uv sync --locked --dev
   ```

3. **Verify the setup**:
   ```bash
   uv run pytest
   ```

## Development Workflow

### Running Tests

```bash
uv run pytest                          # offline, OSV and PyPI are mocked
uv run pytest tests/test_analysis.py   # one file
COOLDOWN_EXEMPT_LIVE=1 uv run pytest tests/test_live.py tests/test_live_uv.py   # real OSV, PyPI and uv
```

The live tests only read from `api.osv.dev` and `pypi.org`; `tests/test_live_uv.py` also needs `uv` on `PATH`.

### Code Style

- Follow [PEP 8](https://peps.python.org/pep-0008/)
- Keep the package working on Python 3.9, with `packaging` (and `tomli` before 3.11) as the only runtime dependencies
- Keep functions simple and focused
- Never let a network failure look like a clean scan

### Changing behaviour

1. Add a failing test in `tests/`
2. Change the code in `src/cooldown_exempt/`
3. Run `uv run pytest`
4. If you touched `action.yml`, the CI job `Action self-test` runs it on `examples/demo`
5. Add a line under `[Unreleased]` in `CHANGELOG.md`
6. Open a pull request into `main`

## Submitting Changes

1. Create a branch: `git checkout -b feature/your-feature-name` (or `fix/your-fix-name`)
2. Make your changes, with tests, and make sure all tests pass
3. Commit with a clear message, for example `fix: handle multi-line inline tables`
4. Push to your fork and open a pull request into `main`, describing the change and how you tested it

## Reporting Issues

Please include the `cooldown-exempt --version` output, your Python and uv versions, your operating system, the relevant part of `uv.lock` and `pyproject.toml` / `uv.toml`, the command you ran, and what you expected.

For security problems, see [SECURITY.md](.github/SECURITY.md) instead of opening a public issue.

Thank you for contributing to `cooldown-exempt`!
