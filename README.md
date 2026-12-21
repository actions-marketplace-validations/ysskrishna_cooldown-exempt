# Cooldown Exempt

[![CI](https://github.com/ysskrishna/cooldown-exempt/actions/workflows/ci.yml/badge.svg)](https://github.com/ysskrishna/cooldown-exempt/actions/workflows/ci.yml)
[![GitHub release](https://img.shields.io/github/v/release/ysskrishna/cooldown-exempt)](https://github.com/ysskrishna/cooldown-exempt/releases)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Cooldown%20Exempt-blue?logo=github)](https://github.com/marketplace/actions/cooldown-exempt)
[![PyPI](https://img.shields.io/pypi/v/cooldown-exempt)](https://pypi.org/project/cooldown-exempt/)
[![PyPI Downloads](https://static.pepy.tech/personalized-badge/cooldown-exempt?period=total&units=INTERNATIONAL_SYSTEM&left_color=GREY&right_color=BLUE&left_text=downloads)](https://pepy.tech/projects/cooldown-exempt)
[![Context7](https://img.shields.io/badge/Context7-docs-18181B)](https://context7.com/ysskrishna/cooldown-exempt)
[![Ask DeepWiki](https://img.shields.io/badge/DeepWiki-ask-18181B)](https://deepwiki.com/ysskrishna/cooldown-exempt)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/ysskrishna/cooldown-exempt/blob/main/LICENSE)
[![Author site](https://img.shields.io/badge/author-ysskrishna.space-informational)](https://ysskrishna.space)

**Keep your dependency cooldown *and* get security fixes on day one.**

A cooldown such as uv's `exclude-newer = "7 days"` keeps a freshly hijacked release out of your lockfile. The same setting also hides the **fix** for a vulnerability you already have locked. On 2026-10-22 a 7-day cooldown still locked `certifi 2026.7.22`, which trusts the compromised emSign roots ([GHSA-6q48-6c7w-9gw2](https://osv.dev/vulnerability/GHSA-6q48-6c7w-9gw2)); the fixed release (certifi 2026.10.18, uploaded 2026-10-18) was still inside the 7-day window, so `uv lock --upgrade` could not see it.

`cooldown-exempt` reads your lockfile and cooldown, asks [OSV](https://osv.dev) which locked versions are vulnerable, asks PyPI when each fix was uploaded, and for every fix the cooldown is hiding it prints **the narrowest exemption that lets exactly that release through and nothing newer**. It is read-only unless you pass `--write`, and it never decides for you: it prints a diff for a human to review.

## Features

- **Finds hidden fixes**: vulnerable locked versions whose fixed release is newer than your cooldown cutoff
- **Scoped exemptions**: one `exclude-newer-package` timestamp per package, one second after the fix was uploaded, plus the exact `uv lock --upgrade-package pkg==version` command
- **Reads what uv reads**: `uv.lock` or a pinned `requirements.txt`, and the cooldown in `uv.toml`, `pyproject.toml` or `uv.lock` (timestamps, dates, `"7 days"`, ISO 8601 durations, per-package entries)
- **Many outputs**: text, JSON, Markdown, SARIF 2.1.0, a TOML snippet and GitHub annotations
- **Safe edits**: `--write` adds entries while keeping comments, and `--prune` removes stale ones
- **Fails loudly**: an OSV or PyPI outage exits 3, never a false "clean"
- **CLI and GitHub Action**: run it on your machine or on every pull request and on a schedule
- **Python 3.9+**, with `packaging` (and `tomli` before 3.11) as the only dependencies

## Installation

```bash
pip install cooldown-exempt
```

Or run it without installing:

```bash
uvx cooldown-exempt --help
pipx run cooldown-exempt --help
```

## Usage

```bash
cooldown-exempt                # reads ./uv.lock (else ./requirements.txt) and the cooldown in ./uv.toml or ./pyproject.toml
cooldown-exempt path/to/project
cooldown-exempt --write        # add the proposed entries to the file that holds your cooldown
cooldown-exempt --format json  # machine-readable; also --format markdown | sarif | toml
```

Run against [`examples/demo`](examples/demo), a project with certifi locked under a fixed 15 Oct 2026 cutoff:

```console
$ cooldown-exempt examples/demo
cooldown-exempt 1.0.1
input:    examples/demo/uv.lock (1 packages checked, 1 skipped)
cooldown: cutoff 2026-10-15T09:38:00Z
result:   1 blocked by the cooldown

BLOCKED    certifi 2026.7.22 -> 2026.10.18  (fix uploaded 2026-10-18T16:21:07Z)
           GHSA-6q48-6c7w-9gw2 CVE-2026-144304 PYSEC-2026-4320: certifi bundles emSign root CAs with compromised intermediate CA keys

Proposed exemptions (review, then add to pyproject.toml):
[tool.uv.exclude-newer-package]
certifi = "2026-10-18T16:21:08Z"  # GHSA-6q48-6c7w-9gw2: allows certifi 2026.10.18 (uploaded 2026-10-18T16:21:07Z) and nothing uploaded after it

then: uv lock --upgrade-package certifi==2026.10.18

Each timestamp lets exactly that release through and nothing uploaded after it. Remove the entry once your global cooldown has passed that date.

skipped 1 (source is virtual, not a registry): cooldown-exempt-demo
```

The exit code is `1`, so CI turns red until someone reviews it.

### Main options

| Option | Description |
|---|---|
| `PATH` / `--lock` / `--requirements` | Project directory or file to read |
| `--config FILE` / `--cooldown VALUE` | Where the cooldown lives / override it |
| `--format text\|json\|markdown\|sarif\|toml` | What to print |
| `--json-out` `--sarif-out` `--markdown-out` | Also write files (one run, several outputs) |
| `--github-annotations` | Print `::error` / `::warning` lines pointing at the lockfile line |
| `--write` [`--prune`] | Add or update entries in the config file; with `--prune` also drop stale timestamp entries |
| `--fail-on` `--exit-zero` `--allow-errors` `--require-cooldown` | CI behaviour |
| `--ignore ID` `--allow-prereleases` `--no-target-check` | Tuning |
| `--timeout` `--retries` | Per request, default 20 s and 2 retries on timeouts, 429 and 5xx |
| `--now TS` | Pretend it is this time (reproducible runs) |

`--write` edits an existing `[tool.uv.exclude-newer-package]` table, a single-line inline table, or appends a new table, preserving comments, and **re-parses the result and compares it with what was intended before saving**. Forms it will not guess at (dotted keys, multi-line inline tables) make it refuse with exit code 2 and print the snippet to paste by hand.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing to do (also: no cooldown configured, or `--fail-on never` / `--exit-zero`) |
| 1 | A fix is hidden by the cooldown (`--fail-on fixable`: any vulnerable package that has a fix; `--fail-on any`: any vulnerable package) |
| 2 | Bad input: missing or invalid file, unparsable duration, `--write` refused |
| 3 | Could not check everything (OSV or PyPI unreachable) and nothing worse was found. `--allow-errors` turns this into 0 |

### GitHub Action

Also listed on the [GitHub Marketplace](https://github.com/marketplace/actions/cooldown-exempt).

```yaml
- uses: actions/checkout@v5
- uses: ysskrishna/cooldown-exempt@v1
  with:
    fail-on: blocked              # blocked | fixable | any | never
    sarif-output: cooldown-exempt.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always() && hashFiles('cooldown-exempt.sarif') != ''
  with: { sarif_file: cooldown-exempt.sarif }
```

It annotates the lockfile line, writes a Markdown table and the proposed TOML to the job summary, and exposes outputs `blocked-count`, `exemptions` (JSON), `report-path` and `exit-code`. Inputs reach the shell only through environment variables. See [examples/workflow.yml](examples/workflow.yml) for a pull request plus daily schedule setup.

| Input | Default | Description |
|-------|---------|-------------|
| `working-directory` | `.` | Directory with `uv.lock` (or `requirements.txt`) and `pyproject.toml` / `uv.toml` |
| `lock-file` | auto | Path to `uv.lock`, relative to `working-directory` |
| `requirements` | | Pinned `requirements.txt` to read instead of `uv.lock` |
| `config` | auto | `pyproject.toml` or `uv.toml` holding the cooldown |
| `cooldown` | | Override the cooldown, for example `7 days` |
| `fail-on` | `blocked` | `blocked`, `fixable`, `any` or `never` |
| `allow-errors` | `false` | Pass even if OSV or PyPI could not be reached |
| `allow-prereleases` | `false` | Accept a pre-release as the fixed version |
| `ignore` | | Space or comma separated advisory ids or aliases |
| `sarif-output` | | Write a SARIF 2.1.0 file to this path |
| `setup-python` | `true` | Set `false` to use the Python already on `PATH` |
| `python-version` | `3.12` | Python version for `actions/setup-python` |

The action never edits files and never opens pull requests; applying an exemption is a human decision.

## Why a timestamp and not `certifi = false`

Checked against uv 0.13.8:

- A per-package entry **replaces** the global cutoff for that package, in both directions. With a global `2025-01-01` and `certifi = "2026-12-01"` uv locked certifi 2026.11.20; with a global `2026-12-01` and `certifi = "2025-01-01"` it locked certifi 2024.12.14.
- `certifi = false` switches the cooldown off for that package **forever**: any later release, including a malicious one, gets through, and people forget to remove the line ([uv#19864](https://github.com/astral-sh/uv/issues/19864)).
- A timestamp set to **one second after the fix was uploaded** lets the fix in and still hides everything newer.
- Because an entry replaces the global cutoff, an old timestamp does not "become a no-op" once your cooldown catches up. It becomes **stricter than the cooldown** and freezes that package at the old date. So entries must be removed after the upgrade. `cooldown-exempt` lists them as stale and `--write --prune` removes them ([uv#18792](https://github.com/astral-sh/uv/issues/18792)).
- A timestamp also lets through any *other* release uploaded before it. The printed command therefore pins the exact fix (`uv lock --upgrade-package certifi==2026.10.18`), so an intermediate release is not picked up by accident.

## How it decides

1. **Inputs.** `uv.lock` (registry packages on PyPI only; git, path, editable, virtual and private-registry packages are skipped and listed) or a pinned `requirements.txt` (hashes, markers, extras, line continuations and `-r` includes handled; unpinned lines are skipped and listed).
2. **Cooldown.** Precedence: `--cooldown` > `uv.toml` (wins over pyproject, like uv) > `[tool.uv]` in `pyproject.toml` > the options uv recorded in `uv.lock`. For requirements input `[pip] exclude-newer` is preferred. Accepted values: RFC 3339 timestamps, bare dates, friendly durations (`"7 days"`, `"1 week 2 days"`, `"36h"`) and ISO 8601 durations (`"P7D"`, `"PT36H"`). Months and years are rejected, as in uv ("use days instead"). A bare date means the end of that day in the machine's local time zone, as uv does. Per-package `exclude-newer-package` values (timestamp, duration or `false`) are honoured.
3. **Vulnerabilities.** One OSV `querybatch` call per 1000 packages (with pagination), then each advisory record. Withdrawn advisories are ignored; aliases (GHSA / PYSEC / CVE) are merged into one finding; `--ignore ID` skips an advisory or any alias.
4. **The fixed version.** From the advisory's `ECOSYSTEM`/`SEMVER` ranges, the interval that contains your locked version. The fix is the smallest **real, non-yanked, non-pre-release** PyPI release at or above the advisory's fixed version that is not itself inside an affected interval. (If your locked version is a pre-release, or you pass `--allow-prereleases`, pre-releases are allowed.) Advisories with no fixed version, or only a "last affected" version, are reported as `NO FIX`.
5. **Hidden?** uv filters per file, so the fix counts as hidden if its **newest** file was uploaded after the effective cutoff, and the exemption is that file's upload time rounded up to the next second. Otherwise a wheel uploaded hours after the sdist would still be missing.
6. **Result per package:** `BLOCKED` (needs an exemption), `EXEMPTED` (an existing entry already lets the fix in; run `uv lock`), `AVAILABLE` (no exemption needed; run `uv lock --upgrade-package`), `NO FIX`, `UNVERIFIED` (PyPI or OSV failed for this package).
7. **Second opinion.** It asks OSV whether the proposed version is itself affected by something else and warns if so.

## Security model

- **Never automatic.** [uv#18995](https://github.com/astral-sh/uv/issues/18995) (an "exempt CVE fixes" mode) was closed, and the objection is sound: an attacker can publish a malicious release and a bogus advisory that names it as the fix. So the tool only proposes. It shows the advisory, the fix and its **age**, and warns when the fix is under 24 hours old ("read the release before exempting it").
- **Scoped.** One package, one timestamp, one pinned version in the printed command.
- **Fail loudly.** Network problems exit 3; `--allow-errors` is opt-in.
- **Not a malware scanner.** It does not look inside the fix release.

## Limitations

- PyPI only. Other registries, git and path sources are skipped (and listed), because OSV matches PyPI names.
- It follows advisory data. Wrong or missing OSV ranges give wrong or missing results.
- If advisories need different fixed versions, the target is the newest one, which may be a major upgrade; every finding is listed with its own fix so you can choose.
- `--write` and the TOML reader follow TOML 1.0 (the parser in the standard library). A config using TOML 1.1-only syntax is reported as invalid.
- `[tool.uv.pip]` and requirements input: the cooldown and existing exemptions are read, but the proposal is printed as `uv pip compile --exclude-newer-package PKG=TS --upgrade-package PKG==VER` because that is how it is applied there.
- The user-level `~/.config/uv/uv.toml` is not read; pass it with `--config` if that is where your cooldown lives.
- It does not run `uv` for you.

## Privacy

Requests go to `https://api.osv.dev` (package names and locked versions) and `https://pypi.org` (names of vulnerable packages). Nothing else is sent and there is no telemetry. `--osv-url` and `--pypi-url` point it at a mirror.

## Related tools

| Tool | What it covers | What it does not |
|---|---|---|
| [cooldown-guard](https://pypi.org/project/cooldown-guard/) | You name a package and version (`approve urllib3==2.7.0`); it writes the exemption plus a `constraint-dependencies` pin and a ledger, runs `uv lock`, and later relaxes the pin | Does not scan for vulnerabilities or discover which fixes are hidden. The two are complementary: use `cooldown-exempt` to find the package and timestamp, cooldown-guard if you want its ledger and cleanup workflow |
| [pnpm audit --fix](https://github.com/pnpm/pnpm/pull/11216) | Adds patched versions to `minimumReleaseAgeExclude` | npm / pnpm only |
| [Dependabot issue #16984](https://github.com/dependabot/dependabot-core/issues/16984) | Open request for Dependabot to write an `exclude-newer-package` entry on uv security updates | Not shipped yet |
| [uv#18995](https://github.com/astral-sh/uv/issues/18995) | Request for advisory-aware `exclude-newer` | Closed |
| [DepsGuard](https://depsguard.com/), [mprpic/cooldowns](https://github.com/mprpic/cooldowns), [pypi-security-best-practices](https://github.com/lirantal/pypi-security-best-practices) | Configure cooldowns and describe the manual bypass (`exclude-newer-package`, `false`) | Guides and config hardeners, not scanners |
| [pip-audit](https://github.com/pypa/pip-audit), `uv audit` | Report vulnerable locked versions | Do not know about the cooldown or write exemptions |
| [repomatic](https://github.com/kdeldycke/repomatic), [uv#18792](https://github.com/astral-sh/uv/issues/18792) | repomatic prunes stale `exclude-newer-package` entries; uv#18792 (open) asks uv to do it | Neither finds the fixes |

The npm / pnpm side is out of scope for this package (pnpm already does it); Renovate and Dependabot cooldowns are pull request bot settings with their own security-update handling.

## Development

```bash
git clone https://github.com/ysskrishna/cooldown-exempt.git
cd cooldown-exempt
uv sync --locked --dev
uv run pytest                   # offline: mocked OSV and PyPI
COOLDOWN_EXEMPT_LIVE=1 uv run pytest tests/test_live.py tests/test_live_uv.py   # real OSV, PyPI and uv (read-only)
uv build
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow. Releases are published to PyPI by [publish.yml](.github/workflows/publish.yml) through trusted publishing when you push a `vX.Y.Z` tag for the version in `pyproject.toml`.

## Project links

- [PyPI package](https://pypi.org/project/cooldown-exempt/)
- [Source code](https://github.com/ysskrishna/cooldown-exempt)
- [Issue tracker](https://github.com/ysskrishna/cooldown-exempt/issues)
- [Example workflow](examples/workflow.yml)

## Credit

[mprpic/cooldowns](https://github.com/mprpic/cooldowns) for the cooldown reference, the uv maintainers' discussion in uv#18995 and uv#19864 for the reasoning, and the bash loop on [uv#18995](https://github.com/astral-sh/uv/issues/18995) that this turns into a command.

## Built and maintained by

Cooldown Exempt is built and maintained by:

| | Name | GitHub | Role |
|---|------|--------|------|
| <img src="https://github.com/ysskrishna.png?size=120" width="60" height="60" alt="Y. Siva Sai Krishna"> | **Y. Siva Sai Krishna** | [@ysskrishna](https://github.com/ysskrishna) | Creator |

## Changelog

See [CHANGELOG](CHANGELOG.md) for release history.

## Support

If you find this tool helpful:

- ⭐ Star the repository
- 🐛 [Report issues](https://github.com/ysskrishna/cooldown-exempt/issues)
- 🔀 Submit pull requests
- 💝 [Sponsor on GitHub](https://github.com/sponsors/ysskrishna)

## License

MIT © [Y. Siva Sai Krishna](https://github.com/ysskrishna) - see [LICENSE](LICENSE) for details.

---

<p align="left">
  <a href="https://github.com/ysskrishna">Author's GitHub</a> •
  <a href="https://linkedin.com/in/ysskrishna">Author's LinkedIn</a> •
  <a href="https://ysskrishna.space">Author's site</a> •
  <a href="https://pypi.org/project/cooldown-exempt/">Package on PyPI</a> •
  <a href="https://github.com/ysskrishna/cooldown-exempt/issues">Report Issues</a>
</p>
