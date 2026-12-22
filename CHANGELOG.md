# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Removed CLAUDE.md, which only pointed at AGENTS.md, so Claude Code loads the repository rules.

## [1.0.2] - 2026-12-22

### Added

- Add Context7 and DeepWiki documentation badges to the README.

## [1.0.1] - 2026-12-13

### Changed

- Use the Title Case product name in the Action and package listings

## [1.0.0] - 2026-12-13

### Added

- Find locked versions with known vulnerabilities (OSV) whose fixed release is hidden by a uv dependency cooldown (`exclude-newer`), and propose the narrowest `exclude-newer-package` timestamp for each, with the exact `uv lock --upgrade-package pkg==version` command
- Inputs: `uv.lock` and pinned `requirements.txt` (hashes, markers, extras, line continuations, `-r` includes)
- Cooldown from `--cooldown`, `uv.toml`, `[tool.uv]` / `[tool.uv.pip]` in `pyproject.toml`, or the options recorded in `uv.lock`: RFC 3339 timestamps, bare dates, friendly and ISO 8601 durations, per-package entries and `false`
- Results per package: `BLOCKED`, `EXEMPTED`, `AVAILABLE`, `NO FIX` and `UNVERIFIED`, with stale exemptions listed
- Output as text, JSON, Markdown, SARIF 2.1.0, a TOML snippet and GitHub annotations
- `--write` and `--prune` to add and remove exemptions while keeping comments
- Exit codes 0, 1, 2 and 3; an OSV or PyPI outage never reads as a clean scan
- GitHub Action (`ysskrishna/cooldown-exempt@v1`) with job summary, SARIF and outputs `blocked-count`, `exemptions`, `report-path` and `exit-code`
- Python 3.9+

[Unreleased]: https://github.com/ysskrishna/cooldown-exempt/compare/v1.0.2...HEAD
[1.0.2]: https://github.com/ysskrishna/cooldown-exempt/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/ysskrishna/cooldown-exempt/releases/tag/v1.0.1
[1.0.0]: https://github.com/ysskrishna/cooldown-exempt/releases/tag/v1.0.0
