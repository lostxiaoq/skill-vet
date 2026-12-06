# Changelog

All notable changes to `skill-vet` are documented in this file.

## [0.2.0] - 2026-12-06

### Fixed
- **Skip `__pycache__`, cache directories, and binary files in bundled `scripts/`**: Prevents false-positive `SV001` hidden-Unicode errors when scanning compiled `.pyc` bytecode or binary assets inside skill folders.

### Added
- **Project configuration (`.skill-vet.toml` / `[tool.skill-vet]`)**: Persist `ignore_rules`, `max_description_tokens`, `max_body_lines`, and `fail_on_warning` defaults per repository (opt out with `--no-config`).
- **README health badges (`skill-vet badge`)**: Generate shields.io Endpoint JSON (`--format json`) or XML-safe standalone flat SVG badges (`--format svg --output ...`).

## [0.1.0] - 2026-12-06

### Added
- Initial zero-dependency Python 3.10+ CLI, library, GitHub Action, and `pre-commit` hook scanning Agent Skills (`SKILL.md` + bundled `scripts/`).
- Security rules `SV001`–`SV004` (hidden Unicode/BiDi Trojan Source, dangerous shell/exfiltration patterns, secret-safe credential scan, prompt-injection & hidden HTML comment checks).
- Spec & ergonomics rules `SV005`–`SV010` (frontmatter validation, portable naming, description token budget, broken relative link check, oversized body check, overlapping trigger detection).
- Terminal, JSON, Markdown, SARIF 2.1.0, and offline interactive HTML renderers, plus `skill-vet explain` and `skill-vet init-ci`.
