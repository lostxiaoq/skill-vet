# Changelog

All notable changes to `skill-vet` are documented in this file.

## [0.1.0] - 2026-12-06

### Added
- Initial zero-dependency Python 3.10+ CLI, library, GitHub Action, and `pre-commit` hook scanning Agent Skills (`SKILL.md` + bundled `scripts/`).
- Security rules `SV001`–`SV004` (hidden Unicode/BiDi Trojan Source, dangerous shell/exfiltration patterns, secret-safe credential scan, prompt-injection & hidden HTML comment checks).
- Spec & ergonomics rules `SV005`–`SV010` (frontmatter validation, portable naming, description token budget, broken relative link check, oversized body check, overlapping trigger detection).
- Terminal, JSON, Markdown, SARIF 2.1.0, and offline interactive HTML renderers, plus `skill-vet explain` and `skill-vet init-ci`.
