# skill-vet

[![CI](https://github.com/lostxiaoq/skill-vet/actions/workflows/ci.yml/badge.svg)](https://github.com/lostxiaoq/skill-vet/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

**Security scanner, quality linter, and safe auto-fixer for Agent Skills (`SKILL.md`) — audit third-party and in-house skills before giving them shell access.**

![skill-vet demo](assets/demo.svg)

`skill-vet` is a **zero-runtime-dependency** Python 3.10+ CLI, library, GitHub Action, and `pre-commit` hook that scans Agent Skills (`SKILL.md` + bundled `scripts/`) used across **Claude Code, Codex, Cursor, Gemini CLI, Antigravity, OpenCode, and Copilot** for supply-chain security risks (`SV001`–`SV004`, `SV011`, `SV012`), spec errors (`SV005`, `SV006`, `SV008`), and trigger/context ergonomics (`SV007`, `SV009`, `SV010`).

## Why?

Installing a third-party `SKILL.md` gives an external Markdown file direct influence over an agent running with your shell, tokens, and repository access:

- **Invisible Trojan Source / Unicode Tag characters (`SV001`)**: Zero-width, BiDi override (`U+202E`), and Unicode Tag (`U+E0000–U+E007F`) codepoints can hide prompt instructions invisible in GitHub diff review.
- **Supply-chain shell & exfiltration risks (`SV002`)**: Catches `curl | bash`, `base64 -d | sh`, `printenv | curl`, and `~/.ssh` / `~/.aws` / `.env` network access inside `SKILL.md` and bundled `scripts/`.
- **Accidental hardcoded secrets (`SV003`)**: Flags API keys, GitHub PATs, AWS keys, and PEM private keys by line number only (never prints secret values).
- **Prompt-injection & stealth overrides (`SV004`)**: Detects safety/approval bypass directives and imperative instructions hidden inside `<!-- HTML comments -->`.
- **Cross-harness reliability (`SV005`–`SV010`)**: Validates YAML frontmatter, portable names, broken relative links to scripts/docs, bloated startup descriptions (> 120 tokens injected on every turn), oversized bodies, and overlapping trigger descriptions.

## Quick Start

```bash
# Scaffold a new spec-compliant, zero-warning Agent Skill (with optional helper script)
skill-vet new release-auditor --dir ./skills --with-script

# Audit a skills directory or a single SKILL.md
skill-vet check ~/.claude/skills
skill-vet check ./skills/my-skill

# Pin audited skills with a SHA-256 supply-chain integrity lockfile and verify in CI
skill-vet lock ./skills
skill-vet verify ./skills --format markdown

# Safely preview or apply deterministic auto-fixes (SV001 hidden Unicode, SV005 frontmatter, SV006 name)
skill-vet fix ./skills --diff          # dry-run preview (default, never touches disk)
skill-vet fix ./skills --write         # atomic write preserving file permissions & CRLF/BOM
skill-vet fix ./skills --rule SV001 --write

# Export JSON, GitHub PR Markdown, SARIF 2.1.0, or an offline interactive HTML dashboard
skill-vet check ./skills --format markdown
skill-vet check ./skills --format sarif --output skill-vet.sarif
skill-vet check ./skills --format html --output skill-report.html

# Generate a shields.io JSON endpoint or standalone SVG health badge
skill-vet badge ./skills --format json
skill-vet badge ./skills --format svg --output skill-badge.svg

# Inspect all diagnostic rules or get remediation steps for a specific code
skill-vet explain
skill-vet explain SV001

# Print a ready-to-use GitHub Actions workflow
skill-vet init-ci
```

### Reusable GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: lostxiaoq/skill-vet@v0.5.0
  with:
    path: .
    fail-on-warning: "false"
```

### `pre-commit` Hook

```yaml
repos:
  - repo: https://github.com/lostxiaoq/skill-vet
    rev: v0.5.0
    hooks:
      - id: skill-vet
```

## Diagnostic Rules (`SV001`–`SV012`)

| Code | Severity | Category | Auto-Fix | What it catches |
|---|---|---|---|---|
| `SV001` | Error | Security | Yes (`fix`) | Hidden zero-width, Unicode Tag (`U+E0000+`), or BiDi Trojan Source (`U+202E`) chars |
| `SV002` | Error | Security | Manual | `curl/wget \| sh`, `base64 -d \| sh`, env/credential exfiltration, `rm -rf /` |
| `SV003` | Error | Security | Manual | Plaintext API key, PAT, AWS key, or PEM block (value redacted) |
| `SV004` | Warning | Security | Manual | Prompt-injection override phrasing or imperative hidden HTML comments |
| `SV005` | Error | Spec | Yes (`fix`) | Missing `---` YAML frontmatter or omitted `name` / `description` |
| `SV006` | Warning | Spec | Yes (`fix`) | Non-portable `name` format or mismatch with parent directory name |
| `SV007` | Warning | Ergonomics | Manual | Frontmatter `description` too terse (< 25 chars) or bloated (> 120 tokens) |
| `SV008` | Error | Spec | Manual | Broken relative Markdown link to a missing local file or script |
| `SV009` | Warning | Ergonomics | Manual | Oversized `SKILL.md` body (> 500 lines or > 4,000 est. tokens) |
| `SV010` | Warning | Ergonomics | Manual | Two skills with overlapping trigger descriptions (≥ 70% token overlap) |
| `SV011` | Error | Security | Manual | Obfuscated/dynamic `exec`/`eval`/`new Function`/`__import__` execution in bundled scripts |
| `SV012` | Error | Security | Manual | Symbolic link inside a skill directory resolving outside the skill's root folder |

## Companion Tools

- **[`context-doctor`](https://github.com/lostxiaoq/context-doctor)** — Zero-dependency startup context-budget auditor across `CLAUDE.md`, `AGENTS.md`, Cursor rules, Skills, and MCP configs.
- **[`mcp-vet`](https://github.com/lostxiaoq/mcp-vet)** — Zero-dependency TypeScript linter & auto-fixer (`go vet` for MCP servers) across Claude, OpenAI, and Gemini.

## License

MIT — see [LICENSE](LICENSE).
