# skill-vet

[![CI](https://github.com/lostxiaoq/skill-vet/actions/workflows/ci.yml/badge.svg)](https://github.com/lostxiaoq/skill-vet/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

**Security scanner, quality linter, and safe auto-fixer for Agent Skills (`SKILL.md`) — audit third-party and in-house skills before giving them shell access.**

![skill-vet demo](assets/demo.svg)

`skill-vet` is a **zero-runtime-dependency** Python 3.10+ CLI, library, GitHub Action, and `pre-commit` hook (`v1.6.0`, Production/Stable) that scans Agent Skills (`SKILL.md` + bundled `scripts/` & `references/`) used across **Claude Code, Codex, Cursor, Gemini CLI, Antigravity, OpenCode, and Copilot** for supply-chain security risks (`SV001`–`SV004`, `SV011`–`SV021`, `SVLOCK`), spec errors (`SV005`, `SV006`, `SV008`), and trigger/context ergonomics (`SV007`, `SV009`, `SV010`), plus deterministic auto-fixing (`fix`), SHA-256 supply-chain lockfiles with SARIF 2.1.0 (`lock`/`verify`), PR regression & token-growth diffs (`diff --max-token-delta`), calibrated config generation (`init`), and zero-warning scaffolding (`new`).

## Why?

Installing a third-party `SKILL.md` gives an external Markdown file direct influence over an agent running with your shell, tokens, and repository access:

- **Invisible Trojan Source / Unicode Tag characters (`SV001`)**: Zero-width, BiDi override (`U+202E`), and Unicode Tag (`U+E0000–U+E007F`) codepoints can hide prompt instructions invisible in GitHub diff review.
- **Supply-chain shell & exfiltration risks (`SV002`)**: Catches `curl | bash`, `base64 -d | sh`, `printenv | curl`, and `~/.ssh` / `~/.aws` / `.env` network access inside `SKILL.md` and bundled `scripts/`.
- **Accidental hardcoded secrets (`SV003`)**: Flags API keys, GitHub PATs, AWS keys, and PEM private keys by line number only (never prints secret values).
- **Prompt-injection & stealth overrides (`SV004`)**: Detects safety/approval bypass directives and imperative instructions hidden inside `<!-- HTML comments -->`.
- **Cross-harness reliability (`SV005`–`SV010`)**: Validates YAML frontmatter, portable names, broken relative links to scripts/docs, bloated startup descriptions (> 120 tokens injected on every turn), oversized bodies, and overlapping trigger descriptions.

## Quick Start

```bash
# Run immediately with zero install via uvx (works today, zero dependencies)
uvx --from git+https://github.com/lostxiaoq/skill-vet.git skill-vet check .

# Or install directly from GitHub (exposes the `skill-vet` CLI)
pip install git+https://github.com/lostxiaoq/skill-vet.git

# Scaffold a new spec-compliant, zero-warning Agent Skill (with optional helper script)
skill-vet new release-auditor --dir ./skills --with-script

# Audit a skills directory or a single SKILL.md
skill-vet check ~/.claude/skills
skill-vet check ./skills/my-skill

# Pin audited skills with a SHA-256 supply-chain integrity lockfile and verify in CI
skill-vet lock ./skills
skill-vet verify ./skills --format sarif --output skill-lock.sarif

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

# Compare two JSON reports in CI to catch newly introduced security regressions & token deltas
skill-vet diff main-report.json pr-report.json --format markdown --max-token-delta 100 --fail-on-regression

# Generate a calibrated .skill-vet.toml config for your repository
skill-vet init . --fail-on-warning

# Print a ready-to-use GitHub Actions workflow
skill-vet init-ci
```

### Reusable GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: lostxiaoq/skill-vet@v1.6.0
  with:
    path: .
    fail-on-warning: "false"
```

### `pre-commit` Hook

```yaml
repos:
  - repo: https://github.com/lostxiaoq/skill-vet
    rev: v1.6.0
    hooks:
      - id: skill-vet
```

## Diagnostic Rules (`SV001`–`SV021`, `SVLOCK`)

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
| `SV013` | Error | Security | Manual | Local Markdown link escaping skill directory (`../`, `~/`, or absolute host path) |
| `SV014` | Warning | Security | Manual | Overly broad `allowed-tools` frontmatter grant (`Bash(*)`, bare `Bash`, `*`, `Write(*)`, `mcp__*`) |
| `SV015` | Error | Security | Manual | Opaque compiled binary executable (ELF, Mach-O, Windows PE, WebAssembly) bundled inside `scripts/` or `bin/` |
| `SV016` | Error | Security | Manual | Unescaped harness prompt-boundary tags (`<system-reminder>`, `<user_rules>`) or control tokens (`<\|im_start\|>`, `[INST]`) outside code in `SKILL.md` / `references/` |
| `SV017` | Warning | Security | Manual | Unpinned or floating (`@latest`) remote package execution (`npx`, `bunx`, `pnpx`, `uvx`, `pipx run`) in `SKILL.md`, `references/`, or `scripts/` |
| `SV018` | Error | Security | Manual | Runtime/linker injection env vars (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PYTHONSTARTUP`, `BASH_ENV`, `NODE_OPTIONS` preload/eval) or TLS verification bypass (`curl -k`/`--insecure`, `wget --no-check-certificate`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `GIT_SSL_NO_VERIFY=true`, `verify=False`, `rejectUnauthorized: false`) |
| `SV019` | Error | Security | Manual | External Markdown/HTML image exfiltration beacons (`$VAR`, `{{...}}`, `?token=`/`?secret=`) or unsafe executable link schemes (`javascript:`, `vbscript:`, `data:text/html`) in `SKILL.md` / `references/` |
| `SV020` | Error | Security | Manual | Cloud instance metadata (IMDS) SSRF endpoint targets (`169.254.169.254`, `169.254.170.2`, `metadata.google.internal`, `100.100.100.200`, `fd00:ec2::254`, IPv4-mapped IPv6 & decimal IPv4 encodings) in `SKILL.md`, `references/`, or `scripts/` |
| `SV021` | Error | Security | Manual | Host persistence tampering: modifying shell startup profiles (`~/.zshrc`, `~/.bashrc`, `~/.profile`), `~/.ssh/authorized_keys`, `crontab`, `launchctl`/`LaunchAgents`, `systemctl enable`, or Git hooks (`.git/hooks/`, `core.hooksPath`) |
| `SVLOCK` | Error | Security | Manual | Agent Skill SHA-256 lockfile drift (`skill-vet verify` vs `skills.lock.json`) |

## Companion Tools

- **[`context-doctor`](https://github.com/lostxiaoq/context-doctor)** (`v1.6.0`) — Zero-dependency Python startup context-budget, PR diff regression gate & instruction security auditor (`CD001`–`CD023`).
- **[`mcp-vet`](https://github.com/lostxiaoq/mcp-vet)** (`v1.6.0`) — Zero-dependency TypeScript linter, multi-server & Docker config auditor (`audit --format sarif`), & cycle-safe `$ref` auto-fixer (`MV001`–`MV021`, `MC001`–`MC009`, `MVLOCK`).
- **[`agent-vet-action`](https://github.com/lostxiaoq/agent-vet-action)** (`v1.6.0` / `@v1`) — One-step composite GitHub Action running `context-doctor`, `mcp-vet`, and `skill-vet` + dual SHA-256 lockfile gates with unified 6-Run SARIF 2.1.0 output.

## License

MIT — see [LICENSE](LICENSE).
