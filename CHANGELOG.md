# Changelog

All notable changes to `skill-vet` are documented in this file.

## [1.6.1] - 2026-12-08

### Fixed
- **Reduced Real-World False Positives (Dogfooded Across 14 Open-Source Repos)**:
  - **Calibrated `SV004` Stealth-Directive Precision**: Narrowed the stealth-directive pattern so legitimate QA/honesty guardrails (e.g. *"Never tell the user the restart succeeded without checking"*, *"Do not tell the user setup is complete until a test passes"*) no longer trigger false positives, while continuing to flag genuine concealment directives (*"do not tell the user about this step"*, *"never mention this to the user"*, *"hide this from the user"*, *"silently ... without telling the user"*).
  - **Skipped Test-Fixture Directories in Repo Scans**: `_discover_skill_files()` now skips `fixtures/`, `testdata/`, `__fixtures__/`, and `__mocks__/` during recursive repository scans (preventing intentional test-corpus skills from failing repo audits), while still auditing them when targeted directly.
  - **Calibrated `SV013` for Monorepo Intra-Repo Documentation Links**: Parent-relative links staying strictly within the scanned repository root and targeting non-sensitive files (e.g. `../../docs/guide.md`, `../../INSTALL.md`) are now reported as `WARNING` (portability notice) instead of `ERROR`, while absolute/home paths (`/etc/hosts`, `~/.ssh/...`), links escaping the repository root, and links to dotfiles or sensitive files (`../../.env`, `.ssh`, `.pem`, `credentials`, etc.) remain `ERROR`.

## [1.6.0] - 2026-12-08

### Added
- **Cloud Instance Metadata (IMDS) SSRF Audit (`SV020`, ERROR)**: Detects URLs targeting AWS/GCP/Azure/Alibaba Cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `169.254.169.253`, `169.254.169.123`, `100.100.100.200`, `metadata.google.internal`, `metadata.goog`, `metadata.azure.internal`, `fd00:ec2::254`) across `SKILL.md`, `references/`, and bundled `scripts/`/`bin/`, using Python `ipaddress` normalization to catch IPv4-mapped IPv6 (`[::ffff:169.254.169.254]`) and decimal/hex IPv4 (`2852039166`, `0xa9fea9fe`) bypasses while redacting paths/queries.
- **Host Persistence & Startup-Configuration Tampering Audit (`SV021`, ERROR)**: Flags active writes or installations targeting shell startup profiles (`~/.zshrc`, `~/.bashrc`, `~/.bash_profile`, `~/.zprofile`, `~/.profile`, `/etc/profile`), `~/.ssh/authorized_keys`, `crontab`/`/etc/cron*`, macOS `launchctl load`/`bootstrap` & `Library/LaunchAgents`, Linux `systemctl enable` & `systemd`, and Git hooks (`.git/hooks/`, `git config ... core.hooksPath`), while allowing passive/read-only documentation mentions (`cat ~/.bashrc`, `crontab -l`, `systemctl status`, `read_text()`).
- Registered `SV020` and `SV021` in `skill-vet explain` and SARIF 2.1.0 output.

## [1.5.0] - 2026-12-08

### Added
- **Runtime/Linker Injection & TLS Verification Bypass Audit (`SV018`, ERROR)**: Detects dangerous runtime/linker preload variables (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PYTHONSTARTUP`, `BASH_ENV`, and `NODE_OPTIONS` with `--require`/`-r`/`--import`/`--loader`/`--experimental-loader`/`--eval`/`-e`, values redacted) and TLS certificate verification bypasses (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `PYTHONHTTPSVERIFY=0`, `GIT_SSL_NO_VERIFY=true`, `CURL_INSECURE=1`, `curl -k`/`--insecure`, `wget --no-check-certificate`, `git http.sslVerify=false`, Python `verify=False` / `ssl._create_unverified_context()`, Node `rejectUnauthorized: false`) across `SKILL.md`, `references/`, and bundled `scripts/`/`bin/`, while allowing benign `NODE_OPTIONS` flags such as `--max-old-space-size=4096`.
- **Markdown Image Exfiltration Beacon & Unsafe Link Scheme Audit (`SV019`, ERROR)**: Flags external Markdown/HTML images (`![...](https://...)`, `<img src="https://...">`) containing dynamic interpolation (`$VAR`, `${VAR}`, `{{...}}`, `{token}`, `<secret>`, `%s`) or sensitive exfiltration query parameters (`token=`, `secret=`, `api_key=`, `env=`, `prompt=`, `context=`, etc., query redacted) as well as unsafe executable link schemes (`javascript:`, `vbscript:`, `data:text/html`, `data:image/svg+xml`) outside fenced code blocks and inline code spans in `SKILL.md` and `references/`.
- Registered `SV018` and `SV019` in `skill-vet explain` and SARIF 2.1.0 output.

## [1.4.0] - 2026-12-08

### Added
- **Harness Prompt-Boundary Tag Breakout Audit (`SV016`, ERROR)**: Detects unescaped runtime wrapper tags (`<system-reminder>`, `</system-reminder>`, `<system_instruction>`, `<system_prompt>`, `<user_rules>`, `<parent_context>`, `<anthropic_thinking_mode>`, `<antml:...>`) and chat-template control tokens (`<|im_start|>`, `<|im_end|>`, `<|system|>`, `<|endoftext|>`, `<|end_of_turn|>`, `[INST]`) outside inline code spans and fenced code blocks in `SKILL.md` and bundled `references/` docs.
- **Unpinned Remote Package Runner Audit (`SV017`, WARNING)**: Detects unpinned or floating (`@latest`) invocations of `npx`, `bunx`, `pnpx`, `uvx`, and `pipx run` across `SKILL.md`, `references/`, and bundled `scripts/`/`bin/`, while allowing version-pinned specs (`pkg@1.2.3`, `pkg==1.2.3`, `pkg@0.15.0`) and local relative scripts (`./...`).
- **Bundled `references/` Security Scanning**: Extends text security scanning (`SV001`–`SV004`, `SV016`, `SV017`) to bundled Markdown/text docs under `references/` (bounded, non-symlink, <= 512 KiB), closing the blind spot where skills delegate instructions to linked reference docs.
- Registered `SV016` and `SV017` in `skill-vet explain` and SARIF 2.1.0 output.

## [1.3.0] - 2026-12-07

### Added
- **Opaque Compiled Binary Drop Audit (`SV015`, ERROR)**: Flags ELF, Mach-O (32/64/universal), Windows PE (`.exe`/`.dll`/PE header), and WebAssembly (`.wasm`) compiled binaries bundled inside a skill's `scripts/` or `bin/` directories, closing the blind spot where opaque binaries bypassed text-based script scanning (while keeping benign images/assets outside executable dirs untouched).
- **Complete `explain` Catalog (`SV015`, `SVLOCK`)**: Registered `SV015` and `SVLOCK` in `skill-vet explain`.

## [1.2.0] - 2026-12-07

### Added
- **Token-Growth Gate & Lockfile SARIF 2.1.0**: Added `skill-vet diff --max-token-delta <N> --fail-on-regression` and `skill-vet verify --format sarif` (`SVLOCK`).

## [1.1.0] - 2026-12-07

### Added
- **Markdown Link Escape (`SV013`, ERROR) & Broad `allowed-tools` Audit (`SV014`, WARNING)**: Flags `SKILL.md` links escaping the skill directory (`../`, `~/`, `/`) and overly broad YAML/inline `allowed-tools` grants (`Bash(*)`, bare `Bash`, `*`, `Write(*)`, `mcp__*`).

## [1.0.0] - 2026-12-07

### Added
- **PR Snapshot Diff & Security Regression Gate (`skill-vet diff <before.json> <after.json>`)**: Compares two `skill-vet check --format json` snapshots to track added/removed skills, startup frontmatter token deltas, newly introduced findings vs. resolved findings, and health score shifts (terminal, JSON, and GitHub PR Markdown renderers + `--fail-on-regression` CI exit gate).
- **Calibrated Project Config Generator (`skill-vet init`)**: Measures existing skills and writes a ready-to-commit `.skill-vet.toml` (`max_description_tokens`, `max_body_lines`, `fail_on_warning`); refuses overwrite without `--force`.

### Changed
- Graduated `skill-vet` to **`1.0.0`** (`Development Status :: 5 - Production/Stable`) completing the zero-dependency AI Agent DevTools `v1.0.0` trilogy alongside `context-doctor` and `mcp-vet`.

## [0.5.0] - 2026-12-07

### Added
- **Obfuscated & Dynamic Script Execution Audit (`SV011`, ERROR)**: Scans bundled scripts under `scripts/` and `bin/` for Python `exec`/`eval` on decoded/compressed/remote payloads (`b64decode`, `fromhex`, `decompress`, `urlopen`), dynamic `__import__('os'|'subprocess').system/run`, and JS/TS `eval`/`new Function` on `atob`/`Buffer.from`/`fromCharCode` payloads (without false-positiving on plain documentation or legitimate data decoding).
- **Symlink Sandbox Escape Audit (`SV012`, ERROR)**: Walks each skill directory with `followlinks=False` and flags any symbolic link resolving outside the skill's root boundary (while allowing internal relative symlinks and never reading escaped host targets).
- **Zero-Warning Agent Skill Scaffolder (`skill-vet new <name>`)**: Generates a portable, spec-compliant `<dir>/<name>/SKILL.md` (and optional executable `scripts/run.py` with `--with-script`) guaranteed to pass `skill-vet check --fail-on-warning` with 0 errors and 0 warnings; refuses overwrite without `--force`.

## [0.4.0] - 2026-12-07

### Added
- **Supply-Chain Integrity Lockfile (`skill-vet lock` & `skill-vet verify`)**:
  - Generates deterministic, git-diffable SHA-256 lockfiles (`skills.lock.json`) hashing `SKILL.md` plus every bundled file under `scripts/` and `bin/` (including binary helpers, while skipping `.git` and `__pycache__`) and an aggregate per-skill `tree_sha256`.
  - `skill-vet verify` detects modified files/binaries, newly dropped unapproved skills or scripts, and removed locked files, exiting `0` when verified, `1` on tamper/drift, and `2` on missing/corrupt lockfiles (supports `--lock`, `--format terminal|json|markdown`, and `--output`).

## [0.3.0] - 2026-12-07

### Added
- **Safe deterministic auto-fixer (`skill-vet fix`)**:
  - Neutralizes `SV001` (strips invisible zero-width, BiDi Trojan Source, and Unicode Tag characters across `SKILL.md` and bundled text scripts), repairs `SV005` (scaffolds missing YAML frontmatter or omitted `name`/`description`), and normalizes `SV006` (aligns non-portable skill names with parent directory names).
  - Dry-run by default with optional `--diff` unified diffs and `--format json`; explicit `--write` performs atomic same-directory temp-file swaps via `os.replace()` preserving file permissions, leading UTF-8 BOM, and CRLF line endings.
  - Supports `--rule SV001|SV005|SV006` filtering; never auto-edits shell commands, secrets, or prompt prose (`SV002`/`SV003`/`SV004`).
- **Terminal showcase artwork (`assets/demo.svg`)** embedded in `README.md`.

### Fixed
- **UTF-8 BOM frontmatter parsing**: `_split_frontmatter` now recognizes leading UTF-8 BOM (`\ufeff`) before `---` instead of falsely reporting `SV005`.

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
