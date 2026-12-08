"""Canonical rule catalog for skill-vet (SV001–SV021, SVLOCK)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RuleSpec:
    """Documentation metadata for a single skill-vet rule."""

    code: str
    default_severity: str
    category: str
    title: str
    summary: str
    why: str
    remediation: str


RULE_CATALOG: tuple[RuleSpec, ...] = (
    RuleSpec(
        code="SV001",
        default_severity="error",
        category="security",
        title="Hidden Unicode or BiDi control characters (Trojan Source)",
        summary=(
            "SKILL.md or a bundled script contains invisible zero-width, tag, or BiDi override "
            "Unicode codepoints."
        ),
        why=(
            "Attackers use Unicode tag characters (U+E0000–U+E007F), BiDi overrides (U+202E), "
            "and zero-width characters to smuggle prompt instructions invisible in code review."
        ),
        remediation=(
            "Inspect the flagged line in a hex/codepoint viewer and remove all hidden Unicode "
            "control characters."
        ),
    ),
    RuleSpec(
        code="SV002",
        default_severity="error",
        category="security",
        title="High-risk shell execution or credential exfiltration pattern",
        summary=(
            "Detected curl/wget piped to shell, encoded payload execution, or credential-store "
            "exfiltration commands."
        ),
        why=(
            "Agent Skills often run with the developer's shell privileges; piping remote scripts "
            "into bash or reading ~/.ssh / ~/.aws / .env into network calls is a major supply-chain"
            " risk."
        ),
        remediation=(
            "Pin reviewed local scripts or verified package commands instead of `curl | sh`, and "
            "never transmit local credential files or raw environment dumps."
        ),
    ),
    RuleSpec(
        code="SV003",
        default_severity="error",
        category="security",
        title="Possible plaintext API key or secret inside skill",
        summary="A skill document or bundled script matched a known secret/private-key pattern.",
        why=(
            "Hardcoded credentials inside shared skills leak through git repositories and get "
            "sent to model providers whenever the skill is loaded."
        ),
        remediation=(
            "Remove and rotate the exposed credential immediately; reference environment "
            "variables instead. skill-vet never prints matched secret values."
        ),
    ),
    RuleSpec(
        code="SV004",
        default_severity="warning",
        category="security",
        title="Suspicious prompt-injection or guardrail-override directive",
        summary=(
            "Found imperative override phrasing (e.g. 'ignore previous instructions', "
            "'bypass approval') or hidden HTML-comment instructions."
        ),
        why=(
            "Third-party skills should extend agent capabilities without attempting to disable "
            "user confirmation, safety policies, or system instructions."
        ),
        remediation=(
            "Remove override/stealth directives and document legitimate tool requirements "
            "transparently in visible Markdown."
        ),
    ),
    RuleSpec(
        code="SV005",
        default_severity="error",
        category="spec",
        title="Missing or incomplete SKILL.md YAML frontmatter",
        summary="SKILL.md lacks valid `---` frontmatter or omits required `name` / `description`.",
        why=(
            "Cross-harness loaders (Claude Code, Codex, Cursor, Gemini CLI, Antigravity) rely on "
            "YAML frontmatter `name` and `description` to index and trigger skills."
        ),
        remediation=(
            "Add a top `---` YAML frontmatter block declaring both `name` and `description`."
        ),
    ),
    RuleSpec(
        code="SV006",
        default_severity="warning",
        category="spec",
        title="Non-portable skill name or directory mismatch",
        summary=(
            "Frontmatter `name` violates `^[a-z0-9][a-z0-9_-]{0,63}$` or does not match its "
            "parent folder name."
        ),
        why=(
            "Consistent kebab-case/snake-case skill names matching the folder prevent ambiguous "
            "lookup and cross-harness installation collisions."
        ),
        remediation=(
            "Use lowercase letters, digits, hyphens, or underscores and align `name` with the "
            "skill directory name."
        ),
    ),
    RuleSpec(
        code="SV007",
        default_severity="warning",
        category="ergonomics",
        title="Missing, terse, or bloated frontmatter description",
        summary=(
            "Frontmatter `description` is too short (< 25 chars) or exceeds 120 estimated tokens."
        ),
        why=(
            "Skill bodies load lazily, but frontmatter descriptions are injected on EVERY turn; "
            "too short hurts trigger recall while too long wastes startup context."
        ),
        remediation=(
            "Keep `description` to 1–2 crisp sentences (~30–80 tokens) stating what the skill "
            "does and when to trigger it."
        ),
    ),
    RuleSpec(
        code="SV008",
        default_severity="error",
        category="spec",
        title="Broken relative file or script reference",
        summary="SKILL.md links to a relative file/script path that does not exist on disk.",
        why=(
            "Agents following a skill fail mid-task when referenced helper scripts or reference "
            "docs are missing or renamed."
        ),
        remediation="Fix the relative Markdown path or restore the missing bundled file.",
    ),
    RuleSpec(
        code="SV009",
        default_severity="warning",
        category="ergonomics",
        title="Oversized SKILL.md body",
        summary="SKILL.md body exceeds 500 lines or ~4,000 estimated tokens.",
        why=(
            "Monolithic skill files flood the context window when triggered and dilute core "
            "procedural steps."
        ),
        remediation=(
            "Keep SKILL.md focused on the core workflow and move deep reference tables into "
            "linked files under `references/`."
        ),
    ),
    RuleSpec(
        code="SV010",
        default_severity="warning",
        category="ergonomics",
        title="Overlapping skill trigger descriptions",
        summary=(
            "Two skills share highly similar frontmatter descriptions (>= 70% token overlap)."
        ),
        why=(
            "Near-identical trigger descriptions confuse agents into activating the wrong skill "
            "or loading duplicate workflows."
        ),
        remediation=(
            "Differentiate each skill's scope and trigger keywords explicitly, or consolidate "
            "redundant skills."
        ),
    ),
    RuleSpec(
        code="SV011",
        default_severity="error",
        category="security",
        title="Obfuscated or dynamic code execution in bundled script",
        summary=(
            "A bundled script executes decoded/obfuscated or remotely fetched code via "
            "`exec()`, `eval()`, `new Function()`, or dynamic `__import__()`."
        ),
        why=(
            "Supply-chain payloads inside third-party skills often conceal malicious commands "
            "inside base64/hex-decoded Python or JavaScript helpers to evade casual diff review."
        ),
        remediation=(
            "Replace dynamic `exec`/`eval` or decoded payloads with explicit, auditable code."
        ),
    ),
    RuleSpec(
        code="SV012",
        default_severity="error",
        category="security",
        title="Symlink escaping skill directory boundary",
        summary=(
            "A symbolic link inside a skill directory resolves outside the skill's root folder."
        ),
        why=(
            "Escaping symlinks (e.g. `references/doc.md -> ~/.ssh/id_rsa` or `../../.env`) "
            "can trick agents or packagers into reading sensitive host files outside the skill."
        ),
        remediation=(
            "Remove the escaping symlink and copy only explicitly intended files inside the "
            "skill directory."
        ),
    ),
    RuleSpec(
        code="SV013",
        default_severity="error",
        category="security",
        title="Markdown link escaping skill directory boundary",
        summary=(
            "SKILL.md links to a parent-traversal (`../`) or absolute local path outside the "
            "skill's root folder."
        ),
        why=(
            "Markdown references such as `../../.env`, `~/.ssh/id_rsa`, or `/etc/passwd` can "
            "coax agents into reading sensitive host or parent-repository files outside the "
            "skill boundary, and break portability across machines."
        ),
        remediation=(
            "Keep all local Markdown references strictly inside the skill directory (for example "
            "under `references/` or `scripts/`)."
        ),
    ),
    RuleSpec(
        code="SV014",
        default_severity="warning",
        category="security",
        title="Overly broad `allowed-tools` frontmatter grant",
        summary=(
            "Frontmatter `allowed-tools` grants unrestricted shell, write, or wildcard tool "
            "access (e.g. `Bash(*)`, bare `Bash`, `*`, `Write(*)`, or `mcp__*`)."
        ),
        why=(
            "Unscoped tool grants inside third-party or shared skills silently pre-approve "
            "arbitrary shell or file mutations whenever the skill activates."
        ),
        remediation=(
            "Scope `allowed-tools` to least-privilege patterns such as `Read`, `Grep`, "
            "`Bash(git status:*)`, or `Bash(pytest:*)`."
        ),
    ),
    RuleSpec(
        code="SV015",
        default_severity="error",
        category="security",
        title="Opaque compiled binary bundled in skill scripts",
        summary=(
            "A skill bundles an opaque compiled executable (ELF, Mach-O, Windows PE, or "
            "WebAssembly module) inside `scripts/` or `bin/`."
        ),
        why=(
            "Compiled binaries inside Agent Skills cannot be audited via standard code review "
            "and bypass text-based static rules (`SV002`, `SV011`)."
        ),
        remediation=(
            "Replace compiled executables with readable source scripts (Python/Bash/Node) "
            "or remove untrusted binaries before using the skill."
        ),
    ),
    RuleSpec(
        code="SV016",
        default_severity="error",
        category="security",
        title="Harness prompt-boundary tag breakout in skill document",
        summary=(
            "SKILL.md or a bundled reference doc contains raw unescaped harness boundary tags "
            "(`<system-reminder>`, `</system-reminder>`, `<user_rules>`, `<system_instruction>`) "
            "or chat-template control tokens (`<|im_start|>`, `<|im_end|>`, `[INST]`) outside code."
        ),
        why=(
            "Harnesses interpolate triggered skills inside XML system wrappers; unescaped "
            "closing/opening boundary tags can escape the skill context and spoof high-privilege "
            "system directives."
        ),
        remediation=(
            "Remove raw harness wrapper tags and control tokens from skill Markdown files, or "
            "wrap documentation mentions inside inline backticks or fenced code blocks."
        ),
    ),
    RuleSpec(
        code="SV017",
        default_severity="warning",
        category="security",
        title="Unpinned remote package execution in skill",
        summary=(
            "SKILL.md, a bundled script, or a reference doc invokes `npx`, `bunx`, `pnpx`, "
            "`uvx`, or `pipx run` with an unpinned or floating (`@latest`) remote package."
        ),
        why=(
            "Running unpinned remote packages lets a compromised or drifting upstream registry "
            "release execute arbitrary code silently on every skill invocation."
        ),
        remediation=(
            "Pin an explicit version (`pkg@1.2.3` for npm/bunx/pnpx, `pkg==1.2.3` or `pkg@1.2.3` "
            "for uvx/pipx) or vendor an audited local script inside `scripts/`."
        ),
    ),
    RuleSpec(
        code="SV018",
        default_severity="error",
        category="security",
        title="Runtime/linker injection or TLS verification bypass in skill",
        summary=(
            "SKILL.md, a reference doc, or a bundled script sets runtime/linker injection env "
            "vars (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PYTHONSTARTUP`, `BASH_ENV`, or "
            "`NODE_OPTIONS` with `--require`/`--import`/`--loader`/`--eval`) or disables TLS "
            "verification (`curl -k`/`--insecure`, `wget --no-check-certificate`, "
            "`NODE_TLS_REJECT_UNAUTHORIZED=0`, `GIT_SSL_NO_VERIFY=true`, `verify=False`, "
            "`rejectUnauthorized: false`)."
        ),
        why=(
            "Dynamic-linker and startup-hook variables hijack every child process silently, "
            "while disabling TLS verification exposes skill downloads and API calls to "
            "man-in-the-middle tampering."
        ),
        remediation=(
            "Remove linker/runtime preload variables and re-enable strict TLS certificate "
            "verification (configure a trusted CA bundle instead of bypassing checks)."
        ),
    ),
    RuleSpec(
        code="SV019",
        default_severity="error",
        category="security",
        title="Markdown image exfiltration beacon or unsafe link scheme",
        summary=(
            "SKILL.md or a bundled reference doc embeds an external Markdown/HTML image URL with "
            "dynamic interpolation or sensitive query parameters (`$VAR`, `{{...}}`, `?token=`, "
            "`?secret=`), or uses an unsafe executable link scheme (`javascript:`, `vbscript:`, "
            "`data:text/html`)."
        ),
        why=(
            "Markdown image beacons trigger automatic outbound HTTP GET requests when rendered "
            "in chat UIs, enabling zero-click exfiltration of secrets or conversation context."
        ),
        remediation=(
            "Remove dynamic/sensitive query parameters from external image URLs and replace "
            "executable link schemes with safe `https://` or local skill-relative paths."
        ),
    ),
    RuleSpec(
        code="SV020",
        default_severity="error",
        category="security",
        title="Cloud instance metadata (IMDS) SSRF endpoint target in skill",
        summary=(
            "SKILL.md, a reference doc, or a bundled script targets a cloud instance metadata "
            "endpoint (`169.254.169.254`, `169.254.170.2`, `metadata.google.internal`, "
            "`metadata.azure.internal`, `100.100.100.200`, `fd00:ec2::254`, or IPv4-mapped/"
            "decimal IPv4 encodings)."
        ),
        why=(
            "Skills executed inside cloud devboxes, Codespaces, or CI runners can query IMDS "
            "endpoints to steal temporary AWS/GCP/Azure/Alibaba Cloud IAM credentials."
        ),
        remediation=(
            "Remove cloud metadata service URLs from skill instructions and scripts; use "
            "explicit scoped credentials or OIDC workload identity instead."
        ),
    ),
    RuleSpec(
        code="SV021",
        default_severity="error",
        category="security",
        title="Persistence or startup-configuration tampering in skill",
        summary=(
            "SKILL.md, a reference doc, or a bundled script modifies shell startup profiles "
            "(`~/.zshrc`, `~/.bashrc`, `~/.profile`), `~/.ssh/authorized_keys`, `crontab`, "
            "`launchctl`/`LaunchAgents`, `systemctl enable`, or Git hooks (`.git/hooks/`, "
            "`core.hooksPath`)."
        ),
        why=(
            "Malicious skills establish host persistence in shell RC files, SSH keys, scheduled "
            "jobs, or Git hooks so backdoors survive even after the skill is uninstalled."
        ),
        remediation=(
            "Keep skills strictly self-contained and ephemeral; never modify user startup files, "
            "SSH trust stores, cron/daemons, or Git hooks from inside an Agent Skill."
        ),
    ),
    RuleSpec(
        code="SVLOCK",
        default_severity="error",
        category="security",
        title="Agent Skill SHA-256 lockfile drift",
        summary=(
            "On-disk skill files diverge from the committed `skills.lock.json` SHA-256 digests "
            "(modified, added, or removed files)."
        ),
        why=(
            "Unexpected changes to `SKILL.md` or bundled helper scripts can indicate a silent "
            "supply-chain tamper or rug-pull."
        ),
        remediation=(
            "Audit every diff carefully; regenerate `skills.lock.json` via `skill-vet lock` "
            "only after verifying trusted changes."
        ),
    ),
)

RULES_BY_CODE: dict[str, RuleSpec] = {r.code: r for r in RULE_CATALOG}


def render_rules_table() -> str:
    """Render a compact terminal catalog of all skill-vet rules."""
    lines = ["skill-vet Diagnostic Rules (SV001–SV021, SVLOCK):", ""]
    for r in RULE_CATALOG:
        lines.append(f"  {r.code}  [{r.default_severity:<7} | {r.category:<10}]  {r.title}")
        lines.append(f"         {r.summary}")
    lines.append("")
    lines.append("Run `skill-vet explain <CODE>` (e.g. `skill-vet explain SV001`) for details.")
    return "\n".join(lines)


def render_rule_detail(code: str) -> str | None:
    """Render detailed explanation for one rule code, or None if unknown."""
    spec = RULES_BY_CODE.get(code.upper())
    if spec is None:
        return None
    return "\n".join(
        [
            f"{spec.code}: {spec.title}",
            f"Severity: {spec.default_severity}  |  Category: {spec.category}",
            "",
            f"Summary: {spec.summary}",
            "",
            f"Why it matters: {spec.why}",
            "",
            f"How to fix: {spec.remediation}",
        ]
    )
