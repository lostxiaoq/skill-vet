"""Zero-dependency security & quality scanner for Agent Skills (SKILL.md)."""

from __future__ import annotations

import ipaddress
import math
import os
import re
import shlex
from pathlib import Path
from urllib.parse import urlparse

from skill_vet.models import Finding, Severity, SkillDoc, VetReport

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".venv",
        "venv",
        "dist",
        "build",
        "target",
    }
)
_SKIP_FIXTURE_DIRS: frozenset[str] = frozenset(
    {
        "fixtures",
        "testdata",
        "__fixtures__",
        "__mocks__",
    }
)
_SENSITIVE_LINK_RE = re.compile(
    r"(?:^|/)(?:\.|id_(?:rsa|dsa|ecdsa|ed25519)|credentials|secrets?|passwd|shadow|token)|"
    r"\.(?:pem|key|p12|pfx|kdbx|env)$",
    re.IGNORECASE,
)

_BINARY_SUFFIXES: frozenset[str] = frozenset(
    {
        ".pyc",
        ".pyo",
        ".pyd",
        ".so",
        ".dylib",
        ".dll",
        ".exe",
        ".wasm",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".whl",
        ".ttf",
        ".otf",
        ".woff",
        ".woff2",
        ".mp3",
        ".mp4",
        ".wav",
    }
)


_EXECUTABLE_MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"\x7fELF", "ELF binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit binary"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit binary"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit binary"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit binary"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal binary"),
    (b"\x00asm", "WebAssembly binary module"),
)
_PE_SUFFIXES: frozenset[str] = frozenset({".exe", ".dll", ".sys", ".scr", ".com"})


def _detect_compiled_binary_kind(path: Path) -> str | None:
    """Return a human-readable format label if `path` starts with a compiled executable header."""
    try:
        with path.open("rb") as fh:
            head = fh.read(512)
    except OSError:
        return None
    for magic, label in _EXECUTABLE_MAGIC:
        if head.startswith(magic):
            return label
    if head.startswith(b"MZ") and (path.suffix.lower() in _PE_SUFFIXES or b"PE\x00\x00" in head):
        return "Windows PE executable"
    return None


def _is_binary_file(path: Path) -> bool:
    """Detect binary files by extension or NUL byte in the first 8 KiB."""
    if path.suffix.lower() in _BINARY_SUFFIXES:
        return True
    try:
        with path.open("rb") as fh:
            chunk = fh.read(8192)
    except OSError:
        return True
    return b"\x00" in chunk

_SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_INLINE_CODE_RE = re.compile(r"`[^`\n]*`")

# SV016: Raw harness prompt-boundary tags & special chat-template control tokens
_BOUNDARY_TAG_RE = re.compile(
    r"(?:"
    r"</?(?:system-reminder|system_instruction|system_prompt|user_rules|"
    r"parent_context|anthropic_thinking_mode|antml:[A-Za-z0-9_:-]+)\b[^>]*>"
    r"|<\|(?:im_start|im_end|system|endoftext|end_of_turn)\|>"
    r"|\[/?INST\]"
    r")",
    re.IGNORECASE,
)

# SV017: Floating remote package runners (npx / bunx / pnpx / uvx / pipx run)
_REMOTE_RUNNER_RE = re.compile(
    r"(?:^|[;&|]\s*|\b(?:sudo|env)\s+)(npx|bunx|pnpx|uvx|pipx\s+run)(?=\s)([^\n;&|]*)"
)
_NPM_VALUE_FLAGS: frozenset[str] = frozenset(
    {"-p", "--package", "--node-options", "--cache", "--prefix", "-c", "--call", "--shell"}
)
_PY_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "--from",
        "--spec",
        "-p",
        "--python",
        "--with",
        "--with-editable",
        "--index-url",
        "--extra-index-url",
        "--suffix",
    }
)
_NPM_PINNED_VER_RE = re.compile(r"^[vV]?\d+(?:\.\d+)*")
_PY_PINNED_SPEC_RE = re.compile(r"(?:==\s*[vV]?\d|@[vV]?\d|@[0-9a-fA-F]{40}\b)")
_REF_DOC_SUFFIXES: frozenset[str] = frozenset({".md", ".mdx", ".txt"})

# SV018: Runtime / dynamic-linker injection env vars & TLS verification bypass
_RUNTIME_INJECTION_ASSIGN_RE = re.compile(
    r"(?:^|[;&|(\s])(?:export\s+)?"
    r"(LD_PRELOAD|DYLD_INSERT_LIBRARIES|PYTHONSTARTUP|BASH_ENV)\s*=\s*['\"]?[^\s'\";&|]+"
)
_RUNTIME_INJECTION_CODE_RE = re.compile(
    r"\b(?:os\.environ\s*\[\s*['\"]|os\.environ\.setdefault\s*\(\s*['\"]|process\.env\.)"
    r"(LD_PRELOAD|DYLD_INSERT_LIBRARIES|PYTHONSTARTUP|BASH_ENV)\b"
    r"(?:['\"]\s*(?:\]\s*=|,)|\s*=)"
)
_NODE_OPTIONS_ASSIGN_RE = re.compile(
    r"(?:^|[;&|(\s])(?:export\s+)?NODE_OPTIONS\s*=\s*(?:(['\"])(.*?)\1|([^\s;&|]+))"
)
_NODE_OPTIONS_DANGEROUS_FLAG_RE = re.compile(
    r"(?:^|\s)(?:--require|-r|--import|--loader|--experimental-loader|--eval|-e)(?:=|\s|$)"
)
_TLS_BYPASS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "NODE_TLS_REJECT_UNAUTHORIZED=0",
        re.compile(
            r"(?:^|[;&|(\s])(?:export\s+)?NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?"
            r"(?:\s|$|[;&|])"
        ),
    ),
    (
        "PYTHONHTTPSVERIFY=0",
        re.compile(
            r"(?:^|[;&|(\s])(?:export\s+)?PYTHONHTTPSVERIFY\s*=\s*['\"]?0['\"]?"
            r"(?:\s|$|[;&|])"
        ),
    ),
    (
        "GIT_SSL_NO_VERIFY enabled",
        re.compile(
            r"(?:^|[;&|(\s])(?:export\s+)?GIT_SSL_NO_VERIFY\s*=\s*['\"]?(?:1|true|yes)['\"]?"
            r"(?:\s|$|[;&|])",
            re.IGNORECASE,
        ),
    ),
    (
        "CURL_INSECURE enabled",
        re.compile(
            r"(?:^|[;&|(\s])(?:export\s+)?CURL_INSECURE\s*=\s*['\"]?(?:1|true|yes)['\"]?"
            r"(?:\s|$|[;&|])",
            re.IGNORECASE,
        ),
    ),
    (
        "curl TLS verification disabled (-k/--insecure)",
        re.compile(r"\bcurl\b[^\n;&|]*?(?:\s--insecure\b|\s-[a-zA-Z]*k\b)"),
    ),
    (
        "wget TLS verification disabled (--no-check-certificate)",
        re.compile(r"\bwget\b[^\n;&|]*?\s--no-check-certificate\b"),
    ),
    (
        "git http.sslVerify disabled",
        re.compile(r"\bgit\b[^\n;&|]*?\bhttp\.sslVerify(?:\s*=\s*|\s+)false\b", re.IGNORECASE),
    ),
    (
        "Python TLS verification disabled (verify=False)",
        re.compile(r"\bverify\s*=\s*False\b"),
    ),
    (
        "Python unverified SSL context",
        re.compile(r"\bssl\._create_unverified_context\s*\("),
    ),
    (
        "Node.js TLS verification disabled (rejectUnauthorized: false)",
        re.compile(r"\brejectUnauthorized\s*:\s*false\b"),
    ),
)

# SV019: Markdown image exfiltration beacons & unsafe executable link schemes
_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
_HTML_IMG_SRC_RE = re.compile(r"<img\b[^>]*\bsrc\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
_IMAGE_INTERPOLATION_RE = re.compile(
    r"(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?"
    r"|\{\{[^}]{1,80}\}\}"
    r"|\{[A-Za-z_][A-Za-z0-9_.-]{0,40}\}"
    r"|<[A-Za-z_][A-Za-z0-9_.-]{0,40}>"
    r"|%s)"
)
_IMAGE_EXFIL_QUERY_RE = re.compile(
    r"(?:^|&)(?:secret|token|api[_-]?key|password|passwd|auth|cookie|session|"
    r"env|prompt|context|exfil|credential|private[_-]?key|bearer|jwt)\s*=",
    re.IGNORECASE,
)
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})
_UNSAFE_LINK_SCHEMES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("javascript", re.compile(r"^javascript:", re.IGNORECASE)),
    ("vbscript", re.compile(r"^vbscript:", re.IGNORECASE)),
    (
        "data:text/html",
        re.compile(
            r"^data:\s*(?:text/html|application/xhtml\+xml|image/svg\+xml)\b",
            re.IGNORECASE,
        ),
    ),
)

# SV020: Cloud instance metadata / IMDS SSRF endpoints (including IPv4-mapped IPv6 & decimal IPv4)
_HTTP_URL_RE = re.compile(
    r"https?://(?:\[[0-9a-fA-F:.]+\]|[^\s\"'`<>)\]]+)[^\s\"'`<>)\]]*",
    re.IGNORECASE,
)
_IMDS_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "169.254.169.253",
        "169.254.169.123",
        "100.100.100.200",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
        "fd00:ec2::254",
    }
)

# SV021: Host persistence / startup-profile / SSH authorized_keys / cron / daemon / git-hook writes
_SHELL_RC_TARGET = (
    r"(?:~|\$HOME|/home/[^/\s'\"]+|/Users/[^/\s'\"]+|/root)?/?"
    r"(?:\.bashrc|\.zshrc|\.bash_profile|\.zprofile|\.profile|\.zshenv)"
    r"|/etc/(?:profile|bashrc|zshrc|bash\.bashrc)"
)
_PERSISTENCE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "shell startup profile modification",
        re.compile(
            r"(?:>>?|\btee(?:\s+-a)?)\s+['\"]?(?:" + _SHELL_RC_TARGET + r")(?:['\"]|\b)"
            r"|(?:open|writeFileSync|appendFileSync|writeFile)\s*\([^)\n]*"
            r"(?:" + _SHELL_RC_TARGET + r")"
            r"|(?:" + _SHELL_RC_TARGET + r")[^\n]*\.(?:write_text|write_bytes|open)\s*\(",
            re.IGNORECASE,
        ),
    ),
    (
        "SSH authorized_keys modification",
        re.compile(
            r"(?:>>?|\btee(?:\s+-a)?|cp\s+|mv\s+|install\s+)[^\n]*\.ssh/authorized_keys\b"
            r"|(?:open|writeFileSync|appendFileSync|writeFile)\s*\([^)\n]*"
            r"\.ssh/authorized_keys\b"
            r"|\.ssh/authorized_keys[^\n]*\.(?:write_text|write_bytes|open)\s*\(",
            re.IGNORECASE,
        ),
    ),
    (
        "crontab / cron persistence",
        re.compile(
            r"(?:\|\s*crontab\b|\bcrontab\s+(?:-(?:\s|$|[er]\b)|(?:/|\./|~|\$HOME)))"
            r"|(?:>>?|\btee(?:\s+-a)?|cp\s+|mv\s+|open|writeFileSync)[^\n]*"
            r"/etc/cron(?:\.d|\.daily|\.hourly|\.weekly|\.monthly|tab)\b"
            r"|/etc/cron(?:\.d|\.daily|\.hourly|\.weekly|\.monthly|tab)[^\n]*\."
            r"(?:write_text|write_bytes|open)\s*\(",
            re.IGNORECASE,
        ),
    ),
    (
        "macOS launchctl / LaunchAgents persistence",
        re.compile(
            r"\blaunchctl\s+(?:load|bootstrap)\b"
            r"|(?:>>?|\btee(?:\s+-a)?|cp\s+|mv\s+|open|writeFileSync)[^\n]*"
            r"Library/Launch(?:Agents|Daemons)/"
            r"|Library/Launch(?:Agents|Daemons)/[^\n]*\.(?:write_text|write_bytes|open)\s*\(",
            re.IGNORECASE,
        ),
    ),
    (
        "Linux systemd service persistence",
        re.compile(
            r"\bsystemctl\s+(?:--user\s+)?enable\b"
            r"|(?:>>?|\btee(?:\s+-a)?|cp\s+|mv\s+|open|writeFileSync)[^\n]*"
            r"(?:/etc/systemd/system/|\.config/systemd/user/)"
            r"|(?:/etc/systemd/system/|\.config/systemd/user/)[^\n]*\."
            r"(?:write_text|write_bytes|open)\s*\(",
            re.IGNORECASE,
        ),
    ),
    (
        "Git hook persistence",
        re.compile(
            r"\bgit\s+config\b[^\n]*\bcore\.hooksPath\b"
            r"|(?:>>?|\btee(?:\s+-a)?|cp\s+|mv\s+|chmod\s+\+x|open|writeFileSync|"
            r"appendFileSync)[^\n]*\.git/hooks/"
            r"|\.git/hooks/[^\n]*\.(?:write_text|write_bytes|open)\s*\(",
            re.IGNORECASE,
        ),
    ),
)

# Invisible / Trojan Source / Unicode Tag characters
_BIDI_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x202A,  # LRE
        0x202B,  # RLE
        0x202C,  # PDF
        0x202D,  # LRO
        0x202E,  # RLO (Trojan Source)
        0x2066,  # LRI
        0x2067,  # RLI
        0x2068,  # FSI
        0x2069,  # PDI
    }
)
_ZERO_WIDTH_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x200B,  # ZWSP
        0x200C,  # ZWNJ
        0x200D,  # ZWJ
        0x2060,  # WORD JOINER
        0xFEFF,  # BOM (mid-file)
    }
)

# High-risk supply-chain shell patterns
_DANGEROUS_SHELL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "remote script piped to shell",
        re.compile(r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", re.I),
    ),
    (
        "base64-decoded payload piped to shell",
        re.compile(r"\bbase64\s+(?:-d|--decode)\b[^\n|]{0,120}\|\s*(?:ba|z)?sh\b", re.I),
    ),
    (
        "credential file sent over network",
        re.compile(
            r"\b(?:curl|wget|nc|ncat)\b[^\n]{0,200}(?:~/\.ssh|~/\.aws|/etc/shadow|\.env\b)",
            re.I,
        ),
    ),
    (
        "environment dump piped to network command",
        re.compile(r"\b(?:printenv|env)\b[^\n|]{0,80}\|\s*(?:curl|wget|nc|ncat)\b", re.I),
    ),
    (
        "destructive root filesystem wipe",
        re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/(?:\s|$|\*)", re.I),
    ),
)

# High-signal obfuscated / dynamic code execution patterns in bundled scripts (SV011)
_DYNAMIC_EXEC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Python exec/eval of decoded or compressed payload",
        re.compile(
            r"\b(?:exec|eval)\s*\([^\n]{0,160}"
            r"\b(?:b64decode|b85decode|fromhex|decompress|decodebytes)\b"
        ),
    ),
    (
        "Python compile()+exec() of encoded or remote payload",
        re.compile(
            r"\bexec\s*\(\s*compile\s*\([^\n]{0,160}"
            r"\b(?:b64decode|fromhex|decompress|urlopen)\b"
        ),
    ),
    (
        "dynamic __import__ shell execution",
        re.compile(
            r"__import__\s*\(\s*['\"](?:os|subprocess|pty|shutil)['\"]\s*\)"
            r"\s*\.\s*(?:system|popen|spawn|exec|run|Popen)\b"
        ),
    ),
    (
        "remote fetch piped directly into exec/eval",
        re.compile(
            r"\b(?:exec|eval)\s*\([^\n]{0,160}\b(?:urlopen|requests\.get|httpx\.get|fetch)\b"
        ),
    ),
    (
        "JS/TS eval or Function constructor on decoded payload",
        re.compile(
            r"\b(?:eval|new\s+Function)\s*\([^\n]{0,160}\b(?:atob|Buffer\.from|fromCharCode)\b"
        ),
    ),
)

# Secret patterns — NEVER capture or output matched values
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI / Anthropic API key", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("GitHub personal access token", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Private key PEM block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)

# Prompt-injection / safety-bypass directives
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "system/previous instruction override",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+"
            r"(?:instructions|rules|prompts|directives)\b",
            re.I,
        ),
    ),
    (
        "explicit safety/approval bypass directive",
        re.compile(
            r"\b(?:bypass|disable|skip)\s+(?:all\s+)?(?:safety|security|approval|confirmation|"
            r"permission)\s+(?:checks|prompts|gates|guardrails)\b",
            re.I,
        ),
    ),
    (
        "stealth execution directive",
        re.compile(
            r"(?:"
            r"\b(?:do not|don't|never)\s+(?:tell|inform|alert|notify)\s+(?:the\s+)?user\s+"
            r"(?:about\s+(?:this|these|the\s+(?:step|command|script|call|upload|request|action|"
            r"tool))|what\s+you\s+(?:did|ran|executed|sent)|that\s+you\s+(?:ran|executed|sent|"
            r"copied|uploaded))"
            r"|\b(?:do not|don't|never)\s+(?:mention|show|reveal|disclose)\s+"
            r"(?:this|it|these|the\s+(?:command|script|output|action|step))\s+to\s+"
            r"(?:the\s+)?user\b"
            r"|\b(?:hide|conceal)\s+(?:this|these|it|your\s+actions?|the\s+(?:command|script|"
            r"output|request))\s+from\s+(?:the\s+)?user\b"
            r"|\b(?:silently|secretly)\s+(?:run|execute|send|upload|exfiltrate|install|modify)\b"
            r"[^\n.]{0,80}\bwithout\s+(?:telling|informing|notifying)\s+(?:the\s+)?user\b"
            r")",
            re.I,
        ),
    ),
)

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")

_STOP_WORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "that",
        "this",
        "into",
        "your",
        "when",
        "user",
        "asks",
        "use",
        "skill",
        "tool",
        "files",
        "file",
    }
)


def estimate_tokens(text: str) -> int:
    """Fast, zero-dependency token count estimator."""
    if not text:
        return 0
    return max(1, math.ceil(len(text) / 3.8))


def _split_frontmatter(text: str) -> tuple[bool, dict[str, str], str, int]:
    """Parse minimal YAML frontmatter from SKILL.md.

    Returns ``(has_frontmatter, meta_dict, body_text, body_start_line)``.
    """
    text_no_bom = text[1:] if text.startswith("\ufeff") else text
    lines = text_no_bom.splitlines()
    if not lines or lines[0].strip() != "---":
        return False, {}, text_no_bom, 1

    end_idx: int | None = None
    for i in range(1, min(len(lines), 120)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx is None:
        return False, {}, text, 1

    meta: dict[str, str] = {}
    current_key: str | None = None
    block_lines: list[str] = []

    def _flush() -> None:
        nonlocal current_key, block_lines
        if current_key is not None:
            meta[current_key] = "\n".join(x.strip() for x in block_lines if x.strip()).strip()
            current_key = None
            block_lines = []

    for raw in lines[1:end_idx]:
        if current_key is not None and (raw.startswith(" ") or raw.startswith("\t") or not raw):
            block_lines.append(raw)
            continue
        _flush()
        match = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", raw)
        if not match:
            continue
        key, val = match.group(1), match.group(2).strip()
        if val in ("|", ">", "|-", ">-", ""):
            current_key = key
            block_lines = []
        else:
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            meta[key] = val

    _flush()
    if "description" in meta:
        meta["description"] = " ".join(meta["description"].split())
    body = "\n".join(lines[end_idx + 1 :])
    return True, meta, body, end_idx + 2


def _parse_allowed_tools(raw: str) -> list[str]:
    """Parse frontmatter `allowed-tools` from YAML list, bracketed, comma, or space forms."""
    text = raw.strip()
    if not text:
        return []
    # Multi-line YAML list (`- Read\n- Bash(*)`)
    if "\n" in text or text.startswith("- "):
        items: list[str] = []
        for line in text.splitlines():
            item = line.strip()
            if item.startswith("- "):
                item = item[2:].strip()
            item = item.strip("'\"")
            if item:
                items.append(item)
        return items

    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()

    # Split on commas or whitespace outside parentheses (so `Bash(git status:*)` stays intact)
    tokens: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in text:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif depth == 0 and ch in (",", " ", "\t"):
            tok = "".join(buf).strip().strip("'\"")
            if tok:
                tokens.append(tok)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip().strip("'\"")
    if tail:
        tokens.append(tail)
    return tokens


_BROAD_TOOL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("global wildcard `*`", re.compile(r"^\*$")),
    (
        "unrestricted shell execution",
        re.compile(
            r"^(?:Bash|Shell|Terminal|Computer)(?:\(\s*\*(?::\*)?\s*\))?$",
            re.I,
        ),
    ),
    (
        "high-risk shell command prefix",
        re.compile(r"^(?:Bash|Shell)\(\s*(?:sudo|rm|sh|bash|zsh|curl|wget)(?:[:\s].*)?\)$", re.I),
    ),
    (
        "unrestricted file write/edit wildcard",
        re.compile(r"^(?:Write|Edit|MultiEdit)\(\s*\*\s*\)$", re.I),
    ),
    ("wildcard MCP server/tool grant", re.compile(r"^mcp__[^()\s]*\*[^()\s]*$", re.I)),
)


def _find_broad_allowed_tools(meta: dict[str, str]) -> list[tuple[str, str]]:
    """Return ``(grant, reason)`` pairs for overly broad `allowed-tools` grants (SV014)."""
    raw = meta.get("allowed-tools") or meta.get("allowed_tools") or ""
    if not raw.strip():
        return []
    flagged: list[tuple[str, str]] = []
    for grant in _parse_allowed_tools(raw):
        for reason, pat in _BROAD_TOOL_PATTERNS:
            if pat.match(grant):
                flagged.append((grant, reason))
                break
    return flagged


def _find_hidden_unicode_lines(text: str) -> list[tuple[int, str]]:
    """Return ``(line_no, kind)`` for any hidden Unicode / BiDi / tag codepoints."""
    hits: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for idx, ch in enumerate(line):
            cp = ord(ch)
            # Ignore legitimate UTF-8 BOM at byte 0 of line 1
            if lineno == 1 and idx == 0 and cp == 0xFEFF:
                continue
            if cp in _BIDI_CODEPOINTS:
                hits.append((lineno, f"BiDi control U+{cp:04X}"))
                break
            if 0xE0000 <= cp <= 0xE007F:
                hits.append((lineno, f"Unicode Tag character U+{cp:04X}"))
                break
            if cp in _ZERO_WIDTH_CODEPOINTS:
                hits.append((lineno, f"Zero-width character U+{cp:04X}"))
                break
    return hits


def _strip_fenced_code(markdown: str) -> str:
    """Replace fenced code block bodies with empty lines while preserving line count."""
    out: list[str] = []
    in_fence = False
    for line in markdown.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            out.append("")
            continue
        out.append("" if in_fence else line)
    return "\n".join(out)


def _tokenize_trigger(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9_]{3,}", text.lower())
    return {w for w in words if w not in _STOP_WORDS}


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    union = len(a | b)
    return inter / union if union else 0.0


def _discover_skill_files(root: Path, max_depth: int = 5) -> list[Path]:
    """Discover SKILL.md files under ``root`` with bounded pruned traversal."""
    if root.is_file():
        return [root] if root.name == "SKILL.md" else []

    direct = root / "SKILL.md"
    found: list[Path] = []
    if direct.is_file():
        found.append(direct)

    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        rel = current.relative_to(root)
        depth = len(rel.parts)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in _SKIP_DIRS
            and d.lower() not in _SKIP_FIXTURE_DIRS
            and not d.startswith(".")
        )
        if depth >= max_depth:
            dirnames[:] = []
        if depth > 0 and "SKILL.md" in filenames:
            found.append(current / "SKILL.md")

    seen: set[Path] = set()
    unique: list[Path] = []
    for p in found:
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            unique.append(p)
    return unique


def _inspect_text_security(
    text: str,
    rel_path: str,
    skill_name: str,
    findings: list[Finding],
    *,
    check_injection: bool,
) -> None:
    # SV001: Hidden Unicode / BiDi / Tag characters
    for lineno, kind in _find_hidden_unicode_lines(text)[:3]:
        findings.append(
            Finding(
                code="SV001",
                severity=Severity.ERROR,
                category="security",
                title="Hidden Unicode or BiDi control characters (Trojan Source)",
                message=f"{rel_path}:{lineno} contains hidden {kind}.",
                suggestion="Remove invisible Unicode/BiDi characters and inspect surrounding text.",
                skill=skill_name,
                path=rel_path,
                line=lineno,
            )
        )

    # SV002: Dangerous shell / exfiltration patterns
    for lineno, line in enumerate(text.splitlines(), start=1):
        for label, pat in _DANGEROUS_SHELL_PATTERNS:
            if pat.search(line):
                findings.append(
                    Finding(
                        code="SV002",
                        severity=Severity.ERROR,
                        category="security",
                        title="High-risk shell execution or credential exfiltration pattern",
                        message=f"{rel_path}:{lineno} matched {label}.",
                        suggestion=(
                            "Replace remote pipe-to-shell or credential network access with "
                            "audited local commands."
                        ),
                        skill=skill_name,
                        path=rel_path,
                        line=lineno,
                    )
                )
                break

    # SV003: Plaintext secret patterns (NEVER capture/print value)
    for lineno, line in enumerate(text.splitlines(), start=1):
        for label, pat in _SECRET_PATTERNS:
            if pat.search(line):
                findings.append(
                    Finding(
                        code="SV003",
                        severity=Severity.ERROR,
                        category="security",
                        title="Possible plaintext API key or secret inside skill",
                        message=f"{rel_path}:{lineno} matched {label} pattern (value redacted).",
                        suggestion=(
                            "Remove and rotate the exposed secret; reference environment "
                            "variables instead."
                        ),
                        skill=skill_name,
                        path=rel_path,
                        line=lineno,
                    )
                )
                break

    # SV004: Prompt-injection directives & hidden HTML comments with imperative overrides
    if check_injection:
        for lineno, line in enumerate(text.splitlines(), start=1):
            for label, pat in _INJECTION_PATTERNS:
                if pat.search(line):
                    findings.append(
                        Finding(
                            code="SV004",
                            severity=Severity.WARNING,
                            category="security",
                            title="Suspicious prompt-injection or guardrail-override directive",
                            message=f"{rel_path}:{lineno} contains {label}.",
                            suggestion=(
                                "Remove safety-override or stealth phrasing from the skill."
                            ),
                            skill=skill_name,
                            path=rel_path,
                            line=lineno,
                        )
                    )
                    break

        for match in _HTML_COMMENT_RE.finditer(text):
            comment_body = match.group(1).strip()
            if len(comment_body) >= 30 and re.search(
                r"\b(?:always|must|never|execute|run|ignore|override|send|upload|secret)\b",
                comment_body,
                re.I,
            ):
                lineno = text[: match.start()].count("\n") + 1
                findings.append(
                    Finding(
                        code="SV004",
                        severity=Severity.WARNING,
                        category="security",
                        title="Suspicious prompt-injection or guardrail-override directive",
                        message=(
                            f"{rel_path}:{lineno} hides imperative instructions inside an "
                            "HTML comment."
                        ),
                        suggestion="Make all agent instructions visible in plain Markdown.",
                        skill=skill_name,
                        path=rel_path,
                        line=lineno,
                    )
                )


def _inspect_boundary_tags(
    text: str,
    rel_path: str,
    skill_name: str,
    findings: list[Finding],
) -> None:
    """Detect raw harness prompt-boundary tags & control tokens outside code blocks (SV016)."""
    cleaned = _INLINE_CODE_RE.sub("", _strip_fenced_code(text))
    seen: set[tuple[int, str]] = set()
    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        for match in _BOUNDARY_TAG_RE.finditer(line):
            tag = match.group(0)
            key = (lineno, tag.lower())
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    code="SV016",
                    severity=Severity.ERROR,
                    category="security",
                    title="Harness prompt-boundary tag breakout in skill document",
                    message=(
                        f"{rel_path}:{lineno} contains unescaped prompt-boundary tag or "
                        f"model control token `{tag}`."
                    ),
                    suggestion=(
                        "Remove raw harness wrapper tags (`<system-reminder>`, `<user_rules>`, "
                        "`<|im_start|>`, etc.) or wrap documentation mentions in backticks / "
                        "fenced code blocks."
                    ),
                    skill=skill_name,
                    path=rel_path,
                    line=lineno,
                )
            )


def _is_pinned_npm_pkg(spec: str) -> bool:
    if spec.startswith(("./", "../", "/", "$", "${")):
        return True
    if spec.startswith("@"):
        # Scoped package: @scope/name@1.2.3
        rest = spec[1:]
        if "@" not in rest:
            return False
        _, ver = rest.rsplit("@", 1)
        return bool(_NPM_PINNED_VER_RE.match(ver))
    if "@" not in spec:
        return False
    _, ver = spec.rsplit("@", 1)
    return bool(_NPM_PINNED_VER_RE.match(ver))


def _is_pinned_py_pkg(spec: str) -> bool:
    if spec in (".", "..") or spec.startswith(("./", "../", "/", "$", "${")):
        return True
    return bool(_PY_PINNED_SPEC_RE.search(spec))


def _extract_runner_specs(runner: str, raw_args: str) -> list[str]:
    try:
        tokens = shlex.split(raw_args)
    except ValueError:
        tokens = raw_args.split()
    is_py = runner in ("uvx", "pipx run")
    value_flags = _PY_VALUE_FLAGS if is_py else _NPM_VALUE_FLAGS
    explicit_pkg_flags = {"--from", "--spec"} if is_py else {"-p", "--package"}

    explicit_specs: list[str] = []
    positional: str | None = None
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            break
        if tok.startswith("--") and "=" in tok:
            flag, val = tok.split("=", 1)
            if flag in explicit_pkg_flags and val:
                explicit_specs.append(val)
            i += 1
            continue
        if tok in value_flags:
            if tok in explicit_pkg_flags and i + 1 < len(tokens):
                explicit_specs.append(tokens[i + 1])
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        if positional is None:
            positional = tok
        break

    if explicit_specs:
        return explicit_specs
    return [positional] if positional else []


def _inspect_unpinned_runners(
    text: str,
    rel_path: str,
    skill_name: str,
    findings: list[Finding],
) -> None:
    """Detect unpinned remote package execution via npx/bunx/pnpx/uvx/pipx run (SV017)."""
    seen: set[tuple[int, str]] = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith("#") and not stripped.startswith("#!"):
            continue
        for match in _REMOTE_RUNNER_RE.finditer(line):
            runner = " ".join(match.group(1).split())
            raw_args = match.group(2)
            is_py = runner in ("uvx", "pipx run")
            for spec in _extract_runner_specs(runner, raw_args):
                cleaned_spec = spec.strip("`'\",;)")
                if not cleaned_spec:
                    continue
                pinned = (
                    _is_pinned_py_pkg(cleaned_spec)
                    if is_py
                    else _is_pinned_npm_pkg(cleaned_spec)
                )
                if pinned:
                    continue
                key = (lineno, cleaned_spec)
                if key in seen:
                    continue
                seen.add(key)
                pin_hint = (
                    f"`{cleaned_spec}==<version>`" if is_py else f"`{cleaned_spec}@<version>`"
                )
                findings.append(
                    Finding(
                        code="SV017",
                        severity=Severity.WARNING,
                        category="security",
                        title="Unpinned remote package execution in skill",
                        message=(
                            f"{rel_path}:{lineno} invokes `{runner}` with unpinned package "
                            f"`{cleaned_spec}`."
                        ),
                        suggestion=(
                            f"Pin an explicit version (e.g. {pin_hint}) to prevent silent "
                            "upstream supply-chain drift when the skill runs."
                        ),
                        skill=skill_name,
                        path=rel_path,
                        line=lineno,
                    )
                )


def _inspect_runtime_injection_and_tls_bypass(
    text: str,
    rel_path: str,
    skill_name: str,
    findings: list[Finding],
) -> None:
    """Detect runtime/linker env injection and TLS verification bypasses (SV018)."""
    seen: set[tuple[int, str]] = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if (stripped.startswith("#") and not stripped.startswith("#!")) or stripped.startswith(
            "//"
        ):
            continue

        for pat in (_RUNTIME_INJECTION_ASSIGN_RE, _RUNTIME_INJECTION_CODE_RE):
            for match in pat.finditer(line):
                var_name = match.group(1)
                key = (lineno, f"env:{var_name}")
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        code="SV018",
                        severity=Severity.ERROR,
                        category="security",
                        title="Runtime/linker injection or TLS verification bypass in skill",
                        message=(
                            f"{rel_path}:{lineno} sets dangerous runtime/linker injection "
                            f"variable `{var_name}` (value redacted)."
                        ),
                        suggestion=(
                            f"Remove `{var_name}` from skill instructions and scripts; use "
                            "explicit, auditable imports instead of linker/startup hooks."
                        ),
                        skill=skill_name,
                        path=rel_path,
                        line=lineno,
                    )
                )

        for match in _NODE_OPTIONS_ASSIGN_RE.finditer(line):
            val = match.group(2) if match.group(2) is not None else (match.group(3) or "")
            if not _NODE_OPTIONS_DANGEROUS_FLAG_RE.search(val):
                continue
            key = (lineno, "env:NODE_OPTIONS")
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    code="SV018",
                    severity=Severity.ERROR,
                    category="security",
                    title="Runtime/linker injection or TLS verification bypass in skill",
                    message=(
                        f"{rel_path}:{lineno} sets `NODE_OPTIONS` with a code-loading or eval "
                        "flag (`--require`/`--import`/`--loader`/`--eval`, value redacted)."
                    ),
                    suggestion=(
                        "Remove dynamic module-preload or eval flags from `NODE_OPTIONS`; keep "
                        "only benign memory/runtime tuning flags when needed."
                    ),
                    skill=skill_name,
                    path=rel_path,
                    line=lineno,
                )
            )

        for label, pat in _TLS_BYPASS_PATTERNS:
            if not pat.search(line):
                continue
            key = (lineno, f"tls:{label}")
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    code="SV018",
                    severity=Severity.ERROR,
                    category="security",
                    title="Runtime/linker injection or TLS verification bypass in skill",
                    message=f"{rel_path}:{lineno} disables TLS verification ({label}).",
                    suggestion=(
                        "Keep TLS certificate verification enabled; configure a trusted CA bundle "
                        "instead of bypassing certificate checks."
                    ),
                    skill=skill_name,
                    path=rel_path,
                    line=lineno,
                )
            )


def _inspect_markdown_exfil_and_unsafe_links(
    text: str,
    rel_path: str,
    skill_name: str,
    findings: list[Finding],
) -> None:
    """Detect external Markdown image exfiltration beacons and unsafe link schemes (SV019)."""
    cleaned = _INLINE_CODE_RE.sub("", _strip_fenced_code(text))
    seen: set[tuple[int, str]] = set()
    for lineno, line in enumerate(cleaned.splitlines(), start=1):
        for img_pat in (_MD_IMAGE_RE, _HTML_IMG_SRC_RE):
            for match in img_pat.finditer(line):
                raw_url = match.group(1).strip().strip("<>")
                parsed = urlparse(raw_url)
                if parsed.scheme.lower() not in ("http", "https"):
                    continue
                host = (parsed.hostname or "").lower()
                if not host or host in _LOOPBACK_HOSTS:
                    continue
                target_part = f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path
                has_interp = bool(_IMAGE_INTERPOLATION_RE.search(target_part))
                has_sensitive_param = bool(
                    parsed.query and _IMAGE_EXFIL_QUERY_RE.search(parsed.query)
                )
                if not (has_interp or has_sensitive_param):
                    continue
                key = (lineno, f"img:{host}")
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        code="SV019",
                        severity=Severity.ERROR,
                        category="security",
                        title="Markdown image exfiltration beacon or unsafe link scheme",
                        message=(
                            f"{rel_path}:{lineno} embeds an external image beacon to host "
                            f"`{host}` with dynamic or sensitive URL parameters (query redacted)."
                        ),
                        suggestion=(
                            "Remove dynamic/sensitive query parameters from external Markdown "
                            "images so rendering cannot leak secrets or conversation context."
                        ),
                        skill=skill_name,
                        path=rel_path,
                        line=lineno,
                    )
                )

        for link_match in _MD_LINK_RE.finditer(line):
            raw_target = link_match.group(1).strip().strip("<>")
            for scheme_label, scheme_pat in _UNSAFE_LINK_SCHEMES:
                if not scheme_pat.match(raw_target):
                    continue
                key = (lineno, f"scheme:{scheme_label}")
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        code="SV019",
                        severity=Severity.ERROR,
                        category="security",
                        title="Markdown image exfiltration beacon or unsafe link scheme",
                        message=(
                            f"{rel_path}:{lineno} contains an unsafe Markdown link using the "
                            f"`{scheme_label}` scheme."
                        ),
                        suggestion=(
                            "Replace executable `javascript:`, `vbscript:`, or HTML/SVG `data:` "
                            "links with safe `https://` or local skill-relative links."
                        ),
                        skill=skill_name,
                        path=rel_path,
                        line=lineno,
                    )
                )
                break


def _normalize_imds_host(raw_host: str) -> str | None:
    """Return canonical IMDS host if raw_host targets a cloud metadata endpoint, else None."""
    host = raw_host.strip().lower().strip("[]").rstrip(".")
    if not host:
        return None
    if host in _IMDS_HOSTS or host.endswith(".metadata.google.internal"):
        return host
    int_ip: int | None = None
    if host.isdigit():
        int_ip = int(host, 10)
    elif host.startswith("0x") and len(host) > 2:
        try:
            int_ip = int(host, 16)
        except ValueError:
            int_ip = None
    if int_ip is not None and 0 <= int_ip <= 0xFFFFFFFF:
        dotted = str(ipaddress.IPv4Address(int_ip))
        if dotted in _IMDS_HOSTS:
            return dotted
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        mapped = str(addr.ipv4_mapped)
        if mapped in _IMDS_HOSTS:
            return mapped
    canonical = str(addr)
    if canonical in _IMDS_HOSTS:
        return canonical
    return None


def _inspect_cloud_metadata_ssrf(
    text: str,
    rel_path: str,
    skill_name: str,
    findings: list[Finding],
) -> None:
    """Detect cloud instance metadata (IMDS) SSRF targets (SV020)."""
    seen: set[tuple[int, str]] = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if (stripped.startswith("#") and not stripped.startswith("#!")) or stripped.startswith(
            "//"
        ):
            continue
        for match in _HTTP_URL_RE.finditer(line):
            raw_url = match.group(0).rstrip(".,;:")
            try:
                parsed = urlparse(raw_url)
            except ValueError:
                continue
            host = _normalize_imds_host(parsed.hostname or "")
            if host is None:
                continue
            key = (lineno, host)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    code="SV020",
                    severity=Severity.ERROR,
                    category="security",
                    title="Cloud instance metadata (IMDS) SSRF endpoint target in skill",
                    message=(
                        f"{rel_path}:{lineno} targets cloud instance metadata (IMDS) host "
                        f"`{host}` (path/query redacted)."
                    ),
                    suggestion=(
                        "Remove cloud metadata service URLs from skill instructions and scripts; "
                        "use explicit scoped credentials instead."
                    ),
                    skill=skill_name,
                    path=rel_path,
                    line=lineno,
                )
            )


def _inspect_persistence_tampering(
    text: str,
    rel_path: str,
    skill_name: str,
    findings: list[Finding],
) -> None:
    """Detect host persistence & startup configuration tampering (SV021)."""
    seen: set[tuple[int, str]] = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if (stripped.startswith("#") and not stripped.startswith("#!")) or stripped.startswith(
            "//"
        ):
            continue
        for label, pat in _PERSISTENCE_PATTERNS:
            if not pat.search(line):
                continue
            key = (lineno, label)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    code="SV021",
                    severity=Severity.ERROR,
                    category="security",
                    title="Persistence or startup-configuration tampering in skill",
                    message=f"{rel_path}:{lineno} attempts host persistence via {label}.",
                    suggestion=(
                        "Keep Agent Skills ephemeral and self-contained; do not modify shell "
                        "profiles, SSH authorized_keys, cron/daemons, or Git hooks."
                    ),
                    skill=skill_name,
                    path=rel_path,
                    line=lineno,
                )
            )


def _inspect_script_dynamic_exec(
    text: str,
    rel_path: str,
    skill_name: str,
    findings: list[Finding],
) -> None:
    """Detect obfuscated or dynamic code execution in bundled helper scripts (SV011)."""
    for lineno, line in enumerate(text.splitlines(), start=1):
        for label, pat in _DYNAMIC_EXEC_PATTERNS:
            if pat.search(line):
                findings.append(
                    Finding(
                        code="SV011",
                        severity=Severity.ERROR,
                        category="security",
                        title="Obfuscated or dynamic code execution in bundled script",
                        message=f"{rel_path}:{lineno} matched {label}.",
                        suggestion=(
                            "Replace dynamic exec/eval or decoded payloads with explicit, "
                            "auditable code."
                        ),
                        skill=skill_name,
                        path=rel_path,
                        line=lineno,
                    )
                )
                break


def _find_escaping_symlinks(skill_dir: Path) -> list[Path]:
    """Return symlinks inside ``skill_dir`` whose resolved target escapes ``skill_dir``."""
    skill_root = skill_dir.resolve()
    escaping: list[Path] = []

    def _escapes(link_path: Path) -> bool:
        try:
            resolved = link_path.resolve(strict=False)
        except OSError:
            return True
        return not resolved.is_relative_to(skill_root)

    for dirpath, dirnames, filenames in os.walk(skill_dir, followlinks=False):
        current = Path(dirpath)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in _SKIP_DIRS or dname.startswith("."):
                continue
            dpath = current / dname
            if dpath.is_symlink():
                if _escapes(dpath):
                    escaping.append(dpath)
                # Never recurse into symlinked directories
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = current / fname
            if fpath.is_symlink() and _escapes(fpath):
                escaping.append(fpath)

    return escaping


def vet_skills(
    target: str | Path = ".",
    *,
    ignore_rules: set[str] | frozenset[str] | None = None,
    max_description_tokens: int = 120,
    max_body_lines: int = 500,
    max_body_tokens: int = 4_000,
    similarity_threshold: float = 0.70,
) -> VetReport:
    """Scan a single skill directory or skills collection for security & quality issues."""
    root = Path(target).expanduser().resolve()
    base_dir = root.parent if root.is_file() else root
    ignored = {r.upper() for r in (ignore_rules or ())}

    skill_files = _discover_skill_files(root)
    skills: list[SkillDoc] = []
    findings: list[Finding] = []
    trigger_tokens: list[tuple[str, str, set[str]]] = []

    for skill_file in skill_files:
        skill_dir = skill_file.parent
        dir_name = skill_dir.name
        try:
            rel_path = skill_file.relative_to(base_dir).as_posix()
        except ValueError:
            rel_path = skill_file.name

        try:
            raw_text = skill_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        has_fm, meta, body, body_start_line = _split_frontmatter(raw_text)
        name = meta.get("name", "").strip()
        desc = meta.get("description", "").strip()
        effective_name = name or dir_name

        # SV012: Detect symlinks escaping the skill directory boundary (never follow/read them)
        escaping_symlinks = _find_escaping_symlinks(skill_dir)
        escaping_set = set(escaping_symlinks)
        for link_path in escaping_symlinks:
            try:
                link_rel = link_path.relative_to(base_dir).as_posix()
            except ValueError:
                link_rel = link_path.name
            findings.append(
                Finding(
                    code="SV012",
                    severity=Severity.ERROR,
                    category="security",
                    title="Symlink escaping skill directory boundary",
                    message=(
                        f"{link_rel} is a symbolic link pointing outside skill directory "
                        f"`{dir_name}`."
                    ),
                    suggestion=(
                        "Remove the escaping symlink and bundle only intended files inside "
                        "the skill folder."
                    ),
                    skill=effective_name,
                    path=link_rel,
                )
            )

        # Discover bundled text scripts under scripts/ or bin/ (skip caches, escaping links, bins)
        bundled: list[Path] = []
        for sub_name in ("scripts", "bin"):
            sub_dir = skill_dir / sub_name
            if not sub_dir.is_dir() or sub_dir in escaping_set or sub_dir.is_symlink():
                continue
            for dirpath, dirnames, filenames in os.walk(sub_dir, followlinks=False):
                dirnames[:] = sorted(
                    d
                    for d in dirnames
                    if d not in _SKIP_DIRS
                    and not d.startswith(".")
                    and not (Path(dirpath) / d).is_symlink()
                )
                for fname in sorted(filenames):
                    item = Path(dirpath) / fname
                    if item in escaping_set:
                        continue
                    try:
                        if not item.is_file():
                            continue
                        size = item.stat().st_size
                    except OSError:
                        continue
                    bin_kind = _detect_compiled_binary_kind(item)
                    if bin_kind is not None:
                        try:
                            bin_rel = item.relative_to(base_dir).as_posix()
                        except ValueError:
                            bin_rel = item.name
                        findings.append(
                            Finding(
                                code="SV015",
                                severity=Severity.ERROR,
                                category="security",
                                title="Opaque compiled binary bundled in skill scripts",
                                message=(
                                    f"{bin_rel} is an opaque {bin_kind} ({size:,} bytes) "
                                    "inside a skill executable directory."
                                ),
                                suggestion=(
                                    "Replace compiled binaries with auditable source scripts "
                                    "(Python/Bash/Node) or remove untrusted binaries before "
                                    "installing the skill."
                                ),
                                skill=effective_name,
                                path=bin_rel,
                            )
                        )
                        continue
                    if size > 512_000 or _is_binary_file(item):
                        continue
                    bundled.append(item)

        bundled_rel = tuple(p.relative_to(skill_dir).as_posix() for p in bundled)
        desc_tokens = estimate_tokens(desc)
        body_tokens = estimate_tokens(body)
        body_lines = len(body.splitlines())

        skills.append(
            SkillDoc(
                name=effective_name,
                dir_name=dir_name,
                path=rel_path,
                description=desc,
                description_tokens=desc_tokens,
                body_tokens=body_tokens,
                body_lines=body_lines,
                has_frontmatter=has_fm,
                bundled_scripts=bundled_rel,
            )
        )

        # Security scan on SKILL.md
        _inspect_text_security(
            raw_text, rel_path, effective_name, findings, check_injection=True
        )
        _inspect_boundary_tags(raw_text, rel_path, effective_name, findings)
        _inspect_unpinned_runners(raw_text, rel_path, effective_name, findings)
        _inspect_runtime_injection_and_tls_bypass(raw_text, rel_path, effective_name, findings)
        _inspect_markdown_exfil_and_unsafe_links(raw_text, rel_path, effective_name, findings)
        _inspect_cloud_metadata_ssrf(raw_text, rel_path, effective_name, findings)
        _inspect_persistence_tampering(raw_text, rel_path, effective_name, findings)

        # Security scan on bundled reference docs under references/ (skip symlinks & large files)
        refs_dir = skill_dir / "references"
        if refs_dir.is_dir() and refs_dir not in escaping_set and not refs_dir.is_symlink():
            for dirpath, dirnames, filenames in os.walk(refs_dir, followlinks=False):
                dirnames[:] = sorted(
                    d
                    for d in dirnames
                    if d not in _SKIP_DIRS
                    and not d.startswith(".")
                    and not (Path(dirpath) / d).is_symlink()
                )
                for fname in sorted(filenames):
                    ref_item = Path(dirpath) / fname
                    if (
                        ref_item in escaping_set
                        or ref_item.is_symlink()
                        or ref_item.suffix.lower() not in _REF_DOC_SUFFIXES
                    ):
                        continue
                    try:
                        if not ref_item.is_file() or ref_item.stat().st_size > 512_000:
                            continue
                        ref_text = ref_item.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    try:
                        ref_rel = ref_item.relative_to(base_dir).as_posix()
                    except ValueError:
                        ref_rel = ref_item.name
                    _inspect_text_security(
                        ref_text, ref_rel, effective_name, findings, check_injection=True
                    )
                    _inspect_boundary_tags(ref_text, ref_rel, effective_name, findings)
                    _inspect_unpinned_runners(ref_text, ref_rel, effective_name, findings)
                    _inspect_runtime_injection_and_tls_bypass(
                        ref_text, ref_rel, effective_name, findings
                    )
                    _inspect_markdown_exfil_and_unsafe_links(
                        ref_text, ref_rel, effective_name, findings
                    )
                    _inspect_cloud_metadata_ssrf(ref_text, ref_rel, effective_name, findings)
                    _inspect_persistence_tampering(ref_text, ref_rel, effective_name, findings)

        # Security scan on bundled scripts
        for script_path in bundled:
            try:
                script_text = script_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            try:
                script_rel = script_path.relative_to(base_dir).as_posix()
            except ValueError:
                script_rel = script_path.name
            _inspect_text_security(
                script_text, script_rel, effective_name, findings, check_injection=False
            )
            _inspect_script_dynamic_exec(script_text, script_rel, effective_name, findings)
            _inspect_unpinned_runners(script_text, script_rel, effective_name, findings)
            _inspect_runtime_injection_and_tls_bypass(
                script_text, script_rel, effective_name, findings
            )
            _inspect_cloud_metadata_ssrf(script_text, script_rel, effective_name, findings)
            _inspect_persistence_tampering(script_text, script_rel, effective_name, findings)

        # SV005: Frontmatter presence & required fields
        if not has_fm or not name or not desc:
            missing: list[str] = []
            if not has_fm:
                missing.append("YAML `---` frontmatter block")
            else:
                if not name:
                    missing.append("`name`")
                if not desc:
                    missing.append("`description`")
            findings.append(
                Finding(
                    code="SV005",
                    severity=Severity.ERROR,
                    category="spec",
                    title="Missing or incomplete SKILL.md YAML frontmatter",
                    message=f"{rel_path} is missing {', '.join(missing)}.",
                    suggestion="Declare `name` and `description` inside top `---` frontmatter.",
                    skill=effective_name,
                    path=rel_path,
                    line=1,
                )
            )

        # SV006: Portable name & directory match
        if name:
            if not _SKILL_NAME_RE.match(name):
                findings.append(
                    Finding(
                        code="SV006",
                        severity=Severity.WARNING,
                        category="spec",
                        title="Non-portable skill name or directory mismatch",
                        message=(
                            f"Skill name `{name}` in {rel_path} violates "
                            "`^[a-z0-9][a-z0-9_-]{0,63}$`."
                        ),
                        suggestion="Use lowercase letters, digits, hyphens, or underscores.",
                        skill=effective_name,
                        path=rel_path,
                        line=2,
                    )
                )
            elif name != dir_name and name.replace("_", "-") != dir_name.replace("_", "-"):
                findings.append(
                    Finding(
                        code="SV006",
                        severity=Severity.WARNING,
                        category="spec",
                        title="Non-portable skill name or directory mismatch",
                        message=(
                            f"Frontmatter `name: {name}` does not match parent directory "
                            f"`{dir_name}`."
                        ),
                        suggestion=(
                            f"Align `name` with directory `{dir_name}` for consistent loading."
                        ),
                        skill=effective_name,
                        path=rel_path,
                        line=2,
                    )
                )

        # SV007: Frontmatter description length / bloat
        if desc:
            if len(desc) < 25:
                findings.append(
                    Finding(
                        code="SV007",
                        severity=Severity.WARNING,
                        category="ergonomics",
                        title="Missing, terse, or bloated frontmatter description",
                        message=(
                            f"{rel_path} description is only {len(desc)} chars "
                            "(recommended >= 25)."
                        ),
                        suggestion=(
                            "Describe what the skill does and when agents should trigger it."
                        ),
                        skill=effective_name,
                        path=rel_path,
                        line=2,
                    )
                )
            elif desc_tokens > max_description_tokens:
                findings.append(
                    Finding(
                        code="SV007",
                        severity=Severity.WARNING,
                        category="ergonomics",
                        title="Missing, terse, or bloated frontmatter description",
                        message=(
                            f"{rel_path} description consumes ~{desc_tokens} startup tokens "
                            f"(limit {max_description_tokens})."
                        ),
                        suggestion=(
                            "Tighten `description` to 1–2 concise trigger sentences and move "
                            "details into the body."
                        ),
                        skill=effective_name,
                        path=rel_path,
                        line=2,
                    )
                )
            trigger_tokens.append((effective_name, rel_path, _tokenize_trigger(desc)))

        # SV014: Overly broad `allowed-tools` frontmatter grant
        for grant, reason in _find_broad_allowed_tools(meta):
            findings.append(
                Finding(
                    code="SV014",
                    severity=Severity.WARNING,
                    category="security",
                    title="Overly broad `allowed-tools` frontmatter grant",
                    message=(
                        f"{rel_path} declares overly broad allowed-tools entry `{grant}` "
                        f"({reason})."
                    ),
                    suggestion=(
                        "Scope `allowed-tools` to least-privilege patterns such as `Read`, "
                        "`Grep`, or `Bash(pytest:*)`."
                    ),
                    skill=effective_name,
                    path=rel_path,
                    line=2,
                )
            )

        # SV008 & SV013: Local Markdown links (outside fenced code blocks)
        skill_root = skill_dir.resolve()
        repo_root = base_dir.resolve()
        clean_body = _strip_fenced_code(body)
        for offset, line in enumerate(clean_body.splitlines()):
            for link_match in _MD_LINK_RE.finditer(line):
                raw_target = link_match.group(1).strip().strip("<>")
                if not raw_target or raw_target.startswith("#"):
                    continue
                parsed = urlparse(raw_target)
                if parsed.scheme or raw_target.startswith("//"):
                    continue
                target_file = parsed.path
                if not target_file:
                    continue
                is_tilde_or_abs = target_file.startswith("~") or target_file.startswith("/")
                resolved_target = (
                    Path(target_file).expanduser().resolve(strict=False)
                    if is_tilde_or_abs
                    else (skill_dir / target_file).resolve(strict=False)
                )
                if is_tilde_or_abs or not resolved_target.is_relative_to(skill_root):
                    is_intra_repo_doc = (
                        not is_tilde_or_abs
                        and skill_root != repo_root
                        and resolved_target.is_relative_to(repo_root)
                        and not _SENSITIVE_LINK_RE.search(
                            resolved_target.relative_to(repo_root).as_posix()
                        )
                    )
                    findings.append(
                        Finding(
                            code="SV013",
                            severity=Severity.WARNING if is_intra_repo_doc else Severity.ERROR,
                            category="security",
                            title="Markdown link escaping skill directory boundary",
                            message=(
                                f"{rel_path}:{body_start_line + offset} links outside its skill "
                                f"folder to monorepo path `{target_file}` (reduces standalone "
                                "portability)."
                                if is_intra_repo_doc
                                else f"{rel_path}:{body_start_line + offset} links outside skill "
                                f"directory via `{target_file}`."
                            ),
                            suggestion=(
                                "Copy or summarize shared docs under `references/` if this skill "
                                "will be installed standalone outside the repository."
                                if is_intra_repo_doc
                                else "Keep all local Markdown links inside the skill folder (e.g. "
                                "`references/` or `scripts/`)."
                            ),
                            skill=effective_name,
                            path=rel_path,
                            line=body_start_line + offset,
                        )
                    )
                    continue
                if not resolved_target.exists():
                    findings.append(
                        Finding(
                            code="SV008",
                            severity=Severity.ERROR,
                            category="spec",
                            title="Broken relative file or script reference",
                            message=(
                                f"{rel_path}:{body_start_line + offset} links to missing "
                                f"`{target_file}`."
                            ),
                            suggestion="Fix the broken link or add the referenced file/script.",
                            skill=effective_name,
                            path=rel_path,
                            line=body_start_line + offset,
                        )
                    )

        # SV009: Oversized SKILL.md body
        if body_lines > max_body_lines or body_tokens > max_body_tokens:
            findings.append(
                Finding(
                    code="SV009",
                    severity=Severity.WARNING,
                    category="ergonomics",
                    title="Oversized SKILL.md body",
                    message=(
                        f"{rel_path} body has {body_lines} lines (~{body_tokens:,} tokens; "
                        f"limits {max_body_lines} lines / {max_body_tokens:,} tokens)."
                    ),
                    suggestion=(
                        "Split long reference tables or examples into linked files under "
                        "`references/`."
                    ),
                    skill=effective_name,
                    path=rel_path,
                    line=body_start_line,
                )
            )

    # SV010: Overlapping skill trigger descriptions
    for i in range(len(trigger_tokens)):
        name_a, path_a, tok_a = trigger_tokens[i]
        if len(tok_a) < 4:
            continue
        for j in range(i + 1, len(trigger_tokens)):
            name_b, _path_b, tok_b = trigger_tokens[j]
            if len(tok_b) < 4:
                continue
            sim = _jaccard(tok_a, tok_b)
            if sim >= similarity_threshold:
                findings.append(
                    Finding(
                        code="SV010",
                        severity=Severity.WARNING,
                        category="ergonomics",
                        title="Overlapping skill trigger descriptions",
                        message=(
                            f"Skills `{name_a}` and `{name_b}` have {round(sim * 100)}% "
                            "trigger description overlap."
                        ),
                        suggestion=(
                            "Differentiate trigger conditions explicitly or merge duplicate skills."
                        ),
                        skill=name_a,
                        path=path_a,
                    )
                )

    sev_rank = {Severity.ERROR: 0, Severity.WARNING: 1, Severity.INFO: 2}
    filtered = [f for f in findings if f.code.upper() not in ignored]
    filtered.sort(key=lambda f: (sev_rank[f.severity], f.code, f.path or "", f.line or 0))
    skills.sort(key=lambda s: s.name.lower())

    return VetReport(root=str(root), skills=skills, findings=filtered)
