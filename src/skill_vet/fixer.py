"""Safe, deterministic auto-fixer for Agent Skills (SV001, SV005, SV006).

Only repairs objective, mechanical issues:
- SV001: Strips invisible zero-width, BiDi Trojan Source, and Unicode Tag chars.
- SV005: Scaffolds missing YAML frontmatter or missing `name` / `description`.
- SV006: Normalizes non-portable skill `name` values to align with directory name.

Never auto-edits shell commands, secrets, or prompt prose (SV002/SV003/SV004).
All file writes use same-directory temp files + atomic ``os.replace()`` while
preserving original file permissions.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from skill_vet.scanner import (
    _BIDI_CODEPOINTS,
    _SKILL_NAME_RE,
    _SKIP_DIRS,
    _ZERO_WIDTH_CODEPOINTS,
    _discover_skill_files,
    _is_binary_file,
    _split_frontmatter,
)

AUTO_FIXABLE_RULES: frozenset[str] = frozenset({"SV001", "SV005", "SV006"})
_NAME_LINE_RE = re.compile(r"^(name\s*:\s*)(.*)$")


@dataclass(frozen=True)
class FixAction:
    """Single deterministic repair applied (or planned) on a file."""

    code: str
    description: str
    count: int = 1


@dataclass(frozen=True)
class FileFix:
    """Planned or applied fixes for a single file."""

    path: str
    actions: tuple[FixAction, ...]
    diff: str
    applied: bool = False


@dataclass(frozen=True)
class FixReport:
    """Aggregate result of ``fix_skills`` across a target path."""

    root: str
    write: bool
    files: list[FileFix] = field(default_factory=list)

    @property
    def total_files(self) -> int:
        return len(self.files)

    @property
    def total_actions(self) -> int:
        return sum(len(f.actions) for f in self.files)

    def to_dict(self) -> dict[str, object]:
        return {
            "root": self.root,
            "mode": "write" if self.write else "dry-run",
            "total_files": self.total_files,
            "total_actions": self.total_actions,
            "files": [
                {
                    "path": f.path,
                    "applied": f.applied,
                    "actions": [
                        {
                            "code": a.code,
                            "description": a.description,
                            "count": a.count,
                        }
                        for a in f.actions
                    ],
                    "diff": f.diff,
                }
                for f in self.files
            ],
        }


def strip_hidden_unicode(text: str) -> tuple[str, int]:
    """Strip invisible zero-width, BiDi control, and Unicode Tag codepoints.

    Preserves a legitimate UTF-8 BOM (U+FEFF) at index 0 of the document,
    matching ``_find_hidden_unicode_lines`` in ``scanner.py``.
    """
    out: list[str] = []
    removed = 0
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if idx == 0 and cp == 0xFEFF:
            out.append(ch)
            continue
        if (
            cp in _BIDI_CODEPOINTS
            or cp in _ZERO_WIDTH_CODEPOINTS
            or (0xE0000 <= cp <= 0xE007F)
        ):
            removed += 1
            continue
        out.append(ch)
    return "".join(out), removed


def normalize_skill_name(raw_name: str, fallback_dir: str) -> str:
    """Return a portable lowercase skill name matching ``^[a-z0-9][a-z0-9_-]{0,63}$``."""
    dir_clean = fallback_dir.strip()
    if _SKILL_NAME_RE.match(dir_clean):
        return dir_clean

    candidate = raw_name.strip() or dir_clean
    slug = re.sub(r"[^a-z0-9_-]+", "-", candidate.lower()).strip("-_")
    if not slug or not slug[0].isalnum():
        slug = re.sub(r"[^a-z0-9-]+", "-", dir_clean.lower()).strip("-")
    if not slug or not slug[0].isalnum():
        slug = "unnamed-skill"
    return slug[:64]


def _yaml_scalar(value: str) -> str:
    """Format a single-line YAML scalar safely without requiring PyYAML."""
    clean = " ".join(value.split()).strip()
    if not clean:
        return '""'
    needs_quotes = (
        any(ch in clean for ch in (":", "#", "{", "}", "[", "]", ",", "&", "*", "!", "|", ">"))
        or clean[0] in ("'", '"', "-", "?", "@", "`", "%")
    )
    if needs_quotes:
        escaped = clean.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return clean


def _infer_description(body: str, skill_name: str) -> str:
    """Extract a concise fallback description from body text or emit a clear placeholder."""
    in_fence = False
    for raw in body.splitlines():
        line = raw.strip()
        if line.startswith("```") or line.startswith("~~~"):
            in_fence = not in_fence
            continue
        if in_fence or not line or line.startswith("#") or line.startswith("<!--"):
            continue
        # Strip simple inline Markdown formatting
        plain = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", line)
        plain = plain.replace("`", "").replace("**", "").replace("*", "").strip()
        if len(plain) >= 25:
            return plain[:180]
    return f"Describe what `{skill_name}` does and when agents should trigger it."


def _detect_eol(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def fix_skill_markdown(
    text: str,
    dir_name: str,
    *,
    rules: set[str] | frozenset[str] | None = None,
) -> tuple[str, list[FixAction]]:
    """Apply deterministic fixes (SV001, SV005, SV006) to a SKILL.md document."""
    enabled = (
        {r.upper() for r in rules} & AUTO_FIXABLE_RULES
        if rules is not None
        else AUTO_FIXABLE_RULES
    )
    actions: list[FixAction] = []
    eol = _detect_eol(text)
    updated = text

    # SV001: Strip invisible Unicode / BiDi / Tag characters
    if "SV001" in enabled:
        cleaned, removed = strip_hidden_unicode(updated)
        if removed > 0:
            updated = cleaned
            actions.append(
                FixAction(
                    code="SV001",
                    description=f"Stripped {removed} hidden Unicode/BiDi/Tag character(s)",
                    count=removed,
                )
            )

    has_fm, meta, body, _body_start = _split_frontmatter(updated)
    current_name = meta.get("name", "").strip()
    current_desc = meta.get("description", "").strip()

    # SV005: Scaffold missing frontmatter or missing required keys
    if "SV005" in enabled:
        if not has_fm:
            portable_name = normalize_skill_name("", dir_name)
            inferred_desc = _infer_description(updated, portable_name)
            prefix = (
                f"---{eol}"
                f"name: {_yaml_scalar(portable_name)}{eol}"
                f"description: {_yaml_scalar(inferred_desc)}{eol}"
                f"---{eol}{eol}"
            )
            had_bom = updated.startswith("\ufeff")
            body_part = updated[1:] if had_bom else updated
            updated = ("\ufeff" if had_bom else "") + prefix + body_part.lstrip("\r\n")
            actions.append(
                FixAction(
                    code="SV005",
                    description=(
                        f"Added YAML frontmatter with `name: {portable_name}` and `description`"
                    ),
                )
            )
            # Re-parse so SV006 sees updated frontmatter
            has_fm, meta, body, _body_start = _split_frontmatter(updated)
            current_name = meta.get("name", "").strip()
            current_desc = meta.get("description", "").strip()
        elif not current_name or not current_desc:
            lines = updated.splitlines(keepends=True)
            end_idx = None
            for i in range(1, min(len(lines), 120)):
                if lines[i].strip() == "---":
                    end_idx = i
                    break
            if end_idx is not None:
                inserts: list[str] = []
                added_fields: list[str] = []
                if not current_name:
                    portable_name = normalize_skill_name("", dir_name)
                    inserts.append(f"name: {_yaml_scalar(portable_name)}{eol}")
                    added_fields.append("`name`")
                    current_name = portable_name
                if not current_desc:
                    inferred_desc = _infer_description(body, current_name or dir_name)
                    inserts.append(f"description: {_yaml_scalar(inferred_desc)}{eol}")
                    added_fields.append("`description`")
                if inserts:
                    lines[end_idx:end_idx] = inserts
                    updated = "".join(lines)
                    actions.append(
                        FixAction(
                            code="SV005",
                            description=(
                                f"Inserted missing frontmatter {' and '.join(added_fields)}"
                            ),
                        )
                    )

    # SV006: Normalize non-portable name or align with valid directory name
    if "SV006" in enabled and has_fm and current_name:
        invalid_syntax = not _SKILL_NAME_RE.match(current_name)
        dir_mismatch = (
            _SKILL_NAME_RE.match(dir_name) is not None
            and current_name != dir_name
            and current_name.replace("_", "-") != dir_name.replace("_", "-")
        )
        if invalid_syntax or dir_mismatch:
            target_name = normalize_skill_name(current_name, dir_name)
            lines = updated.splitlines(keepends=True)
            end_idx = None
            for i in range(1, min(len(lines), 120)):
                if lines[i].strip() == "---":
                    end_idx = i
                    break
            if end_idx is not None:
                for i in range(1, end_idx):
                    stripped_line = lines[i].rstrip("\r\n")
                    match = _NAME_LINE_RE.match(stripped_line)
                    if match:
                        line_eol = lines[i][len(stripped_line) :] or eol
                        lines[i] = f"{match.group(1)}{_yaml_scalar(target_name)}{line_eol}"
                        updated = "".join(lines)
                        actions.append(
                            FixAction(
                                code="SV006",
                                description=(
                                    f"Normalized skill name `{current_name}` -> `{target_name}`"
                                ),
                            )
                        )
                        break

    return updated, actions


def _atomic_write_text(path: Path, content: str) -> None:
    """Atomically replace ``path`` with ``content``, preserving file mode bits."""
    mode = stat.S_IMODE(path.stat().st_mode)
    fd, tmp_name = tempfile.mkstemp(prefix=".skill-vet-", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _make_unified_diff(rel_path: str, before: str, after: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
            n=2,
        )
    )


def fix_skills(
    target: str | Path = ".",
    *,
    write: bool = False,
    rules: set[str] | frozenset[str] | None = None,
) -> FixReport:
    """Plan or apply deterministic fixes across discovered skills and bundled scripts."""
    root = Path(target).expanduser().resolve()
    base_dir = root.parent if root.is_file() else root
    enabled = (
        {r.upper() for r in rules} & AUTO_FIXABLE_RULES
        if rules is not None
        else AUTO_FIXABLE_RULES
    )

    skill_files = _discover_skill_files(root)
    file_fixes: list[FileFix] = []

    for skill_file in skill_files:
        skill_dir = skill_file.parent
        dir_name = skill_dir.name
        try:
            rel_path = skill_file.relative_to(base_dir).as_posix()
        except ValueError:
            rel_path = skill_file.name

        try:
            raw_text = skill_file.read_bytes().decode("utf-8", errors="replace")
        except OSError:
            continue

        fixed_text, actions = fix_skill_markdown(raw_text, dir_name, rules=enabled)
        if actions and fixed_text != raw_text:
            diff = _make_unified_diff(rel_path, raw_text, fixed_text)
            if write:
                _atomic_write_text(skill_file, fixed_text)
            file_fixes.append(
                FileFix(path=rel_path, actions=tuple(actions), diff=diff, applied=write)
            )

        # Bundled text scripts: SV001 hidden Unicode stripping only
        if "SV001" not in enabled:
            continue
        for sub_name in ("scripts", "bin"):
            sub_dir = skill_dir / sub_name
            if not sub_dir.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(sub_dir):
                dirnames[:] = sorted(
                    d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")
                )
                for fname in sorted(filenames):
                    item = Path(dirpath) / fname
                    try:
                        if not item.is_file() or item.stat().st_size > 512_000:
                            continue
                    except OSError:
                        continue
                    if _is_binary_file(item):
                        continue
                    try:
                        script_raw = item.read_bytes().decode("utf-8", errors="replace")
                    except OSError:
                        continue
                    script_fixed, removed = strip_hidden_unicode(script_raw)
                    if removed > 0 and script_fixed != script_raw:
                        try:
                            script_rel = item.relative_to(base_dir).as_posix()
                        except ValueError:
                            script_rel = item.name
                        diff = _make_unified_diff(script_rel, script_raw, script_fixed)
                        if write:
                            _atomic_write_text(item, script_fixed)
                        file_fixes.append(
                            FileFix(
                                path=script_rel,
                                actions=(
                                    FixAction(
                                        code="SV001",
                                        description=(
                                            f"Stripped {removed} hidden Unicode/BiDi/Tag "
                                            "character(s)"
                                        ),
                                        count=removed,
                                    ),
                                ),
                                diff=diff,
                                applied=write,
                            )
                        )

    file_fixes.sort(key=lambda f: f.path)
    return FixReport(root=str(root), write=write, files=file_fixes)


def render_fix_json(report: FixReport) -> str:
    """Serialize a ``FixReport`` as formatted JSON."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def render_fix_terminal(report: FixReport, *, show_diff: bool = False) -> str:
    """Render a human-friendly terminal summary for ``skill-vet fix``."""
    mode_tag = "APPLIED" if report.write else "DRY-RUN"
    lines = [
        f"skill-vet fix [{mode_tag}] — {report.root}",
        f"Files to fix: {report.total_files} | Actions: {report.total_actions}",
    ]
    if not report.files:
        lines.append("No auto-fixable issues (SV001, SV005, SV006) found.")
        return "\n".join(lines)

    lines.append("")
    for f in report.files:
        status = "fixed" if f.applied else "would fix"
        lines.append(f"• {f.path} ({status})")
        for act in f.actions:
            lines.append(f"    [{act.code}] {act.description}")
        if show_diff and f.diff:
            lines.append("")
            lines.extend(f"    {dl}" for dl in f.diff.rstrip("\n").splitlines())
            lines.append("")

    if not report.write:
        lines.append("")
        lines.append("Re-run with `--write` to apply these deterministic fixes safely.")
    lines.append(
        "Note: Security findings requiring human judgment (SV002, SV003, SV004, SV008) "
        "are never auto-edited; run `skill-vet check` to review any remaining issues."
    )
    return "\n".join(lines)
