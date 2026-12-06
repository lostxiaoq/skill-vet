"""Optional repository-level config loader for skill-vet (.skill-vet.toml / pyproject.toml)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]


@dataclass(frozen=True)
class ProjectConfig:
    """Repository-level defaults loaded from `.skill-vet.toml` or `pyproject.toml`."""

    ignore_rules: tuple[str, ...] = ()
    max_description_tokens: int | None = None
    max_body_lines: int | None = None
    max_body_tokens: int | None = None
    fail_on_warning: bool = False
    source_path: str | None = None


def _parse_section(data: dict[str, Any], source_path: str) -> ProjectConfig:
    raw_rules = data.get("ignore_rules")
    ignore_rules = (
        tuple(str(r).upper() for r in raw_rules if isinstance(r, str))
        if isinstance(raw_rules, list)
        else ()
    )
    max_desc = data.get("max_description_tokens")
    max_lines = data.get("max_body_lines")
    max_body = data.get("max_body_tokens")
    fail_warn = data.get("fail_on_warning")
    return ProjectConfig(
        ignore_rules=ignore_rules,
        max_description_tokens=max_desc if isinstance(max_desc, int) else None,
        max_body_lines=max_lines if isinstance(max_lines, int) else None,
        max_body_tokens=max_body if isinstance(max_body, int) else None,
        fail_on_warning=bool(fail_warn) if isinstance(fail_warn, bool) else False,
        source_path=source_path,
    )


def load_project_config(root: str | Path = ".") -> ProjectConfig:
    """Load `.skill-vet.toml` or `[tool.skill-vet]` from `pyproject.toml`."""
    if tomllib is None:
        return ProjectConfig()

    base = Path(root).expanduser().resolve()
    search_dir = base.parent if base.is_file() else base

    dotfile = search_dir / ".skill-vet.toml"
    if dotfile.is_file():
        try:
            parsed = tomllib.loads(dotfile.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                return _parse_section(parsed, ".skill-vet.toml")
        except (OSError, ValueError):
            pass

    pyproject = search_dir / "pyproject.toml"
    if pyproject.is_file():
        try:
            parsed = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            tool_sec = parsed.get("tool") if isinstance(parsed, dict) else None
            sv_sec = tool_sec.get("skill-vet") if isinstance(tool_sec, dict) else None
            if isinstance(sv_sec, dict):
                return _parse_section(sv_sec, "pyproject.toml")
        except (OSError, ValueError):
            pass

    return ProjectConfig()
