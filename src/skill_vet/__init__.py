"""skill-vet: Security scanner & quality linter for Agent Skills (SKILL.md)."""

from __future__ import annotations

__version__ = "0.3.0"

from skill_vet.badge import render_badge_json, render_badge_svg
from skill_vet.config import ProjectConfig, load_project_config
from skill_vet.fixer import (
    AUTO_FIXABLE_RULES,
    FileFix,
    FixAction,
    FixReport,
    fix_skill_markdown,
    fix_skills,
    normalize_skill_name,
    render_fix_json,
    render_fix_terminal,
    strip_hidden_unicode,
)
from skill_vet.models import Finding, Severity, SkillDoc, VetReport
from skill_vet.render import (
    render_html,
    render_json,
    render_markdown,
    render_sarif,
    render_terminal,
)
from skill_vet.rules import (
    RULE_CATALOG,
    RULES_BY_CODE,
    RuleSpec,
    render_rule_detail,
    render_rules_table,
)
from skill_vet.scanner import estimate_tokens, vet_skills

__all__ = [
    "AUTO_FIXABLE_RULES",
    "FileFix",
    "Finding",
    "FixAction",
    "FixReport",
    "ProjectConfig",
    "RULE_CATALOG",
    "RULES_BY_CODE",
    "RuleSpec",
    "Severity",
    "SkillDoc",
    "VetReport",
    "__version__",
    "estimate_tokens",
    "fix_skill_markdown",
    "fix_skills",
    "load_project_config",
    "normalize_skill_name",
    "render_badge_json",
    "render_badge_svg",
    "render_fix_json",
    "render_fix_terminal",
    "render_html",
    "render_json",
    "render_markdown",
    "render_rule_detail",
    "render_rules_table",
    "render_sarif",
    "render_terminal",
    "strip_hidden_unicode",
    "vet_skills",
]
