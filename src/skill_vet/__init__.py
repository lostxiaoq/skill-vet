"""skill-vet: Security scanner & quality linter for Agent Skills (SKILL.md)."""

from __future__ import annotations

__version__ = "0.2.0"

from skill_vet.badge import render_badge_json, render_badge_svg
from skill_vet.config import ProjectConfig, load_project_config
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
    "Finding",
    "ProjectConfig",
    "RULE_CATALOG",
    "RULES_BY_CODE",
    "RuleSpec",
    "Severity",
    "SkillDoc",
    "VetReport",
    "__version__",
    "estimate_tokens",
    "load_project_config",
    "render_badge_json",
    "render_badge_svg",
    "render_html",
    "render_json",
    "render_markdown",
    "render_rule_detail",
    "render_rules_table",
    "render_sarif",
    "render_terminal",
    "vet_skills",
]
