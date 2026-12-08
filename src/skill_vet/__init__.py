"""skill-vet: Security scanner & quality linter for Agent Skills (SKILL.md)."""

from __future__ import annotations

__version__ = "1.5.0"

from skill_vet.badge import render_badge_json, render_badge_svg
from skill_vet.config import ProjectConfig, load_project_config
from skill_vet.diff import (
    FindingSummary,
    SkillDiffReport,
    diff_skill_report_files,
    diff_skill_reports,
    render_diff_json,
    render_diff_markdown,
    render_diff_terminal,
)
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
from skill_vet.lockfile import (
    DEFAULT_LOCKFILE_NAME,
    LOCKFILE_SCHEMA_VERSION,
    DriftItem,
    SkillLockEntry,
    SkillLockfile,
    VerifyReport,
    build_skills_lock,
    load_lockfile,
    render_lockfile_json,
    render_verify_json,
    render_verify_markdown,
    render_verify_sarif,
    render_verify_terminal,
    verify_skills_lock,
    write_lockfile,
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
from skill_vet.scaffold import ScaffoldResult, scaffold_skill
from skill_vet.scanner import estimate_tokens, vet_skills

__all__ = [
    "AUTO_FIXABLE_RULES",
    "DEFAULT_LOCKFILE_NAME",
    "DriftItem",
    "FileFix",
    "Finding",
    "FindingSummary",
    "FixAction",
    "FixReport",
    "LOCKFILE_SCHEMA_VERSION",
    "ProjectConfig",
    "RULE_CATALOG",
    "RULES_BY_CODE",
    "RuleSpec",
    "ScaffoldResult",
    "Severity",
    "SkillDiffReport",
    "SkillDoc",
    "SkillLockEntry",
    "SkillLockfile",
    "VerifyReport",
    "VetReport",
    "__version__",
    "build_skills_lock",
    "diff_skill_report_files",
    "diff_skill_reports",
    "estimate_tokens",
    "fix_skill_markdown",
    "fix_skills",
    "load_lockfile",
    "load_project_config",
    "normalize_skill_name",
    "render_badge_json",
    "render_badge_svg",
    "render_diff_json",
    "render_diff_markdown",
    "render_diff_terminal",
    "render_fix_json",
    "render_fix_terminal",
    "render_html",
    "render_json",
    "render_lockfile_json",
    "render_markdown",
    "render_rule_detail",
    "render_rules_table",
    "render_sarif",
    "render_terminal",
    "render_verify_json",
    "render_verify_markdown",
    "render_verify_sarif",
    "render_verify_terminal",
    "scaffold_skill",
    "strip_hidden_unicode",
    "verify_skills_lock",
    "vet_skills",
    "write_lockfile",
]
