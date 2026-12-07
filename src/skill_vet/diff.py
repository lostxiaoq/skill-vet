"""Snapshot diff & regression comparator for `skill-vet diff`."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class FindingSummary:
    """Compact normalized finding used for snapshot diffs."""

    code: str
    severity: str
    category: str
    skill: str | None
    path: str | None
    message: str

    def key(self) -> tuple[str, str, str, str]:
        return (self.code, self.skill or "", self.path or "", self.message)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "category": self.category,
            "skill": self.skill,
            "path": self.path,
            "message": self.message,
        }


@dataclass(frozen=True)
class SkillDiffReport:
    """Comparison between two `skill-vet check --format json` snapshots."""

    before_source: str
    after_source: str
    before_skill_count: int
    after_skill_count: int
    before_frontmatter_tokens: int
    after_frontmatter_tokens: int
    before_score: int
    after_score: int
    before_grade: str
    after_grade: str
    added_skills: tuple[str, ...]
    removed_skills: tuple[str, ...]
    new_findings: tuple[FindingSummary, ...]
    resolved_findings: tuple[FindingSummary, ...]
    max_token_delta: int | None = None

    @property
    def frontmatter_token_delta(self) -> int:
        return self.after_frontmatter_tokens - self.before_frontmatter_tokens

    @property
    def token_delta_exceeded(self) -> bool:
        return (
            self.max_token_delta is not None
            and self.frontmatter_token_delta > self.max_token_delta
        )

    @property
    def score_delta(self) -> int:
        return self.after_score - self.before_score

    @property
    def has_regressions(self) -> bool:
        """True if any new ERROR, security finding, or token-growth ceiling was breached."""
        return self.token_delta_exceeded or any(
            f.severity == "error" or f.category == "security" for f in self.new_findings
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "before_source": self.before_source,
            "after_source": self.after_source,
            "has_regressions": self.has_regressions,
            "token_delta_exceeded": self.token_delta_exceeded,
            "max_token_delta": self.max_token_delta,
            "summary": {
                "before_skill_count": self.before_skill_count,
                "after_skill_count": self.after_skill_count,
                "before_frontmatter_tokens": self.before_frontmatter_tokens,
                "after_frontmatter_tokens": self.after_frontmatter_tokens,
                "frontmatter_token_delta": self.frontmatter_token_delta,
                "before_score": self.before_score,
                "after_score": self.after_score,
                "score_delta": self.score_delta,
                "before_grade": self.before_grade,
                "after_grade": self.after_grade,
            },
            "added_skills": list(self.added_skills),
            "removed_skills": list(self.removed_skills),
            "new_findings": [f.to_dict() for f in self.new_findings],
            "resolved_findings": [f.to_dict() for f in self.resolved_findings],
        }


def _load_snapshot(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to load skill-vet snapshot `{path}`: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("skills"), list):
        raise ValueError(
            f"Invalid skill-vet JSON snapshot `{path}` (expected `skills` and `findings` lists)."
        )
    return data


def _extract_findings(data: dict[str, Any]) -> list[FindingSummary]:
    raw = data.get("findings")
    if not isinstance(raw, list):
        return []
    out: list[FindingSummary] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        out.append(
            FindingSummary(
                code=str(item.get("code", "")),
                severity=str(item.get("severity", "warning")),
                category=str(item.get("category", "spec")),
                skill=item.get("skill") if isinstance(item.get("skill"), str) else None,
                path=item.get("path") if isinstance(item.get("path"), str) else None,
                message=str(item.get("message", "")),
            )
        )
    return out


def diff_skill_reports(
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    before_source: str = "before.json",
    after_source: str = "after.json",
    max_token_delta: int | None = None,
) -> SkillDiffReport:
    """Compare two `VetReport.to_dict()` payloads and identify regressions & fixes."""
    b_summary = before.get("summary") if isinstance(before.get("summary"), dict) else {}
    a_summary = after.get("summary") if isinstance(after.get("summary"), dict) else {}

    b_skills = {
        str(s.get("name"))
        for s in (before.get("skills") or [])
        if isinstance(s, dict) and s.get("name")
    }
    a_skills = {
        str(s.get("name"))
        for s in (after.get("skills") or [])
        if isinstance(s, dict) and s.get("name")
    }

    b_findings = _extract_findings(before)
    a_findings = _extract_findings(after)
    b_keys = {f.key() for f in b_findings}
    a_keys = {f.key() for f in a_findings}

    new_findings = tuple(
        sorted(
            (f for f in a_findings if f.key() not in b_keys),
            key=lambda f: (0 if f.severity == "error" else 1, f.code, f.path or ""),
        )
    )
    resolved_findings = tuple(
        sorted(
            (f for f in b_findings if f.key() not in a_keys),
            key=lambda f: (0 if f.severity == "error" else 1, f.code, f.path or ""),
        )
    )

    return SkillDiffReport(
        before_source=before_source,
        after_source=after_source,
        before_skill_count=int(b_summary.get("skill_count", len(b_skills))),
        after_skill_count=int(a_summary.get("skill_count", len(a_skills))),
        before_frontmatter_tokens=int(b_summary.get("total_frontmatter_tokens", 0)),
        after_frontmatter_tokens=int(a_summary.get("total_frontmatter_tokens", 0)),
        before_score=int(b_summary.get("health_score", 100)),
        after_score=int(a_summary.get("health_score", 100)),
        before_grade=str(b_summary.get("grade", "A")),
        after_grade=str(a_summary.get("grade", "A")),
        added_skills=tuple(sorted(a_skills - b_skills)),
        removed_skills=tuple(sorted(b_skills - a_skills)),
        new_findings=new_findings,
        resolved_findings=resolved_findings,
        max_token_delta=max_token_delta,
    )


def diff_skill_report_files(
    before_path: str | Path,
    after_path: str | Path,
    *,
    max_token_delta: int | None = None,
) -> SkillDiffReport:
    """Load two JSON report files produced by `skill-vet check --format json` and diff them."""
    return diff_skill_reports(
        _load_snapshot(before_path),
        _load_snapshot(after_path),
        before_source=str(before_path),
        after_source=str(after_path),
        max_token_delta=max_token_delta,
    )


def _fmt_delta(n: int) -> str:
    return f"+{n:,}" if n > 0 else f"{n:,}"


def render_diff_json(report: SkillDiffReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def render_diff_terminal(report: SkillDiffReport) -> str:
    status = "REGRESSION" if report.has_regressions else "CLEAN"
    lines = [
        f"skill-vet diff [{status}]",
        f"Before: {report.before_source}  ->  After: {report.after_source}",
        (
            f"Health: Grade {report.before_grade} ({report.before_score}/100) -> "
            f"Grade {report.after_grade} ({report.after_score}/100) "
            f"[{_fmt_delta(report.score_delta)}]"
        ),
        (
            f"Skills: {report.before_skill_count} -> {report.after_skill_count}  |  "
            f"Startup frontmatter tokens: ~{report.before_frontmatter_tokens:,} -> "
            f"~{report.after_frontmatter_tokens:,} "
            f"({_fmt_delta(report.frontmatter_token_delta)} tok)"
        ),
    ]
    if report.added_skills:
        lines.append(f"Added skills:   {', '.join(report.added_skills)}")
    if report.removed_skills:
        lines.append(f"Removed skills: {', '.join(report.removed_skills)}")
    if report.token_delta_exceeded and report.max_token_delta is not None:
        lines.append(
            f"Token growth gate exceeded: {_fmt_delta(report.frontmatter_token_delta)} tok > "
            f"+{report.max_token_delta:,} allowed."
        )
    lines.append("")

    if not report.new_findings and not report.resolved_findings:
        lines.append("No finding changes between snapshots.")
        return "\n".join(lines)

    if report.new_findings:
        lines.append(f"New findings ({len(report.new_findings)}):")
        for f in report.new_findings:
            lines.append(f"  [+ {f.severity.upper():<7}] {f.code} ({f.category}) {f.message}")
    if report.resolved_findings:
        lines.append(f"Resolved findings ({len(report.resolved_findings)}):")
        for f in report.resolved_findings:
            lines.append(f"  [- {f.severity.upper():<7}] {f.code} ({f.category}) {f.message}")
    return "\n".join(lines)


def render_diff_markdown(report: SkillDiffReport) -> str:
    badge = "❌ REGRESSION" if report.has_regressions else "✅ CLEAN"
    lines = [
        f"## skill-vet Snapshot Diff — {badge}",
        "",
        "| Metric | Before | After | Delta |",
        "|---|---:|---:|---:|",
        (
            f"| Health Score | {report.before_score}/100 ({report.before_grade}) | "
            f"{report.after_score}/100 ({report.after_grade}) | {_fmt_delta(report.score_delta)} |"
        ),
        (
            f"| Skills | {report.before_skill_count} | {report.after_skill_count} | "
            f"{_fmt_delta(report.after_skill_count - report.before_skill_count)} |"
        ),
        (
            f"| Startup Frontmatter Tokens | ~{report.before_frontmatter_tokens:,} | "
            f"~{report.after_frontmatter_tokens:,} | {_fmt_delta(report.frontmatter_token_delta)} |"
        ),
        "",
    ]
    if report.token_delta_exceeded and report.max_token_delta is not None:
        lines.extend(
            [
                (
                    f"> **Token Growth Gate Failed**: Frontmatter tokens grew by "
                    f"{_fmt_delta(report.frontmatter_token_delta)} "
                    f"(limit: +{report.max_token_delta:,})."
                ),
                "",
            ]
        )
    if report.new_findings:
        lines.append(f"### New Findings ({len(report.new_findings)})")
        for f in report.new_findings:
            lines.append(f"- **[{f.severity.upper()}] `{f.code}` ({f.category})**: {f.message}")
        lines.append("")
    if report.resolved_findings:
        lines.append(f"### Resolved Findings ({len(report.resolved_findings)})")
        for f in report.resolved_findings:
            lines.append(f"- ~~**[{f.severity.upper()}] `{f.code}` ({f.category})**: {f.message}~~")
    return "\n".join(lines).rstrip()
