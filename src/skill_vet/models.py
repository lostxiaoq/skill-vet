"""Data models for skill-vet security and quality reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


@dataclass(frozen=True)
class SkillDoc:
    """Parsed metadata and metrics for a single SKILL.md skill."""

    name: str
    dir_name: str
    path: str
    description: str
    description_tokens: int
    body_tokens: int
    body_lines: int
    has_frontmatter: bool
    bundled_scripts: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Finding:
    """Single security or quality finding produced by skill-vet."""

    code: str
    severity: Severity
    category: str  # "security" | "spec" | "ergonomics"
    title: str
    message: str
    suggestion: str
    skill: str | None = None
    path: str | None = None
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class VetReport:
    """Aggregated audit report across one or more Agent Skills."""

    root: str
    skills: list[SkillDoc] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.WARNING)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.INFO)

    @property
    def total_frontmatter_tokens(self) -> int:
        return sum(s.description_tokens for s in self.skills)

    @property
    def health_score(self) -> int:
        penalty = 0
        for f in self.findings:
            if f.severity is Severity.ERROR:
                penalty += 20
            elif f.severity is Severity.WARNING:
                penalty += 6
            else:
                penalty += 2
        return max(0, min(100, 100 - penalty))

    @property
    def grade(self) -> str:
        s = self.health_score
        if s >= 90:
            return "A"
        if s >= 80:
            return "B"
        if s >= 65:
            return "C"
        if s >= 50:
            return "D"
        return "F"

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "summary": {
                "skill_count": len(self.skills),
                "total_frontmatter_tokens": self.total_frontmatter_tokens,
                "errors": self.error_count,
                "warnings": self.warning_count,
                "infos": self.info_count,
                "health_score": self.health_score,
                "grade": self.grade,
            },
            "skills": [s.to_dict() for s in self.skills],
            "findings": [f.to_dict() for f in self.findings],
        }
