"""Shields.io JSON endpoint and standalone flat SVG badge renderer for skill-vet."""

from __future__ import annotations

import html
import json

from skill_vet.models import VetReport

_GRADE_COLORS: dict[str, tuple[str, str]] = {
    "A": ("brightgreen", "#4c1"),
    "B": ("green", "#97ca00"),
    "C": ("yellow", "#dfb317"),
    "D": ("orange", "#fe7d37"),
    "F": ("red", "#e05d44"),
}


def _badge_message(report: VetReport) -> str:
    n = len(report.skills)
    noun = "skill" if n == 1 else "skills"
    if report.error_count > 0:
        return f"Grade {report.grade} · {n} {noun} · {report.error_count} err"
    return f"Grade {report.grade} · {n} {noun} · clean"


def render_badge_json(report: VetReport, *, label: str = "skill-vet") -> str:
    color, _ = _GRADE_COLORS.get(report.grade, ("blue", "#007ec6"))
    return json.dumps(
        {
            "schemaVersion": 1,
            "label": label,
            "message": _badge_message(report),
            "color": color,
        },
        indent=2,
        ensure_ascii=False,
    )


def render_badge_svg(report: VetReport, *, label: str = "skill-vet") -> str:
    _, hex_color = _GRADE_COLORS.get(report.grade, ("blue", "#007ec6"))
    message = _badge_message(report)
    safe_label = html.escape(label, quote=True)
    safe_msg = html.escape(message, quote=True)

    left_w = max(56, int(round(len(label) * 6.8 + 16)))
    right_w = max(100, int(round(len(message) * 6.5 + 16)))
    total_w = left_w + right_w
    left_x = left_w * 5
    right_x = int(round((left_w + right_w / 2.0) * 10))

    return "\n".join(
        [
            (
                f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" '
                f'role="img" aria-label="{safe_label}: {safe_msg}">'
            ),
            f"  <title>{safe_label}: {safe_msg}</title>",
            '  <linearGradient id="s" x2="0" y2="100%">',
            '    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>',
            '    <stop offset="1" stop-opacity=".1"/>',
            "  </linearGradient>",
            (
                f'  <clipPath id="r"><rect width="{total_w}" height="20" '
                'rx="3" fill="#fff"/></clipPath>'
            ),
            '  <g clip-path="url(#r)">',
            f'    <rect width="{left_w}" height="20" fill="#555"/>',
            f'    <rect x="{left_w}" width="{right_w}" height="20" fill="{hex_color}"/>',
            f'    <rect width="{total_w}" height="20" fill="url(#s)"/>',
            "  </g>",
            (
                '  <g fill="#fff" text-anchor="middle" '
                'font-family="Verdana,Geneva,DejaVu Sans,sans-serif" '
                'text-rendering="geometricPrecision" font-size="110">'
            ),
            (
                f'    <text aria-hidden="true" x="{left_x}" y="150" '
                f'fill="#010101" fill-opacity=".3">{safe_label}</text>'
            ),
            f'    <text x="{left_x}" y="140" fill="#fff">{safe_label}</text>',
            (
                f'    <text aria-hidden="true" x="{right_x}" y="150" '
                f'fill="#010101" fill-opacity=".3">{safe_msg}</text>'
            ),
            f'    <text x="{right_x}" y="140" fill="#fff">{safe_msg}</text>',
            "  </g>",
            "</svg>",
        ]
    )
