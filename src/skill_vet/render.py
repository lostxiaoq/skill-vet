# ruff: noqa: E501
"""Terminal, JSON, Markdown, SARIF 2.1.0, and offline HTML renderers for skill-vet."""

from __future__ import annotations

import html
import json
from typing import Any

from skill_vet.models import Severity, VetReport

_SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/"
    "sarif-schema-2.1.0.json"
)
_REPO_URL = "https://github.com/lostxiaoq/skill-vet"
_GRADE_COLORS: dict[str, str] = {
    "A": "#22c55e",
    "B": "#84cc16",
    "C": "#eab308",
    "D": "#f97316",
    "F": "#ef4444",
}


def render_json(report: VetReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def render_terminal(report: VetReport) -> str:
    lines = [
        f"skill-vet  |  Grade {report.grade} ({report.health_score}/100)",
        f"Root: {report.root}",
        (
            f"Skills: {len(report.skills)}  |  "
            f"Frontmatter startup budget: ~{report.total_frontmatter_tokens:,} tokens"
        ),
        "",
    ]

    if report.skills:
        lines.append("Discovered Skills:")
        for s in report.skills:
            scripts_note = f", {len(s.bundled_scripts)} script(s)" if s.bundled_scripts else ""
            lines.append(
                f"  {s.description_tokens:>4} desc tok  ({s.body_lines:>4} lines / ~{s.body_tokens:,} body tok{scripts_note})  {s.name}  [{s.path}]"
            )
        lines.append("")

    if not report.findings:
        lines.append("Findings: 0 issues detected. All scanned skills look safe and well-formed.")
    else:
        lines.append(
            f"Findings ({len(report.findings)}: {report.error_count} error, "
            f"{report.warning_count} warning, {report.info_count} info):"
        )
        sev_map = {Severity.ERROR: "ERROR", Severity.WARNING: "WARN ", Severity.INFO: "INFO "}
        for f in report.findings:
            loc = f"{f.path}:{f.line}" if (f.path and f.line) else (f.path or f.skill or "")
            loc_str = f" [{loc}]" if loc else ""
            lines.append(f"  [{sev_map[f.severity]}] {f.code} ({f.category}) {f.title}{loc_str}")
            lines.append(f"          {f.message}")
            lines.append(f"          Fix: {f.suggestion}")
    return "\n".join(lines)


def render_markdown(report: VetReport) -> str:
    lines = [
        f"## skill-vet Report — Grade **{report.grade}** ({report.health_score}/100)",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Skills audited | {len(report.skills)} |",
        f"| Combined frontmatter startup tokens | ~{report.total_frontmatter_tokens:,} |",
        f"| Security / spec errors | {report.error_count} |",
        f"| Warnings | {report.warning_count} |",
        "",
    ]
    if report.findings:
        lines.append("### Findings")
        lines.append("")
        for f in report.findings:
            sev = f.severity.value.upper()
            lines.append(
                f"- **[{sev}] `{f.code}` ({f.category}) {f.title}**: {f.message} — _{f.suggestion}_"
            )
    else:
        lines.append("No security or quality findings detected.")
    return "\n".join(lines)


def render_sarif(report: VetReport, version: str = "0.1.0") -> str:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    lvl_map = {Severity.ERROR: "error", Severity.WARNING: "warning", Severity.INFO: "note"}

    for f in report.findings:
        level = lvl_map[f.severity]
        if f.code not in rules_map:
            rules_map[f.code] = {
                "id": f.code,
                "name": f.code,
                "shortDescription": {"text": f.title},
                "help": {"text": f.suggestion},
                "defaultConfiguration": {"level": level},
            }
        entry: dict[str, Any] = {
            "ruleId": f.code,
            "level": level,
            "message": {"text": f"{f.message} Fix: {f.suggestion}"},
        }
        if f.path:
            phys: dict[str, Any] = {"artifactLocation": {"uri": f.path}}
            if f.line and f.line > 0:
                phys["region"] = {"startLine": f.line}
            entry["locations"] = [{"physicalLocation": phys}]
        results.append(entry)

    payload = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "skill-vet",
                        "version": version,
                        "informationUri": _REPO_URL,
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _safe_json_for_script(obj: object) -> str:
    raw = json.dumps(obj, ensure_ascii=False)
    return raw.replace("</", "<\\/").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def render_html(report: VetReport, version: str = "0.1.0") -> str:
    """Render a zero-CDN interactive offline HTML report for skill-vet."""
    grade_color = _GRADE_COLORS.get(report.grade, "#3b82f6")
    circ = 276.46
    dash_offset = round(circ * (1.0 - max(0, min(100, report.health_score)) / 100.0), 2)
    embedded = _safe_json_for_script(report.to_dict())

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>skill-vet Security &amp; Quality Report — Grade {html.escape(report.grade)}</title>
<style>
  :root {{
    --bg: #0b1020; --panel: #131a2e; --panel-2: #1a2340; --border: #263255;
    --text: #e6ecf8; --muted: #93a3c7; --accent: #38bdf8;
    --err: #ef4444; --warn: #f59e0b; --info: #38bdf8; --ok: #22c55e;
  }}
  [data-theme="light"] {{
    --bg: #f6f8fc; --panel: #ffffff; --panel-2: #eef2fa; --border: #d8e1f0;
    --text: #111827; --muted: #4b5563; --accent: #0284c7;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  .wrap {{ max-width: 1120px; margin: 0 auto; padding: 28px 20px 64px; }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 24px; }}
  .brand {{ font-size: 20px; font-weight: 700; }}
  .brand span {{ color: var(--accent); }}
  .meta {{ font-size: 13px; color: var(--muted); word-break: break-all; }}
  .btn {{ background: var(--panel); color: var(--text); border: 1px solid var(--border); padding: 7px 12px; border-radius: 8px; cursor: pointer; font-size: 13px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; margin-bottom: 20px; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 18px 20px; margin-bottom: 20px; }}
  .card h2 {{ margin: 0 0 12px; font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
  .hero {{ display: flex; align-items: center; gap: 18px; }}
  .gauge {{ position: relative; width: 100px; height: 100px; flex-shrink: 0; }}
  .gauge svg {{ transform: rotate(-90deg); width: 100px; height: 100px; }}
  .gauge-val {{ position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; font-weight: 800; }}
  .gauge-grade {{ font-size: 28px; line-height: 1; color: {grade_color}; }}
  .gauge-score {{ font-size: 12px; color: var(--muted); }}
  .kpi {{ font-size: 24px; font-weight: 700; }}
  .sub {{ font-size: 13px; color: var(--muted); margin-top: 4px; }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 8px; justify-content: space-between; margin-bottom: 12px; }}
  .pills {{ display: flex; flex-wrap: wrap; gap: 6px; }}
  .pill {{ background: var(--panel-2); color: var(--text); border: 1px solid var(--border); padding: 5px 11px; border-radius: 999px; font-size: 12px; cursor: pointer; }}
  .pill.active {{ background: var(--accent); border-color: var(--accent); color: #fff; }}
  input.search {{ background: var(--panel-2); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 6px 10px; font-size: 13px; min-width: 220px; }}
  .finding {{ border: 1px solid var(--border); border-left-width: 4px; border-radius: 10px; padding: 12px 14px; margin-bottom: 10px; background: var(--panel-2); }}
  .finding.error {{ border-left-color: var(--err); }}
  .finding.warning {{ border-left-color: var(--warn); }}
  .finding.info {{ border-left-color: var(--info); }}
  .tag {{ font-size: 11px; padding: 2px 7px; border-radius: 6px; font-weight: 700; text-transform: uppercase; }}
  .tag.error {{ background: rgba(239,68,68,.18); color: var(--err); }}
  .tag.warning {{ background: rgba(245,158,11,.18); color: var(--warn); }}
  .tag.info {{ background: rgba(56,189,248,.18); color: var(--info); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); }}
  td.num, th.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: var(--panel-2); padding: 2px 5px; border-radius: 5px; }}
  footer {{ margin-top: 24px; text-align: center; font-size: 12px; color: var(--muted); }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <div class="brand"><span>skill-vet</span> Agent Skills Security &amp; Quality Report</div>
      <div class="meta">Root: {html.escape(report.root, quote=True)}</div>
    </div>
    <button class="btn" id="themeBtn" type="button">Toggle Light / Dark</button>
  </header>

  <section class="grid">
    <div class="card hero" style="margin-bottom:0">
      <div class="gauge">
        <svg viewBox="0 0 104 104" aria-hidden="true">
          <circle cx="52" cy="52" r="44" fill="none" stroke="var(--panel-2)" stroke-width="10" />
          <circle cx="52" cy="52" r="44" fill="none" stroke="{grade_color}" stroke-width="10" stroke-linecap="round" stroke-dasharray="{circ}" stroke-dashoffset="{dash_offset}" />
        </svg>
        <div class="gauge-val">
          <div class="gauge-grade">{html.escape(report.grade)}</div>
          <div class="gauge-score">{report.health_score}/100</div>
        </div>
      </div>
      <div>
        <h2>Health Score</h2>
        <div class="kpi">{report.error_count} err &middot; {report.warning_count} warn</div>
        <div class="sub">{len(report.skills)} skill(s) audited</div>
      </div>
    </div>
    <div class="card" style="margin-bottom:0">
      <h2>Startup Frontmatter Budget</h2>
      <div class="kpi">~{report.total_frontmatter_tokens:,} tok</div>
      <div class="sub">Loaded on every turn across all discovered skills</div>
    </div>
  </section>

  <section class="card">
    <h2>Security &amp; Quality Findings</h2>
    <div class="toolbar">
      <div class="pills" id="catFilters">
        <button class="pill active" data-cat="all" type="button">All ({len(report.findings)})</button>
        <button class="pill" data-cat="security" type="button">Security</button>
        <button class="pill" data-cat="spec" type="button">Spec</button>
        <button class="pill" data-cat="ergonomics" type="button">Ergonomics</button>
      </div>
      <input class="search" id="findSearch" type="search" placeholder="Filter by SVxxx, skill, path..." />
    </div>
    <div id="findList"></div>
  </section>

  <section class="card">
    <h2>Discovered Skills</h2>
    <div id="skillTable"></div>
  </section>

  <footer>Generated offline by skill-vet v{html.escape(version, quote=True)} &middot; Zero telemetry &middot; Zero external assets</footer>
</div>
<script>
const DATA = {embedded};
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}}[c]));
let activeCat = "all";
let query = "";

function renderFindings() {{
  const el = document.getElementById("findList");
  const rows = DATA.findings.filter((f) => {{
    if (activeCat !== "all" && f.category !== activeCat) return false;
    if (query) {{
      const hay = `${{f.code}} ${{f.title}} ${{f.message}} ${{f.path || ""}} ${{f.skill || ""}}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }}
    return true;
  }});
  if (!rows.length) {{ el.innerHTML = '<div class="sub">No matching findings.</div>'; return; }}
  el.innerHTML = rows.map((f) => `
    <div class="finding ${{esc(f.severity)}}">
      <div><span class="tag ${{esc(f.severity)}}">${{esc(f.severity)}}</span> <code>${{esc(f.code)}}</code> <strong>${{esc(f.title)}}</strong></div>
      <div style="font-size:13px;margin:6px 0 4px;">${{esc(f.message)}}</div>
      <div class="sub">Fix: ${{esc(f.suggestion)}}</div>
    </div>
  `).join("");
}}

function renderSkills() {{
  const el = document.getElementById("skillTable");
  if (!DATA.skills.length) {{ el.innerHTML = '<div class="sub">No SKILL.md files found.</div>'; return; }}
  el.innerHTML = `<table><thead><tr><th>Skill</th><th>Path</th><th class="num">Desc Tok</th><th class="num">Body Lines</th><th class="num">Body Tok</th></tr></thead><tbody>` +
    DATA.skills.map((s) => `<tr><td><code>${{esc(s.name)}}</code></td><td><code>${{esc(s.path)}}</code></td><td class="num">${{s.description_tokens}}</td><td class="num">${{s.body_lines}}</td><td class="num">${{s.body_tokens}}</td></tr>`).join("") +
    `</tbody></table>`;
}}

document.getElementById("catFilters").addEventListener("click", (e) => {{
  const btn = e.target.closest("button[data-cat]");
  if (!btn) return;
  activeCat = btn.dataset.cat;
  document.querySelectorAll("#catFilters .pill").forEach((b) => b.classList.toggle("active", b === btn));
  renderFindings();
}});
document.getElementById("findSearch").addEventListener("input", (e) => {{ query = e.target.value.trim().toLowerCase(); renderFindings(); }});
document.getElementById("themeBtn").addEventListener("click", () => {{
  document.documentElement.dataset.theme = document.documentElement.dataset.theme === "light" ? "dark" : "light";
}});
renderFindings();
renderSkills();
</script>
</body>
</html>
"""
