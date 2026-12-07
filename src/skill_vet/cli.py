"""Command-line interface for skill-vet."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from skill_vet import __version__
from skill_vet.badge import render_badge_json, render_badge_svg
from skill_vet.config import load_project_config
from skill_vet.diff import (
    diff_skill_report_files,
    render_diff_json,
    render_diff_markdown,
    render_diff_terminal,
)
from skill_vet.fixer import (
    AUTO_FIXABLE_RULES,
    fix_skills,
    render_fix_json,
    render_fix_terminal,
)
from skill_vet.lockfile import (
    DEFAULT_LOCKFILE_NAME,
    build_skills_lock,
    render_lockfile_json,
    render_verify_json,
    render_verify_markdown,
    render_verify_sarif,
    render_verify_terminal,
    verify_skills_lock,
    write_lockfile,
)
from skill_vet.models import Severity
from skill_vet.render import (
    render_html,
    render_json,
    render_markdown,
    render_sarif,
    render_terminal,
)
from skill_vet.rules import render_rule_detail, render_rules_table
from skill_vet.scaffold import scaffold_skill
from skill_vet.scanner import vet_skills

_CI_SNIPPET = f"""name: Agent Skills Security & Quality Check

on:
  pull_request:
    paths:
      - "**/SKILL.md"
      - "**/skills/**"

jobs:
  skill-vet:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: lostxiaoq/skill-vet@v{__version__}
        with:
          path: .
          fail-on-warning: "false"
"""


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skill-vet",
        description=(
            "Zero-dependency security scanner and quality linter for Agent Skills (SKILL.md)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    check_p = sub.add_parser("check", help="Scan a SKILL.md file or skills directory.")
    check_p.add_argument("path", nargs="?", default=".", help="Path to skill or skills root.")
    check_p.add_argument(
        "--format",
        choices=("terminal", "json", "markdown", "sarif", "html"),
        default="terminal",
        help="Output format (default: terminal).",
    )
    check_p.add_argument(
        "--output",
        default=None,
        metavar="FILE",
        help="Optional file path to write the rendered report.",
    )
    check_p.add_argument(
        "--ignore-rule",
        action="append",
        default=[],
        metavar="CODE",
        help="Suppress a rule code (e.g., --ignore-rule SV009). Repeatable.",
    )
    check_p.add_argument(
        "--max-desc-tokens",
        type=int,
        default=None,
        help="Max frontmatter description tokens before SV007 triggers (default: config or 120).",
    )
    check_p.add_argument(
        "--max-body-lines",
        type=int,
        default=None,
        help="Max SKILL.md body lines before SV009 triggers (default: config or 500).",
    )
    check_p.add_argument(
        "--no-config",
        action="store_true",
        help="Ignore .skill-vet.toml and pyproject.toml [tool.skill-vet] defaults.",
    )
    check_p.add_argument(
        "--fail-on-warning",
        action="store_true",
        help="Exit 1 when warnings are found in addition to errors.",
    )

    badge_p = sub.add_parser(
        "badge", help="Generate a shields.io JSON endpoint or standalone SVG badge."
    )
    badge_p.add_argument("path", nargs="?", default=".", help="Path to skill or skills root.")
    badge_p.add_argument(
        "--format",
        choices=("json", "svg"),
        default="json",
        help="Badge output format (default: json).",
    )
    badge_p.add_argument(
        "--label",
        default="skill-vet",
        help="Left badge label (default: skill-vet).",
    )
    badge_p.add_argument(
        "--output",
        default=None,
        metavar="FILE",
        help="Optional file path to write the badge.",
    )
    badge_p.add_argument(
        "--ignore-rule",
        action="append",
        default=[],
        metavar="CODE",
        help="Suppress a rule code (repeatable).",
    )
    badge_p.add_argument(
        "--no-config",
        action="store_true",
        help="Ignore .skill-vet.toml and pyproject.toml defaults.",
    )

    fix_p = sub.add_parser(
        "fix",
        help="Deterministically fix SV001 (hidden Unicode), SV005 (frontmatter), and SV006 (name).",
    )
    fix_p.add_argument("path", nargs="?", default=".", help="Path to skill or skills root.")
    fix_p.add_argument(
        "--write",
        action="store_true",
        help="Write fixes atomically to disk (default is dry-run preview).",
    )
    fix_p.add_argument(
        "--diff",
        action="store_true",
        help="Include unified diffs in terminal output.",
    )
    fix_p.add_argument(
        "--format",
        choices=("terminal", "json"),
        default="terminal",
        help="Output format (default: terminal).",
    )
    fix_p.add_argument(
        "--rule",
        action="append",
        default=[],
        metavar="CODE",
        help="Limit fixes to specific auto-fixable rule(s): SV001, SV005, SV006 (repeatable).",
    )

    lock_p = sub.add_parser(
        "lock",
        help="Generate a deterministic SHA-256 supply-chain integrity lockfile (skills.lock.json).",
    )
    lock_p.add_argument("path", nargs="?", default=".", help="Path to skill or skills root.")
    lock_p.add_argument(
        "--output",
        default=None,
        metavar="FILE",
        help=(
            f"Lockfile path to write atomically (default: <path>/{DEFAULT_LOCKFILE_NAME}; "
            "pass `-` to print JSON to stdout)."
        ),
    )

    verify_p = sub.add_parser(
        "verify",
        help="Verify installed skills and bundled scripts against a SHA-256 lockfile.",
    )
    verify_p.add_argument("path", nargs="?", default=".", help="Path to skill or skills root.")
    verify_p.add_argument(
        "--lock",
        default=None,
        metavar="FILE",
        help=f"Lockfile path to verify against (default: <path>/{DEFAULT_LOCKFILE_NAME}).",
    )
    verify_p.add_argument(
        "--format",
        choices=("terminal", "json", "markdown", "sarif"),
        default="terminal",
        help="Output format (default: terminal).",
    )
    verify_p.add_argument(
        "--output",
        default=None,
        metavar="FILE",
        help="Optional file path to write the verification report.",
    )

    new_p = sub.add_parser(
        "new",
        help="Scaffold a spec-compliant, zero-warning Agent Skill directory.",
    )
    new_p.add_argument(
        "name",
        help="Portable skill name (lowercase letters, digits, hyphens, underscores).",
    )
    new_p.add_argument(
        "--dir",
        default=".",
        help="Parent directory where <name>/ will be created (default: current dir).",
    )
    new_p.add_argument(
        "--description",
        default=None,
        help="Optional frontmatter trigger description (>= 25 chars).",
    )
    new_p.add_argument(
        "--with-script",
        action="store_true",
        help="Also generate a bundled executable scripts/run.py helper and link it in SKILL.md.",
    )
    new_p.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing SKILL.md in the target skill directory.",
    )

    diff_p = sub.add_parser(
        "diff",
        help="Compare two `skill-vet check --format json` snapshots for regressions & deltas.",
    )
    diff_p.add_argument("before", help="Baseline JSON snapshot path.")
    diff_p.add_argument("after", help="Updated JSON snapshot path.")
    diff_p.add_argument(
        "--format",
        choices=("terminal", "json", "markdown"),
        default="terminal",
        help="Output format (default: terminal).",
    )
    diff_p.add_argument(
        "--output",
        default=None,
        metavar="FILE",
        help="Optional file path to write the rendered diff.",
    )
    diff_p.add_argument(
        "--max-token-delta",
        type=int,
        default=None,
        metavar="TOKENS",
        help="Maximum allowed startup frontmatter token increase before flagging a regression.",
    )
    diff_p.add_argument(
        "--fail-on-regression",
        action="store_true",
        help=(
            "Exit 1 if any new ERROR/security finding is introduced or --max-token-delta "
            "is exceeded."
        ),
    )

    init_p = sub.add_parser(
        "init",
        help="Generate a calibrated .skill-vet.toml config file for the repository.",
    )
    init_p.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Directory where .skill-vet.toml will be written (default: current dir).",
    )
    init_p.add_argument(
        "--fail-on-warning",
        action="store_true",
        help="Enable fail_on_warning = true in generated config.",
    )
    init_p.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing .skill-vet.toml file.",
    )

    exp_p = sub.add_parser("explain", help="List all rules (SV001–SV014) or explain one code.")
    exp_p.add_argument("code", nargs="?", default=None, help="Rule code (e.g. SV001).")

    sub.add_parser("init-ci", help="Print a ready-to-use GitHub Actions workflow snippet.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    raw = list(sys.argv[1:] if argv is None else argv)
    top_level = (
        "check",
        "fix",
        "lock",
        "verify",
        "diff",
        "new",
        "init",
        "badge",
        "explain",
        "init-ci",
        "-h",
        "--help",
        "--version",
    )
    if not raw or raw[0] not in top_level:
        raw = ["check", *raw]

    args = parser.parse_args(raw)

    if args.command == "init-ci":
        sys.stdout.write(_CI_SNIPPET)
        return 0

    if args.command == "diff":
        try:
            dreport = diff_skill_report_files(
                args.before, args.after, max_token_delta=args.max_token_delta
            )
        except ValueError as exc:
            sys.stderr.write(f"Error: {exc}\n")
            return 2
        if args.format == "json":
            rendered = render_diff_json(dreport)
        elif args.format == "markdown":
            rendered = render_diff_markdown(dreport)
        else:
            rendered = render_diff_terminal(dreport)
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered + "\n", encoding="utf-8")
        else:
            sys.stdout.write(rendered + "\n")
        return 1 if (args.fail_on_regression and dreport.has_regressions) else 0

    if args.command == "init":
        root = Path(args.path).expanduser().resolve()
        dest = root / ".skill-vet.toml"
        if dest.exists() and not args.force:
            sys.stderr.write(
                f"Refusing to overwrite existing {dest}. Pass --force to replace it.\n"
            )
            return 1
        baseline = vet_skills(root)
        max_desc = max(
            120,
            max((s.description_tokens for s in baseline.skills), default=0),
        )
        max_lines = max(
            500,
            max((s.body_lines for s in baseline.skills), default=0),
        )
        toml_body = (
            "# Generated by `skill-vet init` — commit this file to enforce skill standards in CI.\n"
            f"# Measured {len(baseline.skills)} skill(s), "
            f"~{baseline.total_frontmatter_tokens:,} startup frontmatter tokens.\n\n"
            f"max_description_tokens = {max_desc}\n"
            f"max_body_lines = {max_lines}\n"
            f"fail_on_warning = {'true' if args.fail_on_warning else 'false'}\n"
            "# ignore_rules = [\"SV009\"]\n"
        )
        dest.write_text(toml_body, encoding="utf-8")
        sys.stdout.write(
            f"Wrote {dest} ({len(baseline.skills)} skill(s) -> "
            f"max_description_tokens={max_desc}, max_body_lines={max_lines}).\n"
        )
        return 0

    if args.command == "new":
        try:
            res = scaffold_skill(
                args.name,
                args.dir,
                description=args.description,
                with_script=args.with_script,
                force=args.force,
            )
        except (ValueError, FileExistsError) as exc:
            sys.stderr.write(f"Error: {exc}\n")
            return 1
        sys.stdout.write(f"Created skill `{res.skill_name}` in {res.skill_dir}:\n")
        for created_file in res.created_files:
            sys.stdout.write(f"  - {created_file}\n")
        return 0

    if args.command == "explain":
        if args.code:
            detail = render_rule_detail(args.code)
            if detail is None:
                sys.stderr.write(f"Unknown rule code: {args.code}\n")
                return 1
            sys.stdout.write(detail + "\n")
        else:
            sys.stdout.write(render_rules_table() + "\n")
        return 0

    if args.command == "lock":
        lock = build_skills_lock(args.path)
        if args.output == "-":
            sys.stdout.write(render_lockfile_json(lock) + "\n")
            return 0
        target_root = Path(args.path).expanduser().resolve()
        base_dir = target_root.parent if target_root.is_file() else target_root
        dest = Path(args.output) if args.output else (base_dir / DEFAULT_LOCKFILE_NAME)
        write_lockfile(lock, dest)
        total_files = sum(len(s.files) for s in lock.skills)
        sys.stdout.write(
            f"Wrote {dest} ({len(lock.skills)} skill(s), {total_files} hashed file(s)).\n"
        )
        return 0

    if args.command == "verify":
        try:
            vreport = verify_skills_lock(args.path, lock_path=args.lock)
        except ValueError as exc:
            sys.stderr.write(f"Error: {exc}\n")
            return 2
        if args.format == "json":
            rendered = render_verify_json(vreport)
        elif args.format == "markdown":
            rendered = render_verify_markdown(vreport)
        elif args.format == "sarif":
            rendered = render_verify_sarif(vreport, version=__version__)
        else:
            rendered = render_verify_terminal(vreport)
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered + "\n", encoding="utf-8")
        else:
            sys.stdout.write(rendered + "\n")
        return 0 if vreport.ok else 1

    if args.command == "fix":
        requested_rules: set[str] | None = None
        if args.rule:
            normalized = {r.upper() for r in args.rule}
            unknown = sorted(normalized - AUTO_FIXABLE_RULES)
            if unknown:
                supported = ", ".join(sorted(AUTO_FIXABLE_RULES))
                sys.stderr.write(
                    f"Non-auto-fixable or unknown rule(s): {', '.join(unknown)}. "
                    f"Supported: {supported}\n"
                )
                return 2
            requested_rules = normalized
        fix_report = fix_skills(args.path, write=args.write, rules=requested_rules)
        rendered = (
            render_fix_json(fix_report)
            if args.format == "json"
            else render_fix_terminal(fix_report, show_diff=args.diff)
        )
        sys.stdout.write(rendered + "\n")
        return 0

    cfg = None if args.no_config else load_project_config(args.path)
    effective_ignore = set(args.ignore_rule) | (set(cfg.ignore_rules) if cfg else set())

    if args.command == "badge":
        report = vet_skills(
            args.path,
            ignore_rules=effective_ignore,
            max_description_tokens=(
                cfg.max_description_tokens if cfg and cfg.max_description_tokens else 120
            ),
            max_body_lines=(cfg.max_body_lines if cfg and cfg.max_body_lines else 500),
        )
        rendered = (
            render_badge_svg(report, label=args.label)
            if args.format == "svg"
            else render_badge_json(report, label=args.label)
        )
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered + "\n", encoding="utf-8")
        else:
            sys.stdout.write(rendered + "\n")
        return 0

    max_desc = (
        args.max_desc_tokens
        if args.max_desc_tokens is not None
        else (cfg.max_description_tokens if cfg and cfg.max_description_tokens else 120)
    )
    max_lines = (
        args.max_body_lines
        if args.max_body_lines is not None
        else (cfg.max_body_lines if cfg and cfg.max_body_lines else 500)
    )
    fail_on_warning = args.fail_on_warning or bool(cfg and cfg.fail_on_warning)

    report = vet_skills(
        args.path,
        ignore_rules=effective_ignore,
        max_description_tokens=max_desc,
        max_body_lines=max_lines,
    )

    if args.format == "json":
        rendered = render_json(report)
    elif args.format == "markdown":
        rendered = render_markdown(report)
    elif args.format == "sarif":
        rendered = render_sarif(report, version=__version__)
    elif args.format == "html":
        rendered = render_html(report, version=__version__)
    else:
        rendered = render_terminal(report)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        sys.stdout.write(rendered + "\n")

    has_err = any(f.severity is Severity.ERROR for f in report.findings)
    has_warn = any(f.severity is Severity.WARNING for f in report.findings)
    if has_err or (fail_on_warning and has_warn):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
