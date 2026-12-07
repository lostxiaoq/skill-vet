"""Cryptographic SHA-256 supply-chain lockfile & tamper verifier for Agent Skills.

Generates deterministic, git-diffable ``skills.lock.json`` manifests hashing
``SKILL.md`` plus every bundled file under ``scripts/`` and ``bin/`` (including
binary helpers, while pruning VCS/cache directories such as ``.git`` and
``__pycache__``), and verifies installed skills against a committed lockfile.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from skill_vet.scanner import _SKIP_DIRS, _discover_skill_files, _split_frontmatter

LOCKFILE_SCHEMA_VERSION = 1
DEFAULT_LOCKFILE_NAME = "skills.lock.json"


@dataclass(frozen=True)
class SkillLockEntry:
    """Deterministic integrity record for one installed Agent Skill."""

    name: str
    path: str
    tree_sha256: str
    files: dict[str, str]

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "path": self.path,
            "tree_sha256": self.tree_sha256,
            "files": dict(sorted(self.files.items())),
        }


@dataclass(frozen=True)
class SkillLockfile:
    """Versioned lockfile capturing all discovered skills under a root."""

    schema_version: int
    skills: tuple[SkillLockEntry, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": self.schema_version,
            "skills": [s.to_dict() for s in self.skills],
        }


@dataclass(frozen=True)
class DriftItem:
    """Single integrity mismatch detected by ``verify_skills_lock``."""

    kind: str  # "modified" | "added" | "removed"
    skill: str
    path: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {
            "kind": self.kind,
            "skill": self.skill,
            "path": self.path,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class VerifyReport:
    """Verification outcome comparing live skills against a lockfile."""

    root: str
    lockfile: str
    expected_skills: int
    actual_skills: int
    drifts: list[DriftItem] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return len(self.drifts) == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "root": self.root,
            "lockfile": self.lockfile,
            "expected_skills": self.expected_skills,
            "actual_skills": self.actual_skills,
            "drift_count": len(self.drifts),
            "drifts": [d.to_dict() for d in self.drifts],
        }


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _compute_tree_sha256(file_hashes: dict[str, str]) -> str:
    h = hashlib.sha256()
    for rel_path, digest in sorted(file_hashes.items()):
        h.update(f"{rel_path}\0{digest}\n".encode())
    return h.hexdigest()


def _collect_skill_files_for_hash(skill_file: Path) -> list[Path]:
    """Return ``SKILL.md`` plus all bundled files under ``scripts/`` and ``bin/``."""
    skill_dir = skill_file.parent
    collected: list[Path] = [skill_file]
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
                    if item.is_file():
                        collected.append(item)
                except OSError:
                    continue
    return collected


def build_skills_lock(target: str | Path = ".") -> SkillLockfile:
    """Compute a deterministic SHA-256 integrity lockfile for all skills under ``target``."""
    root = Path(target).expanduser().resolve()
    base_dir = root.parent if root.is_file() else root
    skill_files = _discover_skill_files(root)

    entries: list[SkillLockEntry] = []
    for skill_file in skill_files:
        skill_dir = skill_file.parent
        try:
            rel_skill = skill_file.relative_to(base_dir).as_posix()
        except ValueError:
            rel_skill = skill_file.name

        try:
            raw_text = skill_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        _has_fm, meta, _body, _line = _split_frontmatter(raw_text)
        name = meta.get("name", "").strip() or skill_dir.name

        file_hashes: dict[str, str] = {}
        for item in _collect_skill_files_for_hash(skill_file):
            rel_item = item.relative_to(skill_dir).as_posix()
            try:
                file_hashes[rel_item] = _sha256_file(item)
            except OSError:
                continue

        tree_digest = _compute_tree_sha256(file_hashes)
        entries.append(
            SkillLockEntry(
                name=name,
                path=rel_skill,
                tree_sha256=tree_digest,
                files=dict(sorted(file_hashes.items())),
            )
        )

    entries.sort(key=lambda e: (e.path, e.name))
    return SkillLockfile(schema_version=LOCKFILE_SCHEMA_VERSION, skills=tuple(entries))


def render_lockfile_json(lock: SkillLockfile) -> str:
    """Render a ``SkillLockfile`` as canonical, git-diffable JSON."""
    return json.dumps(lock.to_dict(), indent=2, ensure_ascii=False)


def write_lockfile(lock: SkillLockfile, output_path: str | Path) -> Path:
    """Atomically write ``lock`` to ``output_path``."""
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    payload = render_lockfile_json(lock) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".skill-vet-lock-", suffix=".tmp", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.replace(tmp_path, dest)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return dest


def load_lockfile(lock_path: str | Path) -> SkillLockfile:
    """Parse and validate a ``skills.lock.json`` file. Raises ``ValueError`` if invalid."""
    path = Path(lock_path)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to read lockfile {path}: {exc}") from exc

    if not isinstance(raw, dict) or raw.get("schema_version") != LOCKFILE_SCHEMA_VERSION:
        raise ValueError(
            f"Unsupported or invalid lockfile schema_version in {path} "
            f"(expected {LOCKFILE_SCHEMA_VERSION})."
        )
    raw_skills = raw.get("skills")
    if not isinstance(raw_skills, list):
        raise ValueError(f"Lockfile {path} is missing a valid `skills` list.")

    entries: list[SkillLockEntry] = []
    for item in raw_skills:
        if not isinstance(item, dict):
            raise ValueError(f"Malformed skill entry in {path}.")
        name = item.get("name")
        rel_path = item.get("path")
        tree_sha = item.get("tree_sha256")
        files = item.get("files")
        if (
            not isinstance(name, str)
            or not isinstance(rel_path, str)
            or not isinstance(tree_sha, str)
            or not isinstance(files, dict)
            or not all(isinstance(k, str) and isinstance(v, str) for k, v in files.items())
        ):
            raise ValueError(f"Malformed skill integrity fields in {path}.")
        entries.append(
            SkillLockEntry(
                name=name,
                path=rel_path,
                tree_sha256=tree_sha,
                files=dict(sorted(files.items())),
            )
        )

    entries.sort(key=lambda e: (e.path, e.name))
    return SkillLockfile(schema_version=LOCKFILE_SCHEMA_VERSION, skills=tuple(entries))


def verify_skills_lock(
    target: str | Path = ".",
    lock_path: str | Path | None = None,
) -> VerifyReport:
    """Compare live skills under ``target`` against a committed ``skills.lock.json``."""
    root = Path(target).expanduser().resolve()
    base_dir = root.parent if root.is_file() else root
    resolved_lock = Path(lock_path) if lock_path is not None else (base_dir / DEFAULT_LOCKFILE_NAME)

    expected = load_lockfile(resolved_lock)
    actual = build_skills_lock(root)

    exp_by_path = {e.path: e for e in expected.skills}
    act_by_path = {a.path: a for a in actual.skills}

    drifts: list[DriftItem] = []

    for skill_path, exp_entry in sorted(exp_by_path.items()):
        act_entry = act_by_path.get(skill_path)
        if act_entry is None:
            drifts.append(
                DriftItem(
                    kind="removed",
                    skill=exp_entry.name,
                    path=skill_path,
                    detail="Skill listed in lockfile is missing on disk.",
                )
            )
            continue

        if act_entry.tree_sha256 == exp_entry.tree_sha256:
            continue

        # Report file-level changes precisely
        all_files = sorted(set(exp_entry.files) | set(act_entry.files))
        skill_dir_rel = Path(skill_path).parent.as_posix()
        for rel_file in all_files:
            full_rel = rel_file if skill_dir_rel in ("", ".") else f"{skill_dir_rel}/{rel_file}"
            exp_hash = exp_entry.files.get(rel_file)
            act_hash = act_entry.files.get(rel_file)
            if exp_hash is None:
                drifts.append(
                    DriftItem(
                        kind="added",
                        skill=act_entry.name,
                        path=full_rel,
                        detail="Unlocked file added inside skill directory.",
                    )
                )
            elif act_hash is None:
                drifts.append(
                    DriftItem(
                        kind="removed",
                        skill=exp_entry.name,
                        path=full_rel,
                        detail="Locked file was removed from skill directory.",
                    )
                )
            elif exp_hash != act_hash:
                drifts.append(
                    DriftItem(
                        kind="modified",
                        skill=act_entry.name,
                        path=full_rel,
                        detail=(
                            f"SHA-256 mismatch (expected {exp_hash[:12]}…, got {act_hash[:12]}…)."
                        ),
                    )
                )

    for skill_path, act_entry in sorted(act_by_path.items()):
        if skill_path not in exp_by_path:
            drifts.append(
                DriftItem(
                    kind="added",
                    skill=act_entry.name,
                    path=skill_path,
                    detail="Unapproved skill present on disk but absent from lockfile.",
                )
            )

    return VerifyReport(
        root=str(root),
        lockfile=str(resolved_lock),
        expected_skills=len(expected.skills),
        actual_skills=len(actual.skills),
        drifts=drifts,
    )


def render_verify_json(report: VerifyReport) -> str:
    """Serialize ``VerifyReport`` to JSON."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def render_verify_terminal(report: VerifyReport) -> str:
    """Render a crisp terminal verification report."""
    status = "PASS (verified)" if report.ok else f"FAIL ({len(report.drifts)} drift(s))"
    lines = [
        f"skill-vet verify [{status}] — {report.root}",
        (
            f"Lockfile: {report.lockfile} | "
            f"Skills: {report.actual_skills} on disk / {report.expected_skills} locked"
        ),
    ]
    if report.ok:
        lines.append("All skills and bundled scripts match their committed SHA-256 digests.")
        return "\n".join(lines)

    lines.append("")
    for d in report.drifts:
        tag = d.kind.upper().ljust(8)
        lines.append(f"  {tag}  [{d.skill}] {d.path} — {d.detail}")
    lines.append("")
    lines.append("Review unexpected changes or re-run `skill-vet lock` after auditing.")
    return "\n".join(lines)


def render_verify_markdown(report: VerifyReport) -> str:
    """Render a Markdown table summarizing lockfile verification results."""
    badge = "✅ PASS" if report.ok else f"❌ FAIL ({len(report.drifts)} drift(s))"
    lines = [
        f"### skill-vet Supply-Chain Verification — {badge}",
        "",
        f"- **Locked skills**: {report.expected_skills}",
        f"- **On-disk skills**: {report.actual_skills}",
        "",
    ]
    if report.ok:
        lines.append("All skills and bundled scripts match their SHA-256 lockfile digests.")
        return "\n".join(lines)

    lines.append("| Status | Skill | File | Detail |")
    lines.append("|---|---|---|---|")
    for d in report.drifts:
        lines.append(f"| `{d.kind.upper()}` | `{d.skill}` | `{d.path}` | {d.detail} |")
    return "\n".join(lines)


def render_verify_sarif(report: VerifyReport, version: str = "1.2.0") -> str:
    """Serialize ``VerifyReport`` supply-chain drifts as SARIF 2.1.0 for Code Scanning."""
    results: list[dict[str, object]] = []
    for d in report.drifts:
        results.append(
            {
                "ruleId": "SVLOCK",
                "level": "error",
                "message": {
                    "text": (
                        f"Skill `{d.skill}` ({d.kind}): {d.detail} "
                        "Review the diff carefully or re-run `skill-vet lock` if trusted."
                    )
                },
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": d.path}}}],
            }
        )
    rules: list[dict[str, object]] = (
        [
            {
                "id": "SVLOCK",
                "name": "SVLOCK",
                "shortDescription": {"text": "Agent Skill SHA-256 lockfile drift"},
                "help": {
                    "text": (
                        "An installed SKILL.md or bundled script drifted from its pinned "
                        "SHA-256 digest in skills.lock.json."
                    )
                },
                "defaultConfiguration": {"level": "error"},
            }
        ]
        if results
        else []
    )
    payload = {
        "$schema": (
            "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/"
            "sarif-schema-2.1.0.json"
        ),
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "skill-vet (lock)",
                        "version": version,
                        "informationUri": "https://github.com/lostxiaoq/skill-vet",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
