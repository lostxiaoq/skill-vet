---
name: clean-skill
description: Release checklist workflow for tagging, testing, and verifying open-source Python packages before publishing.
---

# Release Checklist

1. Run `pytest` and `ruff check src tests` to verify all tests and lint checks pass.
2. Update `CHANGELOG.md` and bump the package version in `pyproject.toml`.
3. Create an annotated git tag and verify GitHub Actions CI passes.
