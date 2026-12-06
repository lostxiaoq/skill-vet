# Contributing to `skill-vet`

1. Keep runtime dependencies at **zero** (pure Python 3.10+ stdlib).
2. Never log or return raw matched secrets (`SV003`).
3. Add focused unit tests in `tests/test_skill_vet.py` and keep `ruff check src tests` clean.

```bash
uv pip install -e ".[dev]"
ruff check src tests
pytest
```
