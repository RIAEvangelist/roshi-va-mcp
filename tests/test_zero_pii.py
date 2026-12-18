"""Strict Zero-PII & secret hygiene audit for `roshi-va-mcp`."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_PATTERNS = [
    re.compile(r"C:\\Users\\[A-Za-z0-9._-]+\\(?![^\\\n]*<)", re.IGNORECASE),
    re.compile(r"flashevangelist@gmail\.com", re.IGNORECASE),
    re.compile(r"roshiskit@gmail\.com", re.IGNORECASE),
    re.compile(r"rsh_[A-Za-z0-9_-]{20,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
]

SCAN_SUFFIXES = {".py", ".md", ".json", ".toml", ".html", ".yml", ".yaml"}


def test_zero_pii_and_zero_secrets_in_repo() -> None:
    violations: list[str] = []
    for p in REPO_ROOT.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in SCAN_SUFFIXES:
            continue
        if any(part in {".venv", "venv", ".git", "__pycache__", ".pytest_cache"} for part in p.parts):
            continue
        if p.name == "test_zero_pii.py":
            continue
        text = p.read_text(encoding="utf-8", errors="ignore")
        for pat in FORBIDDEN_PATTERNS:
            for m in pat.finditer(text):
                violations.append(f"{p.relative_to(REPO_ROOT)}: matched {pat.pattern!r} -> {m.group(0)!r}")
    assert not violations, "Zero-PII / Secret hygiene violations:\n" + "\n".join(violations)
