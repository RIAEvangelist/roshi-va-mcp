"""CLI-lockable privacy policy, SSN/bank/PII masking, and human-in-the-loop safety guardrails.

Protects veterans' sensitive medical, financial, and personal records:
  - Masks SSNs (`•••-••-1234`), bank account/routing numbers (`••••5678`), and session/CSRF tokens
    automatically in chat/MCP previews and logs.
  - Enforces a CLI-lockable `privacy_policy.json` (agents cannot weaken or unlock a locked policy).
  - Enforces human-in-the-loop final submission lock: autonomous AI final submission of federal
    VA benefit applications is strictly disabled (`allow_autonomous_final_submit = False`).
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import re
from pathlib import Path
from typing import Any

from .config import ensure_private_dir, get_default_config_dir, tighten_file_permissions


class PolicyLockedError(PermissionError):
    """Raised when an MCP caller tries to modify a CLI-locked VA privacy policy."""


class PolicyViolationError(PermissionError):
    """Raised when an operation violates VA privacy or human-in-the-loop safety rules."""


_SSN_RE = re.compile(r"\b(\d{3})[- ]?(\d{2})[- ]?(\d{4})\b")
_ROUTING_OR_ACCT_KEY_RE = re.compile(
    r"(ssn|social_?security|account_?number|routing_?number|va_?file_?number|token|cookie|secret|password)",
    re.IGNORECASE,
)

DEFAULT_POLICY: dict[str, Any] = {
    "version": 1,
    "locked": False,
    "mask_ssn": True,
    "mask_bank_accounts": True,
    "mask_medical_details_in_logs": True,
    "require_confirm_for_form_save": True,
    "require_confirm_for_secure_message": True,
    "allow_autonomous_final_submit": False,
    "ignore_claim_ids": [],
    "ignore_message_folders": [],
    "ignore_keywords": [],
    "redaction_patterns": [],
    "updated_at": "",
}


def policy_path(state_dir: Path | None = None) -> Path:
    base = ensure_private_dir(Path(state_dir or get_default_config_dir()))
    return base / "privacy_policy.json"


def load_policy(state_dir: Path | None = None) -> dict[str, Any]:
    path = policy_path(state_dir)
    pol = copy.deepcopy(DEFAULT_POLICY)
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                pol.update(raw)
        except Exception:
            pass
    # Hard invariant: autonomous final submission of federal VA claims is NEVER allowed
    pol["allow_autonomous_final_submit"] = False
    return pol


def save_policy(
    updates: dict[str, Any],
    *,
    state_dir: Path | None = None,
    from_cli: bool = False,
) -> dict[str, Any]:
    cur = load_policy(state_dir)
    if cur.get("locked") and not from_cli:
        raise PolicyLockedError(
            "VA privacy policy is CLI-locked. Unlock it locally via `roshi-va-cli privacy unlock`."
        )
    merged = dict(cur)
    for k, v in (updates or {}).items():
        if k == "allow_autonomous_final_submit":
            merged[k] = False
            continue
        if k == "locked" and not from_cli:
            if bool(v) is False:
                raise PolicyLockedError("Only the local CLI may unlock a locked VA privacy policy.")
            merged["locked"] = True
            continue
        if k in DEFAULT_POLICY:
            merged[k] = v
    merged["allow_autonomous_final_submit"] = False
    merged["updated_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    path = policy_path(state_dir)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
    tighten_file_permissions(tmp)
    tmp.replace(path)
    tighten_file_permissions(path)
    return merged


def mask_sensitive_value(value: str, *, keep_last: int = 4) -> str:
    clean = str(value or "").strip()
    if not clean:
        return ""
    digits = re.sub(r"\D", "", clean)
    if len(digits) == 9:
        return f"•••-••-{digits[-4:]}"
    if len(clean) <= keep_last:
        return "•" * len(clean)
    return ("•" * max(4, len(clean) - keep_last)) + clean[-keep_last:]


def sanitize_text(text: str, policy: dict[str, Any] | None = None) -> str:
    pol = policy or DEFAULT_POLICY
    out = str(text or "")
    if pol.get("mask_ssn", True):
        out = _SSN_RE.sub(lambda m: f"•••-••-{m.group(3)}", out)
    for pat in pol.get("redaction_patterns") or []:
        if not pat:
            continue
        try:
            out = re.sub(str(pat), "[REDACTED]", out, flags=re.IGNORECASE)
        except re.error:
            pass
    return out


def sanitize_payload(obj: Any, policy: dict[str, Any] | None = None) -> Any:
    """Recursively mask SSNs, bank numbers, and tokens in nested dicts/lists."""
    pol = policy or DEFAULT_POLICY
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if _ROUTING_OR_ACCT_KEY_RE.search(ks):
                if isinstance(v, bool):
                    cleaned[ks] = v
                elif isinstance(v, (str, int)) and str(v).strip():
                    cleaned[ks] = mask_sensitive_value(str(v))
                elif isinstance(v, dict):
                    cleaned[ks] = sanitize_payload(v, pol)
                else:
                    cleaned[ks] = v
            else:
                cleaned[ks] = sanitize_payload(v, pol)
        return cleaned
    if isinstance(obj, list):
        return [sanitize_payload(item, pol) for item in obj]
    if isinstance(obj, str):
        return sanitize_text(obj, pol)
    return obj


def is_ignored_item(
    *,
    claim_id: str = "",
    folder_name: str = "",
    text: str = "",
    policy: dict[str, Any] | None = None,
) -> bool:
    pol = policy or load_policy()
    if claim_id and str(claim_id) in {str(x) for x in (pol.get("ignore_claim_ids") or [])}:
        return True
    if folder_name and folder_name.strip().lower() in {
        str(x).strip().lower() for x in (pol.get("ignore_message_folders") or [])
    }:
        return True
    low = (text or "").lower()
    for kw in pol.get("ignore_keywords") or []:
        if kw and str(kw).lower() in low:
            return True
    return False
