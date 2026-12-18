"""Configuration, unified OS-native TWiN/Roshi storage paths, and VA.gov safety constants.

Storage Standard (`TWiN/Roshi-MCP`):
  - Windows: `%LOCALAPPDATA%\\TWiN\\Roshi-MCP\\va\\` (`state/`, `vault/`, `exports/`, `logs/`)
  - macOS:   `~/Library/Application Support/TWiN/Roshi-MCP/va/`
  - Linux:   `${XDG_DATA_HOME:-~/.local/share}/TWiN/Roshi-MCP/va/`
  - Shared:  `<root>/shared/` (`auth_preferences.json`, `privacy_patterns.json`, `twin_bridge_auth.json`)
  - Overridable via `TWIN_ROSHI_HOME` or `ROSHI_VA_HOME` (and per-dir env overrides).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from . import CANONICAL_HOSTNAME, DEFAULT_DASHBOARD_PORT

VA_WEB_ORIGIN = "https://www.va.gov"
VA_API_ORIGIN = "https://api.va.gov"
VA_MY_VA_URL = "https://www.va.gov/my-va/"
VA_SIGN_IN_URL = "https://www.va.gov/?next=loginModal"
VA_PENSION_21P_527EZ_URL = "https://www.va.gov/pension/apply-for-veteran-pension-form-21p-527ez/"

# Strictly forbidden autonomous endpoints — final federal VA benefit/claim submissions,
# direct deposit changes, and debt/payment mutations MUST remain human-in-the-loop!
FORBIDDEN_AUTONOMOUS_ENDPOINTS: tuple[str, ...] = (
    "/v0/pension_claims",
    "/v0/disability_compensation_form/submit",
    "/v0/form526",
    "/v0/profile/direct_deposits",
    "/v0/burial_claims",
    "/v0/education_benefits_claims",
    "/v0/health_care_applications",
    "/v0/dependents_applications",
    "/v0/decision_review_evidence",
    "/v0/caregivers_assistance_claims",
    "/v0/form1010cg",
)

# Known VA Save-in-Progress form catalog (for validation & helpful UI labels)
KNOWN_VA_FORMS: dict[str, dict[str, str]] = {
    "21P-527EZ": {
        "title": "Application for Veterans Pension (VA Form 21P-527EZ)",
        "url": "https://www.va.gov/pension/apply-for-veteran-pension-form-21p-527ez/",
        "category": "pension",
    },
    "21-526EZ": {
        "title": "Application for Disability Compensation (VA Form 21-526EZ)",
        "url": "https://www.va.gov/disability/file-disability-claim-form-21-526ez/",
        "category": "disability",
    },
    "10-10D-EXTENDED": {
        "title": "Application for CHAMPVA Benefits (VA Form 10-10d)",
        "url": "https://www.va.gov/family-and-caregiver-benefits/health-and-disability/champva/apply-form-10-10d/",
        "category": "healthcare",
    },
    "10-10CG": {
        "title": "Application for the Program of Comprehensive Assistance for Family Caregivers (PCAFC · VA Form 10-10CG)",
        "url": "https://www.va.gov/forms/10-10cg/apply-comprehensive-family-caregiver-program/",
        "category": "caregiver",
    },
    "10-10EZ": {
        "title": "Application for Health Benefits (VA Form 10-10EZ)",
        "url": "https://www.va.gov/health-care/apply/application/",
        "category": "healthcare",
    },
    "21-686C": {
        "title": "Application Request to Add and/or Remove Dependents (VA Form 21-686c)",
        "url": "https://www.va.gov/view-change-dependents/add-remove-form-21-686c/",
        "category": "dependents",
    },
    "20-0995": {
        "title": "Decision Review Request: Supplemental Claim (VA Form 20-0995)",
        "url": "https://www.va.gov/decision-reviews/supplemental-claim/file-supplemental-claim-form-20-0995/",
        "category": "appeals",
    },
    "20-0996": {
        "title": "Decision Review Request: Higher-Level Review (VA Form 20-0996)",
        "url": "https://www.va.gov/decision-reviews/higher-level-review/request-higher-level-review-form-20-0996/",
        "category": "appeals",
    },
}


def get_twin_roshi_root() -> Path:
    """Return the unified OS-native TWiN/Roshi-MCP shared storage root."""
    override = os.environ.get("TWIN_ROSHI_HOME", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return (Path(local_app) / "TWiN" / "Roshi-MCP").resolve()
    if sys.platform == "darwin":
        return (Path.home() / "Library" / "Application Support" / "TWiN" / "Roshi-MCP").resolve()
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return (Path(xdg) / "TWiN" / "Roshi-MCP").resolve()


def get_shared_dir() -> Path:
    return get_twin_roshi_root() / "shared"


def get_service_root() -> Path:
    override = os.environ.get("ROSHI_VA_HOME", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_twin_roshi_root() / "va"


def get_default_config_dir() -> Path:
    override = os.environ.get("VA_MCP_CONFIG_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "state"


def get_default_vault_dir() -> Path:
    override = os.environ.get("VA_MCP_VAULT_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "vault"


def get_default_exports_dir() -> Path:
    override = os.environ.get("VA_MCP_EXPORTS_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "exports"


def get_default_logs_dir() -> Path:
    override = os.environ.get("VA_MCP_LOGS_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "logs"


DEFAULT_CONFIG_DIR = get_default_config_dir()
DEFAULT_VAULT_DIR = get_default_vault_dir()
DEFAULT_EXPORTS_DIR = get_default_exports_dir()
DEFAULT_LOGS_DIR = get_default_logs_dir()
DEFAULT_PORT = int(os.environ.get("VA_MCP_PORT") or DEFAULT_DASHBOARD_PORT)
DEFAULT_HOSTNAME = CANONICAL_HOSTNAME


def ensure_private_dir(path: Path) -> Path:
    """Create directory if needed and tighten permissions on POSIX (0700)."""
    resolved = Path(path).expanduser().resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(resolved, 0o700)
        except OSError:
            pass
    return resolved


def tighten_file_permissions(path: Path) -> None:
    """Restrict file permissions to owner-only (0600) on POSIX."""
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def is_forbidden_autonomous_write(method: str, path_or_url: str) -> bool:
    """Return True if a write request targets a strictly human-in-the-loop VA endpoint."""
    m = (method or "GET").strip().upper()
    if m in ("GET", "HEAD", "OPTIONS"):
        return False
    low = (path_or_url or "").strip().lower()
    return any(tok in low for tok in FORBIDDEN_AUTONOMOUS_ENDPOINTS)
