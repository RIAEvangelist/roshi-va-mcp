"""FastMCP server for Roshi's U.S. Dept. of Veterans Affairs MCP (`roshi-va-mcp`).

Exposes 100% local, privacy-first VA.gov tools powered by TWiN's Bridge MV3:
  - Diagnostics & Session: `va_doctor`, `connect_va_browser`, `list_accounts`
  - Live Sync & Vault Query: `sync_va_portal`, `search_va_vault`, `list_claims`,
    `list_appeals`, `get_disability_rating`, `list_appointments`, `list_secure_messages`,
    `list_letters`, `list_payments`, `download_va_letter`
  - Save-in-Progress Forms (Human-in-the-Loop): `get_in_progress_form`,
    `update_in_progress_form`, `inspect_live_va_page`, `list_form_snapshots`
  - Secure Messaging & Documents: `stage_secure_message_draft`, `import_va_document`,
    `export_va_archive`
  - Governance & Studio: `manage_watch_rules`, `manage_privacy_policy`,
    `manage_hosting`, `open_dashboard`
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, __version__
from .config import KNOWN_VA_FORMS, VA_MY_VA_URL, VA_SIGN_IN_URL
from .desktop_app import open_dashboard_window
from .hosting import disable_intranet, enable_intranet, get_hosting_status, rotate_token
from .policy import PolicyLockedError, load_policy, save_policy
from .process_identity import apply_current_process_identity
from .roshi_ecosystem import ensure_service_started_via_server_manager, get_ecosystem_status, register_with_server_manager
from .va_api import VABridgeClient
from .vault import VAVault

mcp = FastMCP(SERVICE_ID)
_VAULT = VAVault()


def _j(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False)


def _client(
    *,
    browser_id: str = "chrome",
    profile_directory: str = "Default",
    account_hint: str = "",
    account_id: str = "default",
) -> VABridgeClient:
    return VABridgeClient(
        vault=_VAULT,
        browser_id=browser_id,
        profile_directory=profile_directory,
        account_hint=account_hint,
        account_id=account_id,
    )


@mcp.tool()
def va_doctor() -> str:
    """Run diagnostics on Roshi's VA MCP: TWiN's Bridge connectivity, local vault stats,
    privacy policy state, hosting mode, and sibling Roshi ecosystem services."""
    client = _client()
    return _j(
        {
            "service_id": SERVICE_ID,
            "service_name": SERVICE_NAME,
            "version": __version__,
            "canonical_url": f"{CANONICAL_URL}/",
            "bridge": client.get_bridge_status(),
            "accounts": _VAULT.list_accounts(),
            "vault": _VAULT.get_stats(),
            "policy": load_policy(_VAULT.state_dir),
            "hosting": get_hosting_status(_VAULT.state_dir),
            "ecosystem": get_ecosystem_status(),
            "known_forms": KNOWN_VA_FORMS,
        }
    )


@mcp.tool()
def list_accounts() -> str:
    """List saved VA.gov browser profile bindings and LOA verification metadata (never secrets/cookies)."""
    return _j({"accounts": _VAULT.list_accounts()})


@mcp.tool()
def connect_va_browser(
    browser_id: str = "chrome",
    profile_directory: str = "Default",
    account_hint: str = "",
    target_url: str = VA_MY_VA_URL,
    open_sign_in_if_needed: bool = False,
) -> str:
    """Attach to the user's real signed-in VA.gov browser profile via TWiN's Bridge MV3,
    auto-refresh the SiS token if possible, and verify LOA3 auth. Never automates Login.gov/ID.me passwords or MFA."""
    res = _client(
        browser_id=browser_id,
        profile_directory=profile_directory,
        account_hint=account_hint,
    ).connect_and_verify(
        open_sign_in_if_needed=open_sign_in_if_needed,
        target_url=target_url,
    )
    return _j(res)


@mcp.tool()
def sync_va_portal(
    modules: list[str] | None = None,
    browser_id: str = "chrome",
    profile_directory: str = "Default",
    account_hint: str = "",
) -> str:
    """Sync live VA.gov data into the local SHA-256 SQLite FTS5 vault.
    Modules: profile, claims, appeals, ratings, letters, payments, debts, appointments, secure_messages, forms."""
    res = _client(
        browser_id=browser_id,
        profile_directory=profile_directory,
        account_hint=account_hint,
    ).sync_portal(modules=modules)
    return _j(res)


@mcp.tool()
def search_va_vault(query: str, module: str = "", limit: int = 30) -> str:
    """Full-text FTS5 search across locally synced VA claims, appeals, ratings, letters,
    payments, appointments, secure messages, in-progress forms, and imported documents."""
    results = _VAULT.search_vault(query, module=module or None, limit=limit)
    return _j({"query": query, "count": len(results), "results": results})


@mcp.tool()
def list_claims(limit: int = 50, include_raw: bool = False) -> str:
    """List locally synced VA disability and pension claims."""
    items = _VAULT.list_records(module="claims", limit=limit, include_raw=include_raw)
    return _j({"count": len(items), "claims": items})


@mcp.tool()
def list_appeals(limit: int = 30) -> str:
    """List locally synced VA appeals and decision reviews."""
    items = _VAULT.list_records(module="appeals", limit=limit)
    return _j({"count": len(items), "appeals": items})


@mcp.tool()
def get_disability_rating(limit: int = 40) -> str:
    """Return locally synced VA combined disability rating and rated conditions."""
    items = _VAULT.list_records(module="ratings", limit=limit)
    return _j({"count": len(items), "ratings": items})


@mcp.tool()
def list_appointments(limit: int = 50) -> str:
    """List locally synced VA healthcare appointments (VAOS v2)."""
    items = _VAULT.list_records(module="appointments", limit=limit)
    return _j({"count": len(items), "appointments": items})


@mcp.tool()
def list_secure_messages(limit: int = 50) -> str:
    """List locally synced My HealtheVet Secure Messages."""
    items = _VAULT.list_records(module="secure_messages", limit=limit)
    return _j({"count": len(items), "messages": items})


@mcp.tool()
def list_letters(limit: int = 30) -> str:
    """List available official VA Benefit Letters synced from VA.gov."""
    items = _VAULT.list_records(module="letters", limit=limit)
    return _j({"count": len(items), "letters": items})


@mcp.tool()
def list_payments(limit: int = 50) -> str:
    """List strictly read-only VA benefit payment history and debts synced from VA.gov."""
    payments = _VAULT.list_records(module="payments", limit=limit)
    debts = _VAULT.list_records(module="debts", limit=limit)
    return _j({"payments_count": len(payments), "debts_count": len(debts), "payments": payments, "debts": debts})


@mcp.tool()
def download_va_letter(
    letter_type: str,
    browser_id: str = "chrome",
    profile_directory: str = "Default",
    account_hint: str = "",
) -> str:
    """Download an official VA Benefit Letter PDF (e.g. 'benefit_summary', 'service_verification')
    into the local SHA-256 vault and index its text for FTS5 search."""
    res = _client(
        browser_id=browser_id,
        profile_directory=profile_directory,
        account_hint=account_hint,
    ).download_va_letter(letter_type=letter_type)
    return _j(res)


@mcp.tool()
def get_in_progress_form(
    form_id: str = "21P-527EZ",
    mask_sensitive: bool = True,
    browser_id: str = "chrome",
    profile_directory: str = "Default",
    account_hint: str = "",
) -> str:
    """Read a live VA Save-in-Progress form (such as '21P-527EZ' Veterans Pension or '10-10D-EXTENDED')
    via TWiN's Bridge, snapshot it locally, and return masked form fields & metadata."""
    res = _client(
        browser_id=browser_id,
        profile_directory=profile_directory,
        account_hint=account_hint,
    ).get_in_progress_form(form_id=form_id, mask_sensitive=mask_sensitive)
    return _j(res)


@mcp.tool()
def update_in_progress_form(
    form_id: str,
    updates: dict[str, Any],
    return_url: str = "",
    dry_run: bool = True,
    confirm: bool = False,
    reload_live_tab: bool = True,
    browser_id: str = "chrome",
    profile_directory: str = "Default",
    account_hint: str = "",
) -> str:
    """Stage or save updates to a VA Save-in-Progress form (defaults to dry_run=True preview).
    Takes a SHA-256 local backup snapshot before every save and NEVER clicks final federal Submit."""
    res = _client(
        browser_id=browser_id,
        profile_directory=profile_directory,
        account_hint=account_hint,
    ).update_in_progress_form(
        form_id=form_id,
        updates=updates,
        return_url=return_url or None,
        dry_run=dry_run,
        confirm=confirm,
        reload_live_tab=reload_live_tab,
    )
    return _j(res)


@mcp.tool()
def inspect_live_va_page(
    url: str,
    browser_id: str = "chrome",
    profile_directory: str = "Default",
    account_hint: str = "",
) -> str:
    """Inspect a live VA.gov page (including VA Design System `va-*` web components, headings, and fields)."""
    res = _client(
        browser_id=browser_id,
        profile_directory=profile_directory,
        account_hint=account_hint,
    ).inspect_live_page(url=url)
    return _j(res)


@mcp.tool()
def list_form_snapshots(form_id: str = "", limit: int = 15) -> str:
    """List local SHA-256 backup snapshots saved before/after VA Save-in-Progress form updates."""
    return _j({"snapshots": _VAULT.list_form_snapshots(form_id=form_id or None, limit=limit)})


@mcp.tool()
def stage_secure_message_draft(
    recipient_id: int,
    subject: str,
    body: str,
    category: str = "OTHER",
    dry_run: bool = True,
    confirm: bool = False,
    browser_id: str = "chrome",
    profile_directory: str = "Default",
    account_hint: str = "",
) -> str:
    """Stage a My HealtheVet Secure Message DRAFT (defaults to dry_run=True preview; never sends without explicit review)."""
    res = _client(
        browser_id=browser_id,
        profile_directory=profile_directory,
        account_hint=account_hint,
    ).stage_secure_message_draft(
        recipient_id=recipient_id,
        subject=subject,
        body=body,
        category=category,
        dry_run=dry_run,
        confirm=confirm,
    )
    return _j(res)


@mcp.tool()
def import_va_document(file_path: str, title: str = "", category: str = "supporting_evidence") -> str:
    """Import a local VA PDF/text document (DD-214, Blue Button, doctor letter, VA decision notice)
    into the local SHA-256 FTS5 vault."""
    res = _client().import_local_document(file_path=file_path, title=title, category=category)
    return _j(res)


@mcp.tool()
def export_va_archive(modules: list[str] | None = None, output_dir: str = "") -> str:
    """Export a masked, SHA-256 verified JSON + Markdown VA archive bundle to the local exports directory."""
    res = _VAULT.export_archive(
        modules=modules,
        output_dir=Path(output_dir) if output_dir else None,
    )
    return _j(res)


@mcp.tool()
def manage_watch_rules(
    action: str = "list",
    rule_id: str = "",
    name: str = "",
    module: str = "claims",
    keyword: str = "",
    notify_speech: bool = True,
    notify_board: bool = True,
    board_channel: str = "#announcements",
) -> str:
    """Create, toggle, delete, or list local watch rules for VA claim, appeal, appointment, or message updates."""
    return _j(
        _VAULT.manage_watch_rule(
            action=action,
            rule_id=rule_id,
            name=name,
            module=module,
            keyword=keyword,
            notify_speech=notify_speech,
            notify_board=notify_board,
            board_channel=board_channel,
        )
    )


@mcp.tool()
def manage_privacy_policy(action: str = "get", updates: dict[str, Any] | None = None) -> str:
    """Inspect or update the local VA privacy policy (respects CLI lock and enforces human-in-the-loop submission lock)."""
    if (action or "get").lower() == "get":
        return _j(load_policy(_VAULT.state_dir))
    try:
        updated = save_policy(updates or {}, state_dir=_VAULT.state_dir, from_cli=False)
        return _j({"status": "updated", "policy": updated})
    except PolicyLockedError as exc:
        return _j({"status": "locked", "error": str(exc)})


@mcp.tool()
def manage_hosting(action: str = "status", port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Manage Local-Only vs opt-in Intranet (LAN) hosting, Server Manager registration, and Bearer token rotation."""
    act = (action or "status").strip().lower()
    if act == "enable_intranet":
        return _j(enable_intranet(_VAULT.state_dir, port=port))
    if act == "disable_intranet":
        return _j(disable_intranet(_VAULT.state_dir, port=port))
    if act == "rotate_token":
        return _j(rotate_token(_VAULT.state_dir, port=port))
    if act == "start":
        reg = register_with_server_manager(port=port, auto_start=False)
        st = ensure_service_started_via_server_manager(port=port)
        return _j({"status": "start_requested", "registration": reg, "server_manager": st, "hosting": get_hosting_status(_VAULT.state_dir, port=port)})
    return _j(get_hosting_status(_VAULT.state_dir, port=port))


@mcp.tool()
def open_dashboard(port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Open Roshi's VA Studio desktop app at canonical HTTPS URL `https://roshi.va.local/`."""
    return _j(open_dashboard_window(port=port))


def main() -> None:
    apply_current_process_identity(SERVICE_ID, SERVICE_NAME)
    mcp.run()


if __name__ == "__main__":
    main()
