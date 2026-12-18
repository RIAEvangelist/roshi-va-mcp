"""Standalone CLI for Roshi's U.S. Dept. of Veterans Affairs MCP (`roshi-va-cli`).

Supports Hermes, OpenClaw, scripts, and local terminal administration with zero vendor lock-in:
  - `doctor` / `connect` / `sync` / `search` / `export`
  - `form get <form_id>` / `form snapshots`
  - `privacy status | lock | unlock`
  - `hosting status | enable-intranet | disable-intranet | rotate-token | serve | open-dashboard | register`
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, __version__
from .dashboard import serve_dashboard
from .desktop_app import open_dashboard_window
from .hosting import disable_intranet, enable_intranet, get_hosting_status, rotate_token
from .policy import load_policy, save_policy
from .process_identity import apply_current_process_identity
from .roshi_ecosystem import get_ecosystem_status, register_with_server_manager
from .va_api import VABridgeClient
from .vault import VAVault


def _p(obj: Any) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def main(argv: list[str] | None = None) -> int:
    apply_current_process_identity(SERVICE_ID, SERVICE_NAME)
    parser = argparse.ArgumentParser(prog="roshi-va-cli", description="Roshi's U.S. Dept. of Veterans Affairs MCP CLI")
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("doctor", help="Inspect TWiN's Bridge, local vault, privacy policy, and Roshi ecosystem")

    p_conn = sub.add_parser("connect", help="Verify signed-in VA.gov session via TWiN's Bridge")
    p_conn.add_argument("--browser", default="chrome")
    p_conn.add_argument("--profile", default="Default")
    p_conn.add_argument("--account-hint", default="")

    p_sync = sub.add_parser("sync", help="Sync VA.gov records into local SHA-256 FTS5 vault")
    p_sync.add_argument("--modules", nargs="*", default=None)
    p_sync.add_argument("--browser", default="chrome")
    p_sync.add_argument("--profile", default="Default")
    p_sync.add_argument("--account-hint", default="")

    p_search = sub.add_parser("search", help="Search local FTS5 VA vault")
    p_search.add_argument("query", nargs="?", default="")
    p_search.add_argument("--module", default="")
    p_search.add_argument("--limit", type=int, default=30)

    sub.add_parser("export", help="Export SHA-256 verified VA archive bundle")

    p_form = sub.add_parser("form", help="Inspect VA Save-in-Progress forms")
    form_sub = p_form.add_subparsers(dest="form_cmd")
    p_fget = form_sub.add_parser("get", help="Fetch a live in-progress form")
    p_fget.add_argument("form_id", nargs="?", default="21P-527EZ")
    p_fget.add_argument("--profile", default="Default")
    form_sub.add_parser("snapshots", help="List local form backup snapshots")

    p_priv = sub.add_parser("privacy", help="Manage CLI-lockable VA privacy policy")
    priv_sub = p_priv.add_subparsers(dest="priv_cmd")
    priv_sub.add_parser("status")
    priv_sub.add_parser("lock")
    priv_sub.add_parser("unlock")

    p_host = sub.add_parser("hosting", help="Manage Local-Only / Intranet hosting & Studio daemon")
    host_sub = p_host.add_subparsers(dest="host_cmd")
    host_sub.add_parser("status")
    host_sub.add_parser("enable-intranet")
    host_sub.add_parser("disable-intranet")
    host_sub.add_parser("rotate-token")
    host_sub.add_parser("register")
    host_sub.add_parser("open-dashboard")
    p_serve = host_sub.add_parser("serve", help="Run the VA Studio HTTP server")
    p_serve.add_argument("--port", type=int, default=DEFAULT_DASHBOARD_PORT)

    args = parser.parse_args(argv)
    vault = VAVault()

    if args.cmd == "doctor":
        c = VABridgeClient(vault=vault)
        _p(
            {
                "service_id": SERVICE_ID,
                "version": __version__,
                "canonical_url": f"{CANONICAL_URL}/",
                "bridge": c.get_bridge_status(),
                "vault": vault.get_stats(),
                "policy": load_policy(vault.state_dir),
                "hosting": get_hosting_status(vault.state_dir),
                "ecosystem": get_ecosystem_status(),
            }
        )
        return 0

    if args.cmd == "connect":
        c = VABridgeClient(vault=vault, browser_id=args.browser, profile_directory=args.profile, account_hint=args.account_hint)
        _p(c.connect_and_verify())
        return 0

    if args.cmd == "sync":
        c = VABridgeClient(vault=vault, browser_id=args.browser, profile_directory=args.profile, account_hint=args.account_hint)
        _p(c.sync_portal(modules=args.modules))
        return 0

    if args.cmd == "search":
        _p({"query": args.query, "results": vault.search_vault(args.query, module=args.module or None, limit=args.limit)})
        return 0

    if args.cmd == "export":
        _p(vault.export_archive())
        return 0

    if args.cmd == "form":
        if args.form_cmd == "get":
            c = VABridgeClient(vault=vault, profile_directory=args.profile)
            _p(c.get_in_progress_form(form_id=args.form_id))
            return 0
        if args.form_cmd == "snapshots":
            _p({"snapshots": vault.list_form_snapshots()})
            return 0

    if args.cmd == "privacy":
        if args.priv_cmd == "lock":
            _p(save_policy({"locked": True}, state_dir=vault.state_dir, from_cli=True))
            return 0
        if args.priv_cmd == "unlock":
            _p(save_policy({"locked": False}, state_dir=vault.state_dir, from_cli=True))
            return 0
        _p(load_policy(vault.state_dir))
        return 0

    if args.cmd == "hosting":
        if args.host_cmd == "serve":
            serve_dashboard(port=args.port, vault=vault)
            return 0
        if args.host_cmd == "enable-intranet":
            _p(enable_intranet(vault.state_dir))
            return 0
        if args.host_cmd == "disable-intranet":
            _p(disable_intranet(vault.state_dir))
            return 0
        if args.host_cmd == "rotate-token":
            _p(rotate_token(vault.state_dir))
            return 0
        if args.host_cmd == "register":
            _p(register_with_server_manager(port=DEFAULT_DASHBOARD_PORT, auto_start=False))
            return 0
        if args.host_cmd == "open-dashboard":
            _p(open_dashboard_window(port=DEFAULT_DASHBOARD_PORT))
            return 0
        _p(get_hosting_status(vault.state_dir))
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
