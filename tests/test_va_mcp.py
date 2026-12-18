"""Unit & integration tests for Roshi's U.S. Dept. of Veterans Affairs MCP (`roshi-va-mcp`)."""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path

import pytest

from va_mcp.config import KNOWN_VA_FORMS, is_forbidden_autonomous_write
from va_mcp.dashboard import start_dashboard_background
from va_mcp.hosting import (
    disable_intranet,
    enable_intranet,
    get_hosting_status,
    rotate_token,
    verify_bearer_token,
)
from va_mcp.policy import (
    PolicyLockedError,
    load_policy,
    mask_sensitive_value,
    sanitize_payload,
    save_policy,
)
from va_mcp.vault import VAVault


def test_forbidden_autonomous_submission_endpoints() -> None:
    assert is_forbidden_autonomous_write("POST", "https://api.va.gov/v0/pension_claims")
    assert is_forbidden_autonomous_write("POST", "https://api.va.gov/v0/disability_compensation_form/submit")
    assert is_forbidden_autonomous_write("PUT", "https://api.va.gov/v0/profile/direct_deposits")
    assert is_forbidden_autonomous_write("POST", "https://api.va.gov/v0/caregivers_assistance_claims")
    assert "10-10CG" in KNOWN_VA_FORMS
    # Reading and Save-in-Progress drafts are allowed
    assert not is_forbidden_autonomous_write("GET", "https://api.va.gov/v0/pension_claims")
    assert not is_forbidden_autonomous_write("PUT", "https://api.va.gov/v0/in_progress_forms/21P-527EZ")
    assert not is_forbidden_autonomous_write("PUT", "https://api.va.gov/v0/in_progress_forms/10-10CG")


def test_privacy_policy_masking_and_cli_lock(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    pol = load_policy(state_dir)
    assert pol["allow_autonomous_final_submit"] is False
    assert pol["mask_ssn"] is True

    # Mask SSN and bank account values cleanly
    assert mask_sensitive_value("123-45-6789") == "•••-••-6789"
    masked = sanitize_payload(
        {
            "veteranSocialSecurityNumber": "123456789",
            "bankAccount": {"routingNumber": "021000021", "accountNumber": "9988776655"},
            "note": "Applicant SSN 123-45-6789 verified.",
        },
        pol,
    )
    assert masked["veteranSocialSecurityNumber"] == "•••-••-6789"
    assert masked["bankAccount"]["accountNumber"].endswith("6655")
    assert "123-45-6789" not in masked["note"]

    # Trying to enable autonomous final submit is always ignored/blocked
    updated = save_policy({"allow_autonomous_final_submit": True, "locked": True}, state_dir=state_dir, from_cli=True)
    assert updated["allow_autonomous_final_submit"] is False
    assert updated["locked"] is True

    # Non-CLI caller cannot modify or unlock a locked policy
    with pytest.raises(PolicyLockedError):
        save_policy({"mask_ssn": False}, state_dir=state_dir, from_cli=False)
    with pytest.raises(PolicyLockedError):
        save_policy({"locked": False}, state_dir=state_dir, from_cli=False)

    # CLI can unlock cleanly
    unlocked = save_policy({"locked": False}, state_dir=state_dir, from_cli=True)
    assert unlocked["locked"] is False


def test_vault_crud_fts5_snapshots_and_export(tmp_path: Path) -> None:
    vault = VAVault(vault_dir=tmp_path / "vault", state_dir=tmp_path / "state")
    acc = vault.upsert_account(
        browser_id="chrome",
        profile_directory="Default",
        sign_in_service="logingov",
        loa_current=3,
        loa_highest=3,
        services=["benefits-claims", "form-save-in-progress"],
        verified=True,
    )
    assert acc["loa_current"] == 3

    r1 = vault.upsert_record(
        module="claims",
        external_id="CLM-1001",
        title="Veterans Pension Claim (#CLM-1001)",
        status="EVIDENCE_GATHERING_REVIEW_DECISION",
        record_date="2026-03-11",
        summary="Intent to file confirmed; awaiting Form 21P-527EZ completion.",
        body_text="Pension claim evidence gathering for Jane Doe SSN 123-45-6789.",
    )
    assert r1["is_new"] is True
    assert len(r1["sha256"]) == 64

    hits = vault.search_vault("pension")
    assert len(hits) >= 1
    assert "123-45-6789" not in hits[0]["body_text"]

    snap = vault.save_form_snapshot(
        form_id="21P-527EZ",
        form_data={"veteranFullName": {"first": "Jane", "last": "Doe"}, "veteranSocialSecurityNumber": "123456789"},
        metadata={"version": 12, "returnUrl": "/review-and-submit"},
        return_url="/review-and-submit",
        version=12,
        note="test_snapshot",
    )
    assert snap["snapshot_id"] == 1
    assert len(vault.list_form_snapshots("21P-527EZ")) == 1

    # Import a local document
    sample_doc = tmp_path / "dd214_sample.txt"
    sample_doc.write_text("Honorable Discharge — Synthetic Test Fixture", encoding="utf-8")
    doc = vault.add_document(
        doc_id="doc-dd214-test",
        title="DD-214 Synthetic Fixture",
        file_path=sample_doc,
        category="service_record",
        mime_type="text/plain",
        extracted_text=sample_doc.read_text(encoding="utf-8"),
    )
    assert len(doc["sha256"]) == 64

    # Watch rules
    w = vault.manage_watch_rule(action="add", name="Claim status watch", module="claims", keyword="decision")
    assert w["rule"]["enabled"] == 1
    assert len(vault.manage_watch_rule(action="list")["rules"]) == 1

    # Export SHA-256 verified archive
    exp = vault.export_archive(output_dir=tmp_path / "exports")
    assert exp["status"] == "exported"
    assert Path(exp["json_path"]).is_file()
    assert Path(exp["manifest_path"]).is_file()
    assert "123-45-6789" not in Path(exp["json_path"]).read_text(encoding="utf-8")


def test_hosting_local_only_and_intranet_bearer_auth(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    st = get_hosting_status(state_dir, port=8821)
    assert st["mode"] == "local_only"
    assert st["bind_host"] == "127.0.0.1"
    assert st["canonical_url"] == "https://roshi.va.local/"

    lan = enable_intranet(state_dir, port=8821)
    assert lan["mode"] == "intranet"
    assert lan["token_configured"] is True
    assert "bearer_token" not in lan  # never leaked in routine status

    cfg = json.loads((state_dir / "hosting.json").read_text(encoding="utf-8"))
    tok1 = cfg["bearer_token"]
    assert verify_bearer_token(tok1, state_dir)
    assert verify_bearer_token(f"Bearer {tok1}", state_dir)

    rotate_token(state_dir, port=8821)
    assert not verify_bearer_token(tok1, state_dir)

    back = disable_intranet(state_dir, port=8821)
    assert back["mode"] == "local_only"


def test_dashboard_http_endpoints(tmp_path: Path) -> None:
    vault = VAVault(vault_dir=tmp_path / "vault", state_dir=tmp_path / "state")
    httpd, port, _ = start_dashboard_background(port=0, vault=vault)
    try:
        for path, expected in (
            ("/api/v1/health", "roshi-va-mcp"),
            ("/api/v1/overview", "https://roshi.va.local/"),
            ("/manifest.webmanifest", "Roshi's VA Studio"),
            ("/sw.js", "Service Worker"),
            ("/", "Roshi's U.S. Dept. of Veterans Affairs MCP"),
        ):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=3) as r:
                assert r.status == 200
                body = r.read().decode("utf-8")
                assert expected in body
    finally:
        httpd.shutdown()
        httpd.server_close()
