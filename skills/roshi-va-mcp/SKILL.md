---
name: roshi-va-mcp
description: 100% local U.S. Dept. of Veterans Affairs (VA.gov) MCP powered by TWiN's Bridge MV3 — Claims & Appeals, Disability Ratings, Official Benefit Letters, read-only Payments & Debts, VAOS Appointments, My HealtheVet Secure Messaging, Human-in-the-Loop Save-in-Progress Form Assistant (21P-527EZ), SHA-256 SQLite FTS5 vault, CLI, and Studio dashboard (`https://roshi.va.local/`). Use when connecting VA.gov via TWiN's Bridge, syncing or searching VA records, downloading official VA letters, or assisting with VA Save-in-Progress forms such as VA Form 21P-527EZ.
---

# Roshi's U.S. Dept. of Veterans Affairs MCP (`roshi-va-mcp`)

A 100% local, privacy-first MCP server, standalone CLI (`roshi-va-cli`), SHA-256 SQLite FTS5 vault, and Studio Dashboard (`https://roshi.va.local/`) for **U.S. Department of Veterans Affairs (`va.gov`)** portals — powered by **TWiN's Bridge MV3** with first-class support for **Hermes**, **Antigravity**, **Codex**, **Claude Code**, **VS Code**, and custom local scripts.

## 1. Quick Orientation & Human-in-the-Loop Federal Auth

1. Run `va_doctor()` to verify TWiN's Bridge connectivity, local vault health, privacy policy state, and Roshi ecosystem services.
2. Run `connect_va_browser(browser_id="chrome", profile_directory="Default", account_hint="<email>")` to attach to the user's real signed-in browser profile.
   - Automatically refreshes short-lived VA.gov SiS access tokens via `POST https://api.va.gov/v0/sign_in/refresh` (`credentials: 'include'`).
   - If `status == "needs_gov_login"`, **pause cleanly** and ask the Veteran to sign in interactively via **Login.gov** or **ID.me** in their browser — never automate federal passwords or MFA.

## 2. Sync & Search Local SHA-256 FTS5 Vault

- `sync_va_portal(modules=["profile", "claims", "appeals", "ratings", "letters", "payments", "debts", "appointments", "secure_messages", "forms"])` — pulls live VA.gov data through TWiN's Bridge into `<TWiN/Roshi-MCP>/va/vault/va_vault.db` with automatic SSN & bank account masking and SHA-256 hashing.
- `search_va_vault(query="...", module="")` — instant SQLite FTS5 search across all synced VA records & imported PDFs.
- Targeted readers: `list_claims()`, `list_appeals()`, `get_disability_rating()`, `list_appointments()`, `list_secure_messages()`, `list_letters()`, `list_payments()`.
- `download_va_letter(letter_type="benefit_summary")` — downloads official VA Benefit Letter PDFs directly into the local SHA-256 vault and indexes extracted text.
- `import_va_document(file_path=...)` — vaults local DD-214s, Blue Button PDFs, clinician letters, or VA decision notices with SHA-256 & FTS5 text extraction.
- `export_va_archive()` — exports a masked, SHA-256 verified JSON + Markdown bundle under `<TWiN/Roshi-MCP>/va/exports/`.

## 3. Save-in-Progress Form Assistant (e.g., VA Form 21P-527EZ)

- `get_in_progress_form(form_id="21P-527EZ")` — fetches current Save-in-Progress `formData` & `metadata` (including `returnUrl`), creates a local SHA-256 backup snapshot, and shows completed vs. remaining fields.
- `inspect_live_va_page(url="https://www.va.gov/pension/apply-for-veteran-pension-form-21p-527ez/...")` — inspects live VA Design System (`va-*`) web component fields on the open tab.
- `update_in_progress_form(form_id="21P-527EZ", updates={...}, return_url="...", dry_run=True)` — previews the proposed patch first. Pass `dry_run=False, confirm=True` only after reviewing the facts with the Veteran; automatically backs up the previous state locally before saving.
- **Hard Human-in-the-Loop Invariant**: Autonomous final submission of any federal VA claim or pension application is blocked. Navigate to the Review & Submit step so the Veteran reviews every answer and clicks Submit personally.

## 4. Studio Dashboard, Hosting & Watch Rules

- `open_dashboard()` — opens Roshi's VA Studio at canonical HTTPS URL `https://roshi.va.local/` (default port `8821`, `auto_start=False`).
- `manage_hosting(action="status"|"enable_intranet"|"disable_intranet"|"rotate_token")` — defaults strictly to `local_only` (`127.0.0.1`) with opt-in Bearer-authenticated Intranet (LAN) sharing and offline QR pairing.
- `manage_watch_rules(...)` — configures local watch rules for VA claim status changes, new Secure Messages, or appointment updates (notifying via `roshi-speech-mcp` & `roshi-agent-board-mcp`).
- `manage_privacy_policy(...)` — respects CLI-locked privacy policies (`roshi-va-cli privacy lock | unlock`).
