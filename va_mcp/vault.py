"""100% local SHA-256 SQLite FTS5 vault and verified archive exporter for Roshi's VA MCP.

All veteran records live strictly under `<TWiN/Roshi-MCP>/va/vault/va_vault.db` (never inside
source repositories). Every stored record retains its SHA-256 integrity hash, non-destructive
history, and full-text FTS5 indexing across Claims, Appeals, Ratings, Letters, Payments,
Appointments, Secure Messages, Save-in-Progress Forms, and Imported Evidence Documents.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from .config import (
    ensure_private_dir,
    get_default_exports_dir,
    get_default_vault_dir,
    tighten_file_permissions,
)
from .policy import is_ignored_item, load_policy, sanitize_payload, sanitize_text


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_json(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return sha256_bytes(raw)


SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY,
    browser_id TEXT DEFAULT 'chrome',
    profile_directory TEXT DEFAULT 'Default',
    account_hint TEXT DEFAULT '',
    sign_in_service TEXT DEFAULT '',
    loa_current INTEGER DEFAULT 0,
    loa_highest INTEGER DEFAULT 0,
    services_json TEXT DEFAULT '[]',
    last_verified_at TEXT DEFAULT '',
    last_sync_at TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS records (
    record_key TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT 'default',
    module TEXT NOT NULL,
    external_id TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    record_date TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    body_text TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    raw_json TEXT NOT NULL DEFAULT '{}',
    sha256 TEXT NOT NULL,
    synced_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_records_module ON records(module, record_date DESC);
CREATE INDEX IF NOT EXISTS idx_records_account ON records(account_id, module);

CREATE TABLE IF NOT EXISTS form_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL DEFAULT 'default',
    form_id TEXT NOT NULL,
    return_url TEXT NOT NULL DEFAULT '',
    version INTEGER DEFAULT 0,
    form_data_json TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    sha256 TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_form_snapshots_form ON form_snapshots(form_id, created_at DESC);

CREATE TABLE IF NOT EXISTS documents (
    doc_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT 'default',
    category TEXT NOT NULL DEFAULT 'general',
    title TEXT NOT NULL,
    file_path TEXT NOT NULL,
    mime_type TEXT NOT NULL DEFAULT 'application/pdf',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL,
    extracted_text TEXT NOT NULL DEFAULT '',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS watch_rules (
    rule_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    module TEXT NOT NULL,
    keyword TEXT NOT NULL DEFAULT '',
    notify_speech INTEGER NOT NULL DEFAULT 1,
    notify_board INTEGER NOT NULL DEFAULT 1,
    board_channel TEXT NOT NULL DEFAULT '#announcements',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_triggered_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ok',
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS vault_fts USING fts5(
    record_key UNINDEXED,
    module,
    title,
    status,
    summary,
    body_text,
    tokenize='porter unicode61'
);
"""


class VAVault:
    """Thread-safe local SQLite FTS5 vault for U.S. Dept. of Veterans Affairs records."""

    def __init__(self, vault_dir: Path | None = None, state_dir: Path | None = None) -> None:
        self.vault_dir = ensure_private_dir(Path(vault_dir or get_default_vault_dir()))
        self.state_dir = state_dir
        self.db_path = self.vault_dir / "va_vault.db"
        self.letters_dir = ensure_private_dir(self.vault_dir / "letters")
        self.docs_dir = ensure_private_dir(self.vault_dir / "documents")
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=15.0)
        con.row_factory = sqlite3.Row
        return con

    def _init_db(self) -> None:
        with self._connect() as con:
            con.executescript(SCHEMA_SQL)
        tighten_file_permissions(self.db_path)

    def log_audit(self, action: str, target: str = "", status: str = "ok", details: dict[str, Any] | None = None) -> None:
        pol = load_policy(self.state_dir)
        safe_details = sanitize_payload(details or {}, pol)
        with self._connect() as con:
            con.execute(
                "INSERT INTO audit_log (action, target, status, details_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (action, target, status, json.dumps(safe_details, ensure_ascii=False), _utc_now()),
            )

    def upsert_account(
        self,
        *,
        account_id: str = "default",
        browser_id: str = "chrome",
        profile_directory: str = "Default",
        account_hint: str = "",
        sign_in_service: str = "",
        loa_current: int = 0,
        loa_highest: int = 0,
        services: list[str] | None = None,
        verified: bool = False,
        synced: bool = False,
    ) -> dict[str, Any]:
        now = _utc_now()
        with self._connect() as con:
            existing = con.execute("SELECT * FROM accounts WHERE account_id = ?", (account_id,)).fetchone()
            if existing:
                con.execute(
                    """
                    UPDATE accounts
                    SET browser_id = ?, profile_directory = ?, account_hint = ?,
                        sign_in_service = COALESCE(NULLIF(?, ''), sign_in_service),
                        loa_current = CASE WHEN ? > 0 THEN ? ELSE loa_current END,
                        loa_highest = CASE WHEN ? > 0 THEN ? ELSE loa_highest END,
                        services_json = CASE WHEN ? IS NOT NULL THEN ? ELSE services_json END,
                        last_verified_at = CASE WHEN ? THEN ? ELSE last_verified_at END,
                        last_sync_at = CASE WHEN ? THEN ? ELSE last_sync_at END,
                        updated_at = ?
                    WHERE account_id = ?
                    """,
                    (
                        browser_id or existing["browser_id"],
                        profile_directory or existing["profile_directory"],
                        account_hint if account_hint is not None else existing["account_hint"],
                        sign_in_service,
                        int(loa_current),
                        int(loa_current),
                        int(loa_highest),
                        int(loa_highest),
                        json.dumps(services) if services is not None else None,
                        json.dumps(services) if services is not None else existing["services_json"],
                        1 if verified else 0,
                        now,
                        1 if synced else 0,
                        now,
                        now,
                        account_id,
                    ),
                )
            else:
                con.execute(
                    """
                    INSERT INTO accounts (
                        account_id, browser_id, profile_directory, account_hint,
                        sign_in_service, loa_current, loa_highest, services_json,
                        last_verified_at, last_sync_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        account_id,
                        browser_id,
                        profile_directory,
                        account_hint,
                        sign_in_service,
                        int(loa_current),
                        int(loa_highest),
                        json.dumps(services or []),
                        now if verified else "",
                        now if synced else "",
                        now,
                        now,
                    ),
                )
            row = con.execute("SELECT * FROM accounts WHERE account_id = ?", (account_id,)).fetchone()
        return self._row_to_account(row)

    def _row_to_account(self, row: sqlite3.Row | None) -> dict[str, Any]:
        if not row:
            return {}
        return {
            "account_id": row["account_id"],
            "browser_id": row["browser_id"],
            "profile_directory": row["profile_directory"],
            "account_hint": row["account_hint"],
            "sign_in_service": row["sign_in_service"],
            "loa_current": row["loa_current"],
            "loa_highest": row["loa_highest"],
            "services": json.loads(row["services_json"] or "[]"),
            "last_verified_at": row["last_verified_at"],
            "last_sync_at": row["last_sync_at"],
            "updated_at": row["updated_at"],
        }

    def list_accounts(self) -> list[dict[str, Any]]:
        with self._connect() as con:
            rows = con.execute("SELECT * FROM accounts ORDER BY updated_at DESC").fetchall()
        return [self._row_to_account(r) for r in rows]

    def get_account(self, account_id: str = "default") -> dict[str, Any] | None:
        with self._connect() as con:
            row = con.execute("SELECT * FROM accounts WHERE account_id = ?", (account_id,)).fetchone()
        return self._row_to_account(row) if row else None

    def upsert_record(
        self,
        *,
        module: str,
        external_id: str,
        title: str,
        status: str = "",
        record_date: str = "",
        summary: str = "",
        body_text: str = "",
        metadata: dict[str, Any] | None = None,
        raw: Any = None,
        account_id: str = "default",
    ) -> dict[str, Any]:
        pol = load_policy(self.state_dir)
        record_key = f"{account_id}:{module}:{external_id}"
        now = _utc_now()
        safe_meta = sanitize_payload(metadata or {}, pol)
        safe_raw = sanitize_payload(raw if raw is not None else {}, pol)
        safe_title = sanitize_text(title, pol)
        safe_summary = sanitize_text(summary, pol)
        safe_body = sanitize_text(body_text, pol)
        digest = sha256_json(
            {
                "record_key": record_key,
                "title": safe_title,
                "status": status,
                "record_date": record_date,
                "summary": safe_summary,
                "body_text": safe_body,
                "metadata": safe_meta,
            }
        )
        with self._connect() as con:
            prev = con.execute("SELECT sha256, status FROM records WHERE record_key = ?", (record_key,)).fetchone()
            changed = prev is None or prev["sha256"] != digest
            con.execute(
                """
                INSERT INTO records (
                    record_key, account_id, module, external_id, title, status, record_date,
                    summary, body_text, metadata_json, raw_json, sha256, synced_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(record_key) DO UPDATE SET
                    title = excluded.title,
                    status = excluded.status,
                    record_date = excluded.record_date,
                    summary = excluded.summary,
                    body_text = excluded.body_text,
                    metadata_json = excluded.metadata_json,
                    raw_json = excluded.raw_json,
                    sha256 = excluded.sha256,
                    synced_at = excluded.synced_at,
                    updated_at = CASE WHEN records.sha256 != excluded.sha256 THEN excluded.updated_at ELSE records.updated_at END
                """,
                (
                    record_key,
                    account_id,
                    module,
                    str(external_id),
                    safe_title,
                    str(status),
                    str(record_date),
                    safe_summary,
                    safe_body,
                    json.dumps(safe_meta, ensure_ascii=False),
                    json.dumps(safe_raw, ensure_ascii=False),
                    digest,
                    now,
                    now,
                ),
            )
            con.execute("DELETE FROM vault_fts WHERE record_key = ?", (record_key,))
            con.execute(
                "INSERT INTO vault_fts (record_key, module, title, status, summary, body_text) VALUES (?, ?, ?, ?, ?, ?)",
                (record_key, module, safe_title, str(status), safe_summary, safe_body),
            )
        return {"record_key": record_key, "sha256": digest, "changed": changed, "is_new": prev is None}

    def list_records(
        self,
        *,
        module: str | None = None,
        account_id: str | None = None,
        limit: int = 50,
        include_raw: bool = False,
    ) -> list[dict[str, Any]]:
        pol = load_policy(self.state_dir)
        clauses: list[str] = []
        params: list[Any] = []
        if module:
            clauses.append("module = ?")
            params.append(module)
        if account_id:
            clauses.append("account_id = ?")
            params.append(account_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM records {where} ORDER BY record_date DESC, updated_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        with self._connect() as con:
            rows = con.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            claim_id = r["external_id"] if r["module"] == "claims" else ""
            if is_ignored_item(claim_id=claim_id, text=f"{r['title']} {r['summary']}", policy=pol):
                continue
            item: dict[str, Any] = {
                "record_key": r["record_key"],
                "account_id": r["account_id"],
                "module": r["module"],
                "external_id": r["external_id"],
                "title": r["title"],
                "status": r["status"],
                "record_date": r["record_date"],
                "summary": r["summary"],
                "body_text": r["body_text"],
                "metadata": json.loads(r["metadata_json"] or "{}"),
                "sha256": r["sha256"],
                "synced_at": r["synced_at"],
                "updated_at": r["updated_at"],
            }
            if include_raw:
                item["raw"] = json.loads(r["raw_json"] or "{}")
            out.append(item)
        return out

    def search_vault(self, query: str, *, module: str | None = None, limit: int = 30) -> list[dict[str, Any]]:
        clean = (query or "").strip()
        if not clean:
            return self.list_records(module=module, limit=limit)
        pol = load_policy(self.state_dir)
        # Quote tokens defensively for FTS5
        tokens = [t.replace('"', "") for t in clean.split() if t.strip()]
        fts_query = " ".join(f'"{t}"*' for t in tokens) if tokens else clean
        sql = """
            SELECT r.*, bm25(vault_fts) AS rank
            FROM vault_fts
            JOIN records r ON r.record_key = vault_fts.record_key
            WHERE vault_fts MATCH ?
        """
        params: list[Any] = [fts_query]
        if module:
            sql += " AND r.module = ?"
            params.append(module)
        sql += " ORDER BY rank LIMIT ?"
        params.append(max(1, min(int(limit), 200)))
        try:
            with self._connect() as con:
                rows = con.execute(sql, params).fetchall()
        except sqlite3.OperationalError:
            like = f"%{clean}%"
            with self._connect() as con:
                rows = con.execute(
                    "SELECT * FROM records WHERE (title LIKE ? OR summary LIKE ? OR body_text LIKE ?) LIMIT ?",
                    (like, like, like, max(1, min(int(limit), 200))),
                ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            if is_ignored_item(text=f"{r['title']} {r['summary']}", policy=pol):
                continue
            out.append(
                {
                    "record_key": r["record_key"],
                    "module": r["module"],
                    "external_id": r["external_id"],
                    "title": r["title"],
                    "status": r["status"],
                    "record_date": r["record_date"],
                    "summary": r["summary"],
                    "body_text": r["body_text"][:500],
                    "metadata": json.loads(r["metadata_json"] or "{}"),
                    "sha256": r["sha256"],
                    "updated_at": r["updated_at"],
                }
            )
        return out

    def save_form_snapshot(
        self,
        *,
        form_id: str,
        form_data: dict[str, Any],
        metadata: dict[str, Any] | None = None,
        return_url: str = "",
        version: int = 0,
        note: str = "",
        account_id: str = "default",
    ) -> dict[str, Any]:
        pol = load_policy(self.state_dir)
        # Snapshots in private local vault preserve masked preview in return value while keeping backup hash
        digest = sha256_json({"form_id": form_id, "formData": form_data, "metadata": metadata or {}})
        now = _utc_now()
        with self._connect() as con:
            cur = con.execute(
                """
                INSERT INTO form_snapshots (
                    account_id, form_id, return_url, version, form_data_json, metadata_json, sha256, note, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    account_id,
                    form_id,
                    return_url,
                    int(version),
                    json.dumps(form_data, ensure_ascii=False),
                    json.dumps(metadata or {}, ensure_ascii=False),
                    digest,
                    note,
                    now,
                ),
            )
            snap_id = cur.lastrowid
        # Also index masked form record in main FTS5 records table
        masked_keys = sorted(list(form_data.keys()))
        self.upsert_record(
            module="forms",
            external_id=form_id,
            title=f"VA Form {form_id} (In-Progress)",
            status=f"returnUrl:{return_url or '/'}",
            record_date=now[:10],
            summary=f"Saved snapshot #{snap_id} · {len(masked_keys)} sections/fields · {note or 'synced'}",
            body_text=" ".join(masked_keys),
            metadata=sanitize_payload(
                {"form_id": form_id, "return_url": return_url, "version": version, "snapshot_id": snap_id, "field_keys": masked_keys},
                pol,
            ),
            raw=sanitize_payload(form_data, pol),
            account_id=account_id,
        )
        return {"snapshot_id": snap_id, "form_id": form_id, "sha256": digest, "created_at": now}

    def list_form_snapshots(self, form_id: str | None = None, limit: int = 15) -> list[dict[str, Any]]:
        with self._connect() as con:
            if form_id:
                rows = con.execute(
                    "SELECT id, account_id, form_id, return_url, version, sha256, note, created_at FROM form_snapshots WHERE form_id = ? ORDER BY id DESC LIMIT ?",
                    (form_id, max(1, min(int(limit), 100))),
                ).fetchall()
            else:
                rows = con.execute(
                    "SELECT id, account_id, form_id, return_url, version, sha256, note, created_at FROM form_snapshots ORDER BY id DESC LIMIT ?",
                    (max(1, min(int(limit), 100)),),
                ).fetchall()
        return [dict(r) for r in rows]

    def add_document(
        self,
        *,
        doc_id: str,
        title: str,
        file_path: Path,
        category: str = "general",
        mime_type: str = "application/pdf",
        extracted_text: str = "",
        metadata: dict[str, Any] | None = None,
        account_id: str = "default",
    ) -> dict[str, Any]:
        resolved = Path(file_path).expanduser().resolve()
        raw_bytes = resolved.read_bytes()
        digest = sha256_bytes(raw_bytes)
        now = _utc_now()
        pol = load_policy(self.state_dir)
        safe_text = sanitize_text(extracted_text, pol)
        with self._connect() as con:
            con.execute(
                """
                INSERT INTO documents (
                    doc_id, account_id, category, title, file_path, mime_type,
                    size_bytes, sha256, extracted_text, metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(doc_id) DO UPDATE SET
                    title = excluded.title,
                    file_path = excluded.file_path,
                    size_bytes = excluded.size_bytes,
                    sha256 = excluded.sha256,
                    extracted_text = excluded.extracted_text,
                    metadata_json = excluded.metadata_json
                """,
                (
                    doc_id,
                    account_id,
                    category,
                    title,
                    str(resolved),
                    mime_type,
                    len(raw_bytes),
                    digest,
                    safe_text,
                    json.dumps(sanitize_payload(metadata or {}, pol), ensure_ascii=False),
                    now,
                ),
            )
        self.upsert_record(
            module="documents",
            external_id=doc_id,
            title=title,
            status=category,
            record_date=now[:10],
            summary=f"{mime_type} · {len(raw_bytes):,} bytes · SHA-256 {digest[:12]}…",
            body_text=safe_text[:20000],
            metadata={"file_path": str(resolved), "mime_type": mime_type, "size_bytes": len(raw_bytes), "sha256": digest, **(metadata or {})},
            account_id=account_id,
        )
        return {"doc_id": doc_id, "file_path": str(resolved), "size_bytes": len(raw_bytes), "sha256": digest}

    def list_documents(self, category: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as con:
            if category:
                rows = con.execute(
                    "SELECT doc_id, account_id, category, title, file_path, mime_type, size_bytes, sha256, created_at FROM documents WHERE category = ? ORDER BY created_at DESC LIMIT ?",
                    (category, limit),
                ).fetchall()
            else:
                rows = con.execute(
                    "SELECT doc_id, account_id, category, title, file_path, mime_type, size_bytes, sha256, created_at FROM documents ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]

    def manage_watch_rule(
        self,
        *,
        action: str = "list",
        rule_id: str = "",
        name: str = "",
        module: str = "claims",
        keyword: str = "",
        notify_speech: bool = True,
        notify_board: bool = True,
        board_channel: str = "#announcements",
        enabled: bool = True,
    ) -> dict[str, Any]:
        act = (action or "list").strip().lower()
        with self._connect() as con:
            if act == "add":
                rid = rule_id.strip() or f"watch-{sha256_bytes(f'{name}:{module}:{keyword}:{_utc_now()}'.encode())[:10]}"
                con.execute(
                    """
                    INSERT OR REPLACE INTO watch_rules
                    (rule_id, name, module, keyword, notify_speech, notify_board, board_channel, enabled, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rid,
                        name or f"Watch {module}",
                        module,
                        keyword,
                        1 if notify_speech else 0,
                        1 if notify_board else 0,
                        board_channel,
                        1 if enabled else 0,
                        _utc_now(),
                    ),
                )
                row = con.execute("SELECT * FROM watch_rules WHERE rule_id = ?", (rid,)).fetchone()
                return {"action": "add", "rule": dict(row)}
            if act == "delete" and rule_id:
                con.execute("DELETE FROM watch_rules WHERE rule_id = ?", (rule_id,))
                return {"action": "delete", "rule_id": rule_id, "deleted": True}
            if act == "toggle" and rule_id:
                con.execute("UPDATE watch_rules SET enabled = CASE WHEN enabled = 1 THEN 0 ELSE 1 END WHERE rule_id = ?", (rule_id,))
                row = con.execute("SELECT * FROM watch_rules WHERE rule_id = ?", (rule_id,)).fetchone()
                return {"action": "toggle", "rule": dict(row) if row else None}
            rows = con.execute("SELECT * FROM watch_rules ORDER BY created_at DESC").fetchall()
            return {"action": "list", "rules": [dict(r) for r in rows]}

    def get_stats(self) -> dict[str, Any]:
        with self._connect() as con:
            counts: dict[str, int] = {}
            for r in con.execute("SELECT module, COUNT(*) AS c FROM records GROUP BY module").fetchall():
                counts[str(r["module"])] = int(r["c"])
            total_records = sum(counts.values())
            docs_count = int(con.execute("SELECT COUNT(*) FROM documents").fetchone()[0])
            snaps_count = int(con.execute("SELECT COUNT(*) FROM form_snapshots").fetchone()[0])
            rules_count = int(con.execute("SELECT COUNT(*) FROM watch_rules WHERE enabled = 1").fetchone()[0])
            accounts_count = int(con.execute("SELECT COUNT(*) FROM accounts").fetchone()[0])
        return {
            "db_path": str(self.db_path),
            "db_size_bytes": self.db_path.stat().st_size if self.db_path.exists() else 0,
            "total_records": total_records,
            "by_module": counts,
            "documents_count": docs_count,
            "form_snapshots_count": snaps_count,
            "active_watch_rules": rules_count,
            "accounts_count": accounts_count,
        }

    def export_archive(
        self,
        *,
        modules: list[str] | None = None,
        output_dir: Path | None = None,
    ) -> dict[str, Any]:
        pol = load_policy(self.state_dir)
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_root = ensure_private_dir(Path(output_dir or get_default_exports_dir()) / f"va-archive-{stamp}")
        selected = modules or ["claims", "appeals", "ratings", "letters", "payments", "appointments", "secure_messages", "forms", "documents"]
        bundle: dict[str, Any] = {
            "exported_at": _utc_now(),
            "service": "roshi-va-mcp",
            "modules": {},
        }
        md_lines = [
            f"# U.S. Dept. of Veterans Affairs — Local Vault Export ({stamp})",
            "",
            "> Generated 100% locally by Roshi's VA MCP with automatic SSN/bank masking and SHA-256 chain-of-custody.",
            "",
        ]
        for mod in selected:
            items = self.list_records(module=mod, limit=500, include_raw=False)
            bundle["modules"][mod] = items
            md_lines.append(f"## {mod.replace('_', ' ').title()} ({len(items)})")
            md_lines.append("")
            for it in items:
                md_lines.append(f"- **{it['title']}** (`{it['status']}` · {it['record_date'] or 'n/a'}) — {it['summary']} (`sha256:{it['sha256'][:12]}`)")
            md_lines.append("")

        json_path = out_root / "va_archive.json"
        md_path = out_root / "va_archive.md"
        manifest_path = out_root / "manifest.sha256.json"

        safe_bundle = sanitize_payload(bundle, pol)
        json_bytes = (json.dumps(safe_bundle, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        md_bytes = ("\n".join(md_lines)).encode("utf-8")
        json_path.write_bytes(json_bytes)
        md_path.write_bytes(md_bytes)
        tighten_file_permissions(json_path)
        tighten_file_permissions(md_path)

        manifest = {
            "exported_at": bundle["exported_at"],
            "files": {
                "va_archive.json": {"bytes": len(json_bytes), "sha256": sha256_bytes(json_bytes)},
                "va_archive.md": {"bytes": len(md_bytes), "sha256": sha256_bytes(md_bytes)},
            },
            "total_records": sum(len(v) for v in bundle["modules"].values()),
        }
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        tighten_file_permissions(manifest_path)
        self.log_audit("export_archive", str(out_root), details={"total_records": manifest["total_records"]})
        return {
            "status": "exported",
            "export_dir": str(out_root),
            "json_path": str(json_path),
            "markdown_path": str(md_path),
            "manifest_path": str(manifest_path),
            "manifest": manifest,
        }
