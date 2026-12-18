"""Live VA.gov client powered by TWiN's Bridge MV3 with automatic SiS token refresh
and strict human-in-the-loop federal authentication & submission safety.

Architecture:
  - Uses the user's real signed-in Chrome / Edge / Firefox profile via TWiN's Bridge MV3
    (preferring the canonical `twin_bridge_client` with explicit `browser_id`, `profile_directory`,
    and `account_hint`).
  - Automatically refreshes short-lived VA.gov SiS access tokens via
    `POST https://api.va.gov/v0/sign_in/refresh` (`credentials: 'include'`, `X-CSRF-Token`).
  - NEVER automates Login.gov, ID.me, DS Logon, or My HealtheVet passwords, MFA, or CAPTCHAs.
  - NEVER calls final federal benefit submission endpoints (`is_forbidden_autonomous_write`).
  - Supports Shadow DOM VA Design System (`va-*`) web component inspection & interactive filling.
"""

from __future__ import annotations

import base64
import copy
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any

from . import SERVICE_ID
from .config import (
    KNOWN_VA_FORMS,
    VA_API_ORIGIN,
    VA_MY_VA_URL,
    VA_SIGN_IN_URL,
    VA_WEB_ORIGIN,
    is_forbidden_autonomous_write,
)
from .policy import PolicyViolationError, load_policy, sanitize_payload
from .roshi_ecosystem import notify_speech, post_agent_board_event
from .vault import VAVault


def _load_twin_bridge_module() -> Any:
    """Prefer the canonical live TWiN Bridge client on this host, falling back to bundled copy."""
    canonical_dir = Path.home() / ".gemini" / "antigravity" / "scratch" / "twin-bridge" / "native_host"
    if (canonical_dir / "twin_bridge_client.py").is_file():
        if str(canonical_dir) not in sys.path:
            sys.path.insert(0, str(canonical_dir))
        try:
            import twin_bridge_client as tb  # type: ignore

            return tb
        except Exception:
            pass
    from . import twin_bridge_client as tb

    return tb


def _deep_merge(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in (patch or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


class VABridgeClient:
    """Context-safe VA.gov portal controller using TWiN's Bridge MV3."""

    def __init__(
        self,
        *,
        vault: VAVault | None = None,
        browser_id: str = "chrome",
        profile_directory: str = "Default",
        account_hint: str = "",
        account_id: str = "default",
    ) -> None:
        self.vault = vault or VAVault()
        self.account_id = account_id
        saved = self.vault.get_account(account_id) or {}
        self.browser_id = browser_id or saved.get("browser_id") or "chrome"
        self.profile_directory = profile_directory or saved.get("profile_directory") or "Default"
        self.account_hint = account_hint or saved.get("account_hint") or ""

    def get_bridge_status(self) -> dict[str, Any]:
        tb = _load_twin_bridge_module()
        try:
            st = tb.get_twin_bridge_status(mcp_id=SERVICE_ID)
            return {
                "server_manager_online": bool(st.get("server_manager_online")),
                "extension_installed": bool(st.get("extension_installed")),
                "connected": bool(st.get("connected")),
                "sessions": [
                    {
                        "session_id": s.get("session_id"),
                        "browser": s.get("browser"),
                        "profile_directory": s.get("profile_directory"),
                        "profile_email": s.get("profile_email"),
                    }
                    for s in (st.get("sessions") or [])
                ],
            }
        except Exception as exc:
            return {"server_manager_online": False, "extension_installed": False, "connected": False, "error": str(exc)}

    def _with_va_page(
        self,
        url: str,
        *,
        match_prefixes: list[str] | None = None,
        activate: bool = False,
        status_text: str = "Communicating with VA.gov",
        keep_open_if_new: bool = False,
        fn: Any = None,
    ) -> Any:
        tb = _load_twin_bridge_module()
        session = tb.ensure_twin_bridge_session(
            url,
            browser_id=self.browser_id,
            profile_directory=self.profile_directory,
            account_hint=self.account_hint or None,
            mcp_id=SERVICE_ID,
            raise_if_installed=True,
        )
        if not session:
            raise RuntimeError(
                "TWiN's Bridge is offline or not installed. Ensure Roshi Server Manager (https://roshi.servers.local/) "
                "and the TWiN's Bridge browser extension are active."
            )
        client = tb.TwinBridgeClient(
            mcp_id=SERVICE_ID,
            session_id=session["session_id"],
            browser_id=session.get("browser", self.browser_id),
            profile_directory=session.get("profile_directory", self.profile_directory),
        )
        prefixes = match_prefixes or [url, "https://www.va.gov/my-va", "https://www.va.gov/"]
        ctx, page, opened_new = client.open_context_and_page(
            url,
            match_prefixes=prefixes,
            activate=activate,
            service_name="Roshi VA MCP",
            status_text=status_text,
        )
        try:
            return fn(page, opened_new, session)
        finally:
            try:
                page.clear_indicator()
            except Exception:
                pass
            if opened_new and not keep_open_if_new:
                try:
                    page.close()
                except Exception:
                    pass

    def _va_fetch_js(self) -> str:
        """Return reusable browser-side helper that performs credentialed VA API fetch + automatic SiS refresh."""
        return """
        const getHeaders = (extra = {}) => {
            const csrf = localStorage.getItem('csrfToken') || '';
            const h = {'Accept': 'application/json', 'X-Key-Inflection': 'camel', ...extra};
            if (csrf) h['X-CSRF-Token'] = csrf;
            return h;
        };
        const refreshSession = async () => {
            const r = await fetch('https://api.va.gov/v0/sign_in/refresh', {
                method: 'POST', credentials: 'include', mode: 'cors', headers: getHeaders()
            });
            return {ok: r.ok, status: r.status};
        };
        const vaFetch = async (url, opts = {}, retried = false) => {
            const method = (opts.method || 'GET').toUpperCase();
            const extra = method !== 'GET' && opts.body ? {'Content-Type': 'application/json'} : {};
            const r = await fetch(url, {
                method,
                credentials: 'include',
                mode: 'cors',
                headers: getHeaders({...extra, ...(opts.headers || {})}),
                body: opts.body !== undefined ? (typeof opts.body === 'string' ? opts.body : JSON.stringify(opts.body)) : undefined,
            });
            if ((r.status === 401 || r.status === 403) && !retried) {
                const ref = await refreshSession();
                if (ref.ok) {
                    return vaFetch(url, opts, true);
                }
                let errBody = '';
                try { errBody = (await r.text()).slice(0, 240); } catch {}
                return {ok: false, status: r.status, needs_gov_login: true, refresh_status: ref.status, error: errBody};
            }
            if (opts.responseType === 'base64') {
                if (!r.ok) {
                    return {ok: false, status: r.status, error: (await r.text()).slice(0, 240)};
                }
                const buf = await r.arrayBuffer();
                let bin = '';
                const bytes = new Uint8Array(buf);
                const chunk = 0x8000;
                for (let i = 0; i < bytes.length; i += chunk) {
                    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
                }
                return {ok: true, status: r.status, contentType: r.headers.get('content-type') || '', base64: btoa(bin), size: bytes.length};
            }
            let data = null;
            let text = '';
            try { text = await r.text(); data = text ? JSON.parse(text) : null; } catch { data = null; }
            return {ok: r.ok, status: r.status, data, error: r.ok ? '' : text.slice(0, 240)};
        };
        """

    def connect_and_verify(
        self,
        *,
        open_sign_in_if_needed: bool = False,
        target_url: str = VA_MY_VA_URL,
    ) -> dict[str, Any]:
        """Verify live VA.gov session (auto-refreshing SiS token) and record safe metadata in vault."""

        def _run(page: Any, opened_new: bool, session: dict[str, Any]) -> dict[str, Any]:
            js = f"""async () => {{
                {self._va_fetch_js()}
                const u = await vaFetch('{VA_API_ORIGIN}/v0/user');
                if (!u.ok) {{
                    return {{
                        authenticated: false,
                        needs_gov_login: true,
                        status_code: u.status,
                        refresh_status: u.refresh_status || null,
                        error: u.error || 'VA.gov session requires Login.gov or ID.me sign-in',
                        page_url: window.location.href,
                    }};
                }}
                const a = u.data?.data?.attributes || {{}};
                return {{
                    authenticated: true,
                    needs_gov_login: false,
                    page_url: window.location.href,
                    sign_in_service: a.profile?.signIn?.serviceName || '',
                    loa_current: a.profile?.loa?.current || 0,
                    loa_highest: a.profile?.loa?.highest || 0,
                    verified: Boolean(a.profile?.verified),
                    services: a.services || [],
                    in_progress_forms: (a.inProgressForms || []).map(f => ({{
                        form: f.form,
                        last_updated: f.lastUpdated,
                        expires_at: f.metadata?.expiresAt,
                        return_url: f.metadata?.returnUrl || '',
                    }})),
                }};
            }}"""
            res = page.evaluate(js)
            res["browser"] = session.get("browser", self.browser_id)
            res["profile_directory"] = session.get("profile_directory", self.profile_directory)
            res["profile_email"] = session.get("profile_email", self.account_hint)
            return res

        res = self._with_va_page(
            target_url,
            match_prefixes=["https://www.va.gov/pension/", "https://www.va.gov/my-va", "https://www.va.gov/"],
            activate=open_sign_in_if_needed,
            status_text="Verifying VA.gov LOA3 session",
            keep_open_if_new=open_sign_in_if_needed,
            fn=_run,
        )
        if res.get("authenticated"):
            self.vault.upsert_account(
                account_id=self.account_id,
                browser_id=res.get("browser") or self.browser_id,
                profile_directory=res.get("profile_directory") or self.profile_directory,
                account_hint=res.get("profile_email") or self.account_hint,
                sign_in_service=res.get("sign_in_service") or "",
                loa_current=int(res.get("loa_current") or 0),
                loa_highest=int(res.get("loa_highest") or 0),
                services=list(res.get("services") or []),
                verified=True,
            )
            self.vault.log_audit("connect_va_browser", "va.gov", status="authenticated", details={"loa": res.get("loa_current"), "sign_in": res.get("sign_in_service")})
            return {"status": "authenticated", **res}

        # Human-in-the-loop federal auth required (Login.gov / ID.me)
        self.vault.log_audit("connect_va_browser", "va.gov", status="needs_gov_login", details={"browser": res.get("browser"), "profile": res.get("profile_directory")})
        return {
            "status": "needs_gov_login",
            "human_in_the_loop_required": True,
            "sign_in_url": VA_SIGN_IN_URL,
            "message": (
                f"VA.gov session in {res.get('browser', 'chrome')} ({res.get('profile_directory', 'Default')}) "
                "requires interactive federal sign-in via Login.gov or ID.me. Please sign in directly in your browser, "
                "then retry — Roshi's VA MCP never automates federal passwords or MFA."
            ),
            **res,
        }

    def sync_portal(
        self,
        *,
        modules: list[str] | None = None,
    ) -> dict[str, Any]:
        """Sync live VA.gov records into the local SHA-256 SQLite FTS5 vault."""
        all_mods = [
            "profile",
            "claims",
            "appeals",
            "ratings",
            "letters",
            "payments",
            "debts",
            "appointments",
            "secure_messages",
            "forms",
        ]
        wanted = [m.strip().lower() for m in (modules or all_mods) if m.strip()]
        today = dt.date.today()
        appt_start = (today - dt.timedelta(days=180)).isoformat() + "T00:00:00Z"
        appt_end = (today + dt.timedelta(days=365)).isoformat() + "T23:59:59Z"

        def _run(page: Any, opened_new: bool, session: dict[str, Any]) -> dict[str, Any]:
            js = f"""async () => {{
                {self._va_fetch_js()}
                const wanted = new Set({json.dumps(wanted)});
                const out = {{}};
                const u = await vaFetch('{VA_API_ORIGIN}/v0/user');
                if (!u.ok) {{
                    return {{authenticated: false, needs_gov_login: true, status_code: u.status, error: u.error}};
                }}
                out.user = u.data;
                const calls = [];
                if (wanted.has('profile')) calls.push(['service_history', '{VA_API_ORIGIN}/v0/profile/service_history']);
                if (wanted.has('claims')) calls.push(['claims', '{VA_API_ORIGIN}/v0/benefits_claims']);
                if (wanted.has('appeals')) calls.push(['appeals', '{VA_API_ORIGIN}/v0/appeals']);
                if (wanted.has('ratings')) calls.push(['ratings', '{VA_API_ORIGIN}/v0/rated_disabilities']);
                if (wanted.has('letters')) calls.push(['letters', '{VA_API_ORIGIN}/v0/letters_generator']);
                if (wanted.has('payments')) calls.push(['payments', '{VA_API_ORIGIN}/v0/profile/payment_history']);
                if (wanted.has('debts')) {{
                    calls.push(['debts', '{VA_API_ORIGIN}/v0/debts']);
                    calls.push(['medical_copays', '{VA_API_ORIGIN}/v0/medical_copays']);
                }}
                if (wanted.has('appointments')) {{
                    calls.push(['appointments', '{VA_API_ORIGIN}/vaos/v2/appointments?start={appt_start}&end={appt_end}&_include=facilities,clinics']);
                }}
                if (wanted.has('secure_messages')) {{
                    calls.push(['msg_folders', '{VA_API_ORIGIN}/my_health/v1/messaging/folders']);
                    calls.push(['msg_inbox', '{VA_API_ORIGIN}/my_health/v1/messaging/folders/0/messages?page=1&per_page=25']);
                    calls.push(['msg_sent', '{VA_API_ORIGIN}/my_health/v1/messaging/folders/-1/messages?page=1&per_page=25']);
                }}
                for (const [key, ep] of calls) {{
                    out[key] = await vaFetch(ep);
                }}
                if (wanted.has('forms')) {{
                    const ipf = u.data?.data?.attributes?.inProgressForms || [];
                    out.in_progress_forms = {{}};
                    for (const f of ipf) {{
                        const fid = f.form;
                        if (fid) {{
                            out.in_progress_forms[fid] = await vaFetch('{VA_API_ORIGIN}/v0/in_progress_forms/' + encodeURIComponent(fid));
                        }}
                    }}
                }}
                return {{authenticated: true, browser: {json.dumps(session.get("browser", self.browser_id))}, profile_directory: {json.dumps(session.get("profile_directory", self.profile_directory))}, payload: out}};
            }}"""
            return page.evaluate(js)

        res = self._with_va_page(
            VA_MY_VA_URL,
            match_prefixes=["https://www.va.gov/pension/", "https://www.va.gov/my-va", "https://www.va.gov/"],
            activate=False,
            status_text="Syncing VA.gov records into local FTS5 vault",
            fn=_run,
        )
        if not res.get("authenticated"):
            return {
                "status": "needs_gov_login",
                "human_in_the_loop_required": True,
                "sign_in_url": VA_SIGN_IN_URL,
                "error": res.get("error") or "VA.gov session expired; sign in via Login.gov or ID.me.",
            }

        payload = res.get("payload") or {}
        counts: dict[str, int] = {}
        changed_events: list[str] = []

        # 1. Account / Profile metadata
        user_attrs = ((payload.get("user") or {}).get("data") or {}).get("attributes") or {}
        prof = user_attrs.get("profile") or {}
        self.vault.upsert_account(
            account_id=self.account_id,
            browser_id=res.get("browser") or self.browser_id,
            profile_directory=res.get("profile_directory") or self.profile_directory,
            account_hint=self.account_hint,
            sign_in_service=(prof.get("signIn") or {}).get("serviceName") or "",
            loa_current=int((prof.get("loa") or {}).get("current") or 0),
            loa_highest=int((prof.get("loa") or {}).get("highest") or 0),
            services=list(user_attrs.get("services") or []),
            verified=True,
            synced=True,
        )

        # Service History
        sh = payload.get("service_history") or {}
        if sh.get("ok"):
            eps = (((sh.get("data") or {}).get("data") or {}).get("attributes") or {}).get("serviceHistory") or []
            for idx, ep in enumerate(eps):
                branch = ep.get("branchOfService") or "Service Episode"
                bdate = ep.get("beginDate") or ""
                edate = ep.get("endDate") or ""
                self.vault.upsert_record(
                    module="profile",
                    external_id=f"service-{idx}-{bdate}",
                    title=f"Military Service: {branch}",
                    status=ep.get("characterOfDischarge") or "recorded",
                    record_date=bdate,
                    summary=f"{branch} ({bdate} to {edate})",
                    body_text=json.dumps(ep, ensure_ascii=False),
                    metadata=ep,
                    raw=ep,
                    account_id=self.account_id,
                )
            counts["service_history"] = len(eps)

        # 2. Claims
        cl = payload.get("claims") or {}
        if cl.get("ok"):
            items = (cl.get("data") or {}).get("data") or []
            for item in items:
                cid = str(item.get("id") or "")
                a = item.get("attributes") or {}
                ctype = a.get("claimType") or a.get("displayTitle") or "VA Claim"
                status = a.get("status") or ("CLOSED" if a.get("closeDate") else "OPEN")
                cdate = a.get("claimDate") or a.get("claimPhaseDates", {}).get("phaseChangeDate") or ""
                r = self.vault.upsert_record(
                    module="claims",
                    external_id=cid,
                    title=f"{ctype} (#{cid})",
                    status=str(status),
                    record_date=str(cdate),
                    summary=f"Status: {status} · Filed: {a.get('claimDate') or 'n/a'} · Docs needed: {a.get('documentsNeeded')}",
                    body_text=json.dumps(a, ensure_ascii=False),
                    metadata={"claim_type": ctype, "open": not bool(a.get("closeDate")), "documents_needed": a.get("documentsNeeded"), "decision_letter_sent": a.get("decisionLetterSent")},
                    raw=item,
                    account_id=self.account_id,
                )
                if r["changed"] and not r["is_new"]:
                    changed_events.append(f"Claim #{cid} ({ctype}) updated -> {status}")
            counts["claims"] = len(items)

        # 3. Appeals
        ap = payload.get("appeals") or {}
        if ap.get("ok"):
            items = (ap.get("data") or {}).get("data") or []
            for item in items:
                aid = str(item.get("id") or "")
                a = item.get("attributes") or {}
                atype = item.get("type") or "appeal"
                st = (a.get("status") or {}).get("type") or ("ACTIVE" if a.get("active") else "CLOSED")
                r = self.vault.upsert_record(
                    module="appeals",
                    external_id=aid,
                    title=f"{atype.replace('_', ' ').title()} (#{aid})",
                    status=str(st),
                    record_date=str(a.get("updated") or "")[:10],
                    summary=f"Program: {a.get('programArea') or 'va'} · Active: {a.get('active')} · Status: {st}",
                    body_text=json.dumps(a, ensure_ascii=False),
                    metadata={"active": a.get("active"), "program_area": a.get("programArea"), "status": a.get("status")},
                    raw=item,
                    account_id=self.account_id,
                )
                if r["changed"] and not r["is_new"]:
                    changed_events.append(f"Appeal #{aid} updated -> {st}")
            counts["appeals"] = len(items)

        # 4. Disability Ratings
        rt = payload.get("ratings") or {}
        if rt.get("ok"):
            attrs = ((rt.get("data") or {}).get("data") or {}).get("attributes") or {}
            combined = attrs.get("combinedDisabilityRating")
            self.vault.upsert_record(
                module="ratings",
                external_id="combined",
                title=f"Combined VA Disability Rating: {combined}%" if combined is not None else "VA Disability Rating",
                status=f"{combined}%" if combined is not None else "recorded",
                record_date=dt.date.today().isoformat(),
                summary=f"Combined rating: {combined}% · Individual ratings: {len(attrs.get('individualRatings') or [])}",
                body_text=json.dumps(attrs, ensure_ascii=False),
                metadata={"combined_rating": combined, "count": len(attrs.get("individualRatings") or [])},
                raw=attrs,
                account_id=self.account_id,
            )
            for idx, ir in enumerate(attrs.get("individualRatings") or []):
                name = ir.get("diagnosticText") or ir.get("name") or f"Condition #{idx+1}"
                pct = ir.get("ratingPercentage")
                self.vault.upsert_record(
                    module="ratings",
                    external_id=f"cond-{ir.get('disabilityRatingId') or idx}",
                    title=f"{name} ({pct}%)" if pct is not None else str(name),
                    status=str(ir.get("decision") or "rated"),
                    record_date=str(ir.get("effectiveDate") or "")[:10],
                    summary=f"Rating: {pct}% · Decision: {ir.get('decision') or 'n/a'} · Effective: {ir.get('effectiveDate') or 'n/a'}",
                    body_text=json.dumps(ir, ensure_ascii=False),
                    metadata=ir,
                    raw=ir,
                    account_id=self.account_id,
                )
            counts["ratings"] = len(attrs.get("individualRatings") or [])

        # 5. Letters
        lt = payload.get("letters") or {}
        if lt.get("ok"):
            letters = (lt.get("data") or {}).get("letters") or []
            for item in letters:
                ltype = str(item.get("letterType") or item.get("name") or "letter")
                self.vault.upsert_record(
                    module="letters",
                    external_id=ltype,
                    title=str(item.get("name") or ltype),
                    status="available",
                    record_date=dt.date.today().isoformat(),
                    summary=f"Official VA Benefit Letter ({ltype}) available for PDF download",
                    body_text=json.dumps(item, ensure_ascii=False),
                    metadata=item,
                    raw=item,
                    account_id=self.account_id,
                )
            counts["letters"] = len(letters)

        # 6. Payments (read-only!)
        pm = payload.get("payments") or {}
        if pm.get("ok"):
            payments = (((pm.get("data") or {}).get("data") or {}).get("attributes") or {}).get("payments") or []
            for idx, p in enumerate(payments[:100]):
                pdate = str(p.get("payCheckDt") or "")[:10]
                amt = p.get("payCheckAmount") or ""
                ptype = p.get("payCheckType") or "VA Payment"
                pid = str(p.get("paymentId") or f"{pdate}-{idx}")
                self.vault.upsert_record(
                    module="payments",
                    external_id=pid,
                    title=f"{ptype}: {amt}",
                    status=str(p.get("paymentMethod") or "paid"),
                    record_date=pdate,
                    summary=f"{amt} via {p.get('paymentMethod') or 'n/a'} ({p.get('bankName') or 'VA'}) on {pdate}",
                    body_text=json.dumps(p, ensure_ascii=False),
                    metadata={"amount": amt, "type": ptype, "method": p.get("paymentMethod")},
                    raw=p,
                    account_id=self.account_id,
                )
            counts["payments"] = len(payments)

        # 7. Debts & Medical Copays
        db = payload.get("debts") or {}
        if db.get("ok"):
            debts = (db.get("data") or {}).get("debts") or []
            for idx, d in enumerate(debts):
                did = str(d.get("fileNumber") or idx) + f"-{idx}"
                self.vault.upsert_record(
                    module="debts",
                    external_id=did,
                    title=f"VA Debt: {d.get('benefitType') or 'Benefit Debt'}",
                    status=str(d.get("diaryCodeDescription") or "active"),
                    record_date=str(d.get("debtHistory", [{}])[0].get("date") or "")[:10] if d.get("debtHistory") else "",
                    summary=f"Current AR: ${d.get('currentAr', 0)} · Original AR: ${d.get('originalAr', 0)}",
                    body_text=json.dumps(d, ensure_ascii=False),
                    metadata={"current_ar": d.get("currentAr"), "original_ar": d.get("originalAr")},
                    raw=d,
                    account_id=self.account_id,
                )
            counts["debts"] = len(debts)

        # 8. Appointments
        appts = payload.get("appointments") or {}
        if appts.get("ok"):
            items = (appts.get("data") or {}).get("data") or []
            for item in items:
                aid = str(item.get("id") or "")
                a = item.get("attributes") or {}
                start = str(a.get("localStartTime") or a.get("start") or "")
                st = str(a.get("status") or "scheduled")
                kind = str(a.get("kind") or a.get("serviceType") or "VA Appointment")
                clinic = str(a.get("friendlyName") or a.get("serviceName") or a.get("locationId") or "")
                self.vault.upsert_record(
                    module="appointments",
                    external_id=aid,
                    title=f"{kind.title()} — {clinic}" if clinic else f"VA Appointment ({kind})",
                    status=st,
                    record_date=start[:10],
                    summary=f"{start} · Status: {st} · Reason: {a.get('reason') or a.get('comment') or 'n/a'}",
                    body_text=json.dumps(a, ensure_ascii=False),
                    metadata={"start": start, "kind": kind, "clinic": clinic, "status": st},
                    raw=item,
                    account_id=self.account_id,
                )
            counts["appointments"] = len(items)

        # 9. My HealtheVet Secure Messages
        msg_total = 0
        for bucket_key, folder_label in (("msg_inbox", "Inbox"), ("msg_sent", "Sent")):
            mb = payload.get(bucket_key) or {}
            if mb.get("ok"):
                items = (mb.get("data") or {}).get("data") or []
                for item in items:
                    mid = str(item.get("id") or "")
                    a = item.get("attributes") or {}
                    subj = str(a.get("subject") or "(No Subject)")
                    sender = str(a.get("senderName") or "")
                    recip = str(a.get("recipientName") or "")
                    sdate = str(a.get("sentDate") or "")
                    self.vault.upsert_record(
                        module="secure_messages",
                        external_id=mid,
                        title=subj,
                        status=f"{folder_label} · {a.get('readReceipt') or 'synced'}",
                        record_date=sdate[:10],
                        summary=f"[{folder_label}] From: {sender} -> To: {recip} ({sdate[:16]})",
                        body_text=str(a.get("body") or ""),
                        metadata={"folder": folder_label, "sender": sender, "recipient": recip, "category": a.get("category"), "thread_id": a.get("threadId"), "has_attachments": bool(a.get("attachment"))},
                        raw=item,
                        account_id=self.account_id,
                    )
                    msg_total += 1
        counts["secure_messages"] = msg_total

        # 10. Save-in-Progress Forms
        ipf_map = payload.get("in_progress_forms") or {}
        forms_synced = 0
        for fid, fres in ipf_map.items():
            if fres and fres.get("ok") and isinstance(fres.get("data"), dict):
                fdata = fres["data"].get("formData") or {}
                fmeta = fres["data"].get("metadata") or {}
                self.vault.save_form_snapshot(
                    form_id=str(fid),
                    form_data=fdata,
                    metadata=fmeta,
                    return_url=str(fmeta.get("returnUrl") or ""),
                    version=int(fmeta.get("version") or 0),
                    note="portal_sync",
                    account_id=self.account_id,
                )
                forms_synced += 1
        counts["forms"] = forms_synced

        # Trigger watch notifications on genuine changes
        if changed_events:
            summary_msg = "; ".join(changed_events[:3])
            notify_speech(f"Roshi, VA MCP detected updates: {summary_msg}", event_type="info")
            post_agent_board_event(summary_msg, subject="VA.gov Sync Update")

        self.vault.log_audit("sync_va_portal", "va.gov", details={"counts": counts, "changes": len(changed_events)})
        return {
            "status": "synced",
            "synced_counts": counts,
            "changes_detected": changed_events,
            "vault_stats": self.vault.get_stats(),
        }

    def get_in_progress_form(self, form_id: str = "21P-527EZ", *, mask_sensitive: bool = True) -> dict[str, Any]:
        """Fetch live VA Save-in-Progress form JSON via TWiN's Bridge and snapshot it in the local vault."""
        fid = (form_id or "21P-527EZ").strip()
        target_url = KNOWN_VA_FORMS.get(fid, {}).get("url") or VA_MY_VA_URL

        def _run(page: Any, opened_new: bool, session: dict[str, Any]) -> dict[str, Any]:
            js = f"""async () => {{
                {self._va_fetch_js()}
                return await vaFetch('{VA_API_ORIGIN}/v0/in_progress_forms/' + encodeURIComponent({json.dumps(fid)}));
            }}"""
            return page.evaluate(js)

        res = self._with_va_page(
            target_url,
            match_prefixes=[target_url, "https://www.va.gov/pension/", "https://www.va.gov/"],
            activate=False,
            status_text=f"Reading VA Form {fid}",
            fn=_run,
        )
        if not res.get("ok"):
            return {
                "status": "needs_gov_login" if res.get("needs_gov_login") else "error",
                "form_id": fid,
                "http_status": res.get("status"),
                "error": res.get("error") or "Failed to load in-progress form.",
            }

        data = res.get("data") or {}
        form_data = data.get("formData") or {}
        metadata = data.get("metadata") or {}
        snap = self.vault.save_form_snapshot(
            form_id=fid,
            form_data=form_data,
            metadata=metadata,
            return_url=str(metadata.get("returnUrl") or ""),
            version=int(metadata.get("version") or 0),
            note="inspect_form",
            account_id=self.account_id,
        )
        pol = load_policy(self.vault.state_dir)
        returned_form_data = sanitize_payload(form_data, pol) if mask_sensitive else form_data
        return {
            "status": "ok",
            "form_id": fid,
            "title": KNOWN_VA_FORMS.get(fid, {}).get("title") or f"VA Form {fid}",
            "metadata": metadata,
            "form_data_keys": sorted(list(form_data.keys())),
            "form_data": returned_form_data,
            "snapshot": snap,
        }

    def update_in_progress_form(
        self,
        *,
        form_id: str = "21P-527EZ",
        updates: dict[str, Any],
        return_url: str | None = None,
        dry_run: bool = True,
        confirm: bool = False,
        reload_live_tab: bool = True,
    ) -> dict[str, Any]:
        """Safely stage or save updates to a VA Save-in-Progress form (NEVER final-submits!).

        - Always defaults to `dry_run=True` preview.
        - Takes a local SHA-256 backup snapshot BEFORE writing `PUT /v0/in_progress_forms/{form_id}`.
        - Hard-blocks any final claim submission endpoint (`human-in-the-loop` only).
        """
        fid = (form_id or "21P-527EZ").strip()
        endpoint_path = f"/v0/in_progress_forms/{fid}"
        if is_forbidden_autonomous_write("PUT", endpoint_path):
            raise PolicyViolationError("Final submission endpoints are strictly human-in-the-loop.")

        pol = load_policy(self.vault.state_dir)
        target_url = KNOWN_VA_FORMS.get(fid, {}).get("url") or VA_MY_VA_URL

        def _fetch_cur(page: Any, opened_new: bool, session: dict[str, Any]) -> dict[str, Any]:
            js = f"""async () => {{
                {self._va_fetch_js()}
                return await vaFetch('{VA_API_ORIGIN}/v0/in_progress_forms/' + encodeURIComponent({json.dumps(fid)}));
            }}"""
            return page.evaluate(js)

        cur_res = self._with_va_page(
            target_url,
            match_prefixes=[target_url, "https://www.va.gov/pension/", "https://www.va.gov/"],
            activate=False,
            status_text=f"Loading current VA Form {fid} before staging update",
            fn=_fetch_cur,
        )
        if not cur_res.get("ok"):
            return {
                "status": "needs_gov_login" if cur_res.get("needs_gov_login") else "error",
                "form_id": fid,
                "error": cur_res.get("error") or "Could not fetch current form state.",
            }

        cur_payload = cur_res.get("data") or {}
        cur_form_data = cur_payload.get("formData") or {}
        cur_meta = cur_payload.get("metadata") or {}
        merged_form_data = _deep_merge(cur_form_data, updates or {})
        next_meta = copy.deepcopy(cur_meta)
        if return_url:
            next_meta["returnUrl"] = return_url
        next_meta["savedAt"] = int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000)

        diff_keys = sorted(list((updates or {}).keys()))
        if dry_run or not confirm:
            return {
                "status": "dry_run_preview",
                "form_id": fid,
                "would_update_keys": diff_keys,
                "proposed_patch_masked": sanitize_payload(updates or {}, pol),
                "current_return_url": cur_meta.get("returnUrl"),
                "next_return_url": next_meta.get("returnUrl"),
                "human_in_the_loop_notice": (
                    "Preview only. Pass dry_run=False and confirm=True to save this draft in VA Save-in-Progress. "
                    "Final federal submission ALWAYS requires the Veteran to review and click Submit personally."
                ),
            }

        # Snapshot pre-write state locally for instant rollback safety
        pre_snap = self.vault.save_form_snapshot(
            form_id=fid,
            form_data=cur_form_data,
            metadata=cur_meta,
            return_url=str(cur_meta.get("returnUrl") or ""),
            version=int(cur_meta.get("version") or 0),
            note=f"pre_update_backup:{','.join(diff_keys[:6])}",
            account_id=self.account_id,
        )

        body_obj = {
            "formData": merged_form_data,
            "metadata": {
                "version": next_meta.get("version", 0),
                "returnUrl": next_meta.get("returnUrl", "/"),
                "savedAt": next_meta["savedAt"],
                "submission": next_meta.get("submission", {"status": False, "errorMessage": False, "id": False, "timestamp": False, "hasAttemptedSubmit": False}),
            },
        }

        def _put_form(page: Any, opened_new: bool, session: dict[str, Any]) -> dict[str, Any]:
            js = f"""async () => {{
                {self._va_fetch_js()}
                const body = {json.dumps(body_obj)};
                const r = await vaFetch('{VA_API_ORIGIN}/v0/in_progress_forms/' + encodeURIComponent({json.dumps(fid)}), {{
                    method: 'PUT',
                    body,
                }});
                if (r.ok && {json.dumps(bool(reload_live_tab))}) {{
                    const targetReturn = {json.dumps(return_url or "")};
                    if (targetReturn && targetReturn.startsWith('/')) {{
                        const base = {json.dumps(target_url.rstrip("/"))};
                        setTimeout(() => {{ window.location.href = base + targetReturn; }}, 150);
                    }}
                }}
                return r;
            }}"""
            return page.evaluate(js)

        put_res = self._with_va_page(
            target_url,
            match_prefixes=[target_url, "https://www.va.gov/pension/", "https://www.va.gov/"],
            activate=False,
            status_text=f"Saving draft updates to VA Form {fid}",
            fn=_put_form,
        )
        if not put_res.get("ok"):
            return {
                "status": "error",
                "form_id": fid,
                "http_status": put_res.get("status"),
                "error": put_res.get("error") or "VA Save-in-Progress PUT failed.",
                "pre_update_backup": pre_snap,
            }

        post_snap = self.vault.save_form_snapshot(
            form_id=fid,
            form_data=merged_form_data,
            metadata=next_meta,
            return_url=str(next_meta.get("returnUrl") or ""),
            version=int(next_meta.get("version") or 0),
            note=f"saved_update:{','.join(diff_keys[:6])}",
            account_id=self.account_id,
        )
        self.vault.log_audit("update_in_progress_form", fid, details={"updated_keys": diff_keys, "return_url": next_meta.get("returnUrl")})
        return {
            "status": "saved_in_progress",
            "form_id": fid,
            "updated_keys": diff_keys,
            "return_url": next_meta.get("returnUrl"),
            "pre_update_backup": pre_snap,
            "post_update_snapshot": post_snap,
            "human_in_the_loop_notice": "Saved in VA.gov Save-in-Progress. Final submission still requires your personal review & click.",
        }

    def inspect_live_page(self, url: str) -> dict[str, Any]:
        """Inspect a live VA.gov page including VA Design System (`va-*`) web component fields."""

        def _run(page: Any, opened_new: bool, session: dict[str, Any]) -> dict[str, Any]:
            return page.evaluate(
                """() => {
                const headings = Array.from(document.querySelectorAll('h1,h2,h3,legend')).map(e => ({
                    tag: e.tagName, text: (e.innerText || '').trim().slice(0, 140)
                })).filter(x => x.text).slice(0, 20);
                const form = document.querySelector('form') || document.body;
                const fields = Array.from(form.querySelectorAll('va-text-input,va-telephone-input,va-radio,va-radio-option,va-checkbox,va-select,va-memorable-date,va-textarea,input,select,textarea')).map(el => ({
                    tag: el.tagName,
                    id: el.id || '',
                    name: el.getAttribute('name') || '',
                    type: el.getAttribute('type') || '',
                    label: el.getAttribute('label') || '',
                    required: el.hasAttribute('required'),
                    checked: el.checked === true ? true : undefined,
                    value: (el.value !== undefined && el.value !== null && el.getAttribute('type') !== 'password') ? String(el.value).slice(0, 60) : '',
                })).slice(0, 40);
                const buttons = Array.from(form.querySelectorAll('va-button,button')).map(b => ({
                    tag: b.tagName,
                    id: b.id || '',
                    text: (b.getAttribute('text') || b.innerText || '').trim().slice(0, 80),
                    type: b.getAttribute('type') || '',
                    submit: b.hasAttribute('submit'),
                })).filter(x => x.text).slice(0, 20);
                return {
                    url: window.location.href,
                    title: document.title,
                    headings,
                    fields,
                    buttons,
                    text_preview: (document.body.innerText || '').slice(0, 1800),
                };
            }"""
            )

        pol = load_policy(self.vault.state_dir)
        res = self._with_va_page(
            url,
            match_prefixes=[url.split("?")[0], "https://www.va.gov/pension/", "https://www.va.gov/"],
            activate=False,
            status_text="Inspecting live VA.gov page",
            fn=_run,
        )
        return sanitize_payload(res, pol)

    def download_va_letter(self, letter_type: str) -> dict[str, Any]:
        """Download an official VA Benefit Letter PDF into the local SHA-256 vault."""
        ltype = (letter_type or "").strip()
        if not ltype:
            return {"status": "error", "error": "letter_type is required (e.g. 'benefit_summary', 'service_verification')."}

        def _run(page: Any, opened_new: bool, session: dict[str, Any]) -> dict[str, Any]:
            js = f"""async () => {{
                {self._va_fetch_js()}
                return await vaFetch('{VA_API_ORIGIN}/v0/letters_generator/download/' + encodeURIComponent({json.dumps(ltype)}), {{
                    method: 'POST',
                    body: {{}},
                    responseType: 'base64',
                }});
            }}"""
            return page.evaluate(js)

        res = self._with_va_page(
            VA_MY_VA_URL,
            match_prefixes=["https://www.va.gov/records/download-va-letters", "https://www.va.gov/my-va", "https://www.va.gov/"],
            activate=False,
            status_text=f"Downloading VA Letter ({ltype})",
            fn=_run,
        )
        if not res.get("ok") or not res.get("base64"):
            return {
                "status": "needs_gov_login" if res.get("needs_gov_login") else "error",
                "letter_type": ltype,
                "http_status": res.get("status"),
                "error": res.get("error") or "Letter download failed.",
            }
        raw = base64.b64decode(res["base64"])
        stamp = dt.date.today().isoformat()
        safe_slug = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in ltype)
        out_path = self.vault.letters_dir / f"VA-Letter-{safe_slug}-{stamp}.pdf"
        out_path.write_bytes(raw)
        extracted = self._extract_pdf_text(out_path)
        doc = self.vault.add_document(
            doc_id=f"letter-{safe_slug}-{stamp}",
            title=f"VA Official Letter: {ltype.replace('_', ' ').title()} ({stamp})",
            file_path=out_path,
            category="va_letter",
            mime_type="application/pdf",
            extracted_text=extracted,
            metadata={"letter_type": ltype, "downloaded_at": dt.datetime.now(dt.timezone.utc).isoformat()},
            account_id=self.account_id,
        )
        self.vault.log_audit("download_va_letter", ltype, details={"path": str(out_path), "sha256": doc["sha256"]})
        return {"status": "downloaded", "letter_type": ltype, **doc}

    def stage_secure_message_draft(
        self,
        *,
        recipient_id: int,
        subject: str,
        body: str,
        category: str = "OTHER",
        dry_run: bool = True,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Stage a My HealtheVet Secure Message DRAFT (never sends directly without explicit confirmation)."""
        payload = {
            "message_draft": {
                "category": (category or "OTHER").upper(),
                "subject": subject.strip(),
                "body": body.strip(),
                "recipient_id": int(recipient_id),
            }
        }
        if dry_run or not confirm:
            return {
                "status": "dry_run_preview",
                "draft": payload["message_draft"],
                "message": "Preview only. Pass dry_run=False, confirm=True to save this draft in My HealtheVet.",
            }

        def _run(page: Any, opened_new: bool, session: dict[str, Any]) -> dict[str, Any]:
            js = f"""async () => {{
                {self._va_fetch_js()}
                return await vaFetch('{VA_API_ORIGIN}/my_health/v1/messaging/message_drafts', {{
                    method: 'POST',
                    body: {json.dumps(payload)},
                }});
            }}"""
            return page.evaluate(js)

        res = self._with_va_page(
            "https://www.va.gov/my-health/secure-messages/inbox/",
            match_prefixes=["https://www.va.gov/my-health/secure-messages", "https://www.va.gov/"],
            activate=False,
            status_text="Saving My HealtheVet Secure Message Draft",
            fn=_run,
        )
        if not res.get("ok"):
            return {"status": "error", "http_status": res.get("status"), "error": res.get("error")}
        self.vault.log_audit("stage_secure_message_draft", str(recipient_id), details={"subject": subject})
        return {"status": "draft_saved", "response": res.get("data")}

    def import_local_document(
        self,
        *,
        file_path: str,
        title: str = "",
        category: str = "supporting_evidence",
    ) -> dict[str, Any]:
        """Import a local VA letter, DD-214, Blue Button PDF, or clinician letter into the SHA-256 FTS5 vault."""
        src = Path(file_path).expanduser().resolve()
        if not src.is_file():
            return {"status": "error", "error": f"File not found: {src}"}
        raw = src.read_bytes()
        dst = self.vault.docs_dir / src.name
        if dst.resolve() != src:
            dst.write_bytes(raw)
        mime = "application/pdf" if src.suffix.lower() == ".pdf" else "text/plain"
        extracted = self._extract_pdf_text(dst) if mime == "application/pdf" else dst.read_text(encoding="utf-8", errors="ignore")
        doc_id = f"doc-{src.stem}-{len(raw)}"
        doc = self.vault.add_document(
            doc_id=doc_id,
            title=title.strip() or src.name,
            file_path=dst,
            category=category,
            mime_type=mime,
            extracted_text=extracted,
            metadata={"original_name": src.name},
            account_id=self.account_id,
        )
        self.vault.log_audit("import_local_document", src.name, details={"category": category, "sha256": doc["sha256"]})
        return {"status": "imported", **doc}

    @staticmethod
    def _extract_pdf_text(pdf_path: Path) -> str:
        try:
            import fitz  # PyMuPDF

            with fitz.open(str(pdf_path)) as doc:
                return "\n".join(page.get_text("text") for page in doc).strip()
        except Exception:
            return ""
