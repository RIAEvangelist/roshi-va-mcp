"""HTTP/HTTPS security regression tests for Roshi's VA MCP."""

from __future__ import annotations

import http.client
import json
from pathlib import Path

import pytest

from va_mcp import dashboard as dash_mod
from va_mcp.dashboard import start_dashboard_background
from va_mcp.hosting import enable_intranet, load_hosting_config
from va_mcp.lan_share import (
    evaluate_http_security,
    is_allowed_host_header,
    is_allowed_request_origin,
)
from va_mcp.vault import VAVault


def _raw_http(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        conn.request(method, path, body=body, headers=dict(headers or {}))
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw
    finally:
        conn.close()


def test_http_security_unit_helpers() -> None:
    assert is_allowed_host_header("127.0.0.1:8821", local_hostname="roshi.va.local") is True
    assert is_allowed_host_header("roshi.va.local", local_hostname="roshi.va.local") is True
    assert is_allowed_host_header("roshi.va.localhost", local_hostname="roshi.va.local") is True
    assert is_allowed_host_header("evil.example:9999", local_hostname="roshi.va.local") is False

    assert is_allowed_request_origin("https://ai.precrisis.ai", path="/api/v1/health", local_hostname="roshi.va.local") is True
    assert is_allowed_request_origin("https://app.bosslibraries.com", path="/api/v1/health", local_hostname="roshi.va.local") is True
    assert is_allowed_request_origin("https://sub.thewizardnexus.com", path="/api/v1/health", local_hostname="roshi.va.local") is True
    assert is_allowed_request_origin("https://ai.precrisis.ai", path="/api/v1/hosting", local_hostname="roshi.va.local") is False
    assert is_allowed_request_origin("https://evil.example", path="/api/v1/health", local_hostname="roshi.va.local") is False

    sec = evaluate_http_security("GET", "/api/v1/health", {"Host": "evil.example:9999"}, local_hostname="roshi.va.local")
    assert sec["allowed"] is False and sec["status"] == 421


def test_va_http_security_live_wrapped_and_native(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ROSHI_SERVER_MANAGER_AUTO_REGISTER", "0")
    vault = VAVault(vault_dir=tmp_path / "vault", state_dir=tmp_path / "state")
    httpd, port, _ = start_dashboard_background(port=0, vault=vault)
    try:
        # 1. Host DNS-rebinding protection -> 421 + nosniff
        st, hdrs, _ = _raw_http(port, "GET", "/api/v1/health", headers={"Host": "evil.example:9999", "Connection": "close"})
        assert st == 421
        assert hdrs.get("x-content-type-options") == "nosniff"

        st_lh, hdr_lh, _ = _raw_http(port, "GET", "/api/v1/health", headers={"Host": "roshi.va.local", "Connection": "close"})
        assert st_lh == 200
        assert hdr_lh.get("x-content-type-options") == "nosniff"

        # 2. Cross-origin / Referer / Sec-Fetch-Site mutating POST -> 403 and NO state mutation
        assert load_hosting_config(vault.state_dir, port=port)["mode"] == "local_only"
        for bad_hdrs in (
            {"Origin": "https://evil.example"},
            {"Referer": "https://evil.example/evil.html"},
            {"Sec-Fetch-Site": "cross-site"},
        ):
            st_c, hdr_c, _ = _raw_http(
                port,
                "POST",
                "/api/v1/hosting",
                headers={
                    "Host": f"127.0.0.1:{port}",
                    "Content-Type": "application/json",
                    "Connection": "close",
                    **bad_hdrs,
                },
                body=json.dumps({"action": "enable_intranet"}).encode("utf-8"),
            )
            assert st_c == 403
            assert hdr_c.get("x-content-type-options") == "nosniff"
            assert load_hosting_config(vault.state_dir, port=port)["mode"] == "local_only"

        # 3. Chrome PNA OPTIONS preflight rejection
        st_pna, hdr_pna, _ = _raw_http(
            port,
            "OPTIONS",
            "/api/v1/health",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": "https://evil.example",
                "Access-Control-Request-Private-Network": "true",
                "Connection": "close",
            },
        )
        assert st_pna == 403
        assert "access-control-allow-origin" not in hdr_pna
        assert "access-control-allow-private-network" not in hdr_pna
        assert hdr_pna.get("x-content-type-options") == "nosniff"

        st_pna_ok, hdr_pna_ok, _ = _raw_http(
            port,
            "OPTIONS",
            "/api/v1/health",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": "https://ai.precrisis.ai",
                "Access-Control-Request-Private-Network": "true",
                "Connection": "close",
            },
        )
        assert st_pna_ok == 204
        assert hdr_pna_ok.get("access-control-allow-origin") == "https://ai.precrisis.ai"
        assert hdr_pna_ok.get("access-control-allow-private-network") == "true"
        assert hdr_pna_ok.get("x-content-type-options") == "nosniff"

        # 4. Valid loopback GET / POST succeeds with nosniff
        st_root, hdr_root, _ = _raw_http(port, "GET", "/", headers={"Host": f"127.0.0.1:{port}", "Connection": "close"})
        assert st_root == 200
        assert hdr_root.get("x-content-type-options") == "nosniff"

        st_ok, hdr_ok, raw_ok = _raw_http(
            port,
            "POST",
            "/api/v1/hosting",
            headers={"Host": f"127.0.0.1:{port}", "Content-Type": "application/json", "Connection": "close"},
            body=json.dumps({"action": "enable_intranet"}).encode("utf-8"),
        )
        assert st_ok == 200
        assert hdr_ok.get("x-content-type-options") == "nosniff"
        assert json.loads(raw_ok)["mode"] == "intranet"

        # 5. LAN Bearer auth continues working in intranet mode
        enable_intranet(vault.state_dir, port=port)
        tok = load_hosting_config(vault.state_dir, port=port)["bearer_token"]
        assert _raw_http(port, "GET", "/api/v1/overview", headers={"Host": f"127.0.0.1:{port}", "X-Forwarded-For": "192.168.1.44", "Connection": "close"})[0] == 401
        st_lan, hdr_lan, _ = _raw_http(
            port,
            "GET",
            "/api/v1/overview",
            headers={
                "Host": f"127.0.0.1:{port}",
                "X-Forwarded-For": "192.168.1.44",
                "Authorization": f"Bearer {tok}",
                "Connection": "close",
            },
        )
        assert st_lan == 200
        assert hdr_lan.get("x-content-type-options") == "nosniff"
    finally:
        httpd.shutdown()
        httpd.server_close()

    # 6. Native unwrapped VAStudioHandler directly enforces 421 / 403 / PNA / nosniff
    monkeypatch.setattr(dash_mod, "wrap_handler_with_lan_share", lambda cls, **kw: cls)
    native_srv, native_port, _ = start_dashboard_background(port=0, vault=vault)
    try:
        assert _raw_http(native_port, "GET", "/api/v1/health", headers={"Host": "evil.example:9999", "Connection": "close"})[0] == 421
        assert (
            _raw_http(
                native_port,
                "OPTIONS",
                "/api/v1/health",
                headers={
                    "Host": f"127.0.0.1:{native_port}",
                    "Origin": "https://evil.example",
                    "Access-Control-Request-Private-Network": "true",
                    "Connection": "close",
                },
            )[0]
            == 403
        )
        st_n, hdr_n, _ = _raw_http(
            native_port, "GET", "/api/v1/health", headers={"Host": f"127.0.0.1:{native_port}", "Connection": "close"}
        )
        assert st_n == 200
        assert hdr_n.get("x-content-type-options") == "nosniff"
    finally:
        native_srv.shutdown()
        native_srv.server_close()
