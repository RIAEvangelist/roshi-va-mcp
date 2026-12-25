"""Zero-Node local Studio Dashboard & REST API for Roshi's U.S. Dept. of Veterans Affairs MCP.

Serves `https://roshi.va.local/` (default port 8821, local-only by default, opt-in Intranet
LAN sharing via `lan_share.py` with offline SVG QR + `#pair=<token>` HMAC cookie).
Features:
  - Midnight-navy (#08101c), metallic gold (#d4a853), sky-cyan (#38bdf8) Roshi Studio theme
  - Animated Zen Mokugyo & padded bai mallet loader (`mokugyo.png` + `mokugyo-mallet.png`)
  - Live VA.gov LOA3 / Login.gov / ID.me session indicator + Sync button
  - Tabs: Overview, Claims & Appeals, Save-in-Progress Forms (21P-527EZ), Appointments,
    Secure Messages, Letters & Payments, Local Vault Search, Hosting & LAN QR, Connect Any AI
  - Canonical PWA manifest (`/manifest.webmanifest`), passthrough `/sw.js`, and local app install
"""

from __future__ import annotations

import json
import mimetypes
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import CANONICAL_HOSTNAME, CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, __version__
from .config import KNOWN_VA_FORMS, VA_SIGN_IN_URL
from .desktop_app import (
    SERVICE_WORKER_JS,
    build_web_manifest,
    get_app_install_status,
    mark_app_install_state,
    open_dashboard_window,
)
from .hosting import (
    disable_intranet,
    enable_intranet,
    get_hosting_status,
    is_loopback_request,
    load_hosting_config,
    rotate_token,
    verify_bearer_token,
)
from .lan_share import bind_http_server_with_fallback, enforce_handler_http_security, wrap_handler_with_lan_share
from .policy import load_policy
from .roshi_ecosystem import get_ecosystem_status, register_with_server_manager
from .va_api import VABridgeClient
from .vault import VAVault

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Roshi's U.S. Dept. of Veterans Affairs Studio</title>
<link rel="icon" type="image/png" href="/assets/logo.png" />
<link rel="manifest" href="/manifest.webmanifest" />
<meta name="theme-color" content="#08101c" />
<style>
:root{
  --bg:#08101c; --bg-elev:#0d192b; --card:#101f35; --card-hover:#152843;
  --border:rgba(212,168,83,.22); --border-cyan:rgba(56,189,248,.28);
  --gold:#d4a853; --gold-soft:#f3d58d; --cyan:#38bdf8; --ok:#34d399; --warn:#fbbf24; --danger:#f87171;
  --text:#e6edf7; --muted:#93a6c2;
}
*{box-sizing:border-box}
html,body{max-inline-size:100%;overflow-x:hidden}
body{margin:0;font-family:'Segoe UI',system-ui,-apple-system,sans-serif;background:radial-gradient(circle at 18% 0%,#122544 0%,var(--bg) 52%);color:var(--text);min-height:100vh}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.skip-link{position:absolute;inset-inline-start:12px;top:-120px;z-index:120;background:var(--gold-soft);color:#08101c;padding:8px 14px;border-radius:9px;font-weight:700;font-size:13px;text-decoration:none}
.skip-link:focus{top:12px}
:focus-visible{outline:2px solid var(--cyan);outline-offset:2px}
a{color:var(--cyan);text-decoration:none}
a:hover{text-decoration:underline}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:14px;padding:12px 20px;background:rgba(8,16,28,.9);border-bottom:1px solid var(--border);backdrop-filter:blur(10px);position:sticky;top:0;z-index:20}
.brand{display:flex;align-items:center;gap:12px}
.brand img{width:40px;height:40px;object-fit:contain;filter:drop-shadow(0 0 10px rgba(212,168,83,.28))}
.brand h1{margin:0;font-size:17px;letter-spacing:.3px;color:var(--gold-soft)}
.brand small{display:block;color:var(--muted);font-size:11.5px}
.top-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.pill{display:inline-flex;align-items:center;gap:6px;padding:5px 11px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--border);background:rgba(16,31,53,.88);color:var(--text)}
.pill.ok{border-color:rgba(52,211,153,.4);color:#6ee7b7}
.pill.warn{border-color:rgba(251,191,36,.45);color:#fde68a}
.pill.cyan{border-color:var(--border-cyan);color:#7dd3fc}
.btn{cursor:pointer;border:1px solid var(--border);background:linear-gradient(180deg,#172c4a,#101f35);color:var(--text);padding:7px 13px;border-radius:9px;font-size:12.5px;font-weight:600;transition:.15s}
.btn:hover{border-color:var(--gold);transform:translateY(-1px)}
.btn.primary{background:linear-gradient(135deg,#c9973b,#d4a853);color:#08101c;border-color:#f3d58d}
.btn.cyan{border-color:var(--border-cyan);color:#bae6fd}
.shell{display:grid;grid-template-columns:230px 1fr;min-height:calc(100vh - 66px)}
.sidebar{border-right:1px solid var(--border);background:rgba(11,22,38,.78);padding:14px 10px;display:flex;flex-direction:column;gap:4px}
.nav-btn{width:100%;text-align:left;background:transparent;border:1px solid transparent;color:var(--muted);padding:9px 12px;border-radius:10px;font-size:13px;font-weight:600;cursor:pointer;display:flex;align-items:center;justify-content:space-between}
.nav-btn:hover{background:rgba(212,168,83,.09);color:var(--text)}
.nav-btn.active{background:rgba(212,168,83,.16);border-color:var(--border);color:var(--gold-soft)}
.nav-count{font-size:11px;background:rgba(56,189,248,.14);color:var(--cyan);padding:2px 7px;border-radius:999px}
.main{padding:20px 24px;max-width:1360px;min-width:0;max-inline-size:100%}
.hero-banner{border:1px solid var(--border);border-radius:16px;overflow:hidden;background:var(--card);margin-bottom:18px;display:grid;grid-template-columns:1.15fr 1fr;align-items:center}
.hero-copy,.panel,.kpi,.row,.row>div,.row-title,.row-sub,.search-bar,pre.code{min-width:0;max-inline-size:100%;overflow-wrap:anywhere}
.hero-copy{padding:18px 22px}
.hero-copy h2{margin:0 0 6px;color:var(--gold-soft);font-size:20px}
.hero-copy p{margin:0 0 12px;color:var(--muted);font-size:13.5px;line-height:1.5}
.hero-art{background:#08101c;display:flex;align-items:center;justify-content:center;padding:8px}
.hero-art img{width:100%;height:auto;max-height:220px;object-fit:contain;border-radius:10px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:12px;margin-bottom:18px}
.kpi{background:var(--card);border:1px solid var(--border);border-radius:13px;padding:14px 16px}
.kpi .label{font-size:11.5px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px}
.kpi .val{font-size:26px;font-weight:700;color:var(--gold-soft);margin-top:4px}
.kpi .sub{font-size:11.5px;color:var(--cyan);margin-top:4px}
.panel{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:16px 18px;margin-bottom:16px}
.panel h3{margin:0 0 12px;color:var(--gold-soft);font-size:15.5px;display:flex;align-items:center;justify-content:space-between;gap:10px}
.list{display:flex;flex-direction:column;gap:9px}
.row{background:rgba(8,16,28,.58);border:1px solid rgba(147,166,194,.16);border-radius:11px;padding:11px 14px;display:flex;justify-content:space-between;gap:12px;align-items:flex-start}
.row-title{font-weight:600;color:var(--text);font-size:13.5px}
.row-sub{color:var(--muted);font-size:12px;margin-top:3px;line-height:1.45}
.tag{font-size:11px;padding:3px 8px;border-radius:999px;border:1px solid var(--border-cyan);color:#bae6fd;white-space:nowrap}
.tag.gold{border-color:var(--border);color:var(--gold-soft)}
.search-bar{display:flex;gap:8px;margin-bottom:14px}
.search-bar input{flex:1;background:#08101c;border:1px solid var(--border);border-radius:9px;padding:9px 12px;color:var(--text);font-size:13.5px}
.tab{display:none}
.tab.active{display:block}
pre.code{background:#060c16;border:1px solid rgba(56,189,248,.22);border-radius:10px;padding:12px;overflow:auto;font-size:12px;color:#cbd5e1}
/* Zen Mokugyo Loader */
.mokugyo-overlay{position:fixed;inset:0;background:rgba(8,16,28,.76);backdrop-filter:blur(5px);display:none;align-items:center;justify-content:center;z-index:60}
.mokugyo-overlay.show{display:flex}
.mokugyo-card{background:#0d192b;border:1px solid var(--border);border-radius:18px;padding:22px 28px;text-align:center;min-width:290px;box-shadow:0 16px 48px rgba(0,0,0,.55)}
.mokugyo-stage{position:relative;width:128px;height:106px;margin:0 auto 10px}
.mokugyo-fish{position:absolute;left:18px;bottom:6px;width:86px;height:auto;animation:mokugyoPulse 1.1s ease-in-out infinite}
.mokugyo-mallet{position:absolute;right:6px;top:6px;width:62px;height:auto;transform-origin:80% 75%;animation:malletTap 1.1s ease-in-out infinite}
.mokugyo-ripple{position:absolute;left:36px;top:24px;width:48px;height:48px;border-radius:50%;border:2px solid rgba(212,168,83,.65);animation:rippleOut 1.1s ease-out infinite}
@keyframes malletTap{0%,100%{transform:rotate(14deg)}35%{transform:rotate(-20deg)}55%{transform:rotate(8deg)}}
@keyframes mokugyoPulse{0%,100%{transform:scale(1)}36%{transform:scale(1.04,.97)}}
@keyframes rippleOut{0%{transform:scale(.5);opacity:0}35%{transform:scale(.7);opacity:.9}100%{transform:scale(1.8);opacity:0}}
.install-modal{position:fixed;right:20px;bottom:20px;background:#0d192b;border:1px solid var(--gold);border-radius:14px;padding:14px 16px;max-width:340px;box-shadow:0 14px 40px rgba(0,0,0,.6);display:none;z-index:45}
.install-modal.show{display:block}
@media(max-width:860px){.shell{grid-template-columns:1fr}.sidebar{flex-direction:row;flex-wrap:wrap;border-right:none;border-bottom:1px solid var(--border)}.nav-btn{width:auto}.hero-banner{grid-template-columns:1fr}.main{padding:16px 14px}}
@media(max-width:520px){.topbar{flex-wrap:wrap;padding:10px 14px}.grid{grid-template-columns:1fr}.panel{padding:14px}.row{flex-direction:column}.search-bar{flex-direction:column}}
</style>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to main content</a>
<header class="topbar">
  <div class="brand">
    <img src="/assets/logo.png" alt="Roshi VA MCP" />
    <div>
      <h1>Roshi's U.S. Dept. of Veterans Affairs MCP</h1>
      <small>100% Local VA.gov Vault · TWiN's Bridge MV3 · Human-in-the-Loop Federal Auth & Forms</small>
    </div>
  </div>
  <div class="top-actions">
    <span id="vaAuthPill" class="pill warn" role="status" aria-live="polite">Checking VA.gov…</span>
    <span id="hostingPill" class="pill cyan" role="status" aria-live="polite">LOCAL ONLY</span>
    <button type="button" class="btn cyan" onclick="verifySession()">Verify VA Session</button>
    <button type="button" class="btn primary" onclick="syncPortal()">Sync VA.gov</button>
  </div>
</header>

<div class="shell">
  <aside class="sidebar" role="tablist" aria-label="VA Studio sections">
    <button type="button" id="nav-overview" role="tab" aria-selected="true" aria-controls="tab-overview" tabindex="0" class="nav-btn active" data-tab="overview" onclick="showTab('overview',this)">Overview</button>
    <button type="button" id="nav-forms" role="tab" aria-selected="false" aria-controls="tab-forms" tabindex="-1" class="nav-btn" data-tab="forms" onclick="showTab('forms',this)">Forms (21P-527EZ) <span id="cnt-forms" class="nav-count">0</span></button>
    <button type="button" id="nav-claims" role="tab" aria-selected="false" aria-controls="tab-claims" tabindex="-1" class="nav-btn" data-tab="claims" onclick="showTab('claims',this)">Claims & Appeals <span id="cnt-claims" class="nav-count">0</span></button>
    <button type="button" id="nav-appointments" role="tab" aria-selected="false" aria-controls="tab-appointments" tabindex="-1" class="nav-btn" data-tab="appointments" onclick="showTab('appointments',this)">Appointments <span id="cnt-appointments" class="nav-count">0</span></button>
    <button type="button" id="nav-messages" role="tab" aria-selected="false" aria-controls="tab-messages" tabindex="-1" class="nav-btn" data-tab="messages" onclick="showTab('messages',this)">Secure Messages <span id="cnt-messages" class="nav-count">0</span></button>
    <button type="button" id="nav-letters" role="tab" aria-selected="false" aria-controls="tab-letters" tabindex="-1" class="nav-btn" data-tab="letters" onclick="showTab('letters',this)">Letters & Payments <span id="cnt-letters" class="nav-count">0</span></button>
    <button type="button" id="nav-search" role="tab" aria-selected="false" aria-controls="tab-search" tabindex="-1" class="nav-btn" data-tab="search" onclick="showTab('search',this)">FTS5 Vault Search</button>
    <button type="button" id="nav-hosting" role="tab" aria-selected="false" aria-controls="tab-hosting" tabindex="-1" class="nav-btn" data-tab="hosting" onclick="showTab('hosting',this)">Hosting & LAN QR</button>
    <button type="button" id="nav-connect" role="tab" aria-selected="false" aria-controls="tab-connect" tabindex="-1" class="nav-btn" data-tab="connect" onclick="showTab('connect',this)">Connect Any AI</button>
  </aside>

  <main id="main-content" tabindex="-1" class="main">
    <section id="tab-overview" role="tabpanel" aria-labelledby="nav-overview" class="tab active">
      <div class="hero-banner">
        <div class="hero-copy">
          <h2>Local Sanctuary for Your VA Benefits & Healthcare</h2>
          <p>Sync VA.gov claims, appeals, disability ratings, official benefit letters, payment history, VAOS appointments, My HealtheVet secure messages, and Save-in-Progress forms (including VA Form 21P-527EZ) directly through your signed-in browser via TWiN's Bridge MV3 — with automatic SSN/bank masking and strict human-in-the-loop federal sign-in & final submission.</p>
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            <a class="btn primary" href="https://www.va.gov/my-va/" target="_blank" rel="noopener">Open My VA</a>
            <a class="btn cyan" href="https://www.va.gov/pension/apply-for-veteran-pension-form-21p-527ez/" target="_blank" rel="noopener">Open Form 21P-527EZ</a>
            <button class="btn" onclick="exportArchive()">Export SHA-256 Archive</button>
          </div>
        </div>
        <div class="hero-art">
          <img src="/assets/roshi-va-mcp-header.png" alt="Roshi's VA MCP Sanctuary" />
        </div>
      </div>

      <div class="grid">
        <div class="kpi"><div class="label">Vaulted Records</div><div id="kpi-total" class="val">0</div><div class="sub">SHA-256 SQLite FTS5</div></div>
        <div class="kpi"><div class="label">Claims & Appeals</div><div id="kpi-claims" class="val">0</div><div class="sub">Benefits & Decision Reviews</div></div>
        <div class="kpi"><div class="label">In-Progress Forms</div><div id="kpi-forms" class="val">0</div><div class="sub">Human-in-the-Loop Safe</div></div>
        <div class="kpi"><div class="label">Appointments</div><div id="kpi-appts" class="val">0</div><div class="sub">VAOS v2 Schedule</div></div>
        <div class="kpi"><div class="label">Secure Messages</div><div id="kpi-msgs" class="val">0</div><div class="sub">My HealtheVet</div></div>
      </div>

      <div class="panel">
        <h3>Safety & Privacy Guardrails <span class="tag gold">Human-in-the-Loop Locked</span></h3>
        <div class="list" id="safetyList"></div>
      </div>
    </section>

    <section id="tab-forms" role="tabpanel" aria-labelledby="nav-forms" class="tab">
      <div class="panel">
        <h3>VA Save-in-Progress Forms & Snapshots <button class="btn cyan" onclick="syncPortal(['forms'])">Refresh Forms</button></h3>
        <div class="list" id="formsList"></div>
      </div>
    </section>

    <section id="tab-claims" role="tabpanel" aria-labelledby="nav-claims" class="tab">
      <div class="panel">
        <h3>Disability Ratings, Claims & Appeals <button class="btn cyan" onclick="syncPortal(['claims','appeals','ratings'])">Sync Claims</button></h3>
        <div class="list" id="claimsList"></div>
      </div>
    </section>

    <section id="tab-appointments" role="tabpanel" aria-labelledby="nav-appointments" class="tab">
      <div class="panel">
        <h3>VA Healthcare Appointments <button class="btn cyan" onclick="syncPortal(['appointments'])">Sync Appointments</button></h3>
        <div class="list" id="apptsList"></div>
      </div>
    </section>

    <section id="tab-messages" role="tabpanel" aria-labelledby="nav-messages" class="tab">
      <div class="panel">
        <h3>My HealtheVet Secure Messages <button class="btn cyan" onclick="syncPortal(['secure_messages'])">Sync Messages</button></h3>
        <div class="list" id="msgsList"></div>
      </div>
    </section>

    <section id="tab-letters" role="tabpanel" aria-labelledby="nav-letters" class="tab">
      <div class="panel">
        <h3>Official VA Benefit Letters & Read-Only Payment History <button class="btn cyan" onclick="syncPortal(['letters','payments','debts'])">Sync Letters & Payments</button></h3>
        <div class="list" id="lettersList"></div>
      </div>
    </section>

    <section id="tab-search" role="tabpanel" aria-labelledby="nav-search" class="tab">
      <div class="panel">
        <h3>Full-Text FTS5 Vault Search</h3>
        <div class="search-bar">
          <label class="sr-only" for="searchInput">Search vaulted VA records</label>
          <input id="searchInput" placeholder="Search claims, appointments, secure messages, letters, forms, documents..." onkeydown="if(event.key==='Enter')runSearch()" />
          <button class="btn primary" onclick="runSearch()">Search</button>
        </div>
        <div class="list" id="searchResults"></div>
      </div>
    </section>

    <section id="tab-hosting" role="tabpanel" aria-labelledby="nav-hosting" class="tab">
      <div class="panel">
        <h3>Hosting & Intranet (LAN) Access</h3>
        <div id="hostingBox" class="list"></div>
      </div>
    </section>

    <section id="tab-connect" role="tabpanel" aria-labelledby="nav-connect" class="tab">
      <div class="panel">
        <h3>Connect Any AI (Hermes, Antigravity, Codex, Claude Code, VS Code, Scripts)</h3>
        <p style="color:var(--muted);font-size:13px">100% local MCP (`stdio`), standalone CLI (`roshi-va-cli`), and canonical HTTPS REST API (`https://roshi.va.local/`).</p>
        <pre class="code">{
  "mcpServers": {
    "roshi-va-mcp": {
      "command": "python",
      "args": ["bootstrap_mcp.py"]
    }
  }
}</pre>
      </div>
    </section>
  </main>
</div>

<div id="mokugyoOverlay" class="mokugyo-overlay">
  <div class="mokugyo-card">
    <div class="mokugyo-stage">
      <div class="mokugyo-ripple"></div>
      <img class="mokugyo-fish" src="/assets/mokugyo.png" alt="Zen Mokugyo" />
      <img class="mokugyo-mallet" src="/assets/mokugyo-mallet.png" alt="Bai Mallet" />
    </div>
    <div id="mokugyoMsg" style="color:var(--gold-soft);font-weight:600;font-size:14px">Syncing VA.gov via TWiN's Bridge…</div>
    <div style="color:var(--muted);font-size:12px;margin-top:4px">Local-first · SSN & bank masking active</div>
  </div>
</div>

<div id="installModal" class="install-modal">
  <div style="font-weight:700;color:var(--gold-soft);margin-bottom:4px">Install Roshi's VA Studio</div>
  <div style="font-size:12px;color:var(--muted);margin-bottom:10px">Install as a local desktop PWA on <code>https://roshi.va.local/</code>.</div>
  <div style="display:flex;gap:8px;justify-content:flex-end">
    <button class="btn" onclick="dismissInstall()">Not now</button>
    <button class="btn primary" onclick="triggerInstall()">Install App</button>
  </div>
</div>

<script>
let deferredPrompt = null;
const isCanonicalOrigin = window.location.protocol === 'https:' && window.location.hostname.toLowerCase() === 'roshi.va.local';

if ('serviceWorker' in navigator && isCanonicalOrigin) {
  navigator.serviceWorker.register('/sw.js').catch(()=>{});
}
window.addEventListener('beforeinstallprompt', (e) => {
  if (!isCanonicalOrigin) return;
  e.preventDefault();
  deferredPrompt = e;
  fetch('/api/v1/app/status').then(r=>r.json()).then(st => {
    if (!st.installed && !st.dismissed) document.getElementById('installModal').classList.add('show');
  }).catch(()=>{});
});

function triggerInstall() {
  if (deferredPrompt) {
    deferredPrompt.prompt();
    deferredPrompt.userChoice.finally(() => {
      deferredPrompt = null;
      document.getElementById('installModal').classList.remove('show');
      fetch('/api/v1/app/install', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'}).catch(()=>{});
    });
  } else {
    document.getElementById('installModal').classList.remove('show');
  }
}
function dismissInstall() {
  document.getElementById('installModal').classList.remove('show');
  fetch('/api/v1/app/dismiss-install', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'}).catch(()=>{});
}

function showLoader(msg) {
  document.getElementById('mokugyoMsg').textContent = msg || 'Working…';
  document.getElementById('mokugyoOverlay').classList.add('show');
}
function hideLoader() {
  document.getElementById('mokugyoOverlay').classList.remove('show');
}
function esc(s){return String(s||'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function showTab(name, btn) {
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.querySelectorAll('.nav-btn').forEach(b=>{
    b.classList.remove('active');
    b.setAttribute('aria-selected','false');
    b.setAttribute('tabindex','-1');
  });
  const el = document.getElementById('tab-'+name);
  if (el) el.classList.add('active');
  const activeBtn = btn || document.querySelector('.nav-btn[data-tab="'+name+'"]');
  if (activeBtn) {
    activeBtn.classList.add('active');
    activeBtn.setAttribute('aria-selected','true');
    activeBtn.setAttribute('tabindex','0');
  }
}

(function initVaTabKeyboard() {
  const sidebar = document.querySelector('.sidebar[role="tablist"]');
  if (!sidebar) return;
  sidebar.addEventListener('keydown', (e) => {
    const tabs = Array.from(sidebar.querySelectorAll('.nav-btn[role="tab"]'));
    if (!tabs.length) return;
    const idx = tabs.indexOf(document.activeElement);
    if (idx < 0) return;
    const isRtl = document.documentElement.dir === 'rtl';
    let next = -1;
    if (e.key === 'ArrowRight') next = (idx + (isRtl ? tabs.length - 1 : 1)) % tabs.length;
    else if (e.key === 'ArrowLeft') next = (idx + (isRtl ? 1 : tabs.length - 1)) % tabs.length;
    else if (e.key === 'ArrowDown') next = (idx + 1) % tabs.length;
    else if (e.key === 'ArrowUp') next = (idx + tabs.length - 1) % tabs.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = tabs.length - 1;
    if (next >= 0) {
      e.preventDefault();
      const target = tabs[next];
      showTab(target.getAttribute('data-tab'), target);
      target.focus();
    }
  });
})();

function syncVaDashboardLocale() {
  const supported = ['en','es','zh-Hans','hi','ar','pt','fr','ja','ko','de'];
  const normalize = (raw) => {
    if (!raw || typeof raw !== 'string') return null;
    const t = raw.trim();
    const exact = supported.find(s => s.toLowerCase() === t.toLowerCase());
    if (exact) return exact;
    try {
      if (typeof Intl !== 'undefined' && typeof Intl.Locale === 'function') {
        const loc = new Intl.Locale(t);
        if ((loc.language || '').toLowerCase() === 'zh') return 'zh-Hans';
        const base = (loc.language || '').toLowerCase();
        if (supported.includes(base)) return base;
      }
    } catch (_) {}
    const prefix = t.toLowerCase().split(/[-_]/)[0];
    if (prefix === 'zh') return 'zh-Hans';
    return supported.includes(prefix) ? prefix : null;
  };
  let q = null;
  try {
    const m = (window.location.search || '').match(/[?&]lang=([^&]+)/);
    if (m && m[1]) q = normalize(decodeURIComponent(m[1]));
  } catch (_) {}
  let saved = null;
  try { saved = normalize(window.localStorage.getItem('roshi_va_site_lang')); } catch (_) {}
  let navPick = null;
  const prefs = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language];
  for (const tag of (prefs || [])) {
    navPick = normalize(tag);
    if (navPick) break;
  }
  const chosen = q || saved || navPick || 'en';
  document.documentElement.lang = chosen;
  document.documentElement.dir = chosen === 'ar' ? 'rtl' : 'ltr';
  if (q) { try { window.localStorage.setItem('roshi_va_site_lang', chosen); } catch (_) {} }
}

function renderList(id, items, emptyMsg) {
  const el = document.getElementById(id);
  if (!items || !items.length) {
    el.innerHTML = `<div class="row"><div class="row-sub">${esc(emptyMsg)}</div></div>`;
    return;
  }
  el.innerHTML = items.map(it => `
    <div class="row">
      <div>
        <div class="row-title">${esc(it.title)}</div>
        <div class="row-sub">${esc(it.summary || '')}</div>
      </div>
      <div style="display:flex;gap:6px;align-items:center;flex-shrink:0">
        ${it.record_date ? `<span class="tag gold">${esc(it.record_date)}</span>` : ''}
        <span class="tag">${esc(it.status || it.module || '')}</span>
      </div>
    </div>
  `).join('');
}

async function loadState() {
  const res = await fetch('/api/v1/overview');
  const data = await res.json();
  const st = data.stats || {};
  const bm = st.by_module || {};
  document.getElementById('kpi-total').textContent = st.total_records || 0;
  const cc = (bm.claims||0) + (bm.appeals||0) + (bm.ratings||0);
  document.getElementById('kpi-claims').textContent = cc;
  document.getElementById('kpi-forms').textContent = bm.forms || 0;
  document.getElementById('kpi-appts').textContent = bm.appointments || 0;
  document.getElementById('kpi-msgs').textContent = bm.secure_messages || 0;

  document.getElementById('cnt-forms').textContent = bm.forms || 0;
  document.getElementById('cnt-claims').textContent = cc;
  document.getElementById('cnt-appointments').textContent = bm.appointments || 0;
  document.getElementById('cnt-messages').textContent = bm.secure_messages || 0;
  document.getElementById('cnt-letters').textContent = (bm.letters||0) + (bm.payments||0);

  const acc = (data.accounts || [])[0];
  const pill = document.getElementById('vaAuthPill');
  if (acc && acc.loa_current >= 3) {
    pill.className = 'pill ok';
    pill.textContent = `LOA${acc.loa_current} · ${(acc.sign_in_service||'VA.gov').toUpperCase()} (${acc.profile_directory||'Default'})`;
  } else {
    pill.className = 'pill warn';
    pill.textContent = 'VA.gov Not Verified Yet';
  }

  const h = data.hosting || {};
  const hp = document.getElementById('hostingPill');
  hp.textContent = h.mode === 'intranet' ? 'INTRANET (LAN)' : 'LOCAL ONLY';
  hp.className = h.mode === 'intranet' ? 'pill warn' : 'pill cyan';

  renderList('formsList', data.forms, 'No in-progress VA forms synced yet. Click "Sync VA.gov" while signed in.');
  renderList('claimsList', [...(data.ratings||[]), ...(data.claims||[]), ...(data.appeals||[])], 'No claims, ratings, or appeals synced yet.');
  renderList('apptsList', data.appointments, 'No VA appointments synced yet.');
  renderList('msgsList', data.secure_messages, 'No My HealtheVet secure messages synced yet.');
  renderList('lettersList', [...(data.letters||[]), ...(data.payments||[])], 'No VA letters or payment history synced yet.');

  const pol = data.policy || {};
  document.getElementById('safetyList').innerHTML = `
    <div class="row"><div><div class="row-title">Human-in-the-Loop Federal Auth & Final Submission</div><div class="row-sub">Login.gov / ID.me MFA and final claim/pension submission buttons are strictly reserved for the Veteran.</div></div><span class="tag gold">ENFORCED</span></div>
    <div class="row"><div><div class="row-title">SSN & Bank Account Masking</div><div class="row-sub">Automatic masking (${pol.mask_ssn ? 'ON' : 'OFF'}) across previews, vault exports, and audit logs.</div></div><span class="tag">${pol.locked ? 'CLI-LOCKED' : 'ACTIVE'}</span></div>
    <div class="row"><div><div class="row-title">Local Storage Root</div><div class="row-sub"><code>${esc(st.db_path || '')}</code></div></div><span class="tag">100% LOCAL</span></div>
  `;

  document.getElementById('hostingBox').innerHTML = `
    <div class="row">
      <div>
        <div class="row-title">Canonical HTTPS URL: <a href="${esc(h.canonical_url||'https://roshi.va.local/')}">${esc(h.canonical_url||'https://roshi.va.local/')}</a></div>
        <div class="row-sub">Mode: <b>${esc(h.mode||'local_only')}</b> · Bind: <code>${esc(h.bind_host||'127.0.0.1')}:${esc(h.port||8821)}</code> · Token: <code>${esc(h.token_preview||'not set')}</code></div>
      </div>
      <div style="display:flex;gap:8px">
        ${h.mode === 'intranet'
          ? `<button class="btn" onclick="setHosting('disable_intranet')">Switch to Local Only</button><button class="btn cyan" onclick="setHosting('rotate_token')">Rotate Token</button>`
          : `<button class="btn primary" onclick="setHosting('enable_intranet')">Enable Intranet (LAN)</button>`}
      </div>
    </div>
  `;
}

async function verifySession() {
  showLoader('Verifying VA.gov LOA3 session via TWiN\'s Bridge…');
  try {
    const r = await fetch('/api/v1/session/verify', {method:'POST'});
    const j = await r.json();
    await loadState();
    if (j.status !== 'authenticated') alert(j.message || j.error || 'Please sign in to VA.gov in Chrome first.');
  } finally { hideLoader(); }
}

async function syncPortal(modules) {
  showLoader('Syncing live VA.gov records into local SHA-256 FTS5 vault…');
  try {
    const r = await fetch('/api/v1/sync', {
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify(modules ? {modules} : {}),
    });
    const j = await r.json();
    await loadState();
    if (j.status !== 'synced') alert(j.error || j.message || 'Sync requires an active VA.gov session.');
  } finally { hideLoader(); }
}

async function runSearch() {
  const q = document.getElementById('searchInput').value.trim();
  const r = await fetch('/api/v1/search?q=' + encodeURIComponent(q));
  const j = await r.json();
  renderList('searchResults', j.results || [], 'No matching records found in local vault.');
}

async function exportArchive() {
  showLoader('Building SHA-256 verified VA archive…');
  try {
    const r = await fetch('/api/v1/export', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'});
    const j = await r.json();
    alert('Exported ' + (j.manifest?.total_records || 0) + ' records to:\n' + (j.export_dir || ''));
  } finally { hideLoader(); }
}

async function setHosting(action) {
  const r = await fetch('/api/v1/hosting', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({action})});
  await r.json();
  await loadState();
}

syncVaDashboardLocale();
loadState();
</script>
</body>
</html>
"""


def _make_handler(vault: VAVault, port: int) -> type[BaseHTTPRequestHandler]:
    class VAStudioHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def send_response(self, code: int, message: str | None = None) -> None:
            self._rsh_nosniff_sent = False
            super().send_response(code, message)

        def send_header(self, keyword: str, value: str) -> None:
            if str(keyword or "").strip().lower() == "x-content-type-options":
                self._rsh_nosniff_sent = True
            super().send_header(keyword, value)

        def end_headers(self) -> None:
            if not getattr(self, "_rsh_capturing_html", False):
                if not getattr(self, "_rsh_nosniff_sent", False):
                    self._rsh_nosniff_sent = True
                    self.send_header("X-Content-Type-Options", "nosniff")
                if (
                    not getattr(self, "_rsh_cors_injected", False)
                    and getattr(self, "_rsh_cors_origin", None)
                ):
                    self._rsh_cors_injected = True
                    self.send_header("Access-Control-Allow-Origin", str(self._rsh_cors_origin))
                    self.send_header("Vary", "Origin")
                    self.send_header("Access-Control-Allow-Credentials", "true")
            super().end_headers()

        def _enforce_http_security(self, method: str, path: str) -> bool:
            cfg = load_hosting_config(vault.state_dir, port=port)
            return enforce_handler_http_security(
                self,
                method,
                path,
                local_hostname=CANONICAL_HOSTNAME,
                intranet_enabled=(str(cfg.get("mode") or "local_only") == "intranet"),
            )

        def do_OPTIONS(self) -> None:
            path = urllib.parse.urlparse(self.path).path
            self._enforce_http_security("OPTIONS", path)

        def _is_loopback(self) -> bool:
            return is_loopback_request(self.client_address[0] if self.client_address else "", self.headers)

        def _check_auth(self, *, host_only: bool = False) -> bool:
            if self._is_loopback():
                return True
            cfg = load_hosting_config(vault.state_dir, port=port)
            if cfg.get("mode") != "intranet":
                self._send_json({"error": "Local-only service; LAN access disabled."}, status=403)
                return False
            if host_only:
                self._send_json({"error": "Action is host-only (loopback required)."}, status=403)
                return False
            auth = self.headers.get("Authorization") or ""
            if verify_bearer_token(auth, vault.state_dir):
                return True
            self._send_json({"error": "Bearer token required."}, status=401)
            return False

        def _send_json(self, obj: Any, status: int = 200) -> None:
            raw = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(self, data: bytes, content_type: str, status: int = 200) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _read_json_body(self) -> dict[str, Any]:
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                length = 0
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, 2_000_000))
            try:
                obj = json.loads(raw.decode("utf-8"))
                return obj if isinstance(obj, dict) else {}
            except Exception:
                return {}

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            if not self._enforce_http_security("GET", path):
                return

            if path == "/api/v1/health":
                self._send_json(
                    {
                        "status": "ok",
                        "service_id": SERVICE_ID,
                        "service_name": SERVICE_NAME,
                        "version": __version__,
                        "canonical_url": f"{CANONICAL_URL}/",
                    }
                )
                return

            if path == "/manifest.webmanifest":
                self._send_bytes(
                    json.dumps(build_web_manifest()).encode("utf-8"),
                    "application/manifest+json; charset=utf-8",
                )
                return

            if path == "/sw.js":
                self._send_bytes(SERVICE_WORKER_JS.encode("utf-8"), "application/javascript; charset=utf-8")
                return

            if path.startswith("/assets/"):
                rel = path[len("/assets/") :].strip("/")
                if ".." in rel or "/" in rel or "\\" in rel:
                    self._send_json({"error": "invalid asset"}, status=400)
                    return
                f = (ASSETS_DIR / rel).resolve()
                if not f.is_file():
                    self._send_json({"error": "not found"}, status=404)
                    return
                ctype = mimetypes.guess_type(str(f))[0] or "application/octet-stream"
                self._send_bytes(f.read_bytes(), ctype)
                return

            if not self._check_auth():
                return

            if path in ("/", "/index.html"):
                self._send_bytes(DASHBOARD_HTML.encode("utf-8"), "text/html; charset=utf-8")
                return

            if path == "/api/v1/overview":
                self._send_json(
                    {
                        "service_id": SERVICE_ID,
                        "version": __version__,
                        "canonical_url": f"{CANONICAL_URL}/",
                        "stats": vault.get_stats(),
                        "accounts": vault.list_accounts(),
                        "forms": vault.list_records(module="forms", limit=20),
                        "claims": vault.list_records(module="claims", limit=50),
                        "appeals": vault.list_records(module="appeals", limit=30),
                        "ratings": vault.list_records(module="ratings", limit=40),
                        "appointments": vault.list_records(module="appointments", limit=50),
                        "secure_messages": vault.list_records(module="secure_messages", limit=50),
                        "letters": vault.list_records(module="letters", limit=30),
                        "payments": vault.list_records(module="payments", limit=40),
                        "policy": load_policy(vault.state_dir),
                        "hosting": get_hosting_status(vault.state_dir, port=port),
                        "ecosystem": get_ecosystem_status(),
                        "known_forms": KNOWN_VA_FORMS,
                        "sign_in_url": VA_SIGN_IN_URL,
                    }
                )
                return

            if path == "/api/v1/search":
                q = (qs.get("q") or [""])[0]
                mod = (qs.get("module") or [""])[0] or None
                self._send_json({"query": q, "results": vault.search_vault(q, module=mod, limit=40)})
                return

            if path == "/api/v1/hosting":
                st = get_hosting_status(vault.state_dir, port=port)
                if self._is_loopback() and (qs.get("reveal_token") or [""])[0] == "1":
                    cfg = load_hosting_config(vault.state_dir, port=port)
                    st["bearer_token"] = cfg.get("bearer_token") or ""
                self._send_json(st)
                return

            if path == "/api/v1/app/status":
                self._send_json(get_app_install_status(vault.state_dir))
                return

            self._send_json({"error": "not found"}, status=404)

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if not self._enforce_http_security("POST", path):
                return
            body = self._read_json_body()

            if not self._check_auth(host_only=True):
                return

            if path == "/api/v1/session/verify":
                client = VABridgeClient(vault=vault)
                self._send_json(client.connect_and_verify())
                return

            if path == "/api/v1/sync":
                client = VABridgeClient(vault=vault)
                mods = body.get("modules") if isinstance(body.get("modules"), list) else None
                self._send_json(client.sync_portal(modules=mods))
                return

            if path == "/api/v1/export":
                mods = body.get("modules") if isinstance(body.get("modules"), list) else None
                self._send_json(vault.export_archive(modules=mods))
                return

            if path == "/api/v1/hosting":
                act = str(body.get("action") or "status").lower()
                if act == "enable_intranet":
                    self._send_json(enable_intranet(vault.state_dir, port=port))
                elif act == "disable_intranet":
                    self._send_json(disable_intranet(vault.state_dir, port=port))
                elif act == "rotate_token":
                    self._send_json(rotate_token(vault.state_dir, port=port))
                else:
                    self._send_json(get_hosting_status(vault.state_dir, port=port))
                return

            if path == "/api/v1/app/install":
                self._send_json(mark_app_install_state(installed=True, dismissed=False, state_dir=vault.state_dir))
                return

            if path == "/api/v1/app/dismiss-install":
                self._send_json(mark_app_install_state(dismissed=True, state_dir=vault.state_dir))
                return

            if path == "/api/v1/app/open":
                self._send_json(open_dashboard_window(port=port))
                return

            self._send_json({"error": "not found"}, status=404)

    def _get_lan_state(_handler: Any) -> dict[str, Any]:
        cfg = load_hosting_config(vault.state_dir, port=port)
        return {
            "intranet_enabled": cfg.get("mode") == "intranet",
            "require_auth": bool(cfg.get("require_auth", True)),
            "bearer_token": str(cfg.get("bearer_token") or ""),
            "port": int(cfg.get("port") or port),
        }

    return wrap_handler_with_lan_share(
        VAStudioHandler,
        service_name=SERVICE_NAME,
        local_hostname=CANONICAL_HOSTNAME,
        get_state_fn=_get_lan_state,
    )


def serve_dashboard(*, port: int = DEFAULT_DASHBOARD_PORT, vault: VAVault | None = None) -> None:
    """Run the local VA Studio HTTP server (blocking, with open-port fallback & Server Manager registration)."""
    v = vault or VAVault()
    cfg = load_hosting_config(v.state_dir, port=port)
    bind_host = str(cfg.get("bind_host") or "127.0.0.1")
    handler_cls = _make_handler(v, port=int(port))
    httpd, bound_port, _fell_back = bind_http_server_with_fallback(ThreadingHTTPServer, bind_host, int(port), handler_cls)
    if bound_port != int(port):
        cfg["port"] = bound_port
    register_with_server_manager(port=bound_port, exposure_policy=str(cfg.get("mode") or "local_only"), auto_start=False)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


def start_dashboard_background(*, port: int = DEFAULT_DASHBOARD_PORT, vault: VAVault | None = None) -> tuple[Any, int, threading.Thread]:
    """Start the VA Studio HTTP server on a background daemon thread (useful for tests & embedded mode)."""
    v = vault or VAVault()
    cfg = load_hosting_config(v.state_dir, port=port)
    bind_host = str(cfg.get("bind_host") or "127.0.0.1")
    handler_cls = _make_handler(v, port=int(port))
    httpd, bound_port, _fell_back = bind_http_server_with_fallback(ThreadingHTTPServer, bind_host, int(port), handler_cls)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, bound_port, t
