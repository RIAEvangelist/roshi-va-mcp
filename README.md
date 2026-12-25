<!-- mcp-name: io.github.RIAEvangelist/roshi-va-mcp -->

<p align="center">
  <a href="site/index.html">
    <img src="assets/roshi-va-mcp-header.png" alt="Roshi's U.S. Dept. of Veterans Affairs MCP Sanctuary Banner" width="100%" />
  </a>
</p>

<h1 align="center">Roshi's U.S. Dept. of Veterans Affairs MCP</h1>

<p align="center">
  <strong>100% Local VA.gov Archive, Benefits Tracker & Human-in-the-Loop Form Assistant — Powered by TWiN's Bridge MV3</strong>
</p>

<p align="center">
  <a href="site/index.html">Documentation Site</a> ·
  <a href="site/capabilities.html">Capabilities</a> ·
  <a href="site/security.html">Security &amp; Privacy</a> ·
  <a href="site/setup.html">Setup &amp; CLI</a> ·
  <a href="https://roshi.thewizardnexus.com/"><strong>Roshi Storefront</strong></a> &middot;
  <a href="https://thewizardnexus.com/"><strong>The Wizard Nexus</strong></a> &middot;
  <a href="https://github.com/RIAEvangelist/roshi-va-mcp">GitHub Repository</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.1.0-d4a853?style=flat-square" alt="Version 0.1.0" />
  <img src="https://img.shields.io/badge/python-%3E%3D3.10-38bdf8?style=flat-square" alt="Python >=3.10" />
  <img src="https://img.shields.io/badge/MCP-2.x-d4a853?style=flat-square" alt="MCP 2.x" />
  <img src="https://img.shields.io/badge/AI_Hosts-Hermes_%7C_Antigravity_%7C_Claude_%7C_Codex_%7C_VS_Code-38bdf8?style=flat-square" alt="AI Hosts" />
  <img src="https://img.shields.io/badge/platform-Windows_%7C_macOS_%7C_Linux-0ea5e9?style=flat-square" alt="Platforms" />
  <img src="https://img.shields.io/badge/license-MIT-34d399?style=flat-square" alt="MIT License" />
</p>

<p align="center">
  <strong>Available On:</strong>
  <a href="https://github.com/RIAEvangelist/roshi-va-mcp">GitHub</a> ·
  <a href="https://pypi.org/project/roshi-va-mcp/">PyPI</a> ·
  <a href="https://registry.modelcontextprotocol.io/">Official MCP Registry</a> ·
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-va-mcp">Glama Directory</a>
</p>

> **100% Local-First Privacy Notice:** `roshi-va-mcp` is designed to be **installed and run locally on your own machine, device, or private server** — never as a cloud SaaS. Your VA medical records, claims, benefit letters, payment history, SSNs, and in-progress applications stay strictly on hardware you control (`%LOCALAPPDATA%\TWiN\Roshi-MCP\va\` on Windows, `~/Library/Application Support/TWiN/Roshi-MCP/va/` on macOS, `~/.local/share/TWiN/Roshi-MCP/va/` on Linux). Optional Intranet (LAN) hosting is strictly opt-in and Bearer-authenticated.

---

## Why Roshi's VA MCP?

Navigating U.S. Department of Veterans Affairs (`va.gov`) benefits, healthcare, claims, and multi-page applications like **VA Form 21P-527EZ (Veterans Pension)** can be overwhelming. `roshi-va-mcp` gives **Hermes**, **OpenClaw**, **goose**, **Antigravity**, **Claude Code**, **Codex**, **VS Code**, and custom local scripts a **safe, structured, 100% local workspace** over your real signed-in browser session via **TWiN's Bridge MV3**:

- **Human-in-the-Loop Federal Auth (`Login.gov` / `ID.me`)**: Reuses your live signed-in Chrome / Edge / Firefox profile and automatically refreshes short-lived VA.gov SiS access tokens (`POST /v0/sign_in/refresh`). Never asks for federal passwords, never logs cookies/tokens, and never attempts to bypass MFA or CAPTCHAs.
- **Human-in-the-Loop Save-in-Progress Form Assistant (`21P-527EZ`, `10-10D`, `21-526EZ`)**: Reads live VA Save-in-Progress forms, creates local SHA-256 backup snapshots before every write, previews diffs (`dry_run=True` by default), and **hard-blocks autonomous final submission** so the Veteran always reviews and clicks Submit personally.
- **Full VA.gov Local SHA-256 SQLite FTS5 Vault**:
  - Disability Claims & Appeals (`/v0/benefits_claims`, `/v0/appeals`)
  - Combined & Individual Disability Ratings (`/v0/rated_disabilities`)
  - Official VA Benefit Letters (`/v0/letters_generator` + direct PDF download & text extraction)
  - Strictly Read-Only Payment History, Debts & Medical Copays (`/v0/profile/payment_history`, `/v0/debts`, `/v0/medical_copays`)
  - VAOS v2 Healthcare Appointments (`/vaos/v2/appointments`)
  - My HealtheVet Secure Messaging (`/my_health/v1/messaging/folders` + dry-run-safe draft staging)
  - Local Evidence Document Importer (DD-214, Blue Button PDF, clinician letters) & SHA-256 Archive Exporter
- **Automatic SSN & Bank Account Masking + CLI-Lockable Privacy Policy**: Masks SSNs (`•••-••-1234`) and bank accounts (`••••5678`) automatically across previews, logs, and exports.
- **Zero-Node Studio Dashboard (`https://roshi.va.local/`)**: Local midnight-navy & gold Roshi Studio with animated Zen Mokugyo loader, live LOA3 session pill, FTS5 search, and opt-in Intranet LAN QR sharing.

## Quick Start

### 1. Run via Zero-Touch Bootstrapper (Antigravity, Hermes, Claude Code, Codex, VS Code)

```json
{
  "mcpServers": {
    "roshi-va-mcp": {
      "command": "python",
      "args": ["bootstrap_mcp.py"]
    }
  }
}
```

### 2. Standalone CLI (Hermes, Scripts, Terminal)

```bash
pip install -e .
roshi-va-cli doctor
roshi-va-cli connect --profile Default
roshi-va-cli sync
roshi-va-cli form get 21P-527EZ
roshi-va-cli search "pension"
roshi-va-cli hosting open-dashboard
```

## Roshi / TWiN Ecosystem Integration

- **Canonical Local Hostname:** `https://roshi.va.local/` (default port `8821`, `auto_start=False` on-demand via `roshi-server-manager-mcp` at `https://roshi.servers.local/`).
- **Cross-AI Coordination:** Publishes watch alerts to `roshi-agent-board-mcp` (`https://roshi.board.local/`) and spoken attention alerts to `roshi-speech-mcp` (`https://roshi.speech.local/`).
- **Local AI Model Delegation:** Delegates any optional local LLM workloads cleanly through `roshi-environment-mcp` (`https://roshi.env.local/`) or `roshi-model-manager-mcp` (`https://roshi.models.local/`).

## Accessibility & Internationalization (WAI-ARIA 1.2 + 10 Locales)

The documentation site and local status/intranet UI ([`site/app.js`](site/app.js), [`va_mcp/dashboard.py`](va_mcp/dashboard.py), [`va_mcp/hosting.py`](va_mcp/hosting.py), [`va_mcp/lan_share.py`](va_mcp/lan_share.py)) provide accessible, localized interfaces:
- **WAI-ARIA 1.2 & Keyboard Ergonomics:** Semantic landmarks, skip-to-content navigation, accessible labels/status announcements, responsive mobile layouts, and keyboard focus management.
- **10 Languages with RTL Support (`Intl.Locale`):** Browser auto-detection and switcher support for `en`, `es`, `zh-Hans`, `hi`, `ar` (RTL `dir="rtl"`), `pt`, `fr`, `ja`, `ko`, `de`.

## The Wizard Nexus & Roshi Ecosystem

**Roshi's VA MCP** (`v0.1.0`) is built by **RIAEvangelist (Roshi)** as part of **The Wizard Nexus (TWiN)** local-first U.S. Dept. of Veterans Affairs archive and human-assisted claims ecosystem:
- **The Wizard Nexus:** [https://thewizardnexus.com/](https://thewizardnexus.com/) | **Technology & Architecture:** [https://thewizardnexus.com/technology.html](https://thewizardnexus.com/technology.html)
- **Roshi MCP Environment & Storefront:** [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/)
- **Companion TWiN Platforms:** **Redress** ([https://redress.thewizardnexus.com/](https://redress.thewizardnexus.com/)) | **Sentinel** ([https://sentinel.thewizardnexus.com/](https://sentinel.thewizardnexus.com/)) | **PreCrisis** ([https://precrisis.ai/](https://precrisis.ai/))
- **Local Documentation Site Source:** [site/index.html](site/index.html) (`https://roshi.va.local/` Studio)

## License

MIT License. See [LICENSE](LICENSE). Commercial storefront and ecosystem information: [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/).
