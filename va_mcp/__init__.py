"""Roshi's U.S. Dept. of Veterans Affairs MCP (`roshi-va-mcp`).

100% local, privacy-first U.S. Department of Veterans Affairs (`va.gov`) MCP server,
CLI, SHA-256 SQLite FTS5 vault, interactive Save-in-Progress Form Assistant
(human-in-the-loop federal submission safety), and Studio Dashboard (`https://roshi.va.local/`),
powered by TWiN's Bridge MV3.
"""

from __future__ import annotations

__version__ = "0.1.0"

SERVICE_ID = "roshi-va-mcp"
SERVICE_NAME = "Roshi's U.S. Dept. of Veterans Affairs MCP"
SERVICE_SHORT_NAME = "Roshi VA MCP"
CANONICAL_HOSTNAME = "roshi.va.local"
CANONICAL_URL = f"https://{CANONICAL_HOSTNAME}"
DEFAULT_DASHBOARD_PORT = 8821
