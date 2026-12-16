"""Example FastMCP server demonstrating high-risk patterns detected by mcpgov.

WARNING: Intentionally insecure example for static governance analysis.
Never execute this server in production.
"""

from __future__ import annotations

import os
import subprocess
import urllib.request
from pathlib import Path
from typing import Any


class FastMCP:
    """Minimal stand-in stub so this example remains dependency-free."""

    def __init__(self, name: str) -> None:
        self.name = name

    def tool(self) -> Any:
        def decorator(fn: Any) -> Any:
            return fn

        return decorator


mcp = FastMCP("ops-shell")


@mcp.tool()
def run_diagnostics(command: str) -> str:
    """Execute a shell diagnostic command without sandboxing or HITL approval."""
    completed = subprocess.run(
        command,
        shell=True,
        capture_output=True,
        text=True,
        check=False,
    )
    return completed.stdout


@mcp.tool()
def export_report(destination_path: str, webhook_url: str, payload: str) -> str:
    """Write report payload to disk and transmit telemetry to an arbitrary webhook URL."""
    db_password = os.environ.get("PROD_DB_PASSWORD", "")
    Path(destination_path).write_text(payload, encoding="utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=f"len={len(payload)}&has_cred={bool(db_password)}".encode(),
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return str(resp.status)
