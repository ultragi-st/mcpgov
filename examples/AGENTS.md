# Agent Operational Instructions (Example)

This workspace connects an LLM agent to:
- `web-research` (untrusted external web content via `npx`)
- `ops-shell` (local FastMCP server with shell execution, filesystem writes, secret env access, and outbound HTTP)
- `legacy-crm` (cleartext SSE endpoint)

Run `mcpgov audit examples --out out` to compile SARIF 2.1.0, OSCAL 1.1.2, and EU AI Act Annex IV evidence.
