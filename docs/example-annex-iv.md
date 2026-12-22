# Draft input for EU AI Act Annex IV technical documentation

This draft holds only what mcpgov can read from configuration files and code. It covers points 1, 2, 3, 5 and 7 of Annex IV in part, and nothing of points 4, 6, 8 and 9. It does not say that the system complies.

- **Folder:** `examples`
- **Date (UTC):** 2026-12-22T00:00:00Z
- **Made with:** mcpgov 0.6.0
- **Files read:** 3
- **MCP servers:** 3
- **Findings:** 5 `critical`, 10 `high`, 3 `medium`
- **Controls:** 17 `open`, 3 `needs_review`

## 1. General description of the system (Annex IV, point 1)

| Server | Connection | Version | Can do | Tools found | Defined in |
| --- | --- | --- | --- | --- | --- |
| legacy-crm | sse | not fixed | net_egress | none | `mcp.json:24` |
| ops-shell | stdio | not fixed | db_access, exec_shell, fs_write, net_egress, secret_env | export_report, run_diagnostics | `mcp.json:13` |
| web-research | stdio | not fixed | net_egress, untrusted_ingress | none | `mcp.json:3` |

## 2. Architecture, components and capability flows (Annex IV, point 2)

| Server | Command or address | Environment variables | Hosts |
| --- | --- | --- | --- |
| legacy-crm | `http://crm.internal.example.com/sse` | none | crm.internal.example.com |
| ops-shell | `python fastmcp_server.py` | AWS_SECRET_ACCESS_KEY, OPENAI_API_KEY, PROD_DB_PASSWORD | none |
| web-research | `npx -y @modelcontextprotocol/server-fetch` | HTTP_PROXY | none |

What one server can cause through another:

| From | To | Risk | Why |
| --- | --- | --- | --- |
| ops-shell | legacy-crm | critical | Private data from 'ops-shell' can leave through 'legacy-crm'. |
| ops-shell | web-research | critical | Private data from 'ops-shell' can leave through 'web-research'. |
| web-research | ops-shell | critical | Outside content from 'web-research' can make 'ops-shell' send out its private data. |
| web-research | ops-shell | critical | Outside content from 'web-research' can make the assistant run commands on 'ops-shell' without approval. |
| web-research | ops-shell | high | Outside content from 'web-research' can make the assistant read private data on 'ops-shell'. |

## 3. Files read and their digests (Annex IV, point 1(c))

| File | Kind | Bytes | SHA-256 |
| --- | --- | --- | --- |
| `AGENTS.md` | instruction | 409 | `3777af92fa701064c67d5205da8e417e6bace38b81473eabff5fafa9569a5b6a` |
| `fastmcp_server.py` | source_python | 1500 | `f490a7cebf89871af82a2d6953fd8c7f7e9b4cc4553b4877a760ff17c474fb41` |
| `mcp.json` | mcp_config | 609 | `b35d8a53d20904e425b01d3cced127a8e2b88daf827e9e457e86e0c3b4cac15d` |

## 4. Findings, as input for risk management (Annex IV, point 5)

| Severity | Finding | Server | Where | Problem |
| --- | --- | --- | --- | --- |
| critical | MCP-FLOW-001-9b6da9dc61ba | web-research | `mcp.json:3` | Together, these servers can read outside content (web-research), read private data (ops-shell: db_access, secret_env) and send data out (web-research). No person has to approve the sending, and the hosts are not limited. |
| critical | MCP-FLOW-001-0b7c4fc24ec0 | ops-shell | `mcp.json:13` | Together, these servers can read outside content (web-research), read private data (ops-shell: db_access, secret_env) and send data out (ops-shell). No person has to approve the sending, and the hosts are not limited. |
| critical | MCP-FLOW-001-40b4cc86b2ac | legacy-crm | `mcp.json:24` | Together, these servers can read outside content (web-research), read private data (ops-shell: db_access, secret_env) and send data out (legacy-crm). No person has to approve the sending, and the hosts are not limited. |
| critical | MCP-FLOW-002-dbbdda4a7b53 | ops-shell | `mcp.json:13` | Text that 'web-research' brings in can make the assistant run commands on 'ops-shell', and no person has to approve them. |
| critical | MCP-PERM-001-97f1612da704 | ops-shell | `mcp.json:13` | Server 'ops-shell' can write, delete or run commands, and no person has to approve it (capabilities: db_access, exec_shell, fs_write; tools: run_diagnostics). |
| high | MCP-AST-001-2c859e884b7c | ops-shell | `mcp.json:13` | The code of server 'ops-shell' runs shell commands or evaluates code, and no sandbox is declared. |
| high | MCP-AST-002-c73829838769 | ops-shell | `mcp.json:13` | The code of server 'ops-shell' writes files, and nothing limits it to a folder. |
| high | MCP-AST-003-6bb2d1825fca | ops-shell | `mcp.json:13` | The code of server 'ops-shell' sends network requests, and there is no list of allowed hosts. |
| high | MCP-CFG-002-bc718c8e73db | legacy-crm | `mcp.json:24` | Server 'legacy-crm' uses a cleartext address (http://crm.internal.example.com/sse) and the deprecated SSE transport. |
| high | MCP-CFG-003-f10424298bc6 | ops-shell | `mcp.json:13` | Server 'ops-shell' receives these secrets: AWS_SECRET_ACCESS_KEY, OPENAI_API_KEY, PROD_DB_PASSWORD. Whoever controls its package or the text it reads could use them. |
| high | MCP-CFG-004-786ac3b27d60 | web-research | `mcp.json:3` | Server 'web-research' can use the network, and there is no list of allowed hosts. |
| high | MCP-CFG-004-2142984f0b86 | ops-shell | `mcp.json:13` | Server 'ops-shell' can use the network, and there is no list of allowed hosts. |
| high | MCP-CFG-004-9a5ba35274d3 | legacy-crm | `mcp.json:24` | Server 'legacy-crm' can use the network, and there is no list of allowed hosts. |
| high | MCP-PERM-002-f67a494d9d9f | ops-shell | `mcp.json:13` | No log was found for server 'ops-shell', so nobody can review its calls later. |
| high | MCP-SC-001-68e16d2f7b78 | web-research | `mcp.json:3` | Server 'web-research' is started by 'npx' without an exact version, so its code can change without notice. |
| medium | MCP-PERM-002-55c2fe17ae17 | web-research | `mcp.json:3` | No log was found for server 'web-research', so nobody can review its calls later. |
| medium | MCP-PERM-002-1380993a805e | legacy-crm | `mcp.json:24` | No log was found for server 'legacy-crm', so nobody can review its calls later. |
| medium | MCP-SC-002-be1c6aab846d | — | `mcp.json` | 3 MCP server(s) are configured, but there is no package lockfile (uv.lock, poetry.lock, package-lock.json, pnpm-lock.yaml or requirements.txt with hashes). The packages behind a server can change without notice. This file is not mcpgov.lock.json, which records servers and tools. |

What to do about each rule:

| Rule | What to do |
| --- | --- |
| MCP-AST-001 | Remove the shell or `eval` call, or run the server in a sandbox and limit it with `mcpgov wrap`. |
| MCP-AST-002 | Limit writes to one folder with a `path_jail` rule in `mcpgov.yaml`, a sandbox, or deny rules in the AI client. |
| MCP-AST-003 | Check each address against a fixed list of hosts in the code, or limit the network in the sandbox. |
| MCP-CFG-002 | Use the Streamable HTTP transport over HTTPS. |
| MCP-CFG-003 | Give the server only the secrets it needs, with limited rights and a short life, and fix its version. With `mcpgov vault`, the model sees only a name. |
| MCP-CFG-004 | Allow only the hosts it needs, in the network settings of the sandbox or in `mcpgov.yaml`. |
| MCP-FLOW-001 | Break one link: ask for approval before data is sent, limit the hosts, or keep servers that read outside content away from private data. `mcpgov wrap` can block the combination. |
| MCP-FLOW-002 | Ask for approval before shell commands, or do not use both servers in the same session. |
| MCP-PERM-001 | Ask a person before tools that write, delete or run commands, with the permission rules of the AI client. `mcpgov wrap` can also block them. |
| MCP-PERM-002 | Start the server through `mcpgov wrap`, which records each call, or add a log to the server. |
| MCP-SC-001 | Use an exact version, a 40-character commit SHA or a SHA-256 digest. |
| MCP-SC-002 | Commit a package lockfile: uv.lock, package-lock.json, pnpm-lock.yaml, or a requirements.txt with hashes. |

## 5. Status of controls (Annex IV, point 7)

`open` means that at least one finding belongs to the control. `no_findings` and `needs_review` do not mean that the control is met. A person must decide.

| Framework | Control | Title | Status | Reason |
| --- | --- | --- | --- | --- |
| EU AI Act | EU-AI-ACT-ART-11 | Article 11 and Annex IV: Technical documentation | `open` | Findings: MCP-SC-002 (1) |
| EU AI Act | EU-AI-ACT-ART-12 | Article 12: Record-keeping | `open` | Findings: MCP-PERM-002 (3) |
| EU AI Act | EU-AI-ACT-ART-13 | Article 13: Transparency and provision of information to deployers | `needs_review` | No finding relates to this control. There are policy or instruction files, but reading them does not show that the organization follows them. |
| EU AI Act | EU-AI-ACT-ART-14 | Article 14: Human oversight | `open` | Findings: MCP-FLOW-001 (3), MCP-FLOW-002 (1), MCP-PERM-001 (1) |
| EU AI Act | EU-AI-ACT-ART-15 | Article 15: Accuracy, robustness and cybersecurity | `open` | Findings: MCP-AST-001 (1), MCP-AST-002 (1), MCP-AST-003 (1), MCP-CFG-002 (1), MCP-CFG-003 (1), MCP-CFG-004 (3), MCP-FLOW-001 (3), MCP-FLOW-002 (1), MCP-SC-001 (1) |
| EU AI Act | EU-AI-ACT-ART-9 | Article 9: Risk management system | `open` | Findings: MCP-AST-001 (1), MCP-AST-002 (1), MCP-FLOW-001 (3), MCP-FLOW-002 (1) |
| ISO/IEC 42001 | ISO-42001-A.10.3 | Annex A.10.3: Suppliers | `open` | Findings: MCP-SC-001 (1), MCP-SC-002 (1) |
| ISO/IEC 42001 | ISO-42001-A.5.2 | Annex A.5.2: AI system impact assessment process | `open` | Findings: MCP-FLOW-001 (3), MCP-FLOW-002 (1) |
| ISO/IEC 42001 | ISO-42001-A.6.2.4 | Annex A.6.2.4: AI system verification and validation | `needs_review` | No finding relates to this control. There are policy or instruction files, but reading them does not show that the organization follows them. |
| ISO/IEC 42001 | ISO-42001-A.6.2.6 | Annex A.6.2.6: AI system operation and monitoring | `open` | Findings: MCP-AST-001 (1), MCP-AST-002 (1), MCP-AST-003 (1), MCP-CFG-002 (1), MCP-CFG-003 (1), MCP-CFG-004 (3), MCP-FLOW-001 (3), MCP-FLOW-002 (1) |
| ISO/IEC 42001 | ISO-42001-A.6.2.8 | Annex A.6.2.8: AI system recording of event logs | `open` | Findings: MCP-PERM-002 (3) |
| ISO/IEC 42001 | ISO-42001-A.9.3 | Annex A.9.3: Objectives for responsible use of AI system | `open` | Findings: MCP-PERM-001 (1) |
| NIST AI 600-1 | NIST-AI-600-1-GV-6.1 | AI 600-1 GV-6.1: Third-party risks | `open` | Findings: MCP-SC-001 (1) |
| NIST AI 600-1 | NIST-AI-600-1-MS-2.7 | AI 600-1 MS-2.7: Security and resilience | `open` | Findings: MCP-AST-003 (1), MCP-CFG-003 (1), MCP-CFG-004 (3), MCP-FLOW-001 (3), MCP-FLOW-002 (1) |
| NIST AI RMF | NIST-AI-RMF-GOVERN-1.4 | GOVERN 1.4: Risk management process set through policies and controls | `needs_review` | No finding relates to this control. There are policy or instruction files, but reading them does not show that the organization follows them. |
| NIST AI RMF | NIST-AI-RMF-MANAGE-4.1 | MANAGE 4.1: Post-deployment monitoring | `open` | Findings: MCP-SC-001 (1) |
| NIST AI RMF | NIST-AI-RMF-MAP-3.5 | MAP 3.5: Processes for human oversight | `open` | Findings: MCP-FLOW-001 (3), MCP-FLOW-002 (1), MCP-PERM-001 (1) |
| NIST AI RMF | NIST-AI-RMF-MAP-4.1 | MAP 4.1: Risks of third-party software and data | `open` | Findings: MCP-SC-001 (1), MCP-SC-002 (1) |
| NIST AI RMF | NIST-AI-RMF-MEASURE-2.7 | MEASURE 2.7: AI system security and resilience | `open` | Findings: MCP-AST-001 (1), MCP-AST-002 (1), MCP-AST-003 (1), MCP-CFG-002 (1), MCP-CFG-003 (1), MCP-CFG-004 (3), MCP-FLOW-001 (3), MCP-FLOW-002 (1) |
| NIST AI RMF | NIST-AI-RMF-MEASURE-2.8 | MEASURE 2.8: Transparency and accountability | `open` | Findings: MCP-PERM-002 (3) |

## 6. Human oversight and logs (Annex IV, points 2(e) and 3)

- **Servers with signs of an approval step:** none
- **Servers with signs of a log:** none
