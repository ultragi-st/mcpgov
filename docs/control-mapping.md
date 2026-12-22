# Control mapping

This page connects what mcpgov does with controls that auditors use. The author of mcpgov made this mapping. It is not a certification, an attestation or the result of an audit.

To use it, find the control, run the command, keep the file as evidence, and read the last column before you rely on it. The subjects of the controls are short descriptions in plain words. They do not replace the text of the standards. "Weak match" means that the checks touch only a small part of the control.

Controls about the quality of data, such as Article 10 of the EU AI Act or A.7 of ISO/IEC 42001, are missing on purpose: nothing in mcpgov looks at training data.

`mcpgov lock .` and `mcpgov diff .` record and compare the configuration. To include the definitions of the tools, use `--probe` with both. That option starts the servers. `wrap` blocks a new or changed tool only if the definitions were recorded.

mcpgov gives a status to the controls of four frameworks:

- [EU AI Act](#eu-ai-act)
- [ISO/IEC 42001:2023, Annex A](#isoiec-420012023-annex-a)
- [NIST AI RMF 1.0](#nist-ai-rmf-10)
- [NIST AI 600-1](#nist-ai-600-1)

For these three, the mapping exists only on this page:

- [SOC 2](#soc-2)
- [ISO/IEC 27001:2022, Annex A](#isoiec-270012022-annex-a)
- [NIST SP 800-53 Rev. 5](#nist-sp-800-53-rev-5)

## How the status is decided

`mcpgov audit . --out mcpgov-evidence` gives a status to 20 controls. It writes them to `bundle.json`, `oscal-assessment-results.json` and `annex-iv.md`.

| Status | When | What it means |
| --- | --- | --- |
| `open` | At least one finding belongs to the control | There is something to fix |
| `no_findings` | Only for technical controls, when there is at least one server, all of them could be read and no finding belongs to the control. Controls about logs and human oversight also need signs of a log or of an approval step | The checks on the files found nothing. It does not mean that the control is met |
| `needs_review` | All other cases | A person must decide |

No status says that a control is met. mcpgov reads files, and a file cannot show that. Controls about governance, procedures and documents never get `no_findings`.
Test: `test_eu_ai_act_non_technical_controls_never_false_green` in `tests/test_redteam.py`.

OSCAL has no word for "nothing found, nobody assessed it". `no_findings` and `needs_review` are written as `not-satisfied` with the reason `other`, and `open` as `not-satisfied` with the reason `fail`. Each finding in `bundle.json` lists its controls in `control_ids`. The rules are explained in [rules.md](rules.md).

## EU AI Act

These articles are duties for high-risk AI systems. mcpgov does not decide whether yours is one.

| Control | What mcpgov does | Evidence | Not covered |
| --- | --- | --- | --- |
| `EU-AI-ACT-ART-9`: risk management | Reports servers that are risky together, unsafe code and clients that act without asking | `bundle.json`, `mcpgov graph .` | The process: who decides, how often, and which risks are accepted |
| `EU-AI-ACT-ART-11`: technical documentation | Writes a draft with servers, data flows, file digests and findings | `annex-iv.md` | Most of Annex IV, such as purpose, design, training data and tests. The draft says which points it touches |
| `EU-AI-ACT-ART-12`: automatic logs | `wrap` records each call. Servers without a log are reported | `.mcpgov/audit.jsonl`, `mcpgov verify` | Calls outside `wrap`, and how long the log is kept |
| `EU-AI-ACT-ART-13`: information for deployers | Reports tools that describe themselves wrongly | `bundle.json` | The instructions for use |
| `EU-AI-ACT-ART-14`: human oversight | Reports tools and clients that act without approval. `harden` turns off automatic approval | `bundle.json`, `mcpgov harden .` | Whether the person reads the request before approving it |
| `EU-AI-ACT-ART-15`: accuracy, robustness, cybersecurity | Most rules belong here. `wrap` limits each call | `results.sarif.json`, `.mcpgov/audit.jsonl` | Accuracy and robustness of the model |

## ISO/IEC 42001:2023, Annex A

| Control | What mcpgov does | Evidence | Not covered |
| --- | --- | --- | --- |
| `ISO-42001-A.5.2`: impact assessment process | Reports servers that can leak data together, as input for the assessment | `bundle.json`, `mcpgov graph .` | Effects on people and society |
| `ISO-42001-A.6.2.4`: verification and validation | Reports tools that describe themselves wrongly | `bundle.json` | Weak match. Tests of the AI system and their acceptance criteria |
| `ISO-42001-A.6.2.6`: operation and monitoring | `wrap` limits and records each call. `diff` finds changes | `.mcpgov/audit.jsonl`, `mcpgov diff .` | Alerts, and the quality of the results of the model |
| `ISO-42001-A.6.2.8`: event logs | `wrap` records each call and the decision | `.mcpgov/audit.jsonl`, `mcpgov verify` | Calls outside `wrap`, and how long the log is kept |
| `ISO-42001-A.9.3`: objectives for responsible use | Reports tools and clients that act without approval | `bundle.json`, `mcpgov harden .` | Weak match. The objectives, and where a person must decide |
| `ISO-42001-A.10.3`: suppliers | Reports packages without a fixed version, and skills that download code | `bundle.json` | Contracts and reviews of suppliers |

## NIST AI RMF 1.0

| Control | What mcpgov does | Evidence | Not covered |
| --- | --- | --- | --- |
| `NIST-AI-RMF-GOVERN-1.4`: risk process with clear policies | Keeps the limits of each server in one file. Reports client settings that contradict each other | `mcpgov.yaml`, `bundle.json` | The risk process of the organization |
| `NIST-AI-RMF-MAP-3.5`: processes for human oversight | Reports tools and clients that act without approval, and servers that are risky together | `bundle.json`, `mcpgov graph .` | Who oversees, and how |
| `NIST-AI-RMF-MAP-4.1`: risks of third-party software and data | Lists the servers. Reports packages without a fixed version | `oscal-component-definition.json`, `bundle.json` | Legal risks and the quality of the supplier |
| `NIST-AI-RMF-MEASURE-2.7`: security and resilience | Checks configuration, server code, instructions and exposed secrets | `results.sarif.json` | Attacks against your own system |
| `NIST-AI-RMF-MEASURE-2.8`: transparency and accountability | `wrap` records each call and the decision | `.mcpgov/audit.jsonl` | Which person asked, and why the model decided it |
| `NIST-AI-RMF-MANAGE-4.1`: monitoring after deployment | `diff` finds servers and tools that changed after approval | `mcpgov.lock.json`, `mcpgov diff .` | Alerts, user feedback and incident response |

## NIST AI 600-1

The generative AI profile of the NIST AI RMF.

| Control | What mcpgov does | Evidence | Not covered |
| --- | --- | --- | --- |
| `NIST-AI-600-1-GV-6.1`: third-party risk | Reports packages without a fixed version | `bundle.json` | Contracts and intellectual property |
| `NIST-AI-600-1-MS-2.7`: security tests | Reports hidden instructions, unsafe commands, exposed secrets and risky combinations. `wrap` removes known patterns of instructions from answers | `results.sarif.json`, `.mcpgov/audit.jsonl` | Attacks against the model |

## SOC 2

Trust Services Criteria, common criteria. Only on this page: the tool does not give them a status.

| Control | What mcpgov does | Evidence | Not covered |
| --- | --- | --- | --- |
| CC6.1: logical access to protected information | `wrap` allows or refuses each tool of each server. The vault encrypts API keys | `mcpgov.yaml`, `.mcpgov/audit.jsonl`, `mcpgov vault list` | User accounts and login. mcpgov does not identify the person |
| CC6.3: access by role and least privilege | New policies refuse tools that run commands or delete, keep databases read-only, and keep file servers inside the project folder. `tighten` proposes to remove tools that were not used | `mcpgov.yaml`, `mcpgov tighten` | Roles, separation of duties and periodic reviews of users |
| CC6.6: threats from outside | `wrap` limits web addresses and removes known patterns of hidden instructions | `.mcpgov/audit.jsonl` | Firewalls, and connections that a server opens on its own |
| CC6.7: limits on sending information | `wrap` refuses to send data out after the session read untrusted content and private data | `.mcpgov/audit.jsonl` | Connections that a server opens on its own |
| CC6.8: unauthorized or malicious software | Reports packages without a fixed version and hidden code in skills. `wrap` refuses tools that are not in the lockfile | `results.sarif.json`, `mcpgov.lock.json` | Malware detection |
| CC7.1: changes that add weaknesses | `audit` finds risky settings. `diff` finds changes since the approval | `results.sarif.json`, `mcpgov diff .` | Known vulnerabilities in packages and systems |
| CC7.2: monitoring for anomalies | `wrap` records each refused call and the reason | `.mcpgov/audit.jsonl` | Alerts, and a person who reads the log |
| CC8.1: change management | A new server or tool changes the lockfile, so it can be reviewed in a pull request. `diff` fails until the lockfile is updated | `mcpgov.lock.json`, `mcpgov diff .` | The approval itself, and changes in other systems |

## ISO/IEC 27001:2022, Annex A

Only on this page: the tool does not give them a status.

| Control | What mcpgov does | Evidence | Not covered |
| --- | --- | --- | --- |
| A.5.15: access control | `mcpgov.yaml` says which tools each server can use. `wrap` applies it | `mcpgov.yaml`, `.mcpgov/audit.jsonl` | Access of people |
| A.5.17: authentication information | The vault encrypts API keys. `audit` reports servers that receive too many secrets | `mcpgov vault list`, `bundle.json` | Passwords of people, and key rotation |
| A.5.21: ICT supply chain | Reports packages without a fixed version | `bundle.json` | Contracts and reviews of suppliers |
| A.8.2: privileged access rights | `read_only` refuses tools that write, delete or run commands. `audit` reports containers with full privileges | `mcpgov.yaml`, `bundle.json` | Administrator accounts |
| A.8.9: configuration management | `lock` records the approved configuration. `diff` finds differences | `mcpgov.lock.json`, `mcpgov diff .` | Other systems, and tools whose definition was not recorded |
| A.8.12: data leakage prevention | `wrap` removes known secrets from answers and refuses risky outgoing calls | `.mcpgov/audit.jsonl` | Unknown formats, and connections that a server opens on its own |
| A.8.15: logging | `wrap` records each call. `verify` finds edited records | `.mcpgov/audit.jsonl`, `mcpgov verify` | Removal of the last records, and how long the log is kept |
| A.8.24: use of cryptography | AES-256-GCM for the vault. Optional Ed25519 signatures for the log | `mcpgov vault verify`, [vault.md](vault.md) | A policy for keys, and key rotation |
| A.8.32: change management | `diff` fails until the change is recorded in the lockfile | `mcpgov.lock.json`, `mcpgov diff .` | The approval itself |

## NIST SP 800-53 Rev. 5

Only on this page: the tool does not give them a status.

| Control | What mcpgov does | Evidence | Not covered |
| --- | --- | --- | --- |
| AC-3: access enforcement | `wrap` refuses calls that the policy does not allow | `mcpgov.yaml`, `.mcpgov/audit.jsonl` | Access of people |
| AC-4: information flow | `wrap` refuses to send data out after the session read untrusted content and private data | `.mcpgov/audit.jsonl` | Connections that a server opens on its own |
| AC-6: least privilege | New policies refuse tools that run commands or delete, keep databases read-only, and keep file servers inside the project folder. `tighten` proposes to remove tools that were not used | `mcpgov.yaml`, `mcpgov tighten` | Permissions of the operating system |
| AU-3, AU-12: audit records | `wrap` writes time, server, tool, decision and reason for each call | `.mcpgov/audit.jsonl` | The identity of the person |
| AU-9: protection of audit records | Each record contains the digest of the previous one. Signatures are optional | `mcpgov verify` | Deletion of the file or of the last records |
| AU-10: non-repudiation | Only with signing on: the signature shows that the holder of the key wrote the record | `mcpgov verify --pubkey` | Which person holds the key |
| CM-2, CM-3: baseline and change control | `lock` records the approved servers and tools. `diff` fails when they change | `mcpgov.lock.json`, `mcpgov diff .` | The approval itself |
| CM-6: configuration settings | `audit` reports unsafe settings. `harden` proposes safer ones | `bundle.json`, `mcpgov harden .` | Settings outside the project folder |
| CM-8: component inventory | Lists the servers of the project, their tools and their capabilities | `oscal-component-definition.json`, `bundle.json` | Servers configured outside the project folder |
| IA-5: authenticator management | The vault encrypts API keys and limits where each one can be used | `mcpgov vault list` | Key rotation |
| SC-28: information at rest | The values in the vault are encrypted | `mcpgov vault verify` | The names of the secrets, all other files, and the audit log |
| SI-10: input validation | `wrap` checks paths, addresses, SQL and command parameters | `mcpgov.yaml`, `.mcpgov/audit.jsonl` | Parameters without a rule in the policy |
