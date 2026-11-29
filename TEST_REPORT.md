# Nemo AI 3.1 - Test report

Generated 2026-11-28 19:56 by `tools/run_report.py` on Linux-6.18.44-fc-v880-x86_64-with-glibc2.39, Python 3.12.3.
**Environment: a software sandbox with NO network hardware, NO Ollama, NO Packet Tracer / GNS3.** Everything below was measured here; anything not measured is listed in section 4.

## 1. Automated test suites

| Suite | Covers | Tests | Result |
|---|---|---:|---|
| `test_engine` | netutil, policy, CLI parsers, virtual test network, discovery, automation (plan/approve/execute/verify/rollback), troubleshooting | 35 | PASS |
| `test_services` | AI extraction + grounding, security detectors, incident response + 180 s timeout, monitoring | 31 | PASS |
| `test_api` | authentication, lockout, RBAC matrix, separation of duties, credential encryption, input validation, headers | 18 | PASS |
| `test_demo` | the supervisor demo script end to end (AI plan, safety blocks, fault+fix, incidents, audit, reset) | 1 | PASS |
| `test_comware` | 3Com/H3C Comware: parsers, SSH adapter (against a test double), plan/approve/verify/rollback/protection, NLP, API | 32 | PASS |
| `test_dlink` | D-Link DGS-3000 / DES-3200: parsers, SSH adapter (test double), plan/approve/verify/rollback/protection, NLP, API | 19 | PASS |
| `test_accounts` | built-in admin and user accounts, passwords from .env, reset tool, session invalidation, database upgrade | 10 | PASS |
| `test_scheduler` | real-time background scheduler: the timeout response fires by itself; an earlier decision prevents it | 4 | PASS |
| `test_real_mode` | real-device mode: empty first start, no simulation endpoints, legacy data purged, SSH add, managed walk | 7 | PASS |
| `test_llm` | three AI tiers: redaction, https-only global model, redacted text fallback, status without the key | 7 | PASS |
| `test_names` | friendly device names: rename, empty reset, markup refused, permissions | 5 | PASS |
| `test_frontend_safety` | browser code: device and user data escaped before it becomes markup | 2 | PASS |
| `test_site_and_release` | public website build checks, Windows package contents, workflow YAML | 7 | PASS |
| `test_cisco_commands` | Cisco IOS commands end to end on a stateful switch double: VLAN, ports, trunk, shutdown, rollback, policy | 10 | PASS |
| `test_discovery` | local interface ranges, authorisation, Windows PowerShell neighbour lookup and Ping arguments | 6 | PASS |
| `test_download` | download page: welcome and three choices, Windows package without secrets, phone addresses, bundled QR encoder | 7 | PASS |
| `test_reachability` | reachability: which step fails (ping, TCP, SSH banner); real sockets for refused and banner; API rights | 5 | PASS |
| `test_cisco` | Cisco IOS switch end to end: add, refresh, monitoring poll, session cleanup, VLAN safety | 11 | PASS |
| `test_netscan` | scans of this PC's networks: roles, baseline, new hosts flagged, authorisation gate, manual scan API | 11 | PASS |
| `test_portwatch` | port watch: a device plugged into a switch port is recognised, moved or flagged; first look; trunks ignored | 7 | PASS |
| `test_ui` | headless Chromium: all pages, 3D map, AI->approve->execute, Arabic RTL, mobile overflow, incident banner, XSS | 9 | PASS |
| **Total** | | **244** | **ALL PASS** |

## 2. AI understanding (Test: natural-language -> structured task)

- Phrases: 33 (English + Arabic, incl. deliberately unsafe or ambiguous ones). Rule engine: **33/33 correct (100.0%)**, unsafe plans produced: **0**.
- Latency of the rule engine: median 0.87 ms, p95 2.53 ms, max 2.94 ms.
- **Honest history:** the first run (before any tuning) scored 27/33 = 81.8%. The six misses were fixed (wording variants, Arabic diacritics, source/destination order). The phrase set was written by the developer and the rules were tuned on it afterwards, so 100% is **not** an independent accuracy estimate. Use a fresh set of phrases written by someone else for the ISEF figure.
- Local model (Ollama / Qwen 2.5 3B) response time, RAM and CPU: **NOT measured here** (no Ollama in the sandbox). Run `python tools/evaluate_ai.py` on the target PC with Ollama running.

## 3. Threat detection (Test 4) - synthetic labelled scenarios

*synthetic labelled scenarios, simulated time - validates the detection pipeline, NOT a real-network result*

- 255 scenarios (125 attacks, 130 benign), seed 2026.
- **Precision 91.9%, recall 100.0%, false-positive rate 8.5%** (TP 125, FN 0, FP 11, TN 119).
- Detection delay (simulated seconds from first malicious event): median 3.0 s, p95 510.0 s. Fast attacks are caught in seconds; slow (low-and-slow) attacks only after enough events accumulate in the 10-minute window.

| Scenario | n | flagged |
|---|---:|---:|
| port_scan (fast, one host) | 30 | 30 |
| port_scan (host sweep) | 15 | 15 |
| brute_force (fast) | 30 | 30 |
| arp_spoof | 30 | 30 |
| EVASIVE slow port scan (1 port/30 s) | 10 | 10 |
| EVASIVE low-and-slow brute force (1 try/20 s) | 10 | 10 |
| benign web browsing | 30 | 0 |
| benign file-server session | 20 | 0 |
| benign password typos (1-3) | 20 | 0 |
| benign SNMP poller (8 hosts) | 10 | 0 |
| benign backup job (8 hosts) | 10 | 0 |
| benign ARP refresh | 15 | 0 |
| benign DHCP new lease | 15 | 1 |
| benign NIC replacement | 10 | 10 |

**Known false positives (inherent to rule-based ARP detection):** a legitimate NIC replacement looks identical to spoofing, and a re-used DHCP address looks like a changed binding. Mitigation implemented: such incidents are **never auto-isolated** on timeout - only spoofing of infrastructure addresses (router/gateway) may be.
Slow-attack detectors (10-minute window) were added after an earlier run showed 0/20 detection of evasive scenarios; their thresholds were tuned on that same synthetic data and need field tuning.

## 4. NOT measured / NOT tested (do not present these as results)

- Any behaviour on **real network hardware** (Cisco or other). The SSH adapter and CLI parsers are tested against sample text only.
- **Cisco Packet Tracer** and **GNS3** integration: not implemented (see docs/STATUS.md).
- Local AI model performance (Test 6) and offline behaviour with a real model.
- Windows installer / app startup (`run.bat`, `install.bat`, Edge app window) and live PowerShell / Ping responses: not field-tested; Windows subprocess calls are covered by mocks.
- Android: delivered as an installable responsive web app tested in a 390 px touch viewport of Chromium; there is no native APK and it was not tested on a phone.
- Multi-vendor adapters beyond the SSH monitoring and configuration support; NETCONF/RESTCONF/SNMP are not implemented.
