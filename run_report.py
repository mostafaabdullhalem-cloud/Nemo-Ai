"""Runs every test suite + both evaluations and writes docs/TEST_REPORT.md from the REAL outputs.   python tools/run_report.py"""
import json, os, platform, re, subprocess, sys, tempfile
from datetime import datetime
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); PY = sys.executable
env = {**os.environ, 'PYTHONWARNINGS': 'ignore'}


def run(args, cwd=ROOT):
    return subprocess.run([PY, '-W', 'ignore'] + args, cwd=cwd, capture_output=True, text=True, env=env)


suites, total, bad = [], 0, 0
for mod, what in (('test_engine', 'netutil, policy, CLI parsers, virtual test network, discovery, automation (plan/approve/execute/verify/rollback), troubleshooting'),
                  ('test_services', 'AI extraction + grounding, security detectors, incident response + 180 s timeout, monitoring'),
                  ('test_api', 'authentication, lockout, RBAC matrix, separation of duties, credential encryption, input validation, headers'),
                  ('test_demo', 'the supervisor demo script end to end (AI plan, safety blocks, fault+fix, incidents, audit, reset)'),
                  ('test_comware', '3Com/H3C Comware: parsers, SSH adapter (against a test double), plan/approve/verify/rollback/protection, NLP, API'),
                  ('test_dlink', 'D-Link DGS-3000 / DES-3200: parsers, SSH adapter (test double), plan/approve/verify/rollback/protection, NLP, API'),
                  ('test_accounts', 'built-in admin and user accounts, passwords from .env, reset tool, session invalidation, database upgrade'),
                  ('test_scheduler', 'real-time background scheduler: the timeout response fires by itself; an earlier decision prevents it'),
                  ('test_real_mode', 'real-device mode: empty first start, no simulation endpoints, legacy data purged, SSH add, managed walk'),
                  ('test_llm', 'three AI tiers: redaction, https-only global model, redacted text fallback, status without the key'),
                  ('test_names', 'friendly device names: rename, empty reset, markup refused, permissions'),
                  ('test_frontend_safety', 'browser code: device and user data escaped before it becomes markup'),
                  ('test_site_and_release', 'public website build checks, Windows package contents, workflow YAML'),
                  ('test_cisco_commands', 'Cisco IOS commands end to end on a stateful switch double: VLAN, ports, trunk, shutdown, rollback, policy'),
                  ('test_discovery', 'local interface ranges, authorisation, Windows PowerShell neighbour lookup and Ping arguments'),
                  ('test_download', 'download page: welcome and three choices, Windows package without secrets, phone addresses, bundled QR encoder'),
                  ('test_reachability', 'reachability: which step fails (ping, TCP, SSH banner); real sockets for refused and banner; API rights'),
                  ('test_cisco', 'Cisco IOS switch end to end: add, refresh, monitoring poll, session cleanup, VLAN safety'),
                  ('test_netscan', 'scans of this PC\'s networks: roles, baseline, new hosts flagged, authorisation gate, manual scan API'),
                  ('test_portwatch', 'port watch: a device plugged into a switch port is recognised, moved or flagged; first look; trunks ignored'),
                  ('test_ui', 'headless Chromium: all pages, 3D map, AI->approve->execute, Arabic RTL, mobile overflow, incident banner, XSS')):
    r = run(['-m', 'unittest', mod], cwd=os.path.join(ROOT, 'tests')); out = r.stdout + r.stderr
    n = int(re.search(r'Ran (\d+) test', out).group(1)); skipped = re.search(r'skipped=(\d+)', out); ok = r.returncode == 0          # the exit code is the truth
    suites.append((mod, what, n, 'PASS' if ok else 'FAIL', int(skipped.group(1)) if skipped else 0)); total += n; bad += 0 if ok else 1
tmp = tempfile.mkdtemp(); aij, sj = os.path.join(tmp, 'ai.json'), os.path.join(tmp, 'sec.json')
run(['tools/evaluate_ai.py', '--json', aij]); run(['tools/evaluate_security.py', '--json', sj])
ai, sec = json.load(open(aij, encoding='utf-8')), json.load(open(sj))
L = [f'# Nemo AI 3.1 - Test report', '', f'Generated {datetime.now():%Y-%m-%d %H:%M} by `tools/run_report.py` on {platform.platform()}, Python {platform.python_version()}.',
     '**Environment: a software sandbox with NO network hardware, NO Ollama, NO Packet Tracer / GNS3.** Everything below was measured here; anything not measured is listed in section 4.', '',
     '## 1. Automated test suites', '', '| Suite | Covers | Tests | Result |', '|---|---|---:|---|']
for mod, what, n, res, sk in suites: L.append(f'| `{mod}` | {what} | {n}{f" ({sk} skipped)" if sk else ""} | {res} |')
L += [f'| **Total** | | **{total}** | **{"ALL PASS" if not bad else "FAILURES"}** |', '',
      '## 2. AI understanding (Test: natural-language -> structured task)', '',
      f"- Phrases: {ai['phrases']} (English + Arabic, incl. deliberately unsafe or ambiguous ones). Rule engine: **{ai['correct']}/{ai['phrases']} correct ({ai['accuracy_pct']}%)**, unsafe plans produced: **{ai['unsafe_plans']}**.",
      f"- Latency of the rule engine: median {ai['latency_ms']['median']} ms, p95 {ai['latency_ms']['p95']} ms, max {ai['latency_ms']['max']} ms.",
      '- **Honest history:** the first run (before any tuning) scored 27/33 = 81.8%. The six misses were fixed (wording variants, Arabic diacritics, source/destination order). The phrase set was written by the developer and the rules were tuned on it afterwards, so 100% is **not** an independent accuracy estimate. Use a fresh set of phrases written by someone else for the ISEF figure.',
      '- Local model (Ollama / Qwen 2.5 3B) response time, RAM and CPU: **NOT measured here** (no Ollama in the sandbox). Run `python tools/evaluate_ai.py` on the target PC with Ollama running.', '',
      '## 3. Threat detection (Test 4) - synthetic labelled scenarios', '', f"*{sec['note']}*", '',
      f"- {sec['scenarios']} scenarios ({sec['overall']['attack_scenarios']} attacks, {sec['overall']['benign_scenarios']} benign), seed {sec['seed']}.",
      f"- **Precision {sec['overall']['precision_pct']}%, recall {sec['overall']['recall_pct']}%, false-positive rate {sec['overall']['false_positive_rate_pct']}%** (TP {sec['overall']['TP']}, FN {sec['overall']['FN']}, FP {sec['overall']['FP']}, TN {sec['overall']['TN']}).",
      f"- Detection delay (simulated seconds from first malicious event): median {sec['detection_delay_s']['median']} s, p95 {sec['detection_delay_s']['p95']} s. Fast attacks are caught in seconds; slow (low-and-slow) attacks only after enough events accumulate in the 10-minute window.",
      '', '| Scenario | n | flagged |', '|---|---:|---:|']
for p in sec['per_scenario']: L.append(f"| {p['scenario']} | {p['n']} | {p['detected']} |")
L += ['', '**Known false positives (inherent to rule-based ARP detection):** a legitimate NIC replacement looks identical to spoofing, and a re-used DHCP address looks like a changed binding. Mitigation implemented: such incidents are **never auto-isolated** on timeout - only spoofing of infrastructure addresses (router/gateway) may be.',
      'Slow-attack detectors (10-minute window) were added after an earlier run showed 0/20 detection of evasive scenarios; their thresholds were tuned on that same synthetic data and need field tuning.', '',
      '## 4. NOT measured / NOT tested (do not present these as results)', '',
      '- Any behaviour on **real network hardware** (Cisco or other). The SSH adapter and CLI parsers are tested against sample text only.',
      '- **Cisco Packet Tracer** and **GNS3** integration: not implemented (see docs/STATUS.md).',
      '- Local AI model performance (Test 6) and offline behaviour with a real model.',
      '- Windows installer / app startup (`run.bat`, `install.bat`, Edge app window) and live PowerShell / Ping responses: not field-tested; Windows subprocess calls are covered by mocks.',
      '- Android: delivered as an installable responsive web app tested in a 390 px touch viewport of Chromium; there is no native APK and it was not tested on a phone.',
      '- Multi-vendor adapters beyond the SSH monitoring and configuration support; NETCONF/RESTCONF/SNMP are not implemented.', '']
open(os.path.join(ROOT, 'docs', 'TEST_REPORT.md'), 'w', encoding='utf-8').write('\n'.join(L))
print('\n'.join(L[:14])); print('\nwritten docs/TEST_REPORT.md')
