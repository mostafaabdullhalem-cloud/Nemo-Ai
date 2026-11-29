# Architecture

```
Browser (Web / Windows app window / phone)  --HTTPS-less LAN or localhost-->  Flask API (nemo/api.py)
   static/ (app.js, map3d.js, i18n.js)            |  JWT + RBAC + rate limit + Host check + CSP
                                                   v
  ai.py  -> extract request (Ollama or rules) -> validate/ground -> automation.plan()
  troubleshoot.py -> reads live state -> evidence -> proposed task
  automation.py: plan -> policy.validate -> approval -> backup -> apply -> verify -> rollback -> audit
  policy.py: allow-list, hard blocks, management-interface protection, risk grading
  inventory.py: adapter factory, credential vault (Fernet), state sync
  adapters/: base contract; cisco_ssh.py, comware_ssh.py, dlink_ssh.py (Netmiko)
  tests/virtual_network.py: test-only virtual network; nothing under nemo/ imports it
  discovery.py + topology.py: CDP/LLDP (confirmed) + MAC/ARP (inferred) -> layers -> 3D layout
  endpoints.py: unmanaged endpoints shared by the managed walk and the port watch (inferred links on access ports)
  portwatch.py: pass every NEMO_PORT_WATCH_INTERVAL s over the MAC and ARP tables -> arrivals, moves, unauthorised-device detections
  download.py: download page, Windows zip and the addresses phones use (static/download.html; static/qrcode.js is the bundled QR encoder)
  netscan.py: scans of this PC's networks (roles, baseline per network, SSH banners); automatic only for authorised private networks, checked every minute
  tools/probe_discovery.py: read-only switch probe (fixed commands per driver, no configuration writes)
  monitoring.py: scheduler thread -> metrics -> thresholds + statistical anomaly -> alerts
  cyber.py: deterministic detectors -> incidents (correlated, deduplicated)
  incidents.py: Handle / Ignore / 30 s timeout -> policy-bounded automatic response -> verification
  bus.py: server-sent events -> live dashboards
  db.py: SQLite (14 spec tables + arp_bindings, settings)
```

## Key rules
1. The AI never emits commands. It only fills a schema; code generates commands.
2. Every value must be grounded in the user's text; devices must exist in the inventory.
3. Every configuration needs approval by someone with the `approve` permission (broad/critical changes: Super Administrator).
4. Before applying: policy re-validated against LIVE state (management interface), config backed up (encrypted).
5. After applying: state re-read and compared with intent; mismatch or device error triggers rollback (state-based inverse commands) and the rollback itself is verified.
6. The 30 s timeout can only run a pre-defined port isolation on an access-layer non-server device for allowed incident kinds; otherwise the incident escalates to a human.
7. Everything privileged is written to the audit log.

## Data directory (`data/`, created at first run; back it up, never share it)
`nemo.db` (SQLite), `secret.key` (JWT signing), `fernet.key` (encrypts stored SSH credentials and config backups), `ACCOUNTS.txt` (passwords of the built-in accounts admin and user; delete after noting them).
