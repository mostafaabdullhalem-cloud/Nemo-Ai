# Nemo AI 3.1 - autonomous network management & cybersecurity

Understands network requests in English or Arabic, plans and (after approval) executes configuration, verifies and rolls back, monitors, diagnoses connectivity, detects attacks and responds to incidents. Local-first AI (Ollama) with a built-in rule-engine fallback. Web dashboard with an interactive 3D topology, also usable as a Windows app window and from a phone.

> **Read docs/STATUS.md first.** It states exactly what has been tested on hardware and what is not implemented (Packet Tracer, GNS3, NETCONF/RESTCONF/SNMP, native Android, .exe installer).

## Run (Windows)
1. Install **Python 3.13 (64-bit)** from python.org (tick *Add to PATH*).
2. Double-click **`run.bat`** (first run installs dependencies; needs internet once).
3. Note the two accounts printed in the console: **`admin`** (full control) and **`user`** (plans work, cannot approve). They are also saved to `data\ACCOUNTS.txt`. The browser opens at http://localhost:8000.
   - Want your own passwords? Copy `.env.example` to `.env` before the first run (or edit it later), set `NEMO_ADMIN_PASSWORD` and `NEMO_USER_PASSWORD` (10+ characters, must not contain the account name), then run `.venv\Scripts\python tools\reset_passwords.py`.
   - Lost them? The same command gives new ones and ends existing sessions.
4. Optional: `Nemo-Desktop.bat` opens its own app window; `install.bat` installs to `%LOCALAPPDATA%\NemoAI` with a Desktop shortcut.

Linux/macOS: `./run.sh`.

## Start with real devices
Nemo manages only the switches you add. There is no demo network in this build.
1. **Devices -> Add an SSH-managed switch:** choose the type (Cisco IOS / IOS XE, 3Com or H3C Comware, D-Link DGS-3000 / DES-3200), enter the hostname, IP, SSH user and password, and for D-Link the management VLAN name. Nemo tests the connection and, on success, automatically runs a read-only managed discovery. Direct neighbours found over LLDP/CDP appear as unmanaged devices; endpoints visible in ARP/MAC tables are learned. Add credentials to manage discovered switches too.
2. **Settings -> Local network ranges:** Nemo lists this computer's IPv4 interfaces using psutil. Add approved CIDR ranges under Settings before scanning; the scan button is enabled only for authorised ranges. Nemo checks this computer's networks every minute and scans the authorised, private networks of up to /22 by itself (each network again after `NEMO_NETWORK_SCAN_INTERVAL` seconds, default 900; `NEMO_AUTO_DISCOVER=0` turns this off). Every host gets a role: *this computer*, the *gateway*, an *ssh* server (its identification line is read; nothing is logged in to), or *host*. The first scan of a network is its baseline; hosts that appear later are unapproved and raise an *Unauthorised device* incident. A range scan pings hosts and reads cached neighbour data (PowerShell `Get-NetNeighbor` on Windows). It is supplementary to managed switch discovery and cannot see hosts that block ping or are absent from the neighbor cache.
3. **Settings -> Discovery -> Refresh managed devices and learn endpoints:** refreshes VLANs, interfaces, neighbours, ARP and MAC tables on all managed devices. Links learned from MAC tables are inferred and shown dashed. Devices that appear after the initial baseline are unapproved and raise a detection.
3. **Plug a device into a switch port:** within about 30 seconds (`NEMO_PORT_WATCH_INTERVAL`, minimum 5) Nemo sees its MAC address on that access port, links the device to the port, and fills in its IP address once the router's ARP table knows it. Devices already on a switch when it is first checked are learned as approved. A device that appears later is unapproved and raises an *Unauthorised device* incident, which proposes shutting its port. Nothing is shut down without an approval. **Settings -> Check switch ports now** runs a check at once.
4. **Real-device smoke check:** see [docs/REAL_DEVICE_CHECKLIST_AR.md](docs/REAL_DEVICE_CHECKLIST_AR.md). SSH adapters and the Windows PowerShell/ping branches are covered by test doubles/mocks only until someone runs that checklist against a spare switch and this Windows PC.

Before the first real test, follow the Arabic checklist `docs/REAL_DEVICE_CHECKLIST_AR.md`: it covers Windows and a spare switch, uses read-only steps only, and lists the limits of this build. `tools/probe_discovery.py` is the read-only switch probe it refers to. If a refresh fails, the device window names the part that failed and the command; the checklist has a section on what to do next. If the device window says the switch cannot be reached over TCP, press **Check reachability**: it pings the device, opens its SSH port and names the step that fails.

## D-Link managed switches (DGS-3000 / DES-3200)
Add the switch in **Devices -> Add an SSH-managed switch**: choose *D-Link DGS-3000* (or *DES-3200*), enter the hostname, IP, SSH user and password, and the **management VLAN name** (usually `default`). Nemo refuses to disable or move any port that carries that VLAN, so enter it correctly.

On the switch: enable SSH and create an administrator account. The Netmiko driver is `dlink_ds`; check that your installed Netmiko version has it.

What works: VLAN create and delete, access ports, trunk (tagged) membership, port enable and disable, LLDP neighbours, MAC and ARP tables, configuration backup and live comparison, save.
What does not: IP interfaces, routing, ACL, SNMP, stacking, DGS-1210 and DGS-1510 smart switches.

**Before using it on a real switch:** run `python tools/probe_device.py --host <ip> --user <user> --driver dlink_ds` (read-only) and send the output file to the developer so the parsers can be checked against your firmware.

## 3Com / H3C Comware switches
Add a switch in **Devices -> Add an SSH-managed switch**: choose *3Com Comware* (or *H3C Comware*), enter hostname, IP, SSH user and password. The password is stored encrypted.

What works: VLAN create/rename/delete, access ports, trunk ports (allowed VLAN lists), port shutdown/enable, SVI IP addresses, configuration backup and live comparison, LLDP neighbours (confirmed links on the map), MAC and ARP tables, CPU/memory where the switch reports them. Every change is planned, approved, applied, verified, rolled back on failure, and saved to startup configuration (switch it off with `save_after_change` in the API settings).

What does **not** work: the old 3Com OS used on SuperStack / Baseline switches (different menu CLI); traffic counters; routing, OSPF, DHCP, ACL.

**Before using it on a real switch:** run `python tools/probe_device.py --host <ip> --user <user> --driver hp_comware` (read-only, saves the raw output to a file) and send that file to the developer so the parsers can be checked against your firmware.

## Cisco IOS / IOS XE over SSH
Add the switch as described above (hostname, IP, SSH user and password, stored encrypted). Netmiko is part of the requirements. **Not yet validated on hardware:** test on a spare switch first, and run `tools/probe_device.py` before anything else.

## Local AI (optional)
Install Ollama, then `ollama pull qwen2.5:3b`. Nemo uses it automatically when running (check Settings -> Local AI). Without it, the rule engine handles supported requests offline.

## Phone / Android
Set `NEMO_HOST=0.0.0.0` in `.env`, allow port 8000 in Windows Firewall, open `http://<PC-IP>:8000` on the phone, then *Add to Home screen*. LAN only; there is no TLS in this build - do not expose it to the internet.

## Download page (QR code)
Settings -> **Share Nemo AI** shows a QR code. A phone that scans it opens `http://<PC-IP>:8000/download`, a welcome page with three choices. **Open website** opens the web app. **Download for Windows** downloads a zip of this installation (run.bat installs the rest; `.env`, `data/`, `tests/` and logs are left out). **Download for Android** opens the web app in the phone's browser: sign in, then *Add to Home screen*. There is no native Android app in this build.
To use it from a phone: set `NEMO_HOST=0.0.0.0` in `.env`, allow port 8000 in Windows Firewall, and keep the phone on the same network. `NEMO_PUBLIC_URL` fixes the address the code uses (for example after a fixed IP or a name); `NEMO_WEBSITE_URL` changes the target of *Open website*.
The page needs no login, and the Windows zip contains the source code: use it on a trusted network only (there is no TLS in this build).

## Roles
super_admin, network_admin (plans/approves/executes), security_admin (incidents, security policy), operator (plans/executes approved work), viewer (read-only).

## Tests and reports
`run_tests.bat` (or `python -m unittest discover -s tests`; 244 tests; the 9 browser tests are skipped unless Playwright/Chromium is installed; the engine tests run on `tests/virtual_network.py`, a virtual network that exists only in the test suite). Windows Ping and PowerShell branches are unit-tested with mocked subprocess calls; see the limits in `docs/REAL_DEVICE_CHECKLIST_AR.md`. `python tools/run_report.py` regenerates `docs/TEST_REPORT.md` from real runs. `tools/evaluate_ai.py` and `tools/evaluate_security.py` produce the evaluation numbers.

## Layout
`nemo/` backend · `static/` web UI · `tests/` · `tools/` evaluations · `docs/` · `data/` runtime (secrets, DB).

## Update: public website, friendly names, device icons, three AI tiers, 30-second window

- **Incident window: 30 seconds** (`NEMO_INCIDENT_TIMEOUT`, default `30`).
- **Friendly names:** any device, including endpoints, can be given its own name in the device window. The hostname stays the identity.
- **Map icons:** switches, routers, firewalls, access points, servers and endpoints are drawn as real device icons.
- **Three AI tiers:** local rules, then a local model (Ollama), then an optional global model (`NEMO_GLOBAL_AI_URL`, `NEMO_GLOBAL_AI_KEY`, `NEMO_GLOBAL_AI_MODEL`). The global model is https-only, receives redacted text only, and cannot change anything. The settings page shows the state of each tier.
- **Public website:** `site/` is built by `python tools/build_site.py --owner YOUR_USER --repo nemo-ai` into a static site with a QR code, SEO files and a language switch. Free publishing on GitHub Pages and Releases is described step by step in [docs/PUBLISH_FREE_AR.md](docs/PUBLISH_FREE_AR.md) (Arabic).
- **Command tests:** the Cisco IOS commands are tested end to end on a stateful switch double (VLANs, ports, trunk, shutdown, verification, rollback, policy).
- **Not yet:** a native macOS app. Free distribution on macOS needs a paid Apple developer signature.
