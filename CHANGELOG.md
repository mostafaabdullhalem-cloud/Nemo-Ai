# Unreleased: real devices only

## Removed
- The built-in lab simulator: the startup seeding, the Lab page, the `/api/lab/*` endpoints, simulated discovery, the `NEMO_SIMULATION` setting and every SIM badge. Devices, topology and incidents now come only from real devices.
- On the first start after upgrading, simulated devices left in an existing database are removed together with their alerts, incidents and security events. The ARP baseline is cleared and rebuilt from real traffic. The audit log records `simulation_removed`.
- Troubleshooting no longer pings through a lab. The end-to-end check is reported as "not checked", which is what real devices already got.

## Added
- Download page: `/download` (a welcome line and three choices: open the web app, download the Windows zip, open the app on Android), `/download/windows` (this installation as a zip without `.env`, data, tests or logs), and Settings -> **Share Nemo AI**, a QR code drawn in the browser by a bundled MIT encoder (`static/qrcode.js`). `NEMO_PUBLIC_URL` and `NEMO_WEBSITE_URL` set the addresses.
- Device window: **Check reachability** (`/api/devices/<ident>/reachability`). It pings the device, opens its SSH port and reads the SSH identification line, without logging in or changing anything, and names the first step that fails with advice in both languages.
- Connected networks: authorised private networks of up to /22 are scanned automatically when this computer is connected to them (checked every minute; `NEMO_AUTO_DISCOVER` and `NEMO_NETWORK_SCAN_INTERVAL` control it). Each host gets a role (this computer, gateway, SSH server recognised by its identification line, or host). The first scan of a network is its baseline; hosts that appear later are unapproved and raise an unauthorised-device incident. The scan engine is `nemo/netscan.py`.
- After a successful SSH connection to a switch, Nemo automatically runs a read-only discovery pass against that switch. The Settings page lists local IPv4 ranges from psutil and offers scans only for administrator-authorised ranges. Windows uses PowerShell `Get-NetNeighbor`; Windows Ping and PowerShell command construction are covered by mocked tests.
- `tools/probe_discovery.py`: fixed read-only discovery commands for Cisco IOS, Comware and supported D-Link switches, plus `docs/REAL_DEVICE_CHECKLIST_AR.md` for the Windows and spare-switch smoke test.
- Port watch: a device plugged into a switch port is recognised within `NEMO_PORT_WATCH_INTERVAL` seconds (default 30). It is linked to that port, its IP address is filled in from the ARP tables when they know it, and a device Nemo has never seen is unapproved and raises an unauthorised-device incident (which proposes shutting the port; nothing happens without an approval). A known device that moves is followed without an alert. The first check of a switch learns what is already there. "Check switch ports now" in Settings and `POST /api/portwatch/run` run one pass on demand.
- `nemo/endpoints.py`: endpoints shared by the managed walk and the port watch (creation, naming, IP learning and inferred links).
- Managed discovery ("Refresh managed devices and learn endpoints", Settings -> Discovery). It refreshes every SSH-managed device (VLANs, interfaces, LLDP/CDP neighbours) and learns endpoints from router ARP tables and switch MAC tables. MAC-derived links are stored as inferred. Endpoints that appear after the first walk are unapproved and raise an unauthorised-device detection.
- A neighbour found over LLDP/CDP can be promoted to a managed device by adding its SSH credentials.
- Netmiko is part of `requirements.txt`. `requirements-ssh.txt` is gone.

## Changed
- Refreshing a switch reads its model and OS version again, and reports each part on its own (`facts`, `interfaces`, `vlans`, `neighbours`) with the command that failed and the cause. The device window shows the failing parts; the audit log records `device_refresh_partial` or `device_refresh_failed`.
- Manual range scans from Settings use the same engine as the automatic scans: roles, a baseline per network and SSH banners. Their results list the names of the new hosts.
- Linux reads the neighbour table from `/proc/net/arp`, so the `arp` command is not needed there.
- Fixed: the Arabic translations of the port-watch messages were filed under the English block; they are now in the Arabic block.
- The managed walk links endpoints only through access ports and no longer deletes links it did not create.
- Approving through an upsert now also updates the approval state of an existing device.
- The virtual network used by the tests lives in `tests/virtual_network.py`. It is not part of the product.

## Fixed
- A switch whose SSH port cannot be opened now says so ("no TCP connection to port 22") and points to the reachability check, instead of a bare connection error.
- Refreshing a Cisco switch no longer fails when its configuration has a valid line Nemo did not expect (for example `switchport access vlan dynamic`). Such a line used to raise an internal error.
- A failed VLAN read no longer erases the VLANs stored for the switch, and the monitoring poll reads the switch on one SSH session instead of two.

## Known gaps
- `show running-config` needs an account at privilege 15. With a lower privilege the switch refuses that command, so trunk and access modes are not read exactly; the rest of the refresh still works.
- Automatic scans of connected networks have not been run on a physical Windows PC or on a physical network yet.
- A device that is unplugged is not reported: switches age MAC entries out, so a missing entry is not evidence of unplugging.
- The SSH adapters and managed discovery are still not validated on physical hardware. Run `tools/probe_discovery.py` on a spare switch using the checklist first.

# Nemo AI 3.1.2

## Added
- D-Link DGS-3000 / DES-3200 managed switches over SSH: VLAN create and delete, access and trunk ports, port up and down, LLDP neighbours, MAC and ARP tables, configuration backup and live comparison, save after change. Available in the Devices form, with a management VLAN field.
- Management-VLAN protection for D-Link: a port that carries the declared management VLAN cannot be disabled, moved out of that VLAN, or lose it, and the VLAN itself cannot be deleted.
- D-Link rollback is computed from the switch's live state, so it also works when only part of a batch was applied.
- `tools/probe_device.py --driver dlink_ds` (read-only probe).

## Fixed
- The scheduler test waited for the transient "handling" state. It now waits for the final state.

## Known gaps
- D-Link support is not validated on hardware. The Netmiko driver name `dlink_ds` must be confirmed on install.
- D-Link: no IP interfaces, routing, ACL or SNMP. DGS-1210 and DGS-1510 smart switches are not supported.

# Nemo AI 3.1.1

## Added
- Built-in accounts created on the first run: `admin` (super administrator: approves changes) and `user` (operator: plans work and runs approved tasks, cannot approve). Passwords are random, or come from `NEMO_ADMIN_PASSWORD` / `NEMO_USER_PASSWORD` in `.env`. They are shown once in the console and saved to `data/ACCOUNTS.txt`.
- `tools/reset_passwords.py`: new passwords for `admin` and/or `user` (from `.env` when valid, otherwise random).
- A password change, by an administrator through the API or by the reset tool, ends every existing session of that account.

## Fixed
- Existing databases are upgraded automatically (new `users.pw_version` column).

## Known gaps
- No in-app "change my password" form yet. The API and the reset tool support it.

# Nemo AI 3.1.0

## Added
- **3Com / H3C Comware switches over SSH**: VLAN create/rename/delete, access and trunk ports, port up/down,
  SVI IP addresses, configuration backup and live comparison, LLDP neighbours, MAC and ARP tables,
  CPU/memory where reported. Verified changes, automatic rollback on failure, save to startup configuration.
  Tested against a test double; **not yet validated on hardware**.
- Real LLDP/CDP neighbour discovery for managed switches: confirmed links appear on the 3D map; unknown
  neighbours are recorded as unapproved and are never managed automatically.
- Save-after-change setting (`save_after_change`, default on) for Cisco and Comware.
- Devices page: add an SSH-managed switch from the web UI; refresh from device; delete.
- `tools/probe_device.py`: read-only probe that saves the raw output of a real switch for parser checks.
- 128 automated tests (see `docs/TEST_REPORT.md`).

## Known gaps (not implemented)
- Cisco Packet Tracer and GNS3 integration.
- NETCONF, RESTCONF and SNMP adapters.
- Native Android app (the responsive web app works in a phone browser) and a Windows .exe installer.
- Validation on real hardware for any vendor.
- Comware: traffic counters, routing, OSPF, DHCP, ACL. Old 3Com OS (SuperStack / Baseline) is not supported.

## Unreleased: public website, names, icons, three AI tiers, 30-second window
- Incident auto-response window changed from 180 s to 30 s (`NEMO_INCIDENT_TIMEOUT`, default 30).
- Friendly device names: any device can be given its own name (`PUT /api/devices/<id>/name`); the hostname stays the identity. Markup and control characters are refused.
- Map: real icons for switches, routers, firewalls, access points, servers and endpoints (replaces the letters in circles).
- AI: the global model is a third tier (`NEMO_GLOBAL_AI_*`), used for text answers only, always redacted, https only. `/api/ai/runtime` reports the three tiers.
- Security: every device and user field printed into markup is escaped; a regression test guards this; every data id attribute is escaped.
- Public website (`site/`, built by `tools/build_site.py`) with QR code, SEO, language switch and a free GitHub Pages workflow; Windows package via tag-triggered release workflow; CI tests on every push.
