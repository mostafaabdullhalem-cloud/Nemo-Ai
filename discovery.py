"""Network discovery on REAL devices.

 - Managed walk (discover_managed): refreshes every SSH-managed device (VLANs, interfaces, LLDP/CDP neighbours), then
   learns the endpoints behind them from ARP tables and links each one to the access port its MAC sits on. Those
   links are INFERRED. Continuous recognition of devices plugged into ports is in portwatch.py.
 - Range scan (discover_real): ping sweep of ADMINISTRATOR-AUTHORISED ranges (the scan engine is in netscan.py: roles, baseline, SSH banners). Hosts found
   this way stay unmanaged until SSH credentials are added.

Parsing and range checks are unit-tested. Neither path has been run on a physical network yet."""
from __future__ import annotations
import ipaddress, json, platform, re, socket, subprocess
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from . import bus, db, endpoints as ep, inventory as inv
from .adapters.base import AdapterError
from .endpoints import host_name as _host_name, vendor_from_mac  # re-exported for callers and tests


def classify_layers(nodes: dict[str, dict], links: list[tuple[str, str]]) -> dict[str, str]:
    """Layer by graph distance from routers over confirmed links. Deterministic, documented rule."""
    adj: dict[str, set] = {n: set() for n in nodes}
    for a, b in links:
        if a in adj and b in adj: adj[a].add(b); adj[b].add(a)
    depth = {n: 0 for n, v in nodes.items() if v['device_type'] == 'router'}
    q = deque(depth)
    while q:
        n = q.popleft()
        for m in adj[n]:
            if m not in depth: depth[m] = depth[n] + 1; q.append(m)
    layers = {}
    for n, v in nodes.items():
        t = v['device_type']
        if t == 'router': layers[n] = 'core'
        elif t == 'firewall': layers[n] = 'edge'
        elif t in ('endpoint', 'server', 'pc'): layers[n] = 'endpoint'
        elif t == 'ap': layers[n] = 'access'
        elif t == 'switch':
            d = depth.get(n)
            layers[n] = 'unknown' if d is None else ('distribution' if d <= 1 else 'access')
        else: layers[n] = 'unknown'
    return layers


# ---------------- managed devices ----------------
def discover_managed(actor: str = 'system', device_id: str | None = None) -> dict:
    """Refresh every SSH-managed device, then learn the endpoints behind them (see module docstring).
    Endpoints seen in ARP tables are created here. Endpoints on access ports are linked to their port. The first walk
    only records what is there; endpoints that appear later are unapproved and raise a detection."""
    managed = [d for d in inv.list_devices() if d['adapter'] in inv.SSH_ADAPTERS and d['managed']]
    if device_id is not None:
        managed = [d for d in managed if d['id'] == device_id]
    if not managed:
        return {'refreshed': 0, 'failed': [], 'endpoints': 0, 'inferred_links': 0, 'new_unapproved': [],
                'note': 'No SSH-managed device yet. Add a switch or router first (Devices -> Add an SSH-managed switch).'}
    baseline = db.row('SELECT COUNT(*) n FROM arp_bindings')['n'] == 0
    arp_rows: list[dict] = []; mac_rows: list[tuple[dict, dict]] = []; failed: list[dict] = []; refreshed = 0
    for dev in managed:
        try:
            ad = inv.get_adapter(dev)
        except AdapterError as e:
            failed.append({'device': dev['hostname'], 'error': str(e)}); continue
        try:
            errs = inv.sync_state(dev, ad)
            if errs['interfaces']: raise AdapterError(errs['interfaces'])
            inv.refresh_neighbors(dev, ad)
            if 'arp_table' in ad.capabilities: arp_rows += ad.arp_table()
            if 'mac_table' in ad.capabilities: mac_rows += [(dev, e) for e in ad.mac_table()]
            refreshed += 1
        except AdapterError as e:
            failed.append({'device': dev['hostname'], 'error': str(e)})
        except Exception as e:                                     # one odd device must not stop the walk
            failed.append({'device': dev['hostname'], 'error': type(e).__name__})
        finally:
            ad.close()
        bus.publish('device_updated', {'id': dev['id'], 'hostname': dev['hostname']})

    created: list[dict] = []; endpoints: dict[str, dict] = {}; links = 0; ip_mac: dict[str, str] = {}
    with ep.LOCK:
        for e in arp_rows:
            m = ep.norm_mac(e.get('mac'))
            if m and e.get('ip'): ip_mac[e['ip']] = m
        for ip, mac in ip_mac.items():
            dev = db.row('SELECT * FROM devices WHERE LOWER(mac)=?', (mac,))
            if dev is None:
                holder = db.row('SELECT * FROM devices WHERE ip=?', (ip,))
                if holder is not None and not holder['managed'] and not holder['mac']:
                    db.run('UPDATE devices SET mac=? WHERE id=?', (mac, holder['id'])); dev = holder    # known by address only
                elif holder is not None:
                    continue                                       # the address belongs to another device: do not guess
                else:
                    dev = ep.new_endpoint(mac, ip, approved=1 if baseline else 0); created.append(dev)
            if dev['managed']: continue
            ep.learn_ip(dev, ip)
            endpoints[mac] = dev
        ports_of: dict[str, dict] = {}
        for sw, e in mac_rows:
            mac = ep.norm_mac(e.get('mac'))
            dev = endpoints.get(mac) if mac else None
            if dev is None: continue
            ports = ports_of.setdefault(sw['id'], ep.access_ports(sw['id']))
            port = e.get('port') or ''
            if ep.access_port(ports, port) is None: continue
            if ep.attach(dev, sw, port) != 'same': links += 1
        for ip, mac in ip_mac.items():
            db.run('INSERT OR IGNORE INTO arp_bindings(ip,mac,first_seen) VALUES(?,?,?)', (ip, mac, db.now()))

    devices = inv.list_devices()
    names = {d['id']: d['hostname'] for d in devices}
    pairs = [(names.get(c['a_device']), names.get(c['b_device'])) for c in db.rows('SELECT * FROM connections WHERE confirmed=1')]
    layers = classify_layers({d['hostname']: {'device_type': d['device_type']} for d in devices},
                             [(a, b) for a, b in pairs if a and b])
    for d in devices: db.run('UPDATE devices SET layer=? WHERE id=?', (layers.get(d['hostname'], 'unknown'), d['id']))

    db.audit(actor, 'discovery', f'Managed walk: {refreshed} of {len(managed)} devices refreshed, {len(created)} new endpoints, '
                                 f'{links} links, {len(failed)} failed')
    bus.publish('topology_updated', {'devices': len(devices)})
    if not baseline:
        from . import cyber
        for d in created:
            cyber.ingest({'kind': 'new_device', 'src': d['ip'], 'device_id': d['id'],
                          'data': {'hostname': d['hostname'], 'mac': d['mac'], 'vendor': d['vendor'], 'claimed_mac': d['mac']}})
    return {'refreshed': refreshed, 'failed': failed, 'endpoints': len(endpoints), 'inferred_links': links,
            'new_unapproved': [] if baseline else [d['hostname'] for d in created]}


# ---------------- real networks by address range ----------------
def parse_arp_output(text: str) -> dict[str, str]:
    """Parses `arp -a` (Windows and Linux/macOS styles) -> {ip: mac}."""
    out = {}
    for line in text.splitlines():
        m = re.search(r'(\d+\.\d+\.\d+\.\d+)\s+(?:at\s+)?([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})', line) or re.search(r'\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]{17})', line)
        if m: out[m.group(1)] = m.group(2).lower().replace('-', ':')
    return out


def parse_windows_neighbors(text: str) -> dict[str, str]:
    """Parse the JSON emitted by PowerShell Get-NetNeighbor into {IPv4: MAC}."""
    try: rows = json.loads(text or '[]')
    except (TypeError, json.JSONDecodeError): return {}
    if isinstance(rows, dict): rows = [rows]
    if not isinstance(rows, list): return {}
    out = {}
    for row in rows:
        if not isinstance(row, dict): continue
        ip, mac = str(row.get('IPAddress') or ''), str(row.get('LinkLayerAddress') or '')
        if ep.norm_mac(mac) and re.fullmatch(r'\d{1,3}(?:\.\d{1,3}){3}', ip):
            try: ipaddress.IPv4Address(ip)
            except ValueError: continue
            out[ip] = ep.norm_mac(mac)
    return out


def parse_proc_net_arp(text: str) -> dict[str, str]:
    """/proc/net/arp (Linux): {ip: mac} for complete entries. Incomplete entries (all-zero MAC) are skipped."""
    out = {}
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) >= 4 and f[3] != '00:00:00:00:00:00': out[f[0]] = f[3].lower()
    return out


def local_networks() -> list[dict]:
    """List this host's usable IPv4 subnets from OS interface data, without shelling out."""
    try:
        import psutil
    except ImportError:
        return []
    found = []
    for iface, addrs in psutil.net_if_addrs().items():
        for addr in addrs:
            if addr.family != socket.AF_INET or not addr.address or not addr.netmask:
                continue
            try:
                ip = ipaddress.IPv4Address(addr.address)
                net = ipaddress.IPv4Network(f'{ip}/{addr.netmask}', strict=False)
            except (ValueError, TypeError):
                continue
            if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
                continue
            found.append({'interface': iface, 'ip': str(ip), 'cidr': str(net), 'authorized': range_authorised(str(net))[0]})
    return found


def _local_neighbor_table() -> dict[str, str]:
    """Read cached IPv4 neighbours. Windows uses the OS NetTCPIP PowerShell cmdlet."""
    if platform.system() == 'Windows':
        command = ("$ErrorActionPreference='SilentlyContinue'; Get-NetNeighbor -AddressFamily IPv4 "
                   "| Where-Object { $_.State -notin @('Unreachable','Incomplete') } "
                   "| Select-Object IPAddress,LinkLayerAddress | ConvertTo-Json -Compress")
        try:
            result = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', command],
                                    capture_output=True, text=True, timeout=10)
            return parse_windows_neighbors(result.stdout) if result.returncode == 0 else {}
        except (OSError, subprocess.SubprocessError):
            return {}
    if platform.system() == 'Linux':
        try:
            with open('/proc/net/arp', encoding='utf-8') as f: return parse_proc_net_arp(f.read())
        except OSError:
            return {}
    try:
        result = subprocess.run(['arp', '-a'], capture_output=True, text=True, timeout=10)
        return parse_arp_output(result.stdout)
    except (OSError, subprocess.SubprocessError):
        return {}


def range_authorised(cidr: str) -> tuple[bool, str]:
    try: net = ipaddress.ip_network(cidr, strict=False)
    except ValueError: return False, 'Invalid CIDR range.'
    if net.version != 4: return False, 'Only IPv4 ranges are supported.'
    if net.num_addresses > 1024: return False, 'Range too large (max /22).'
    allowed = db.get_setting('allowed_ranges') or []
    for a in allowed:
        try:
            if net.subnet_of(ipaddress.ip_network(a, strict=False)): return True, ''
        except (ValueError, TypeError): continue
    return False, 'Range is not in the administrator-authorised list (Settings -> Allowed ranges).'


def _ping(ip: str) -> bool:
    cmd = ['ping', '-n', '1', '-w', '700', ip] if platform.system() == 'Windows' else ['ping', '-c', '1', '-W', '1', ip]
    try: return subprocess.run(cmd, capture_output=True, timeout=4).returncode == 0
    except (OSError, subprocess.SubprocessError): return False


def discover_real(cidr: str, actor: str) -> dict:
    """Range scan of an administrator-authorised range. The scan itself lives in netscan.py: ping sweep, neighbour
    table, SSH banners, a role for every host and a baseline per network. Returns the live count and the new hosts."""
    ok, why = range_authorised(cidr)
    if not ok: raise PermissionError(why)
    from . import netscan                                   # imported here: netscan builds on this module
    gateway, local = netscan.context_for(cidr)
    r = netscan.scan_network(cidr, actor, gateway=gateway, local=local)
    return {'alive': r['alive'], 'new': r['new_names'],
            'note': 'Discovered devices are unmanaged until SSH credentials are added. Roles: gateway, ssh (an SSH server answered), host.'}
