"""Scans of this PC's networks: each live host gets a role, and each network gets a baseline.

The range checks, the ping sweep and the neighbour table live in discovery.py. This module adds what a scan records:
 - a role for every live host: this PC, the default gateway, an SSH server (its identification line is read; nothing
   is logged in to), or a plain host, with a vendor hint taken from that line;
 - a baseline per network: the first scan of a network learns what is already there as approved and raises nothing.
   Later, new hosts are unapproved and raise an unauthorised-device detection, the same rule as the port watch.

Scanning is limited to administrator-authorised ranges (Settings -> Allowed ranges). Automatic scans run only on
networks that are authorised AND private, IPv4 and at most /22. NEMO_AUTO_DISCOVER=0 switches automatic scans off;
a manual scan from Settings still works for authorised ranges."""
from __future__ import annotations
import ipaddress, json, platform, socket, struct, subprocess, threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from . import bus, config, cyber, db, discovery as disc, endpoints as ep, inventory as inv

PRIVATE = (ipaddress.ip_network('10.0.0.0/8'), ipaddress.ip_network('172.16.0.0/12'), ipaddress.ip_network('192.168.0.0/16'))
_LINK_LOCAL = ipaddress.ip_network('169.254.0.0/16')
_scan_lock = threading.Lock()          # one automatic or manual pass at a time


# ---------------- gateways and this PC's networks ----------------
def _run(cmd: list[str]) -> str:
    try: return subprocess.run(cmd, capture_output=True, text=True, timeout=15).stdout
    except (OSError, subprocess.SubprocessError): return ''


def _read(path: str) -> str:
    try:
        with open(path, encoding='utf-8', errors='replace') as f: return f.read()
    except OSError: return ''


def _json(text: str) -> list[dict]:
    """PowerShell's ConvertTo-Json gives an object for one item and a list for several; both are accepted."""
    try: data = json.loads(text) if text and text.strip() else []
    except ValueError: return []
    if isinstance(data, dict): return [data]
    return [x for x in data if isinstance(x, dict)] if isinstance(data, list) else []


def parse_windows_gateways(text: str) -> list[str]:
    return [d['NextHop'] for d in _json(text) if d.get('NextHop') and d['NextHop'] != '0.0.0.0']


def parse_proc_route(text: str) -> list[str]:
    """/proc/net/route: the default routes (destination 00000000) and their gateways, stored little-endian."""
    out = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) >= 3 and f[1] == '00000000' and f[2] != '00000000':
            out.append(socket.inet_ntoa(struct.pack('<L', int(f[2], 16))))
    return out


def _default_gateways() -> list[str]:
    system = platform.system()
    if system == 'Linux': return parse_proc_route(_read('/proc/net/route'))
    if system == 'Windows':
        return parse_windows_gateways(_run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
            "Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object NextHop | ConvertTo-Json -Compress"]))
    return []


def local_networks() -> list[dict]:
    """This PC's IPv4 networks, one entry per network: interface, addresses, the default gateway when it lies inside
    that network, and whether an administrator has authorised it."""
    gateways = _default_gateways()
    nets: dict[str, dict] = {}
    for entry in disc.local_networks():
        cidr = entry['cidr']
        gw = next((g for g in gateways if ipaddress.ip_address(g) in ipaddress.ip_network(cidr)), None)
        n = nets.setdefault(cidr, {'cidr': cidr, 'interface': entry['interface'], 'addresses': [],
                                   'gateway': gw, 'authorized': entry['authorized']})
        n['addresses'].append(entry['ip'])
    return list(nets.values())


def context_for(cidr: str) -> tuple[str | None, frozenset]:
    """The gateway and this PC's own addresses on a network, when that network is one of this PC's networks."""
    net = ipaddress.ip_network(cidr, strict=False)
    for n in local_networks():
        if ipaddress.ip_network(n['cidr']) == net: return n['gateway'], frozenset(n['addresses'])
    return None, frozenset()


def eligible(cidr: str) -> tuple[bool, str]:
    """Automatic scans only: private IPv4 networks of at most 1024 addresses, never link-local."""
    net = ipaddress.ip_network(cidr, strict=False)
    if net.version != 4: return False, 'only IPv4 networks are scanned automatically'
    if net.subnet_of(_LINK_LOCAL): return False, 'link-local network'
    if not any(net.subnet_of(p) for p in PRIVATE):
        return False, 'public address space: automatic scans cover private networks only'
    if net.num_addresses > 1024: return False, 'larger than /22: too big for an automatic scan'
    return True, ''


# ---------------- probing hosts ----------------
def _sweep(hosts: list[str]) -> list[str]:
    with ThreadPoolExecutor(48) as ex:
        return [ip for ip, up in zip(hosts, ex.map(disc._ping, hosts)) if up]


def ssh_banner(ip: str, timeout: float = 1.0) -> str | None:
    """The SSH identification line a server sends as soon as a client connects. No login is attempted."""
    try:
        with socket.create_connection((ip, 22), timeout=timeout) as s:
            s.settimeout(timeout)
            line = s.recv(255).decode('ascii', 'replace').split('\n')[0].strip()
    except OSError:
        return None
    return line if line.startswith('SSH-') else None


def _banners(ips: list[str]) -> dict[str, str]:
    with ThreadPoolExecutor(48) as ex:
        got = list(ex.map(ssh_banner, ips))
    return {ip: b for ip, b in zip(ips, got) if b}


def vendor_hint(banner: str) -> str | None:
    b = banner.lower()
    for key, name in (('cisco', 'Cisco'), ('comware', 'H3C / 3Com'), ('h3c', 'H3C / 3Com'), ('huawei', 'H3C / 3Com'),
                      ('3com', '3Com'), ('d-link', 'D-Link'), ('dlink', 'D-Link')):
        if key in b: return name
    return None


def _record_host(ip: str, mac: str | None, info: dict, approved: bool) -> dict | None:
    """Stores one live host. Returns the new device, or None when the host was already known."""
    dev = db.row('SELECT * FROM devices WHERE LOWER(mac)=?', (mac,)) if mac else None
    if dev is None:
        holder = db.row('SELECT * FROM devices WHERE ip=?', (ip,))
        if holder is not None and (mac is None or not holder['mac']): dev = holder       # the same address, the same device
    if dev is not None:
        if dev['managed']: return None                                                  # infrastructure is not touched here
        db.run('UPDATE devices SET mac=COALESCE(mac,?), last_seen=?, available=1, extra=? WHERE id=?',
               (mac, db.now(), db.jd(info), dev['id']))
        ep.learn_ip(dev, ip)
        return None
    name = ep.host_name(ip)
    if inv.get_device(name): name = f"{name}-{ip.replace('.', '-')}"
    ip_free = db.row('SELECT 1 FROM devices WHERE ip=?', (ip,)) is None
    facts = {'hostname': name, 'ip': ip if ip_free else None, 'mac': mac, 'vendor': ep.vendor_from_mac(mac),
             'model': None, 'os_version': None, 'device_type': 'unknown'}
    return inv.upsert_device(facts, source='discovery', adapter='none', approved=1 if approved else 0, managed=0, extra=info)


# ---------------- scans ----------------
def scan_network(cidr: str, actor: str = 'system', gateway: str | None = None, local=frozenset()) -> dict:
    """Ping sweep, neighbour table and SSH banners for one network. The callers check authorisation first."""
    net = ipaddress.ip_network(cidr, strict=False)
    if net.num_addresses > 1024: raise ValueError('larger than /22')
    alive = _sweep([str(h) for h in net.hosts()])
    neighbours = disc._local_neighbor_table()
    banners = _banners(alive)
    created: list[tuple[dict, dict]] = []
    with ep.LOCK:
        baseline = db.row('SELECT 1 FROM network_scans WHERE cidr=?', (str(net),)) is None
        for ip in alive:
            role = 'this PC' if ip in local else 'gateway' if ip == gateway else 'ssh' if ip in banners else 'host'
            info = {'role': role, 'network': str(net)}
            if ip in banners:
                info['ssh_banner'] = banners[ip]
                info['vendor_hint'] = vendor_hint(banners[ip])
            dev = _record_host(ip, ep.norm_mac(neighbours.get(ip)), info, approved=baseline)
            if dev is not None: created.append((dev, info))
        db.run('INSERT INTO network_scans(cidr,first_scan,last_scan,hosts,new_hosts,ssh_hosts,gateway) VALUES(?,?,?,?,?,?,?) '
               'ON CONFLICT(cidr) DO UPDATE SET last_scan=excluded.last_scan, hosts=excluded.hosts, '
               'new_hosts=excluded.new_hosts, ssh_hosts=excluded.ssh_hosts, gateway=excluded.gateway',
               (str(net), db.now(), db.now(), len(alive), len(created), len(banners), gateway))
    if not baseline:
        for dev, info in created:
            cyber.ingest({'kind': 'new_device', 'src': dev['ip'], 'device_id': dev['id'],
                          'data': {'hostname': dev['hostname'], 'mac': dev['mac'], 'vendor': dev['vendor'],
                                   'claimed_mac': dev['mac'], 'role': info['role'], 'network': str(net)}})
    db.audit(actor, 'network_scan', f'{net}: {len(alive)} hosts alive, {len(created)} new, {len(banners)} SSH servers')
    bus.publish('topology_updated', {})
    return {'cidr': str(net), 'alive': len(alive), 'new': len(created),
            'new_names': [d['hostname'] for d, _ in created], 'ssh_hosts': len(banners), 'baseline': baseline}


def _seconds_since(ts: str) -> float:
    return (datetime.now(timezone.utc) - datetime.fromisoformat(ts)).total_seconds()


def auto_scan(actor: str = 'system', force: bool = False) -> dict:
    """One automatic pass over this PC's networks. A network is scanned only when it is authorised AND eligible, and
    again only after NEMO_NETWORK_SCAN_INTERVAL seconds. force skips the interval, never the authorisation."""
    res = {'enabled': bool(force or config.auto_discover_networks()), 'scanned': [], 'skipped': [],
           'hosts': 0, 'new': 0, 'ssh_hosts': 0}
    if not res['enabled']: return res
    with _scan_lock:
        nets = local_networks()
        local = frozenset(a for n in nets for a in n['addresses'])
        for n in nets:
            cidr = n['cidr']
            authorised, why = disc.range_authorised(cidr)
            if not authorised:
                res['skipped'].append({'cidr': cidr, 'reason': why}); continue
            ok, why = eligible(cidr)
            if not ok:
                res['skipped'].append({'cidr': cidr, 'reason': why}); continue
            last = db.row('SELECT last_scan FROM network_scans WHERE cidr=?', (cidr,))
            if last is not None and not force and _seconds_since(last['last_scan']) < config.network_scan_interval():
                res['skipped'].append({'cidr': cidr, 'reason': 'scanned recently'}); continue
            r = scan_network(cidr, actor, gateway=n['gateway'], local=local)
            res['scanned'].append(cidr); res['hosts'] += r['alive']; res['new'] += r['new']; res['ssh_hosts'] += r['ssh_hosts']
    return res


def start_auto_scan(actor: str = 'system') -> bool:
    """Starts one automatic pass in its own thread, so a long sweep never holds up the scheduler.
    Returns False when a pass is already running."""
    if _scan_lock.locked(): return False
    def run():
        try: auto_scan(actor)
        except Exception as e:
            try: db.audit('system', 'network_scan_error', type(e).__name__, 'error')
            except Exception: pass
    threading.Thread(target=run, daemon=True, name='nemo-netscan').start()
    return True
