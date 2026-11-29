"""Endpoints: devices Nemo sees on the network but does not manage (PCs, laptops, phones, printers, access points).

The managed walk (discovery.py) and the port watch (portwatch.py) share this module, so both create, name and link
endpoints the same way. Links that come from MAC and ARP tables are INFERRED: the device never reported them itself."""
from __future__ import annotations
import re, socket, threading
from . import db, inventory as inv
from . import netutil as nu

LOCK = threading.RLock()        # the managed walk and the port watch never write endpoints at the same time
OUI = {'00:1b:54': 'Cisco', '00:09:0f': 'Fortinet', '78:8a:20': 'Ubiquiti', '3c:52:82': 'HP', '00:50:56': 'VMware', 'b8:27:eb': 'Raspberry Pi'}
_MAC_RE = re.compile(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}')


def norm_mac(mac: str | None) -> str | None:
    """'AA-BB-CC-DD-EE-FF' -> 'aa:bb:cc:dd:ee:ff'. Anything that is not a MAC address -> None."""
    m = (mac or '').strip().lower().replace('-', ':')
    return m if _MAC_RE.fullmatch(m) else None


def is_unicast(mac: str) -> bool:
    """Multicast and broadcast addresses have the low bit of the first octet set. They are not devices."""
    return not int(mac[:2], 16) & 1


def vendor_from_mac(mac: str | None) -> str | None:
    return OUI.get((mac or '')[:8].lower())


def host_name(ip: str) -> str:
    """Reverse DNS, first label. Without DNS the name is derived from the address."""
    try: return socket.gethostbyaddr(ip)[0].split('.')[0] or f"host-{ip.replace('.', '-')}"
    except OSError: return f"host-{ip.replace('.', '-')}"


def _ip_held_by_other(ip: str, mac: str | None) -> bool:
    row = db.row('SELECT mac FROM devices WHERE ip=?', (ip,))
    return row is not None and (row['mac'] or '').lower() != (mac or '').lower()


def new_endpoint(mac: str, ip: str | None, approved: int) -> dict:
    """Creates an unmanaged endpoint. The name comes from reverse DNS when the address is known and from the MAC
    otherwise. The name never changes afterwards: it is the device's identity, and its address may arrive later."""
    tail = mac.replace(':', '')
    if ip and _ip_held_by_other(ip, mac): ip = None
    name = host_name(ip) if ip else f'mac-{tail}'
    if inv.get_device(name): name = f'{name}-{tail[-6:]}'
    facts = {'hostname': name, 'ip': ip, 'mac': mac, 'vendor': vendor_from_mac(mac), 'model': None,
             'os_version': None, 'device_type': 'endpoint'}
    return inv.upsert_device(facts, source='discovery', adapter='none', layer='endpoint', approved=approved, managed=0)


def learn_ip(dev: dict, ip: str | None) -> None:
    """Stores an address learned later. An address that another device already holds is never taken from it."""
    if ip and dev.get('ip') != ip and not _ip_held_by_other(ip, dev.get('mac')):
        db.run('UPDATE devices SET ip=? WHERE id=?', (ip, dev['id'])); dev['ip'] = ip


def access_ports(dev_id: str) -> dict[str, dict]:
    """Interfaces of a switch keyed by normalised name. Trunks are included here; access_port() filters them out."""
    out = {}
    for r in db.rows('SELECT name, mode, vlan FROM interfaces WHERE device_id=?', (dev_id,)):
        out[nu.normalize_iface(r['name']) or r['name']] = r
    return out


def access_port(ports: dict, port: str) -> dict | None:
    """The interface row when `port` is an access port. None for trunks, unknown ports and unrecognised names."""
    row = ports.get(nu.normalize_iface(port) or port)
    return row if row and row['mode'] == 'access' else None


def attach(dev: dict, sw: dict, port: str) -> str:
    """Records that an endpoint is on a switch port with an inferred link. Returns 'new', 'moved' (it was on another
    port before) or 'same'."""
    prev = db.row("SELECT * FROM connections WHERE source='mac+arp' AND b_device=?", (dev['id'],))
    if prev and prev['a_device'] == sw['id'] and prev['a_if'] == port:
        db.run('UPDATE connections SET updated_at=? WHERE id=?', (db.now(), prev['id']))
        return 'same'
    if prev: db.run('DELETE FROM connections WHERE id=?', (prev['id'],))
    inv.upsert_connection(sw['id'], port, dev['id'], 'host', 'mac+arp', 0)
    return 'moved' if prev else 'new'
