"""Port watch: recognises a device as soon as it is plugged into a switch port.

Every NEMO_PORT_WATCH_INTERVAL seconds the MAC table of each SSH-managed switch is read, and the ARP tables of the
managed devices supply the IP address. A unicast MAC seen on an ACCESS port is an endpoint on that port:
 - a MAC Nemo has never seen becomes an endpoint. It is UNAPPROVED and raises an unauthorised-device detection. That
   detection proposes shutting the port, but the proposal still needs an approval; nothing happens automatically;
 - a known device seen on another port is moved: its inferred link follows the cable, and nothing is raised;
 - trunk ports, multicast addresses and managed devices are ignored.
The first look at a switch is its baseline: what is already plugged in is learned as approved and raises nothing.
Links from MAC tables are inferred (confirmed = 0), exactly like the managed walk in discovery.py."""
from __future__ import annotations
import threading
from . import bus, cyber, db, endpoints as ep, inventory as inv
from .adapters.base import AdapterError

_run_lock = threading.Lock()      # one pass at a time, whether the scheduler or an administrator starts it


def _watched(dev_id: str) -> bool:
    return db.row('SELECT 1 FROM port_watch WHERE device_id=?', (dev_id,)) is not None


def _sighting(sw: dict, port: str, mac: str, ip: str | None, vlan, baseline: bool, out: dict) -> None:
    dev = db.row('SELECT * FROM devices WHERE LOWER(mac)=?', (mac,))
    if dev is not None and dev['managed']: return                  # our own infrastructure: linked by LLDP/CDP instead
    new = dev is None
    if new: dev = ep.new_endpoint(mac, ip, approved=1 if baseline else 0)
    else: ep.learn_ip(dev, ip)
    how = ep.attach(dev, sw, port)                                  # 'new' | 'moved' | 'same'
    db.run('UPDATE devices SET last_seen=?, available=1 WHERE id=?', (db.now(), dev['id']))
    if baseline:                                                    # first look at this switch: learn quietly, report the learning
        if new: out['learned'].append(dev['hostname'])
        return
    if how == 'same' and not new:
        out['known'] += 1; return
    where = f"{sw['hostname']} {port}" + (f', VLAN {vlan}' if vlan is not None else '')
    if new:
        out['arrived'].append(dev['hostname']); out['unapproved'].append(dev['hostname'])
        db.audit('system', 'device_arrived', f"{dev['hostname']} ({mac}) plugged into {where}", 'info')
        cyber.ingest({'kind': 'new_device', 'src': ip, 'device_id': dev['id'],
                      'data': {'hostname': dev['hostname'], 'mac': mac, 'vendor': dev['vendor'], 'claimed_mac': mac,
                               'switch': sw['hostname'], 'port': port, 'vlan': vlan}})
    elif how == 'moved':
        out['moved'].append(dev['hostname'])
        db.audit('system', 'device_moved', f"{dev['hostname']} ({mac}) now on {where}", 'info')
    else:                                                           # known device that was not linked to any port
        out['arrived'].append(dev['hostname'])
        db.audit('system', 'device_arrived', f"{dev['hostname']} ({mac}) plugged into {where}", 'info')
    bus.publish('device_arrived', {'id': dev['id'], 'hostname': dev['hostname'], 'mac': mac,
                                   'switch': sw['hostname'], 'port': port, 'vlan': vlan, 'new': new})


def watch(actor: str = 'system') -> dict:
    """One pass over every SSH-managed device. Returns what was recognised, what moved, and what failed."""
    out = {'switches': 0, 'learned': [], 'arrived': [], 'moved': [], 'known': 0, 'unapproved': [], 'failed': []}
    with _run_lock, ep.LOCK:
        managed = [d for d in inv.list_devices() if d['adapter'] in inv.SSH_ADAPTERS and d['managed']]
        arp: dict[str, str] = {}; sightings: list[tuple[dict, dict]] = []; baseline_for: dict[str, bool] = {}
        for dev in managed:
            first = not _watched(dev['id'])
            try:
                ad = inv.get_adapter(dev)
            except AdapterError as e:
                out['failed'].append({'device': dev['hostname'], 'error': str(e)}); continue
            try:
                if 'arp_table' in ad.capabilities:
                    try:
                        for e in ad.arp_table():
                            m = ep.norm_mac(e.get('mac'))
                            if m and e.get('ip'): arp[m] = e['ip']
                    except AdapterError as e:
                        out['failed'].append({'device': dev['hostname'], 'error': str(e)})
                if 'mac_table' in ad.capabilities:
                    sightings += [(dev, e) for e in ad.mac_table()]
                    baseline_for[dev['id']] = first
            except AdapterError as e:
                out['failed'].append({'device': dev['hostname'], 'error': str(e)})
            except Exception as e:                                  # one odd device must not stop the others
                out['failed'].append({'device': dev['hostname'], 'error': type(e).__name__})
            finally:
                ad.close()
        ports_of: dict[str, dict] = {}
        for sw, e in sightings:
            mac = ep.norm_mac(e.get('mac'))
            if not mac or not ep.is_unicast(mac): continue
            ports = ports_of.setdefault(sw['id'], ep.access_ports(sw['id']))
            port = e.get('port') or ''
            if ep.access_port(ports, port) is None: continue
            try:
                _sighting(sw, port, mac, arp.get(mac), e.get('vlan'), baseline_for.get(sw['id'], False), out)
            except Exception as ex:                                   # one bad sighting must not undo the first look of the others
                out['failed'].append({'device': sw['hostname'], 'error': f'{port}: {type(ex).__name__}'})
        for dev_id in baseline_for:
            db.run('INSERT OR IGNORE INTO port_watch(device_id, first_seen) VALUES(?,?)', (dev_id, db.now()))
        out['switches'] = len(baseline_for)
    if out['arrived'] or out['moved']: bus.publish('topology_updated', {'devices': len(managed)})
    return out
