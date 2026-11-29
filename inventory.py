"""Device inventory: adapter factory, state synchronisation, neighbour (LLDP/CDP) links, credential storage."""
from __future__ import annotations
import uuid
from . import auth, bus, db
from .adapters.base import AdapterError, DeviceAdapter
from .adapters.cisco_ssh import CiscoSSHAdapter
from .adapters.comware_ssh import ComwareSSHAdapter
from .adapters.dlink_ssh import DLinkSSHAdapter

_NS = uuid.UUID('6f0a1d5e-3b6c-4f55-9d0e-4e6d6e656d6f')
SSH_ADAPTERS = ('cisco-ssh', 'comware-ssh', 'dlink-ssh')
# UI/API device type -> (Netmiko driver, adapter name, vendor label)
DEVICE_TYPES = {
    'cisco ios': ('cisco_ios', 'cisco-ssh', 'Cisco'),
    'cisco ios xe': ('cisco_xe', 'cisco-ssh', 'Cisco'),
    'cisco ios-xe': ('cisco_xe', 'cisco-ssh', 'Cisco'),
    '3com comware': ('hp_comware', 'comware-ssh', '3Com'),
    'h3c comware': ('hp_comware', 'comware-ssh', 'H3C'),
    'd-link dgs-3000': ('dlink_ds', 'dlink-ssh', 'D-Link'),
    'd-link des-3200': ('dlink_ds', 'dlink-ssh', 'D-Link'),
}


def device_id(hostname: str) -> str:
    return uuid.uuid5(_NS, hostname.lower()).hex


def get_device(ident: str) -> dict | None:
    return db.row('SELECT * FROM devices WHERE id=? OR hostname=?', (ident, ident))


def list_devices() -> list[dict]:
    return db.rows('SELECT * FROM devices ORDER BY hostname')


def dialect_of(dev: dict) -> str:
    """Which command set a device speaks: 'comware' for 3Com/H3C, 'dlink' for D-Link, 'cisco' otherwise."""
    return {'comware-ssh': 'comware', 'dlink-ssh': 'dlink'}.get(dev.get('adapter'), 'cisco')


def get_adapter(dev: dict) -> DeviceAdapter:
    if dev['adapter'] in SSH_ADAPTERS:
        cred = db.row('SELECT * FROM credentials WHERE device_id=?', (dev['id'],))
        if not cred:
            raise AdapterError('No SSH credentials stored for this device.')
        extra = db.jl(dev.get('extra'), {}) or {}
        pw = auth.decrypt_text(cred['secret_enc'])
        if dev['adapter'] == 'comware-ssh':
            return ComwareSSHAdapter(dev['ip'], cred['username'], pw, dev['ssh_port'],
                                     extra.get('driver', 'hp_comware'), vendor=extra.get('vendor', '3Com'))
        if dev['adapter'] == 'dlink-ssh':
            return DLinkSSHAdapter(dev['ip'], cred['username'], pw, dev['ssh_port'],
                                   extra.get('driver', 'dlink_ds'), mgmt_vlan=extra.get('mgmt_vlan', 'default'))
        return CiscoSSHAdapter(dev['ip'], cred['username'], pw, dev['ssh_port'], extra.get('driver', 'cisco_ios'))
    raise AdapterError(f"{dev['hostname']}: no management adapter (discovered only; add SSH credentials to manage it).")


def set_credentials(dev_id: str, username: str, password: str) -> None:
    db.run('INSERT INTO credentials(device_id,username,secret_enc) VALUES(?,?,?) '
           'ON CONFLICT(device_id) DO UPDATE SET username=excluded.username, secret_enc=excluded.secret_enc',
           (dev_id, username, auth.encrypt_text(password)))


def upsert_device(facts: dict, *, source: str, adapter: str, layer: str | None = None, approved: int = 1,
                  managed: int = 1, ssh_port: int = 22, extra: dict | None = None) -> dict:
    hn = facts['hostname']; did = device_id(hn); t = db.now()
    existing = db.row('SELECT id FROM devices WHERE id=?', (did,))
    vals = (facts.get('ip'), facts.get('mac'), facts.get('vendor'), facts.get('model'),
            facts.get('device_type') or 'unknown', layer, facts.get('os_version'), adapter, source,
            ssh_port, managed, t, t, db.jd(extra) if extra else None)
    if existing:
        db.run('UPDATE devices SET ip=?,mac=?,vendor=?,model=?,device_type=?,layer=COALESCE(?,layer),os_version=?,'
               'adapter=?,source=?,ssh_port=?,managed=?,last_discovery=?,last_seen=?,extra=COALESCE(?,extra),'
               'available=1 WHERE id=?', vals + (did,))
        db.run('UPDATE devices SET approved=? WHERE id=?', (approved, did))
    else:
        db.run('INSERT INTO devices(id,hostname,ip,mac,vendor,model,device_type,layer,os_version,adapter,source,'
               'ssh_port,managed,last_discovery,last_seen,extra,available,approved) '
               'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?)', (did, hn) + vals + (approved,))
    return get_device(did)


def sync_state(dev: dict, ad: DeviceAdapter) -> dict:
    """Refresh the interface and VLAN tables from the device. A table is replaced only when its read worked, so a failed
    or unreadable answer never erases what was stored. Returns the error text for each table ('' when it worked)."""
    errors = {'interfaces': '', 'vlans': ''}
    ifs = vl = None
    if 'read' in ad.capabilities:
        for key, reader in (('interfaces', ad.interfaces), ('vlans', ad.vlans)):
            try:
                value = reader()
            except AdapterError as e:
                errors[key] = str(e)
            except Exception as e:                       # a surprise in a parser is reported, never stored as an empty table
                errors[key] = f'{type(e).__name__}: {e}'
            else:
                if key == 'interfaces': ifs = value
                else: vl = value
    c = db.conn()
    try:
        if ifs is not None:
            c.execute('DELETE FROM interfaces WHERE device_id=?', (dev['id'],))
            for i in ifs:
                c.execute('INSERT OR REPLACE INTO interfaces(device_id,name,status,protocol,mode,vlan,allowed_vlans,ip,mac,description) '
                          'VALUES(?,?,?,?,?,?,?,?,?,?)',
                          (dev['id'], i['name'], i['status'], i['protocol'], i['mode'], i['vlan'],
                           db.jd(i['allowed_vlans']), i['ip'], i['mac'], i['description']))
        if vl is not None:
            c.execute('DELETE FROM vlans WHERE device_id=?', (dev['id'],))
            for v in vl:
                c.execute('INSERT OR REPLACE INTO vlans(device_id,vlan_id,name) VALUES(?,?,?)', (dev['id'], v['vlan_id'], v['name']))
        c.execute('UPDATE devices SET last_seen=?, available=1 WHERE id=?', (db.now(), dev['id']))
        c.commit()
    finally:
        c.close()
    return errors


def upsert_connection(a: str, a_if: str, b: str, b_if: str, source: str, confirmed: int = 1) -> None:
    """Store one physical link once, whichever side reported it."""
    row = db.row('SELECT id FROM connections WHERE (a_device=? AND a_if=? AND b_device=? AND b_if=?) '
                 'OR (a_device=? AND a_if=? AND b_device=? AND b_if=?)', (a, a_if, b, b_if, b, b_if, a, a_if))
    if row:
        db.run('UPDATE connections SET status=?, confirmed=?, source=?, updated_at=? WHERE id=?',
               ('up', confirmed, source, db.now(), row['id']))
    else:
        db.run('INSERT INTO connections(a_device,a_if,b_device,b_if,status,confirmed,source,updated_at) '
               'VALUES(?,?,?,?,?,?,?,?)', (a, a_if, b, b_if, 'up', confirmed, source, db.now()))


def refresh_neighbors(dev: dict, ad: DeviceAdapter, strict: bool = False) -> list[str]:
    """Read LLDP (Comware) / CDP+LLDP (Cisco) neighbours. Known devices are linked by IP or name;
    unknown neighbours are recorded as UNAPPROVED discovered devices (never trusted, never managed)."""
    if 'neighbors' not in ad.capabilities:
        return []
    try:
        nbrs = ad.neighbors()
    except AdapterError:
        if strict: raise                        # the refresh reports it; the other callers carry on
        return []
    found = []
    for n in nbrs:
        peer = None
        if n.get('remote_ip'):
            peer = db.row('SELECT * FROM devices WHERE ip=?', (n['remote_ip'],))
        if not peer and n.get('remote_host'):
            peer = db.row('SELECT * FROM devices WHERE hostname=?', (n['remote_host'],))
        if peer and peer['id'] == dev['id']:
            continue
        if not peer:
            if not n.get('remote_host'):
                continue
            peer = upsert_device({'hostname': n['remote_host'], 'ip': n.get('remote_ip'), 'device_type': 'unknown'},
                                 source='discovery', adapter='none', approved=0, managed=0)
        upsert_connection(dev['id'], n['local_if'], peer['id'], n.get('remote_if') or '?',
                          n.get('protocol', 'LLDP').lower(), 1)
        found.append(peer['hostname'])
    return found


def refresh_device(dev: dict) -> dict:
    """Read the switch again: its facts (model and OS version), interfaces, VLANs and neighbours. Each part is reported on
    its own, so one failing command never hides the others. The returned device carries a 'refresh' map with the error
    text of each part ('' when it worked)."""
    ad = get_adapter(dev)
    sections: dict[str, str] = {}
    try:
        try:
            f = ad.facts()
            db.run('UPDATE devices SET model=COALESCE(?,model), os_version=COALESCE(?,os_version) WHERE id=?',
                   (f.get('model'), f.get('os_version'), dev['id']))
            sections['facts'] = ''
        except AdapterError as e:
            sections['facts'] = str(e)
        except Exception as e:
            sections['facts'] = f'{type(e).__name__}: {e}'
        sections.update(sync_state(dev, ad))
        try:
            refresh_neighbors(dev, ad, strict=True)
            sections['neighbours'] = ''
        except AdapterError as e:
            sections['neighbours'] = str(e)
        except Exception as e:
            sections['neighbours'] = f'{type(e).__name__}: {e}'
    finally:
        ad.close()
    bus.publish('device_updated', {'id': dev['id'], 'hostname': dev['hostname']})
    out = get_device(dev['id'])
    out['refresh'] = sections
    return out

def interfaces_of(dev_id: str) -> list[dict]:
    out = db.rows('SELECT * FROM interfaces WHERE device_id=? ORDER BY id', (dev_id,))
    for i in out:
        i['allowed_vlans'] = db.jl(i['allowed_vlans'])
    return out


def vlans_of(dev_id: str) -> list[dict]:
    return db.rows('SELECT vlan_id,name FROM vlans WHERE device_id=? ORDER BY vlan_id', (dev_id,))


def save_config(dev_id: str, kind: str, text: str, task_id: str | None = None) -> int:
    return db.insert('INSERT INTO configurations(device_id,ts,kind,content_enc,task_id) VALUES(?,?,?,?,?)',
                     (dev_id, db.now(), kind, auth.encrypt_text(text), task_id))


def load_config(cfg_id: int) -> dict | None:
    r = db.row('SELECT * FROM configurations WHERE id=?', (cfg_id,))
    if not r:
        return None
    r['content'] = auth.decrypt_text(r.pop('content_enc'))
    return r
