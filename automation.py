"""Network automation: plan -> policy -> approval -> backup -> apply -> verify -> (rollback) -> audit."""
from __future__ import annotations
import difflib
from . import auth, bus, db, inventory as inv, netutil as nu, policy
from .adapters.base import AdapterError

CONFIG_TYPES = ('vlan_create', 'vlan_delete', 'access_port', 'trunk_port', 'interface_admin', 'ip_address', 'manual_commands')
MAX_IFACES = 48


# ---------------- ops -> commands / verification / inverse ----------------
# ---------------- D-Link (DGS-3000 / DES-3200) ----------------
def _dport(name: str) -> str:
    return name.split('/')[-1]                            # 'Ethernet1/5' -> '5'


def _dlink_cmds(ops: list[dict], ifs: dict, vl: dict) -> list[str]:
    """D-Link syntax: 'create vlan NAME tag N', 'delete vlan NAME', 'config vlan NAME add untagged|tagged PORTS',
    'config vlan NAME delete PORTS', 'config ports PORTS state enable|disable'. VLAN names come from the switch."""
    names = dict(vl)
    for o in ops:
        if o['op'] == 'vlan_create':
            names[o['vlan_id']] = o['name']

    def nm(v: int) -> str:
        if v not in names:
            raise ValueError(f'VLAN {v} does not exist on this switch - create it first')
        return names[v]

    c: list[str] = []
    for o in ops:
        k = o['op']
        if k == 'vlan_create':
            c.append(f"create vlan {o['name']} tag {o['vlan_id']}")
        elif k == 'vlan_delete':
            c.append(f"delete vlan {nm(o['vlan_id'])}")
        elif k == 'access_port':
            for n in o['ifaces']:
                p, i = _dport(n), ifs.get(n) or {}
                if i.get('mode') == 'trunk':                       # leaving trunk mode: drop tagged VLANs first
                    for t in (i.get('allowed_vlans') or []):
                        c.append(f'config vlan {nm(t)} delete {p}')
                cur = i.get('vlan')
                if cur is not None and cur != o['vlan_id']:
                    c.append(f'config vlan {nm(cur)} delete {p}')
                if cur != o['vlan_id']:
                    c.append(f"config vlan {nm(o['vlan_id'])} add untagged {p}")
        elif k == 'trunk':
            p, i = _dport(o['iface']), ifs.get(o['iface']) or {}
            have = set(i.get('allowed_vlans') or []) if i.get('mode') == 'trunk' else set()
            if o.get('add'):
                for v in sorted(set(o['add']) - have):
                    c.append(f'config vlan {nm(v)} add tagged {p}')
            elif o.get('set') is not None:
                want = set(o['set'])
                for v in sorted(have - want):
                    c.append(f'config vlan {nm(v)} delete {p}')
                for v in sorted(want - have):
                    c.append(f'config vlan {nm(v)} add tagged {p}')
        elif k == 'iface_admin':
            c.append(f"config ports {_dport(o['iface'])} state {'disable' if o['state'] == 'down' else 'enable'}")
        elif k == 'manual':
            c += o['commands']
    return c


def dlink_protected(dev: dict, ifs: dict, vl: dict) -> dict:
    """Ports that carry the management VLAN (its name is stored with the device; default 'default')."""
    name = (db.jl(dev.get('extra'), {}) or {}).get('mgmt_vlan') or 'default'
    vid = next((v for v, n in vl.items() if (n or '').lower() == name.lower()), None)
    ports: set = set()
    if vid is not None:
        for n, i in ifs.items():
            if i.get('kind') == 'phys' and (i.get('vlan') == vid or vid in (i.get('allowed_vlans') or [])):
                ports.add(nu.normalize_iface(n))
    return {'ports': ports, 'vid': vid, 'vlan_name': name, 'missing': vid is None}


def dlink_guard(ops: list[dict], ifs: dict, prot: dict, h: str) -> list[str]:
    """Refuse changes that could cut the management connection through a port that carries the management VLAN."""
    errs = []
    ports, vid, mv = prot['ports'], prot['vid'], prot['vlan_name']
    for o in ops:
        k = o['op']
        if k == 'access_port':
            for n in o['ifaces']:
                i = ifs.get(n) or {}
                if nu.normalize_iface(n) in ports and not (i.get('mode') == 'access' and i.get('vlan') == o['vlan_id']):
                    errs.append(f"{h}: {n} carries the management VLAN '{mv}'; moving it could cut Nemo off. Refused.")
        elif k == 'trunk':
            n = o['iface']
            if nu.normalize_iface(n) in ports and o.get('set') is not None and vid is not None and vid not in o['set']:
                errs.append(f"{h}: {n} carries the management VLAN; removing it from the allowed list "
                            f"could cut Nemo off. Refused.")
        elif k == 'iface_admin':
            n = o['iface']
            if o['state'] == 'down' and nu.normalize_iface(n) in ports and (ifs.get(n) or {}).get('status') != 'admin_down':
                errs.append(f"{h}: {n} carries the management VLAN '{mv}'; disabling it could cut Nemo off. Refused.")
        elif k == 'vlan_delete' and vid is not None and o['vlan_id'] == vid:
            errs.append(f"{h}: VLAN {o['vlan_id']} is the management VLAN '{mv}' and cannot be deleted.")
    return errs


def dlink_touched_ports(ops: list[dict]) -> set[str]:
    out: set[str] = set()
    for o in ops:
        if o['op'] == 'access_port':
            out.update(o['ifaces'])
        elif o['op'] in ('trunk', 'iface_admin'):
            out.add(o['iface'])
    return out


def dlink_touched_vids(ops: list[dict]) -> set[int]:
    out: set[int] = set()
    for o in ops:
        k = o['op']
        if k in ('vlan_create', 'vlan_delete', 'access_port'):
            out.add(o['vlan_id'])
        elif k == 'trunk':
            out.update(o.get('add') or [])
            out.update(o.get('set') or [])
    return out


def dlink_restore_cmds(pre_ifs: list[dict], pre_vl: dict, cur_ifs: list[dict], cur_vl: dict,
                       touched_ports: set[str], touched_vids: set[int]) -> list[str]:
    """Commands that move the touched ports and VLANs from their CURRENT state back to the PRE-change state.
    Works on the live state, so it is correct even when only part of a batch was applied."""
    pre = {i['name']: i for i in pre_ifs if i.get('kind') == 'phys'}
    cur = {i['name']: i for i in cur_ifs if i.get('kind') == 'phys'}

    def roles(i) -> dict:
        r: dict = {}
        if i is None:
            return r
        for t in (i.get('allowed_vlans') or []):
            r[t] = 'T'
        if i.get('vlan') is not None:
            r[i['vlan']] = 'U'
        return r

    ports = sorted(touched_ports)
    cmds: list[str] = []
    for p in ports:                                              # 1) take out memberships the step added
        pr, cr = roles(pre.get(p)), roles(cur.get(p))
        for v, role in cr.items():
            if pr.get(v) != role and v in cur_vl:
                cmds.append(f'config vlan {cur_vl[v]} delete {_dport(p)}')
    for v in sorted(touched_vids):                               # 2) delete VLANs the step created
        if v in cur_vl and v not in pre_vl and v != 1:
            cmds.append(f'delete vlan {cur_vl[v]}')
    for v in sorted(touched_vids):                               # 3) recreate VLANs the step deleted
        if v in pre_vl and v not in cur_vl:
            cmds.append(f'create vlan {pre_vl[v]} tag {v}')
    for p in ports:                                              # 4) put back the memberships there were
        pr, cr = roles(pre.get(p)), roles(cur.get(p))
        for v, role in pr.items():
            if cr.get(v) != role and v in pre_vl:
                kind = 'untagged' if role == 'U' else 'tagged'
                cmds.append(f'config vlan {pre_vl[v]} add {kind} {_dport(p)}')
    for p in ports:                                              # 5) administrative state
        if p in pre and p in cur and (pre[p]['status'] == 'admin_down') != (cur[p]['status'] == 'admin_down'):
            want = 'disable' if pre[p]['status'] == 'admin_down' else 'enable'
            cmds.append(f'config ports {_dport(p)} state {want}')
    return cmds


def ops_to_commands(ops: list[dict], dialect: str = 'cisco', ifs: dict | None = None,
                    vl: dict | None = None) -> list[str]:
    if dialect == 'dlink':
        return _dlink_cmds(ops, ifs or {}, vl or {})
    return _comware_cmds(ops) if dialect == 'comware' else _cisco_cmds(ops)


def _cisco_cmds(ops: list[dict]) -> list[str]:
    c: list[str] = []
    for o in ops:
        k = o['op']
        if k == 'vlan_create': c += [f"vlan {o['vlan_id']}", f"name {o['name']}", 'exit']
        elif k == 'vlan_delete': c += [f"no vlan {o['vlan_id']}"]
        elif k == 'access_port':
            for i in o['ifaces']: c += [f'interface {i}', 'switchport mode access', f"switchport access vlan {o['vlan_id']}", 'exit']
        elif k == 'trunk':
            c += [f"interface {o['iface']}", 'switchport mode trunk']
            if o.get('add'): c.append(f"switchport trunk allowed vlan add {nu.format_vlan_list(o['add'])}")
            elif o.get('set') is not None: c.append(f"switchport trunk allowed vlan {nu.format_vlan_list(o['set'])}")
            c.append('exit')
        elif k == 'iface_admin': c += [f"interface {o['iface']}", 'shutdown' if o['state'] == 'down' else 'no shutdown', 'exit']
        elif k == 'ip_address': c += [f"interface {o['iface']}", f"ip address {o['ip']} {o['mask']}", 'exit']
        elif k == 'manual': c += o['commands']
    return c


def ops_inverse(ops: list[dict], ifs: dict, vl: dict, dialect: str = 'cisco') -> list[str]:
    return _comware_inverse(ops, ifs, vl) if dialect == 'comware' else _cisco_inverse(ops, ifs, vl)


def _cisco_inverse(ops: list[dict], ifs: dict, vl: dict) -> list[str]:
    """Commands restoring the pre-change state of exactly what the ops touch."""
    c: list[str] = []
    for o in reversed(ops):
        k = o['op']
        if k == 'vlan_create':
            if o['vlan_id'] not in vl: c += [f"no vlan {o['vlan_id']}"]
            elif vl[o['vlan_id']] != o['name']: c += [f"vlan {o['vlan_id']}", f"name {vl[o['vlan_id']]}", 'exit']
        elif k == 'vlan_delete':
            if o['vlan_id'] in vl: c += [f"vlan {o['vlan_id']}", f"name {vl[o['vlan_id']]}", 'exit']
        elif k in ('access_port', 'trunk', 'iface_admin', 'ip_address'):
            for n in (o['ifaces'] if k == 'access_port' else [o['iface']]):
                b = ifs.get(n)
                if not b: continue
                c.append(f'interface {n}')
                if k in ('access_port', 'trunk') and b['kind'] == 'phys':
                    if b['mode'] == 'trunk':
                        c.append('switchport mode trunk')
                        c.append('switchport trunk allowed vlan ' + ('all' if b['allowed_vlans'] is None else nu.format_vlan_list(b['allowed_vlans'])))
                    else:
                        c += ['switchport mode access', f"switchport access vlan {b['vlan']}"]
                if k == 'iface_admin': c.append('shutdown' if b['status'] == 'admin_down' else 'no shutdown')
                if k == 'ip_address': c.append(f"ip address {b['ip']} {b['mask']}" if b['ip'] else 'no ip address')
                c.append('exit')
    return c


def _comware_cmds(ops: list[dict]) -> list[str]:
    """Comware (3Com/H3C) syntax: 'vlan N' / 'name X' / 'quit', 'port link-type', 'port access vlan', 'port trunk permit vlan'."""
    c: list[str] = []
    for o in ops:
        k = o['op']
        if k == 'vlan_create':
            c += [f"vlan {o['vlan_id']}", f"name {o['name']}", 'quit']
        elif k == 'vlan_delete':
            c += [f"undo vlan {o['vlan_id']}"]
        elif k == 'access_port':
            for i in o['ifaces']:
                c += [f'interface {i}', 'port link-type access', f"port access vlan {o['vlan_id']}", 'quit']
        elif k == 'trunk':
            c += [f"interface {o['iface']}", 'port link-type trunk']
            if o.get('add'):
                c.append('port trunk permit vlan ' + nu.format_comware_list(o['add']))
            elif o.get('set') is not None:
                c.append('undo port trunk permit vlan all')
                if o['set']:
                    c.append('port trunk permit vlan ' + nu.format_comware_list(o['set']))
            c.append('quit')
        elif k == 'iface_admin':
            c += [f"interface {o['iface']}", 'shutdown' if o['state'] == 'down' else 'undo shutdown', 'quit']
        elif k == 'ip_address':
            c += [f"interface {o['iface']}", f"ip address {o['ip']} {o['mask']}", 'quit']
        elif k == 'manual':
            c += o['commands']
    return c


def _comware_inverse(ops: list[dict], ifs: dict, vl: dict) -> list[str]:
    """Comware commands that restore the pre-change state of exactly what the ops touch."""
    c: list[str] = []
    for o in reversed(ops):
        k = o['op']
        if k == 'vlan_create':
            if o['vlan_id'] not in vl:
                c += [f"undo vlan {o['vlan_id']}"]
            elif vl[o['vlan_id']] != o['name']:
                c += [f"vlan {o['vlan_id']}", f"name {vl[o['vlan_id']]}", 'quit']
        elif k == 'vlan_delete':
            if o['vlan_id'] in vl:
                c += [f"vlan {o['vlan_id']}", f"name {vl[o['vlan_id']]}", 'quit']
        elif k in ('access_port', 'trunk', 'iface_admin', 'ip_address'):
            for n in (o['ifaces'] if k == 'access_port' else [o['iface']]):
                b = ifs.get(n)
                if not b:
                    continue
                c.append(f'interface {n}')
                if k in ('access_port', 'trunk') and b['kind'] == 'phys':
                    if b['mode'] == 'trunk':
                        c.append('port link-type trunk')
                        if b['allowed_vlans'] is None:
                            c.append('port trunk permit vlan all')
                        else:
                            c.append('undo port trunk permit vlan all')
                            if b['allowed_vlans']:
                                c.append('port trunk permit vlan ' + nu.format_comware_list(b['allowed_vlans']))
                    else:
                        c += ['port link-type access', f"port access vlan {b['vlan']}"]
                if k == 'iface_admin':
                    c.append('shutdown' if b['status'] == 'admin_down' else 'undo shutdown')
                if k == 'ip_address':
                    c.append(f"ip address {b['ip']} {b['mask']}" if b['ip'] else 'undo ip address')
                c.append('quit')
    return c


def ops_verify(ops: list[dict], ifs: dict, vl: dict) -> list[dict]:
    chk = []
    def add(name, expected, actual): chk.append({'check': name, 'expected': expected, 'actual': actual, 'ok': expected == actual})
    for o in ops:
        k = o['op']
        if k == 'vlan_create': add(f"VLAN {o['vlan_id']} name", o['name'], vl.get(o['vlan_id'], 'absent'))
        elif k == 'vlan_delete': add(f"VLAN {o['vlan_id']} removed", 'absent', vl.get(o['vlan_id'], 'absent'))
        elif k == 'access_port':
            for n in o['ifaces']:
                i = ifs.get(n, {})
                add(f'{n} mode', 'access', i.get('mode')); add(f'{n} access VLAN', o['vlan_id'], i.get('vlan'))
        elif k == 'trunk':
            i = ifs.get(o['iface'], {}); add(f"{o['iface']} mode", 'trunk', i.get('mode'))
            want = o.get('add') or o.get('set')
            if want is not None:
                have = set(range(1, 4095)) if i.get('allowed_vlans') is None else set(i['allowed_vlans'])
                add(f"{o['iface']} allows VLANs {nu.format_vlan_list(want)}", True, set(want) <= have)
        elif k == 'iface_admin':
            i = ifs.get(o['iface'], {}); add(f"{o['iface']} administrative state", o['state'], 'down' if i.get('status') == 'admin_down' else 'up')
        elif k == 'ip_address':
            i = ifs.get(o['iface'], {}); add(f"{o['iface']} IP", f"{o['ip']} {o['mask']}", f"{i.get('ip')} {i.get('mask')}")
    return chk


# ---------------- planning ----------------
def _live(dev: dict):
    ad = inv.get_adapter(dev)
    ifs = {i['name']: i for i in ad.interfaces()}
    vl = {v['vlan_id']: v['name'] for v in ad.vlans()}
    return ad, ifs, vl


def _infra_link(dev_id: str, iface: str) -> dict | None:
    return db.row('SELECT * FROM connections WHERE confirmed=1 AND ((a_device=? AND a_if=?) OR (b_device=? AND b_if=?))', (dev_id, iface, dev_id, iface))


def _vlan_name_elsewhere(vid: int) -> str | None:
    r = db.row('SELECT name FROM vlans WHERE vlan_id=? AND name IS NOT NULL LIMIT 1', (vid,))
    return r['name'] if r else None


def plan(task: dict) -> dict:
    t = task['task_type']; errors: list[str] = []; notes: list[str] = []; steps: list[dict] = []
    if t not in CONFIG_TYPES + ('backup_config',): return {'steps': [], 'errors': [f'Unsupported task type: {t}'], 'notes': [], 'risk': 'low', 'read_only': True, 'requires_super': False}
    targets = [inv.get_device(h) for h in task.get('targets', [])]
    if not targets: errors.append('No target devices were identified. Name the device(s) explicitly (e.g. ACC-SW1).')
    maxt = db.get_setting('max_targets_per_task') or 5
    broad = len(targets) > maxt
    if t == 'manual_commands' and len(targets) != 1: errors.append('Manual commands must target exactly one device.')
    overall = 'low'
    for dev in [d for d in targets if d]:
        h = dev['hostname']
        try:
            ad, ifs, vl = _live(dev) if t != 'backup_config' else (inv.get_adapter(dev), {}, {})
        except AdapterError as e:
            errors.append(f'{h}: {e}'); continue
        try:
            if t == 'backup_config':
                if 'read' not in ad.capabilities: errors.append(f'{h}: configuration retrieval not supported.'); continue
                steps.append({'device_id': dev['id'], 'hostname': h, 'ops': [{'op': 'backup'}], 'commands': [], 'risk': 'low', 'summary': f'Back up running configuration of {h}'})
                continue
            if 'configure' not in ad.capabilities:
                errors.append(f'{h}: this device is read-only/monitoring-only through its adapter ({ad.name}); configuration is not supported.'); continue
            mgmt = nu.mgmt_interface_for(list(ifs.values()), dev['ip'])
            ops, summary = _build_ops(task, dev, ifs, vl, mgmt, errors, notes)
            if not ops: continue
            dialect = inv.dialect_of(dev)
            prot = dlink_protected(dev, ifs, vl) if dialect == 'dlink' else None
            if prot is not None:
                if prot['missing']:
                    notes.append(f"{h}: management VLAN '{prot['vlan_name']}' was not found on this switch, "
                                 f"so only uplinks are protected. Check the device's management VLAN setting.")
                gerr = dlink_guard(ops, ifs, prot, h)
                if gerr:
                    errors += gerr
                    continue
            try:
                cmds = ops_to_commands(ops, dialect, ifs, vl)
            except ValueError as e:
                errors.append(f'{h}: {e}')
                continue
            if not cmds:
                notes.append(f'{h}: nothing to change - the device already matches this request.')
                continue
            v = policy.validate(cmds, mgmt, dialect, prot)
            if v['errors']: errors += [f'{h}: {e}' for e in v['errors']]; continue
            risk = policy.bump_for_layer(v['risk'], dev['layer']); overall = policy.max_risk(overall, risk)
            steps.append({'device_id': dev['id'], 'hostname': h, 'ops': ops, 'commands': cmds, 'risk': risk, 'summary': summary,
                          'mgmt_interface': mgmt, 'dialect': dialect})
        finally:
            if hasattr(ad, 'close'): ad.close()
    if broad: notes.append(f'This change targets {len(targets)} devices (limit {maxt}); a Super Administrator must approve it.')
    if t == 'vlan_create':
        ds = [d['hostname'] for d in inv.list_devices() if d['layer'] == 'distribution' and d['hostname'] not in task.get('targets', [])]
        if ds: notes.append(f"VLAN will exist only on the selected devices; trunk/distribution switches ({', '.join(ds)}) are not changed. Add the VLAN there too if traffic must cross them.")
    read_only = t == 'backup_config'
    return {'steps': steps, 'errors': errors, 'notes': notes, 'risk': overall, 'read_only': read_only, 'requires_super': broad or overall == 'critical'}


def _build_ops(task, dev, ifs, vl, mgmt, errors, notes):
    t, h = task['task_type'], dev['hostname']
    def need_ifaces():
        names, bad = [], []
        for n in task.get('interfaces', []):
            m = next((k for k in ifs if nu.normalize_iface(k) == nu.normalize_iface(n)), None)
            (names if m else bad).append(m or n)
        if bad: errors.append(f"{h}: interface(s) not found: {', '.join(bad)}")
        if not names and not bad: errors.append(f'{h}: no interface specified.')
        if len(names) > MAX_IFACES: errors.append(f'{h}: too many interfaces (max {MAX_IFACES}).'); return []
        return [] if bad else names
    if t == 'vlan_create':
        vid, name = task['vlan_id'], task.get('vlan_name') or f"VLAN{task['vlan_id']:04d}"
        if vid == 1 or 1002 <= vid <= 1005: errors.append(f'{h}: VLAN {vid} is reserved.'); return [], ''
        ops = []
        if vl.get(vid) == name: notes.append(f'{h}: VLAN {vid} ({name}) already exists - no change.')
        else:
            if vid in vl: notes.append(f"{h}: VLAN {vid} exists as '{vl[vid]}'; it will be renamed to '{name}'.")
            ops.append({'op': 'vlan_create', 'vlan_id': vid, 'name': name})
        if task.get('interfaces'):
            names = need_ifaces()
            if names and all(not _infra_link(dev['id'], n) for n in names): ops.append({'op': 'access_port', 'ifaces': names, 'vlan_id': vid})
            elif names: errors.append(f'{h}: refusing to re-assign infrastructure links.')
        return ops, f'Create VLAN {vid} "{name}" on {h}'
    if t == 'vlan_delete':
        vid = task['vlan_id']
        if vid == 1 or 1002 <= vid <= 1005: errors.append(f'{h}: VLAN {vid} is reserved.'); return [], ''
        if vid not in vl: notes.append(f'{h}: VLAN {vid} does not exist - nothing to delete.'); return [], ''
        if any(i['kind'] == 'svi' and i['vlan'] == vid and i['ip'] == dev['ip'] for i in ifs.values()): errors.append(f'{h}: VLAN {vid} carries the management interface and cannot be deleted.'); return [], ''
        used = [n for n, i in ifs.items() if i['kind'] == 'phys' and i['mode'] == 'access' and i['vlan'] == vid and i['status'] not in ('admin_down',)]
        if used: errors.append(f"{h}: VLAN {vid} is still used by port(s) {', '.join(used)}. Move them first."); return [], ''
        return [{'op': 'vlan_delete', 'vlan_id': vid}], f'Delete VLAN {vid} on {h}'
    if t == 'access_port':
        names, vid = need_ifaces(), task['vlan_id']
        if not names: return [], ''
        ops = []
        for n in names:
            if mgmt and nu.normalize_iface(n) == nu.normalize_iface(mgmt): errors.append(f'{h}: {n} is the management interface.'); return [], ''
            if ifs[n]['kind'] != 'phys': errors.append(f'{h}: {n} is not a physical switch port.'); return [], ''
            lk = _infra_link(dev['id'], n)
            if lk: errors.append(f'{h}: {n} is an infrastructure link (confirmed by CDP/LLDP); refusing to make it an access port.'); return [], ''
        if vid not in vl:
            nm = task.get('vlan_name') or _vlan_name_elsewhere(vid) or f'VLAN{vid:04d}'
            ops.append({'op': 'vlan_create', 'vlan_id': vid, 'name': nm}); notes.append(f'{h}: VLAN {vid} does not exist and will be created as "{nm}".')
        ops.append({'op': 'access_port', 'ifaces': names, 'vlan_id': vid})
        return ops, f"Assign {', '.join(names)} to VLAN {vid} on {h}"
    if t == 'trunk_port':
        names = need_ifaces()
        if len(names) != 1: errors.append(f'{h}: specify exactly one interface for a trunk.'); return [], ''
        n = names[0]
        if mgmt and nu.normalize_iface(n) == nu.normalize_iface(mgmt): errors.append(f'{h}: {n} is the management interface.'); return [], ''
        if ifs[n]['kind'] != 'phys': errors.append(f'{h}: {n} is not a physical switch port.'); return [], ''
        o: dict = {'op': 'trunk', 'iface': n}
        if task.get('add_vlans'): o['add'] = sorted(task['add_vlans'])
        elif task.get('allowed_vlans'): o['set'] = sorted(task['allowed_vlans'])
        return [o], f'Configure {n} as trunk on {h}'
    if t == 'interface_admin':
        names = need_ifaces()
        if len(names) != 1: errors.append(f'{h}: specify exactly one interface.'); return [], ''
        n, st = names[0], task['state']
        if st == 'down' and mgmt and nu.normalize_iface(n) == nu.normalize_iface(mgmt): errors.append(f'{h}: {n} is the management interface; shutting it down would cut Nemo off.'); return [], ''
        lk = _infra_link(dev['id'], n)
        if lk and st == 'down': notes.append(f'{h}: {n} is an infrastructure link; shutting it down may isolate downstream devices.')
        cur = 'down' if ifs[n]['status'] == 'admin_down' else 'up'
        if cur == st: notes.append(f'{h}: {n} is already administratively {st} - no change.'); return [], ''
        return [{'op': 'iface_admin', 'iface': n, 'state': st}], f'{"Shut down" if st == "down" else "Enable"} {n} on {h}'
    if t == 'ip_address':
        names = need_ifaces()
        if len(names) != 1: errors.append(f'{h}: specify exactly one interface.'); return [], ''
        n, ip, mask = names[0], task.get('ip'), task.get('mask')
        if not (ip and mask and nu.valid_ip(ip) and nu.valid_mask(mask)): errors.append(f'{h}: invalid IP address or mask.'); return [], ''
        if ifs[n]['kind'] == 'phys' and ifs[n]['mode'] in ('access', 'trunk'): errors.append(f'{h}: {n} is a layer-2 switchport and cannot hold an IP address.'); return [], ''
        if mgmt and nu.normalize_iface(n) == nu.normalize_iface(mgmt): errors.append(f'{h}: {n} is the management interface; changing its address would cut Nemo off.'); return [], ''
        dup = db.row('SELECT d.hostname FROM interfaces i JOIN devices d ON d.id=i.device_id WHERE i.ip=? AND NOT (d.id=? AND i.name=?)', (ip, dev['id'], n))
        if dup: errors.append(f"{h}: {ip} is already assigned on {dup['hostname']}."); return [], ''
        return [{'op': 'ip_address', 'iface': n, 'ip': ip, 'mask': mask}], f'Set {n} on {h} to {ip} {mask}'
    if t == 'manual_commands':
        return [{'op': 'manual', 'commands': task.get('commands', [])}], f'Run {len(task.get("commands", []))} manual command(s) on {h}'
    return [], ''


# ---------------- task lifecycle ----------------
def _row(t: dict) -> dict:
    t['task'] = db.jl(t['task']); t['plan'] = db.jl(t['plan']); return t


def get_task(tid: str) -> dict | None:
    r = db.row('SELECT * FROM automation_tasks WHERE id=?', (tid,))
    if not r: return None
    r = _row(r); r['results'] = results(tid); return r


def results(tid: str) -> list[dict]:
    out = db.rows('SELECT r.*, d.hostname FROM task_results r LEFT JOIN devices d ON d.id=r.device_id WHERE task_id=? ORDER BY r.id', (tid,))
    for r in out: r['verification'] = db.jl(r['verification'], [])
    return out


def list_tasks(limit: int = 50) -> list[dict]:
    return [_row(r) for r in db.rows('SELECT * FROM automation_tasks ORDER BY ts DESC LIMIT ?', (limit,))]


def create_task(task: dict, request_text: str, actor: str, incident_id: str | None = None) -> dict:
    p = plan(task)
    tid = db.uid()
    if p['errors']: status = 'blocked'
    elif not p['steps']: status = 'completed'; 
    elif p['read_only']: status = 'approved'
    else: status = 'pending_approval'
    db.run('INSERT INTO automation_tasks(id,ts,requester,request_text,task,plan,status,risk,requires_super,incident_id) VALUES(?,?,?,?,?,?,?,?,?,?)',
           (tid, db.now(), actor, request_text, db.jd(task), db.jd(p), status, p['risk'], int(p['requires_super']), incident_id))
    db.audit(actor, 'task_planned', f"{task['task_type']} -> {status} (risk {p['risk']}): {request_text[:160]}", 'warning' if status == 'blocked' else 'info')
    if status == 'approved' and p['read_only']:
        return execute(tid, actor)
    bus.publish('task_updated', {'id': tid, 'status': status})
    return get_task(tid)


def approve(tid: str, user: dict) -> dict:
    t = get_task(tid)
    if not t: raise LookupError('Task not found.')
    if t['status'] != 'pending_approval': raise ValueError(f"Task is '{t['status']}', not awaiting approval.")
    if t['requires_super'] and not auth.can(user, 'approve_broad'): raise PermissionError('This task is high-impact/broad and needs a Super Administrator.')
    db.run("UPDATE automation_tasks SET status='approved', approved_by=?, approved_at=? WHERE id=?", (user['username'], db.now(), tid))
    db.audit(user['username'], 'task_approved', f'Task {tid[:8]} approved')
    bus.publish('task_updated', {'id': tid, 'status': 'approved'})
    return get_task(tid)


def approve_as(tid: str, who: str) -> dict:
    """Approval by an already-authorised workflow (incident Handle / policy timeout). Callers must have checked authority."""
    t = get_task(tid)
    if not t or t['status'] != 'pending_approval': raise ValueError('Task is not awaiting approval.')
    db.run("UPDATE automation_tasks SET status='approved', approved_by=?, approved_at=? WHERE id=?", (who, db.now(), tid))
    return get_task(tid)


def reject(tid: str, user: dict) -> dict:
    t = get_task(tid)
    if not t: raise LookupError('Task not found.')
    if t['status'] not in ('pending_approval', 'approved'): raise ValueError(f"Task is '{t['status']}'.")
    db.run("UPDATE automation_tasks SET status='rejected', approved_by=?, approved_at=? WHERE id=?", (user['username'], db.now(), tid))
    db.audit(user['username'], 'task_rejected', f'Task {tid[:8]} rejected')
    bus.publish('task_updated', {'id': tid, 'status': 'rejected'})
    return get_task(tid)


def execute(tid: str, actor: str) -> dict:
    t = get_task(tid)
    if not t: raise LookupError('Task not found.')
    if t['status'] != 'approved': raise ValueError(f"Task is '{t['status']}'; it must be approved before execution.")
    db.run("UPDATE automation_tasks SET status='running' WHERE id=?", (tid,))
    bus.publish('task_updated', {'id': tid, 'status': 'running'})
    ok_all, any_ok, failed = True, False, False
    for step in t['plan']['steps']:
        if failed:
            db.run('INSERT INTO task_results(task_id,device_id,ts,success,verification,output) VALUES(?,?,?,?,?,?)', (tid, step['device_id'], db.now(), 0, db.jd([]), 'Skipped: an earlier device failed; no further devices were changed.'))
            continue
        ok = _run_step(tid, t, step, actor)
        any_ok |= ok; ok_all &= ok; failed = not ok
    status = 'completed' if ok_all else ('partial' if any_ok else 'failed')
    db.run('UPDATE automation_tasks SET status=? WHERE id=?', (status, tid))
    db.audit(actor, 'task_executed', f"Task {tid[:8]} {t['task']['task_type']} -> {status}", 'info' if ok_all else 'warning')
    bus.publish('task_updated', {'id': tid, 'status': status})
    return get_task(tid)


def _run_step(tid: str, t: dict, step: dict, actor: str) -> bool:
    dev = inv.get_device(step['device_id']); ad = None
    dialect = step.get('dialect', 'cisco')
    pre_id = post_id = None; out = ''; verification: list[dict] = []; rolled = False; ok = False
    try:
        ad = inv.get_adapter(dev)
        if step['ops'][0]['op'] == 'backup':
            cfg = ad.running_config(); pre_id = inv.save_config(dev['id'], 'backup', cfg, tid)
            db.run('INSERT INTO task_results(task_id,device_id,ts,success,pre_cfg,verification,output) VALUES(?,?,?,?,?,?,?)',
                   (tid, dev['id'], db.now(), 1, pre_id,
                    db.jd([{'check': 'Configuration retrieved and stored (encrypted)', 'expected': True,
                            'actual': True, 'ok': True}]), f'{len(cfg.splitlines())} lines'))
            db.audit(actor, 'config_backup', f"{dev['hostname']}: backup #{pre_id}")
            return True
        ifs = {i['name']: i for i in ad.interfaces()}; vl = {v['vlan_id']: v['name'] for v in ad.vlans()}
        pre_ifs, pre_vl = list(ifs.values()), dict(vl)
        pre_id = inv.save_config(dev['id'], 'pre', ad.running_config(), tid)
        mgmt = nu.mgmt_interface_for(list(ifs.values()), dev['ip'])
        prot = dlink_protected(dev, ifs, vl) if dialect == 'dlink' else None
        v = policy.validate(step['commands'], mgmt, dialect, prot)      # re-validate against LIVE state before sending
        if v['errors']:
            raise AdapterError('Safety check failed at execution time: ' + ' '.join(v['errors']))
        inverse = None if dialect == 'dlink' else ops_inverse(step['ops'], ifs, vl, dialect)
        try:
            out = ad.apply(step['commands'])
            ifs2 = {i['name']: i for i in ad.interfaces()}; vl2 = {x['vlan_id']: x['name'] for x in ad.vlans()}
            verification = ops_verify(step['ops'], ifs2, vl2)
            ok = all(c['ok'] for c in verification)
            if not ok:
                out += '\nVerification failed - rolling back.'
        except AdapterError as e:
            out = f'{e}'; ok = False
        if not ok and dialect == 'dlink':                              # D-Link: restore from the live state
            inverse = dlink_restore_cmds(pre_ifs, pre_vl, ad.interfaces(),
                                         {x['vlan_id']: x['name'] for x in ad.vlans()},
                                         dlink_touched_ports(step['ops']), dlink_touched_vids(step['ops']))
        if not ok and inverse:
            try:
                ad.apply(inverse); rolled = True
                ifs3 = {i['name']: i for i in ad.interfaces()}; vl3 = {x['vlan_id']: x['name'] for x in ad.vlans()}
                diffs = _state_diffs(step['ops'], ifs, vl, ifs3, vl3)
                verification.append({'check': 'Rollback restored the pre-change state', 'expected': 'identical',
                                     'actual': 'identical' if not diffs else '; '.join(diffs), 'ok': not diffs})
                db.audit(actor, 'task_rolled_back', f"{dev['hostname']}: rolled back task {tid[:8]}", 'warning')
            except AdapterError as e:
                verification.append({'check': 'Rollback', 'expected': 'restored', 'actual': f'FAILED: {e}', 'ok': False})
                db.audit(actor, 'rollback_failed', f"{dev['hostname']}: {e}", 'error')
        if ok:
            post_id = inv.save_config(dev['id'], 'post', ad.running_config(), tid)
            if getattr(ad, 'can_save', False) and db.get_setting('save_after_change') is not False:
                try:
                    ad.save()
                    verification.append({'check': 'Saved to startup configuration', 'expected': True, 'actual': True, 'ok': True})
                except AdapterError as e:
                    verification.append({'check': 'Saved to startup configuration', 'expected': True,
                                         'actual': f'NOT saved: {e}', 'ok': False})
        inv.sync_state(dev, ad)
    except AdapterError as e:
        out = str(e); ok = False
    finally:
        if ad is not None:
            ad.close()
    db.run('INSERT INTO task_results(task_id,device_id,ts,success,rolled_back,pre_cfg,post_cfg,verification,output) '
           'VALUES(?,?,?,?,?,?,?,?,?)',
           (tid, dev['id'], db.now(), int(ok), int(rolled), pre_id, post_id, db.jd(verification), out[:4000]))
    db.audit(actor, 'config_applied' if ok else 'config_failed',
             f"{dev['hostname']}: {step['summary']} -> {'verified' if ok else 'FAILED'}", 'info' if ok else 'error')
    bus.publish('device_updated', {'id': dev['id'], 'hostname': dev['hostname']})
    return ok


def _state_diffs(ops, ifs_b, vl_b, ifs_n, vl_n) -> list[str]:
    """Differences between the pre-change state and the current state, limited to what the ops touch."""
    d = []
    for o in ops:
        k = o['op']
        if k in ('vlan_create', 'vlan_delete') and vl_b.get(o['vlan_id']) != vl_n.get(o['vlan_id']):
            d.append(f"VLAN {o['vlan_id']}: was {vl_b.get(o['vlan_id'])!r}, now {vl_n.get(o['vlan_id'])!r}")
        elif k in ('access_port', 'trunk', 'iface_admin', 'ip_address'):
            for n in (o['ifaces'] if k == 'access_port' else [o['iface']]):
                for f in ('mode', 'vlan', 'allowed_vlans', 'ip', 'mask') if k != 'iface_admin' else ('status',):
                    if (ifs_b.get(n) or {}).get(f) != (ifs_n.get(n) or {}).get(f): d.append(f"{n}.{f}: was {(ifs_b.get(n) or {}).get(f)!r}, now {(ifs_n.get(n) or {}).get(f)!r}")
    return d


# ---------------- config comparison ----------------
def diff_configs(a_id: int, b_id: int) -> dict:
    a, b = inv.load_config(a_id), inv.load_config(b_id)
    if not a or not b: raise LookupError('Configuration not found.')
    d = list(difflib.unified_diff(a['content'].splitlines(), b['content'].splitlines(), f"#{a_id} ({a['kind']} {a['ts']})", f"#{b_id} ({b['kind']} {b['ts']})", lineterm='', n=2))
    return {'a': {k: a[k] for k in ('id', 'kind', 'ts', 'device_id')}, 'b': {k: b[k] for k in ('id', 'kind', 'ts', 'device_id')}, 'diff': d, 'identical': not d}


def diff_against_live(cfg_id: int) -> dict:
    a = inv.load_config(cfg_id)
    if not a: raise LookupError('Configuration not found.')
    dev = inv.get_device(a['device_id']); ad = inv.get_adapter(dev)
    try: live = ad.running_config()
    finally: ad.close()
    d = list(difflib.unified_diff(a['content'].splitlines(), live.splitlines(), f"#{cfg_id} ({a['kind']} {a['ts']})", 'live running-config', lineterm='', n=2))
    return {'device': dev['hostname'], 'diff': d, 'identical': not d}
