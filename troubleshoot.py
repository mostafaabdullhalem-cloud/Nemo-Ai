"""Evidence-based connectivity troubleshooting. Reads LIVE device state along the path; never guesses and never changes anything:
fixes are proposed as normal automation tasks that need approval."""
from __future__ import annotations
from collections import deque
from . import automation, db, inventory as inv, netutil as nu
from .adapters.base import AdapterError

CAUSE = {  # kind -> (en, ar)
    'port_admin_down': ('Port {if_} on {dev} is administratively shut down.', 'المنفذ {if_} على {dev} مغلق إداريًا (shutdown).'),
    'wrong_vlan': ('Port {if_} on {dev} is in VLAN {have} but the host belongs in VLAN {want}.', 'المنفذ {if_} على {dev} في VLAN {have} بينما المضيف يجب أن يكون في VLAN {want}.'),
    'trunk_missing_vlan': ('Trunk {if_} on {dev} does not allow VLAN {want}.', 'الـ trunk {if_} على {dev} لا يسمح بـ VLAN {want}.'),
    'vlan_missing': ('VLAN {want} does not exist on {dev}.', 'الـ VLAN {want} غير موجود على {dev}.'),
    'gateway_admin_down': ('Gateway interface {if_} on {dev} (VLAN {want}) is administratively shut down.', 'واجهة البوابة {if_} على {dev} (VLAN {want}) مغلقة إداريًا.'),
    'gateway_missing': ('{dev} has no gateway interface for VLAN {want}.', 'لا توجد واجهة بوابة لـ VLAN {want} على {dev}.'),
    'link_down': ('Link on {if_} of {dev} is down (cable, peer or remote port).', 'الرابط على {if_} في {dev} متوقف (كابل أو الطرف الآخر).'),
    'unreachable': ('{dev} is not reachable by Nemo (power or uplink failure).', 'الجهاز {dev} غير متاح لـ Nemo (انقطاع كهرباء أو uplink).'),
    'no_path': ('No physical path between {dev} and the network core was found in the topology.', 'لم يُعثر على مسار فعلي بين {dev} ونواة الشبكة في الطوبولوجيا.'),
}


def _live(dev: dict):
    ad = inv.get_adapter(dev)
    try: return {i['name']: i for i in ad.interfaces()}, {v['vlan_id']: v['name'] for v in ad.vlans()}, ad.facts()
    finally: ad.close()


def _graph():
    adj: dict[str, list] = {}
    for c in db.rows('SELECT * FROM connections'):
        adj.setdefault(c['a_device'], []).append((c['b_device'], c['a_if'], c['b_if']))
        adj.setdefault(c['b_device'], []).append((c['a_device'], c['b_if'], c['a_if']))
    return adj


def _path(adj, a, b):
    prev, q = {a: None}, deque([a])
    while q:
        n = q.popleft()
        if n == b: break
        for m, lif, rif in adj.get(n, []):
            if m not in prev: prev[m] = (n, lif, rif); q.append(m)
    if b not in prev: return None
    hops, n = [], b
    while prev[n]: p, lif, rif = prev[n]; hops.append((p, lif, n, rif)); n = p
    return hops[::-1]            # [(from_id, from_if, to_id, to_if)]


def _fix_for(kind, dev, iface, want):
    h = dev['hostname']
    return {'port_admin_down': {'task_type': 'interface_admin', 'targets': [h], 'interfaces': [iface], 'state': 'up'},
            'gateway_admin_down': {'task_type': 'interface_admin', 'targets': [h], 'interfaces': [iface], 'state': 'up'},
            'wrong_vlan': {'task_type': 'access_port', 'targets': [h], 'interfaces': [iface], 'vlan_id': want},
            'trunk_missing_vlan': {'task_type': 'trunk_port', 'targets': [h], 'interfaces': [iface], 'add_vlans': [want]},
            'vlan_missing': {'task_type': 'vlan_create', 'targets': [h], 'vlan_id': want, 'vlan_name': None}}.get(kind)


def _leg(host: dict, target: dict, want_vlan: int | None, adj, ev: list, label: str) -> None:
    hops = _path(adj, host['id'], target['id'])
    if not hops:
        ev.append({'check': f'{label}: physical path', 'device': host['hostname'], 'status': 'fail', 'detail': CAUSE['no_path'][0].format(dev=host['hostname']), 'kind': 'no_path', 'fix': None}); return
    ev.append({'check': f'{label}: physical path', 'device': host['hostname'], 'status': 'ok', 'detail': ' -> '.join(inv.get_device(h[0])['hostname'] for h in hops) + f" -> {target['hostname']}"})
    for idx in range(1, len(hops) + 1):
        cur_id = hops[idx - 1][2]; cur = inv.get_device(cur_id); ingress = hops[idx - 1][3]
        egress = hops[idx][1] if idx < len(hops) else None
        try: ifs, vl, _ = _live(cur)
        except AdapterError:
            ev.append({'check': f'{cur["hostname"]} reachable', 'device': cur['hostname'], 'status': 'fail', 'detail': CAUSE['unreachable'][0].format(dev=cur['hostname']), 'kind': 'unreachable', 'fix': None}); return
        if cur['device_type'] == 'router':
            subs = [i for i in ifs.values() if i['kind'] == 'sub' and i['vlan'] == want_vlan and i['name'].split('.')[0] == ingress]
            if want_vlan is None: continue
            if not subs:
                ev.append({'check': f'{cur["hostname"]}: gateway interface for VLAN {want_vlan}', 'device': cur['hostname'], 'status': 'fail', 'detail': CAUSE['gateway_missing'][0].format(dev=cur['hostname'], want=want_vlan), 'kind': 'gateway_missing', 'fix': None}); return
            s = subs[0]
            if s['status'] == 'admin_down':
                ev.append({'check': f'{cur["hostname"]}: gateway {s["name"]}', 'device': cur['hostname'], 'status': 'fail', 'detail': CAUSE['gateway_admin_down'][0].format(if_=s['name'], dev=cur['hostname'], want=want_vlan), 'kind': 'gateway_admin_down', 'fix': _fix_for('gateway_admin_down', cur, s['name'], want_vlan), 'vlan': want_vlan, 'iface': s['name']}); return
            ev.append({'check': f'{cur["hostname"]}: gateway {s["name"]}', 'device': cur['hostname'], 'status': 'ok', 'detail': f'{s["ip"]}, status {s["status"]}'}); continue
        if cur['device_type'] != 'switch': continue
        if want_vlan is not None and want_vlan not in vl:
            ev.append({'check': f'{cur["hostname"]}: VLAN {want_vlan} exists', 'device': cur['hostname'], 'status': 'fail', 'detail': CAUSE['vlan_missing'][0].format(want=want_vlan, dev=cur['hostname']), 'kind': 'vlan_missing', 'fix': _fix_for('vlan_missing', cur, None, want_vlan), 'vlan': want_vlan}); return
        for role, ifname in (('ingress', ingress), ('egress', egress)):
            if not ifname or ifname not in ifs: continue
            i = ifs[ifname]; tag = f'{cur["hostname"]} {role} {ifname}'
            if i['status'] == 'admin_down':
                ev.append({'check': tag, 'device': cur['hostname'], 'status': 'fail', 'detail': CAUSE['port_admin_down'][0].format(if_=ifname, dev=cur['hostname']), 'kind': 'port_admin_down', 'fix': _fix_for('port_admin_down', cur, ifname, want_vlan), 'iface': ifname}); return
            if want_vlan is not None and i['mode'] == 'access' and i['vlan'] != want_vlan:
                ev.append({'check': tag, 'device': cur['hostname'], 'status': 'fail', 'detail': CAUSE['wrong_vlan'][0].format(if_=ifname, dev=cur['hostname'], have=i['vlan'], want=want_vlan), 'kind': 'wrong_vlan', 'fix': _fix_for('wrong_vlan', cur, ifname, want_vlan), 'vlan': want_vlan, 'iface': ifname, 'have': i['vlan']}); return
            if want_vlan is not None and i['mode'] == 'trunk' and i['allowed_vlans'] is not None and want_vlan not in i['allowed_vlans']:
                ev.append({'check': tag, 'device': cur['hostname'], 'status': 'fail', 'detail': CAUSE['trunk_missing_vlan'][0].format(if_=ifname, dev=cur['hostname'], want=want_vlan), 'kind': 'trunk_missing_vlan', 'fix': _fix_for('trunk_missing_vlan', cur, ifname, want_vlan), 'vlan': want_vlan, 'iface': ifname}); return
            if i['status'] in ('down', 'inactive'):
                ev.append({'check': tag, 'device': cur['hostname'], 'status': 'fail', 'detail': CAUSE['link_down'][0].format(if_=ifname, dev=cur['hostname']), 'kind': 'link_down', 'fix': None}); return
            ev.append({'check': tag, 'device': cur['hostname'], 'status': 'ok', 'detail': f'{i["status"]}, {i["mode"]}' + (f' VLAN {i["vlan"]}' if i['mode'] == 'access' else '')})


def diagnose(src_name: str, dst_name: str, actor: str, request_text: str = '') -> dict:
    src, dst = inv.get_device(src_name), inv.get_device(dst_name)
    ev: list[dict] = []
    out = {'source': src_name, 'destination': dst_name, 'evidence': ev, 'root_cause': None, 'affected': [src_name, dst_name], 'recommended_action': None, 'task': None, 'no_fault': False}
    if not src or not dst:
        out.update(summary='Unknown device.', summary_ar='جهاز غير معروف.'); return out
    ev.append({'check': 'End-to-end test between the two hosts', 'device': src_name, 'status': 'not_checked', 'detail': 'Needs an agent on the host; only infrastructure state is evaluated.'})
    adj = _graph()
    try: s_ifs, _, s_f = _live(src); d_ifs, _, d_f = _live(dst)
    except AdapterError as e:
        ev.append({'check': 'Host information', 'device': src_name, 'status': 'fail', 'detail': str(e), 'kind': 'unreachable', 'fix': None}); s_ifs, d_ifs, s_f, d_f = {}, {}, {}, {}
    sip = next((i for i in s_ifs.values() if i['ip']), None); dip = next((i for i in d_ifs.values() if i['ip']), None)
    if not sip or not dip:
        ev.append({'check': 'Host IP configuration', 'device': src_name, 'status': 'fail', 'detail': 'Could not read an IP address for both hosts.', 'kind': 'no_ip', 'fix': None})
    else:
        ev.append({'check': 'Host IP configuration', 'device': src_name, 'status': 'ok', 'detail': f"{src_name} {sip['ip']}/{nu.mask_to_prefix(sip['mask'])}, gateway {s_f.get('gateway') or 'unknown'}; {dst_name} {dip['ip']}"})
        routers = [d for d in inv.list_devices() if d['device_type'] == 'router']
        gw_router = None; want_src = want_dst = None
        for r in routers:
            try: r_ifs, _, _ = _live(r)
            except AdapterError: continue
            for i in r_ifs.values():
                if i['kind'] == 'sub' and i['ip']:
                    if nu.same_subnet(sip['ip'], i['ip'], i['mask']): want_src, gw_router = i['vlan'], r
                    if nu.same_subnet(dip['ip'], i['ip'], i['mask']): want_dst = i['vlan']
        same_subnet = nu.same_subnet(dip['ip'], sip['ip'], sip['mask'])
        if same_subnet:
            _leg(src, dst, want_src, adj, ev, f'{src_name} -> {dst_name}')
        elif gw_router:
            if s_f.get('gateway') and not any(i['ip'] == s_f['gateway'] for r in routers for i in _live(r)[0].values()):
                ev.append({'check': 'Default gateway', 'device': src_name, 'status': 'fail', 'detail': f"Gateway {s_f['gateway']} is not configured on any router.", 'kind': 'bad_gateway', 'fix': None})
            _leg(src, gw_router, want_src, adj, ev, f'{src_name} -> gateway')
            if not any(e['status'] == 'fail' for e in ev): _leg(dst, gw_router, want_dst, adj, ev, f'{dst_name} -> gateway')
        else:
            ev.append({'check': 'Gateway lookup', 'device': src_name, 'status': 'fail', 'detail': 'No router interface covers the source subnet.', 'kind': 'no_gateway', 'fix': None})
    for what in ('ACL policies', 'Firewall rules'):
        ev.append({'check': what, 'device': '-', 'status': 'not_checked', 'detail': 'This version does not collect ACL/firewall policy data, so it cannot rule them in or out.'})
    fails = [e for e in ev if e['status'] == 'fail' and e.get('kind')]
    if not fails:
        out.update(summary='Symptoms exist but the checked layers (links, VLANs, trunks, gateway) look correct. ACL/firewall were not evaluated.',
                   summary_ar='الأعراض موجودة لكن الطبقات المفحوصة (الوصلات، VLAN، trunk، البوابة) تبدو سليمة. لم تُفحص ACL والجدار الناري.'); return out
    rc = fails[0]; kind = rc['kind']; devname = rc['device']
    en = rc['detail']
    ar = CAUSE[kind][1].format(if_=rc.get('iface', ''), dev=devname, have=rc.get('have', ''), want=rc.get('vlan', '')) if kind in CAUSE else en
    out['root_cause'] = en; out['affected'] = sorted({src_name, dst_name, devname})
    fix = rc.get('fix')
    if fix:
        if fix['task_type'] == 'vlan_create': fix['vlan_name'] = automation._vlan_name_elsewhere(fix['vlan_id'])
        out['recommended_action'] = f"{fix['task_type']} on {fix['targets'][0]}"
        out['task'] = automation.create_task(fix, f'Troubleshooting fix for {src_name} -> {dst_name}: {en}', actor)
    db.audit(actor, 'troubleshoot', f'{src_name} -> {dst_name}: {en}')
    n_ok = sum(1 for e in ev if e['status'] == 'ok')
    out['summary'] = f"Most likely cause: {en}" + (f" I prepared a fix ({out['recommended_action']}) that needs your approval; nothing has been changed yet." if fix else ' This one cannot be fixed automatically - physical or manual action is needed.')
    out['summary_ar'] = f"السبب الأرجح: {ar}" + (' جهّزت إصلاحًا ينتظر موافقتك ولم يتغير شيء بعد.' if fix else ' لا يمكن إصلاحه تلقائيًا، يلزم تدخل فعلي أو يدوي.')
    return out
