"""Cybersecurity engine: deterministic detectors (+ one statistical detector in monitoring). AI is NOT used for detection.
Inputs: events from collectors (syslog/flow/auth logs/ARP/discovery) via ingest(). Output: incidents with severity and evidence."""
from __future__ import annotations
from datetime import datetime, timedelta, timezone
from . import db

BASE_SEV = {'port_scan': 'medium', 'brute_force': 'high', 'arp_spoof': 'high', 'abnormal_traffic': 'medium', 'unauthorized_device': 'medium', 'suspicious_connection': 'low'}
SEV = ['low', 'medium', 'high', 'critical']
TITLES = {'port_scan': 'Port scan detected', 'brute_force': 'Brute-force login attempts', 'arp_spoof': 'ARP spoofing indicator', 'abnormal_traffic': 'Abnormal traffic volume',
          'unauthorized_device': 'Unauthorized device on the network', 'suspicious_connection': 'Connection violating security policy'}


def _t(ts: str) -> datetime:
    d = datetime.fromisoformat(ts)
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _window(src, kinds, ts: str, seconds: int) -> list[dict]:
    lo = (_t(ts) - timedelta(seconds=seconds)).isoformat(timespec='seconds')
    q = 'SELECT * FROM security_events WHERE src=? AND ts>=? AND ts<=? AND kind IN (%s) ORDER BY id' % ','.join('?' * len(kinds))
    out = db.rows(q, (src, lo, ts) + tuple(kinds))
    for e in out: e['data'] = db.jl(e['data'], {})
    return out


def ingest(ev: dict) -> list[dict]:
    """Store one event and run detectors. Returns the detections (each may create/extend an incident)."""
    ts = ev.get('ts') or db.now(); kind = ev['kind']; data = ev.get('data') or {}
    eid = db.insert('INSERT INTO security_events(ts,kind,src,dst,device_id,data) VALUES(?,?,?,?,?,?)', (ts, kind, ev.get('src'), ev.get('dst'), ev.get('device_id'), db.jd(data)))
    det = []
    win = db.get_setting('scan_window_s') or 60
    if kind == 'conn_attempt' and ev.get('src'):
        denied = db.get_setting('denied_ports') or []
        if data.get('dport') in denied:
            det.append(('suspicious_connection', {'src': ev['src'], 'dst': ev.get('dst'), 'dport': data['dport'], 'reason': f"port {data['dport']} is denied by policy"}))
        evs = _window(ev['src'], ('conn_attempt',), ts, win)
        ports = {(e['dst'], e['data'].get('dport')) for e in evs if e['dst'] == ev.get('dst')}
        hosts = {e['dst'] for e in evs}
        if len(ports) >= (db.get_setting('scan_ports') or 15) or len(hosts) >= (db.get_setting('scan_hosts') or 10):
            det.append(('port_scan', {'src': ev['src'], 'distinct_ports_on_target': len(ports), 'distinct_hosts': len(hosts), 'window_s': win, 'target': ev.get('dst')}))
        else:                                                    # low-and-slow: many distinct ports on one target spread over a long window
            lw = db.get_setting('slow_window_s') or 600
            lports = {(e['dst'], e['data'].get('dport')) for e in _window(ev['src'], ('conn_attempt',), ts, lw) if e['dst'] == ev.get('dst')}
            if len(lports) >= (db.get_setting('slow_scan_ports') or 18):
                det.append(('port_scan', {'src': ev['src'], 'distinct_ports_on_target': len(lports), 'window_s': lw, 'target': ev.get('dst'), 'mode': 'slow'}))
    elif kind == 'auth_failure' and ev.get('src'):
        evs = [e for e in _window(ev['src'], ('auth_failure',), ts, win) if e['dst'] == ev.get('dst')]
        if len(evs) >= (db.get_setting('brute_failures') or 5):
            det.append(('brute_force', {'src': ev['src'], 'target': ev.get('dst'), 'service': data.get('service'), 'failures': len(evs), 'window_s': win}))
        else:
            lw = db.get_setting('slow_window_s') or 600
            slow = [e for e in _window(ev['src'], ('auth_failure',), ts, lw) if e['dst'] == ev.get('dst')]
            if len(slow) >= (db.get_setting('slow_brute_failures') or 10):
                det.append(('brute_force', {'src': ev['src'], 'target': ev.get('dst'), 'service': data.get('service'), 'failures': len(slow), 'window_s': lw, 'mode': 'slow'}))
    elif kind == 'arp':
        ip, mac = data.get('ip'), (data.get('mac') or '').lower()
        b = db.row('SELECT mac FROM arp_bindings WHERE ip=?', (ip,))
        if b is None: db.run('INSERT INTO arp_bindings(ip,mac,first_seen) VALUES(?,?,?)', (ip, mac, ts))
        elif b['mac'] != mac:
            det.append(('arp_spoof', {'src': ev.get('src'), 'ip': ip, 'expected_mac': b['mac'], 'claimed_mac': mac}))
    elif kind == 'new_device':
        det.append(('unauthorized_device', {'src': ev.get('src'), **data}))
    elif kind == 'abnormal_traffic':
        det.append(('abnormal_traffic', {'src': None, **data}))
    out = []
    for dk, evidence in det:
        r = raise_detection(dk, evidence, ev.get('device_id'), ts, eid)
        if r: out.append(r)
    return out


def _severity(kind: str, device: dict | None, kinds: set) -> str:
    i = SEV.index(BASE_SEV[kind])
    if device and (device['layer'] in ('core', 'edge') or device['device_type'] == 'server'): i += 1
    if len(kinds - {'suspicious_connection'}) > 1: i += 1          # a denied-port probe inside a scan is not a second, independent signal
    return SEV[min(i, 3)]


def raise_detection(kind: str, evidence: dict, device_id: str | None, ts: str, event_id: int) -> dict | None:
    from . import incidents, inventory as inv
    src = evidence.get('src')
    target = None
    if evidence.get('target') or evidence.get('dst'):
        target = db.row('SELECT * FROM devices WHERE ip=?', (evidence.get('target') or evidence.get('dst'),))
    dev = inv.get_device(device_id) if device_id else target
    cutoff = (_t(ts) - timedelta(seconds=max(300, db.get_setting('slow_window_s') or 600))).isoformat(timespec='seconds')   # never shorter than the slow-detection window, or a long attack spawns an incident every few minutes
    cond, args = ('source_ip=?', (src,)) if src else ('device_id=? AND source_ip IS NULL', (device_id,))
    inc = db.row(f"SELECT * FROM incidents WHERE status IN ('open','handling') AND {cond} AND ts>=? ORDER BY ts DESC LIMIT 1", args + (cutoff,))
    if inc:
        evd = db.jl(inc['evidence'], {'detections': []})
        same = [d for d in evd['detections'] if d['kind'] == kind]
        if same:
            same[-1]['count'] = same[-1].get('count', 1) + 1; same[-1]['last'] = ts
            db.run('UPDATE incidents SET evidence=? WHERE id=?', (db.jd(evd), inc['id']))
            return None                                           # same incident, same detector: do not spam
        evd['detections'].append({'kind': kind, 'ts': ts, 'count': 1, **evidence})
        kinds = {d['kind'] for d in evd['detections']}
        sev = max([_severity(k, dev, kinds) for k in kinds], key=SEV.index)
        main = kinds - {'suspicious_connection'} or kinds            # a denied-port probe inside a scan does not rename the incident
        title = inc['title'] if len(main) == 1 else 'Correlated incident: ' + ' + '.join(sorted(main)).replace('_', ' ')
        db.run('UPDATE incidents SET evidence=?, severity=?, title=? WHERE id=?', (db.jd(evd), sev, title, inc['id']))
        db.run('UPDATE security_events SET detected_as=?, incident_id=? WHERE id=?', (kind, inc['id'], event_id))
        from . import bus; bus.publish('incident_updated', {'id': inc['id'], 'severity': sev})
        return {'incident_id': inc['id'], 'kind': kind, 'correlated': True}
    kinds = {kind}
    iid = incidents.create(kind, _severity(kind, dev, kinds), TITLES[kind], src, dev['id'] if dev else device_id, {'detections': [{'kind': kind, 'ts': ts, 'count': 1, **evidence}]}, ts)
    db.run('UPDATE security_events SET detected_as=?, incident_id=? WHERE id=?', (kind, iid, event_id))
    return {'incident_id': iid, 'kind': kind, 'correlated': False}
