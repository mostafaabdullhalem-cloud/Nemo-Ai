"""Incident response: create -> notify -> Handle / Ignore / 30 s timeout -> verified, audited response.
The timeout NEVER grants open-ended control: it may only run a pre-defined, low-blast-radius action allowed by policy."""
from __future__ import annotations
from datetime import datetime, timedelta, timezone
from . import automation, bus, config, db, inventory as inv, monitoring


def _row(r: dict) -> dict:
    r['evidence'] = db.jl(r['evidence'], {}); r['proposed_action'] = db.jl(r['proposed_action']); r['result'] = db.jl(r['result'])
    return r


def get(iid: str) -> dict | None:
    r = db.row('SELECT * FROM incidents WHERE id=?', (iid,)); return _row(r) if r else None


def list_incidents(limit: int = 100) -> list[dict]:
    return [_row(r) for r in db.rows('SELECT * FROM incidents ORDER BY ts DESC LIMIT ?', (limit,))]


def propose_action(kind: str, evidence: dict, source_ip: str | None, device_id: str | None) -> dict | None:
    """Find the switch port the offender is attached to (from inventory links) -> propose shutting that port."""
    ep = None
    det = evidence['detections'][0]
    if det.get('claimed_mac'): ep = db.row('SELECT * FROM devices WHERE LOWER(mac)=?', (det['claimed_mac'].lower(),))
    elif source_ip: ep = db.row('SELECT * FROM devices WHERE ip=?', (source_ip,))
    if kind == 'abnormal_traffic' and device_id:
        iface = det.get('interface'); dev = inv.get_device(device_id)
        c = db.row('SELECT * FROM connections WHERE confirmed=0 AND ((a_device=? AND a_if=?))', (device_id, iface))
        if c and dev: ep = inv.get_device(c['b_device'])
    if not ep: return None
    c = db.row('SELECT * FROM connections WHERE confirmed=0 AND b_device=?', (ep['id'],))
    if not c: return None
    sw = inv.get_device(c['a_device'])
    if not sw or sw['adapter'] not in inv.SSH_ADAPTERS: return None
    return {'type': 'isolate_port', 'device_id': sw['id'], 'hostname': sw['hostname'], 'layer': sw['layer'], 'interface': c['a_if'], 'endpoint': ep['hostname'],
            'endpoint_type': ep['device_type'], 'description': f"Shut down {sw['hostname']} {c['a_if']} (where {ep['hostname']} is connected)"}


def create(kind: str, severity: str, title: str, source_ip: str | None, device_id: str | None, evidence: dict, ts: str | None = None) -> str:
    iid = db.uid(); action = propose_action(kind, evidence, source_ip, device_id)
    deadline = (datetime.now(timezone.utc) + timedelta(seconds=config.incident_timeout())).isoformat(timespec='seconds')
    db.run('INSERT INTO incidents(id,ts,kind,severity,title,source_ip,device_id,status,evidence,proposed_action,deadline) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
           (iid, ts or db.now(), kind, severity, title, source_ip, device_id, 'open', db.jd(evidence), db.jd(action) if action else None, deadline))
    db.audit('system', 'incident_created', f'{title} [{severity}] source={source_ip or "n/a"}', 'warning')
    monitoring.raise_alert(severity if severity != 'critical' else 'critical', f'Security incident: {title}', f"Source {source_ip or 'n/a'}. Decide within {config.incident_timeout()} s.", device_id, 'security')
    bus.publish('incident', {'id': iid, 'severity': severity, 'title': title, 'deadline': deadline, 'timeout': config.incident_timeout(), 'action': action['description'] if action else None})
    return iid


def auto_allowed(inc: dict) -> tuple[bool, str]:
    a = inc['proposed_action']
    if not db.get_setting('auto_response_enabled'): return False, 'automatic response is disabled in policy'
    if inc['kind'] not in (db.get_setting('auto_response_kinds') or []): return False, f"'{inc['kind']}' is not allowed to auto-respond by policy"
    if not a: return False, 'no safe predefined action exists for this incident'
    if inc['kind'] == 'arp_spoof':                       # a MAC change on an ordinary endpoint may be a legitimate NIC replacement
        ip = inc['evidence']['detections'][0].get('ip')
        infra = db.row("SELECT 1 FROM devices WHERE ip=? AND device_type IN ('router','switch','firewall') UNION SELECT 1 FROM interfaces i JOIN devices d ON d.id=i.device_id WHERE i.ip=? AND d.device_type IN ('router','switch','firewall')", (ip, ip))
        if not infra: return False, 'the spoofed address belongs to an ordinary endpoint (could be a legitimate NIC replacement)'
    if a['layer'] != 'access': return False, 'action would touch a non-access-layer device (needs a human decision)'
    if a['endpoint_type'] == 'server': return False, 'the offender is a server (needs a human decision)'
    return True, ''


def _respond(inc: dict, actor: str) -> dict:
    a = inc['proposed_action']
    task = {'task_type': 'interface_admin', 'targets': [a['hostname']], 'interfaces': [a['interface']], 'state': 'down'}
    rec = automation.create_task(task, f"Incident response: {a['description']}", actor, incident_id=inc['id'])
    if rec['status'] == 'pending_approval':
        automation.approve_as(rec['id'], actor); rec = automation.execute(rec['id'], actor)
    elif rec['status'] == 'completed' and not rec['plan']['steps']:
        pass                                           # already shut down
    ok = rec['status'] == 'completed'
    ver = [c for r in rec.get('results', []) for c in r['verification']]
    return {'task_id': rec['id'], 'task_status': rec['status'], 'verified': ok and all(c['ok'] for c in ver) if ver else ok, 'verification': ver, 'errors': rec['plan']['errors']}


def handle(iid: str, user: dict) -> dict:
    inc = get(iid)
    if not inc: raise LookupError('Incident not found.')
    if inc['status'] != 'open': raise ValueError(f"Incident is already '{inc['status']}'.")
    if not db.run("UPDATE incidents SET status='handling', decision='handle', decided_by=?, decided_at=? WHERE id=? AND status='open' AND decision IS NULL", (user['username'], db.now(), iid)):
        raise ValueError('Incident was decided by someone else (or by the timeout) a moment ago.')           # atomic claim: only one decision can win
    db.audit(user['username'], 'incident_handle', f"{inc['title']} - response authorised")
    if not inc['proposed_action']:
        res = {'note': 'No automatic action exists; acknowledged for manual handling.', 'verified': None}; status = 'acknowledged'
    else:
        res = _respond(inc, user['username']); status = 'resolved' if res['verified'] else 'response_failed'
    db.run('UPDATE incidents SET status=?, result=? WHERE id=?', (status, db.jd(res), iid))
    bus.publish('incident_updated', {'id': iid, 'status': status}); return get(iid)


def ignore(iid: str, user: dict) -> dict:
    inc = get(iid)
    if not inc: raise LookupError('Incident not found.')
    if inc['status'] != 'open': raise ValueError(f"Incident is already '{inc['status']}'.")
    if not db.run("UPDATE incidents SET status='ignored', decision='ignore', decided_by=?, decided_at=? WHERE id=? AND status='open' AND decision IS NULL", (user['username'], db.now(), iid)):
        raise ValueError('Incident was decided by someone else (or by the timeout) a moment ago.')

    db.audit(user['username'], 'incident_ignore', f"{inc['title']} - administrator chose to ignore; no response executed", 'warning')
    bus.publish('incident_updated', {'id': iid, 'status': 'ignored'}); return get(iid)


def check_deadlines(now: datetime | None = None) -> list[str]:
    """Called by the scheduler every couple of seconds. Applies the timeout policy to undecided incidents."""
    now = now or datetime.now(timezone.utc); done = []
    for r in db.rows("SELECT id FROM incidents WHERE status='open' AND deadline IS NOT NULL AND decision IS NULL"):
        inc = get(r['id'])
        if datetime.fromisoformat(inc['deadline']) > now: continue
        ok, why = auto_allowed(inc)
        if not db.run("UPDATE incidents SET decision='timeout', decided_by='system:timeout', decided_at=? WHERE id=? AND status='open' AND decision IS NULL", (db.now(), inc['id'])):
            continue                                       # a human (or another worker) decided first
        if not ok:
            db.run("UPDATE incidents SET status='escalated', result=? WHERE id=?", (db.jd({'note': f'Timeout reached; no automatic action: {why}.', 'verified': None}), inc['id']))
            db.audit('system:timeout', 'incident_escalated', f"{inc['title']}: {why}", 'warning')
            monitoring.raise_alert('critical', f"Incident awaiting a human: {inc['title']}", f'Timeout reached; automatic action not permitted ({why}).', inc['device_id'], 'security')
            bus.publish('incident_updated', {'id': inc['id'], 'status': 'escalated'}); done.append(inc['id']); continue
        db.run("UPDATE incidents SET status='handling' WHERE id=?", (inc['id'],))
        db.audit('system:timeout', 'incident_auto_response', f"{inc['title']}: {inc['proposed_action']['description']}", 'warning')
        res = _respond(inc, 'system:timeout'); status = 'auto_resolved' if res['verified'] else 'response_failed'
        db.run('UPDATE incidents SET status=?, result=? WHERE id=?', (status, db.jd(res), inc['id']))
        bus.publish('incident_updated', {'id': inc['id'], 'status': status}); done.append(inc['id'])
    return done
