"""REST API. Every route is authenticated and permission-checked; inputs are validated; every privileged action is audited."""
from __future__ import annotations
import ipaddress, re
from flask import Blueprint, Response, g, jsonify, request
from . import netutil as nu
from . import llm
from . import ai, auth, automation, bus, config, cyber, db, discovery, incidents, inventory as inv, monitoring, portwatch, topology, troubleshoot, VERSION
from .adapters.base import AdapterError

bp = Blueprint('api', __name__, url_prefix='/api')


def body() -> dict:
    d = request.get_json(silent=True)
    return d if isinstance(d, dict) else {}


def err(msg: str, code: int = 400): return jsonify(error=msg), code
def actor() -> str: return g.user['username']


def public_device(d: dict) -> dict:
    role = (db.jl(d.get('extra'), {}) or {}).get('role')
    d = {k: v for k, v in d.items() if k != 'extra'}
    d['role'] = role
    d['name'] = d.get('display_name') or d.get('hostname')
    for k in ('hostname', 'ip', 'mac', 'vendor', 'model', 'os_version', 'layer'):
        if d.get(k) in (None, ''): d[k] = 'unknown'
    d['has_credentials'] = bool(db.row('SELECT 1 FROM credentials WHERE device_id=?', (d['id'],)))
    return d


# ---------- health / auth ----------
@bp.get('/health')
def health():
    return jsonify(status='ok', version=VERSION)


@bp.post('/auth/login')
def login():
    b = body(); u, e = auth.login(str(b.get('username', ''))[:64], str(b.get('password', ''))[:256], request.remote_addr or '?')
    if e: return err(e, 429 if 'Too many' in e else 401)
    return jsonify(token=auth.issue_token(u), user={'username': u['username'], 'role': u['role'], 'perms': auth.perms_for(u['role'])})


@bp.post('/auth/logout')
@auth.require()
def logout():
    auth.revoke(g.user['jti']); db.audit(actor(), 'logout', 'Logged out'); return jsonify(ok=True)


@bp.get('/auth/me')
@auth.require()
def me():
    u = g.user; return jsonify(username=u['username'], role=u['role'], perms=u['perms'])


@bp.get('/stream')
@auth.require('view')
def stream():
    return Response(bus.sse_stream(bus.subscribe()), mimetype='text/event-stream', headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})


# ---------- users ----------
@bp.get('/users')
@auth.require('users')
def users():
    return jsonify([auth.public_user(u) for u in db.rows('SELECT * FROM users ORDER BY username')])


@bp.get('/roles')
@auth.require('view')
def roles():
    return jsonify([{'name': r['name'], 'description': r['description'], 'permissions': db.jl(r['permissions'])} for r in db.rows('SELECT * FROM roles')])


@bp.post('/users')
@auth.require('users')
def create_user():
    b = body()
    try: u = auth.create_user(str(b.get('username', '')), str(b.get('password', '')), str(b.get('role', '')))
    except ValueError as e: return err(str(e))
    db.audit(actor(), 'user_created', f"{u['username']} ({u['role']})"); return jsonify(u), 201


@bp.patch('/users/<uid>')
@auth.require('users')
def patch_user(uid):
    b = body(); u = db.row('SELECT * FROM users WHERE id=?', (uid,))
    if not u: return err('User not found.', 404)
    if uid == g.user['id'] and (b.get('active') is False or (b.get('role') and b['role'] != u['role'])): return err('You cannot deactivate or demote your own account.')
    if 'role' in b:
        if not db.row('SELECT 1 FROM roles WHERE name=?', (b['role'],)): return err('Unknown role.')
        db.run('UPDATE users SET role=? WHERE id=?', (b['role'], uid))
    if 'active' in b: db.run('UPDATE users SET active=? WHERE id=?', (1 if b['active'] else 0, uid))
    if b.get('password'):
        p = auth.password_problem(str(b['password']), u['username'])
        if p: return err(p)
        db.run('UPDATE users SET password_hash=?, pw_version=pw_version+1 WHERE id=?', (auth.hash_password(str(b['password'])), uid))
    db.audit(actor(), 'user_updated', f"{u['username']}: {sorted(k for k in b if k != 'password')}{' +password' if b.get('password') else ''}")
    return jsonify(auth.public_user(db.row('SELECT * FROM users WHERE id=?', (uid,))))


# ---------- devices / discovery / topology ----------
@bp.get('/devices')
@auth.require('view')
def devices():
    return jsonify([public_device(d) for d in inv.list_devices()])


@bp.get('/devices/<ident>')
@auth.require('view')
def device(ident):
    d = inv.get_device(ident)
    if not d: return err('Device not found.', 404)
    peers = db.rows('SELECT c.*, a.hostname ah, b.hostname bh FROM connections c JOIN devices a ON a.id=c.a_device JOIN devices b ON b.id=c.b_device WHERE a_device=? OR b_device=?', (d['id'], d['id']))
    return jsonify({**public_device(d), 'interfaces': inv.interfaces_of(d['id']), 'vlans': inv.vlans_of(d['id']),
                    'connections': [{'local_if': c['a_if'] if c['a_device'] == d['id'] else c['b_if'], 'peer': c['bh'] if c['a_device'] == d['id'] else c['ah'],
                                     'peer_if': c['b_if'] if c['a_device'] == d['id'] else c['a_if'], 'confirmed': bool(c['confirmed']), 'source': c['source']} for c in peers]})


@bp.post('/devices')
@auth.require('devices')
def add_device():
    from . import netutil as nu
    b = body(); host, ip = str(b.get('hostname', '')).strip(), str(b.get('ip', '')).strip()
    if not nu.is_valid_hostname(host) or not nu.valid_ip(ip):
        return err('A valid hostname and IPv4 address are required.')
    kind = inv.DEVICE_TYPES.get(' '.join(str(b.get('device_type', 'Cisco IOS')).lower().split()))
    if not kind:
        return err('Supported device types: Cisco IOS, Cisco IOS XE, 3Com Comware (4200G/4500G/5500G series), H3C Comware, D-Link DGS-3000 / DES-3200.')
    driver, adapter_name, vendor = kind
    port = b.get('ssh_port', 22)
    if not isinstance(port, int) or not 1 <= port <= 65535:
        return err('Invalid SSH port.')
    existing, by_ip = inv.get_device(host), db.row('SELECT * FROM devices WHERE ip=?', (ip,))
    if (existing and existing['adapter'] in inv.SSH_ADAPTERS) or (by_ip and (by_ip['adapter'] in inv.SSH_ADAPTERS or by_ip['hostname'] != host)):
        return err('A device with this hostname or IP already exists.', 409)      # a neighbour found by LLDP/CDP may be promoted
    user, pw = str(b.get('username', '')).strip(), str(b.get('password', ''))
    if not user or not pw:
        return err('SSH username and password are required (stored encrypted).')
    extra = {'driver': driver, 'vendor': vendor}
    if adapter_name == 'dlink-ssh':
        mv = str(b.get('mgmt_vlan') or 'default').strip()
        if not re.fullmatch(r'[A-Za-z0-9_\-]{1,32}', mv):
            return err('Management VLAN name: 1-32 letters, digits, _ or -.')
        extra['mgmt_vlan'] = mv
    d = inv.upsert_device({'hostname': host, 'ip': ip, 'vendor': vendor, 'device_type': 'unknown',
                           'model': None, 'os_version': None, 'mac': None},
                          source='ssh', adapter=adapter_name, ssh_port=port, extra=extra)
    inv.set_credentials(d['id'], user, pw)
    db.audit(actor(), 'device_added', f'{host} ({ip}) via SSH - {vendor} ({driver})')
    try:
        ad = inv.get_adapter(d)
        try:
            f = ad.facts()
            inv.upsert_device({**f, 'hostname': host, 'ip': ip, 'vendor': vendor}, source='ssh',
                              adapter=adapter_name, ssh_port=port, extra=extra)
            errs = inv.sync_state(d, ad)
            if errs['interfaces']: raise AdapterError(errs['interfaces'])   # an unreadable switch is not a connected one
            inv.refresh_neighbors(d, ad)
        finally:
            ad.close()
        status = 'connected'
    except AdapterError as e:
        status = f'saved, but connection test failed: {e}'
    except Exception as e:
        status = f'saved, but connection test failed: {type(e).__name__}'
    auto_discovery = None
    if status == 'connected':
        # The first reachable managed device is enough to start a read-only walk:
        # LLDP/CDP reveals adjacent devices, while ARP/MAC tables reveal endpoints.
        # Discovered neighbours remain unmanaged until an administrator supplies credentials.
        try:
            auto_discovery = discovery.discover_managed(actor(), device_id=d['id'])
        except Exception as e:
            db.audit(actor(), 'discovery_error', f'Automatic discovery after adding {host}: {type(e).__name__}', 'error')
            auto_discovery = {'refreshed': 0, 'failed': [], 'endpoints': 0, 'inferred_links': 0,
                              'new_unapproved': [], 'note': 'Automatic discovery failed; run a managed discovery from Settings.'}
    return jsonify({**public_device(inv.get_device(d['id'])), 'connection': status,
                    'auto_discovery': auto_discovery}), 201


@bp.delete('/devices/<ident>')
@auth.require('devices')
def delete_device(ident):
    d = inv.get_device(ident)
    if not d: return err('Device not found.', 404)
    db.run('DELETE FROM devices WHERE id=?', (d['id'],)); db.audit(actor(), 'device_deleted', d['hostname']); return jsonify(ok=True)


@bp.get('/devices/<ident>/reachability')
@auth.require('devices')
def device_reachability(ident):
    """Ping, TCP and SSH-banner check towards the device's SSH port. It never logs in and changes nothing."""
    from . import reachability as reach
    d = inv.get_device(ident)
    if not d: return err('Device not found.', 404)
    if not d.get('ip'): return err('This device has no IP address to test.', 400)
    try:
        return jsonify(reach.check(d['ip'], d.get('ssh_port') or 22))
    except ValueError:
        return err('The stored IP address is not a valid IPv4 address.', 400)


@bp.put('/devices/<ident>/name')
@auth.require('devices')
def rename_device(ident):
    """Give a device a friendly name. The hostname stays the identity; an empty name goes back to the hostname."""
    d = inv.get_device(ident)
    if not d: return err('Device not found.', 404)
    name = str(body().get('name', '')).strip()
    if name and not nu.is_valid_display_name(name):
        return err('Use 1 to 48 letters, digits, spaces, dots, dashes, underscores or brackets.', 400)
    db.run('UPDATE devices SET display_name=? WHERE id=?', (name or None, d['id']))
    db.audit(actor(), 'device_renamed', f"{d['hostname']} -> {name or '(hostname)'}", 'info')
    return jsonify(public_device(inv.get_device(d['id'])))


@bp.post('/devices/<ident>/refresh')
@auth.require('devices')
def refresh(ident):
    d = inv.get_device(ident)
    if not d: return err('Device not found.', 404)
    try:
        out = inv.refresh_device(d)
    except AdapterError as e:
        return err(str(e), 502)
    except Exception as e:
        db.audit(actor(), 'device_refresh_error', f"{d['hostname']}: {type(e).__name__}: {e}", 'error')
        return err(f"Refresh of {d['hostname']} failed inside Nemo ({type(e).__name__}); the details are in the audit log.", 500)
    sections = out.pop('refresh', {})
    problems = '; '.join(f'{k}: {v}' for k, v in sections.items() if v)
    if problems and all(sections.values()):
        db.audit(actor(), 'device_refresh_failed', f"{d['hostname']}: {problems}", 'error')
        return err(problems, 502)
    if problems:
        db.audit(actor(), 'device_refresh_partial', f"{d['hostname']}: {problems}", 'warning')
    return jsonify({**public_device(out), 'refresh': sections})


@bp.post('/discovery/run')
@auth.require('devices')
def run_discovery():
    b = body()
    if b.get('mode') == 'managed':
        return jsonify(discovery.discover_managed(actor()))
    try: return jsonify(discovery.discover_real(str(b.get('range', '')), actor()))
    except PermissionError as e: return err(str(e), 403)


@bp.get('/discovery/local-networks')
@auth.require('devices')
def discovery_local_networks():
    return jsonify(discovery.local_networks())


@bp.post('/portwatch/run')
@auth.require('devices')
def portwatch_run():
    return jsonify(portwatch.watch(actor()))                       # the same pass the scheduler runs


@bp.get('/topology')
@auth.require('view')
def topo(): return jsonify(topology.build())


# ---------- AI ----------
@bp.get('/ai/status')
@auth.require('view')
def ai_status():
    ok = ai.ollama_available(force=True)
    return jsonify(runtime='Ollama (local)', model=ai.ollama_model(), ollama_running=ok, active='ollama' if ok else 'rules', offline_capable=True, tiers=llm.status(ok),
                   note='Local-first. If Ollama is not running, the built-in rule engine is used. No cloud AI is configured.')


@bp.post('/ai/chat')
@auth.require('ai')
def ai_chat():
    msg = str(body().get('message', '')).strip()
    if not msg: return err('Empty message.')
    if len(msg) > 600: return err('Message too long (max 600 characters).')
    db.audit(actor(), 'ai_request', msg[:200])
    return jsonify(ai.handle(msg, actor()))


@bp.post('/troubleshoot')
@auth.require('plan')
def api_troubleshoot():
    b = body(); s, d = str(b.get('source', '')), str(b.get('destination', ''))
    if not inv.get_device(s) or not inv.get_device(d): return err('Unknown source or destination device.')
    return jsonify(troubleshoot.diagnose(s, d, actor()))


# ---------- automation ----------
@bp.get('/tasks')
@auth.require('view')
def tasks(): return jsonify(automation.list_tasks())


@bp.get('/tasks/<tid>')
@auth.require('view')
def task(tid):
    t = automation.get_task(tid); return jsonify(t) if t else err('Task not found.', 404)


def _task_action(fn, tid, *a):
    try: return jsonify(fn(tid, *a))
    except LookupError as e: return err(str(e), 404)
    except PermissionError as e: return err(str(e), 403)
    except ValueError as e: return err(str(e), 409)


@bp.post('/tasks/<tid>/approve')
@auth.require('approve')
def approve(tid): return _task_action(automation.approve, tid, g.user)


@bp.post('/tasks/<tid>/reject')
@auth.require('approve')
def reject(tid): return _task_action(automation.reject, tid, g.user)


@bp.post('/tasks/<tid>/execute')
@auth.require('execute')
def execute(tid): return _task_action(automation.execute, tid, actor())


@bp.post('/tasks/manual')
@auth.require('plan')
def manual():
    b = body(); cmds = b.get('commands')
    if not isinstance(cmds, list) or not all(isinstance(c, str) for c in cmds) or not cmds: return err('commands must be a non-empty list of strings.')
    if not inv.get_device(str(b.get('device', ''))): return err('Unknown device.')
    return jsonify(automation.create_task({'task_type': 'manual_commands', 'targets': [inv.get_device(b['device'])['hostname']], 'commands': [c.strip() for c in cmds]}, str(b.get('note', 'Manual commands'))[:200], actor())), 201


@bp.post('/configs/backup')
@auth.require('plan')
def backup():
    names = body().get('devices') or [d['hostname'] for d in inv.list_devices() if d['device_type'] in ('router', 'switch')]
    return jsonify(automation.create_task({'task_type': 'backup_config', 'targets': [n for n in names if inv.get_device(str(n))]}, 'Configuration backup', actor())), 201


@bp.get('/configs')
@auth.require('view')
def configs():
    d = request.args.get('device'); dev = inv.get_device(d) if d else None
    q = 'SELECT c.id,c.device_id,c.ts,c.kind,c.task_id,d.hostname FROM configurations c JOIN devices d ON d.id=c.device_id' + (' WHERE c.device_id=?' if dev else '') + ' ORDER BY c.id DESC LIMIT 100'
    return jsonify(db.rows(q, (dev['id'],) if dev else ()))


@bp.get('/configs/diff')
@auth.require('view')
def cfg_diff():
    try: return jsonify(automation.diff_configs(int(request.args.get('a', '')), int(request.args.get('b', ''))))
    except (ValueError, TypeError): return err('a and b must be configuration ids.')
    except LookupError as e: return err(str(e), 404)


@bp.get('/configs/<int:cid>')
@auth.require('devices')
def config_get(cid):
    c = inv.load_config(cid)
    if not c: return err('Configuration not found.', 404)
    db.audit(actor(), 'config_viewed', f'#{cid}'); return jsonify(c)


@bp.get('/configs/<int:cid>/diff-live')
@auth.require('view')
def cfg_live(cid):
    try: return jsonify(automation.diff_against_live(cid))
    except LookupError as e: return err(str(e), 404)
    except AdapterError as e: return err(str(e), 502)


# ---------- monitoring ----------
@bp.get('/monitoring/summary')
@auth.require('view')
def mon_summary():
    devs = inv.list_devices()
    return jsonify({'devices': len(devs), 'available': sum(1 for d in devs if d['available']), 'unavailable': sum(1 for d in devs if d['available'] == 0),
                    'open_alerts': db.row("SELECT COUNT(*) n FROM alerts WHERE status='open'")['n'], 'open_incidents': db.row("SELECT COUNT(*) n FROM incidents WHERE status IN ('open','handling')")['n'],
                    'pending_tasks': db.row("SELECT COUNT(*) n FROM automation_tasks WHERE status='pending_approval'")['n'],
                    'devices_detail': [{'id': d['id'], 'hostname': d['hostname'], 'cpu': d['cpu'], 'mem': d['mem'], 'available': d['available'], 'type': d['device_type']} for d in devs if d['device_type'] != 'endpoint']})


@bp.get('/monitoring/series')
@auth.require('view')
def mon_series():
    d = inv.get_device(request.args.get('device', ''))
    if not d: return err('Device not found.', 404)
    m = request.args.get('metric', 'cpu')
    if m not in ('cpu', 'mem', 'latency_ms', 'loss_pct', 'temperature', 'in_bps', 'out_bps', 'in_errors', 'out_errors', 'availability'): return err('Unknown metric.')
    return jsonify(monitoring.series(d['id'], m, request.args.get('iface')))


@bp.post('/monitoring/poll')
@auth.require('view')
def poll_now():
    monitoring.poll_all(); return jsonify(ok=True)


@bp.get('/alerts')
@auth.require('view')
def alerts():
    return jsonify(db.rows('SELECT a.*, d.hostname FROM alerts a LEFT JOIN devices d ON d.id=a.device_id ORDER BY a.ts DESC LIMIT 100'))


@bp.post('/alerts/<aid>/resolve')
@auth.require('plan')
def alert_resolve(aid):
    n = db.run("UPDATE alerts SET status='resolved' WHERE id=?", (aid,)); db.audit(actor(), 'alert_resolved', aid[:8]); return jsonify(ok=bool(n))


# ---------- security / incidents ----------
@bp.get('/security/events')
@auth.require('view')
def sec_events():
    out = db.rows('SELECT * FROM security_events ORDER BY id DESC LIMIT 200')
    for e in out: e['data'] = db.jl(e['data'], {})
    return jsonify(out)


@bp.post('/security/events')
@auth.require('security')
def sec_ingest():
    b = body()
    if b.get('kind') not in ('conn_attempt', 'auth_failure', 'arp', 'new_device', 'abnormal_traffic'): return err('Unknown event kind.')
    if not isinstance(b.get('data', {}), dict): return err('data must be an object.')
    return jsonify(detections=cyber.ingest({'kind': b['kind'], 'src': b.get('src'), 'dst': b.get('dst'), 'data': b.get('data', {})})), 201


@bp.get('/security/summary')
@auth.require('view')
def sec_summary():
    by = db.rows('SELECT kind, COUNT(*) n FROM incidents GROUP BY kind')
    return jsonify({'detectors': [{'kind': k, 'base_severity': v, 'title': cyber.TITLES[k]} for k, v in cyber.BASE_SEV.items()], 'incidents_by_kind': by,
                    'events_total': db.row('SELECT COUNT(*) n FROM security_events')['n'], 'policy': {k: db.get_setting(k) for k in ('auto_response_enabled', 'auto_response_kinds', 'denied_ports', 'scan_window_s', 'scan_ports', 'scan_hosts', 'brute_failures', 'slow_window_s', 'slow_scan_ports', 'slow_brute_failures')},
                    'timeout_seconds': config.incident_timeout()})


@bp.put('/security/policy')
@auth.require('security')
def sec_policy():
    b = body(); changed = []
    if isinstance(b.get('auto_response_enabled'), bool): db.set_setting('auto_response_enabled', b['auto_response_enabled']); changed.append('auto_response_enabled')
    if isinstance(b.get('auto_response_kinds'), list):
        k = [x for x in b['auto_response_kinds'] if x in ('port_scan', 'brute_force', 'arp_spoof', 'abnormal_traffic', 'unauthorized_device')]
        db.set_setting('auto_response_kinds', k); changed.append('auto_response_kinds')
    if isinstance(b.get('denied_ports'), list) and all(isinstance(p, int) and 1 <= p <= 65535 for p in b['denied_ports']): db.set_setting('denied_ports', b['denied_ports']); changed.append('denied_ports')
    for key, lo, hi in (('scan_window_s', 5, 600), ('scan_ports', 3, 1000), ('scan_hosts', 3, 1000), ('brute_failures', 2, 100), ('slow_window_s', 60, 3600), ('slow_scan_ports', 5, 1000), ('slow_brute_failures', 3, 500)):
        if isinstance(b.get(key), int) and lo <= b[key] <= hi: db.set_setting(key, b[key]); changed.append(key)
    db.audit(actor(), 'security_policy_changed', ', '.join(changed) or 'no valid changes', 'warning'); return sec_summary()


@bp.get('/incidents')
@auth.require('view')
def incident_list():
    incidents.check_deadlines(); return jsonify(incidents.list_incidents())


def _inc_action(fn, iid):
    try: return jsonify(fn(iid, g.user))
    except LookupError as e: return err(str(e), 404)
    except ValueError as e: return err(str(e), 409)


@bp.post('/incidents/<iid>/handle')
@auth.require('incidents')
def inc_handle(iid): return _inc_action(incidents.handle, iid)


@bp.post('/incidents/<iid>/ignore')
@auth.require('incidents')
def inc_ignore(iid): return _inc_action(incidents.ignore, iid)


# ---------- audit / settings ----------
@bp.get('/audit')
@auth.require('audit')
def audit_log():
    lim = min(int(request.args.get('limit', 200) or 200), 1000)
    return jsonify(db.rows('SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?', (lim,)))


@bp.get('/settings')
@auth.require('view')
def settings():
    return jsonify({k: db.get_setting(k) for k in ('allowed_ranges', 'max_targets_per_task', 'thresholds', 'save_after_change')} | {'incident_timeout_s': config.incident_timeout(), 'poll_interval_s': config.poll_interval(), 'version': VERSION})


@bp.put('/settings')
@auth.require('settings')
def put_settings():
    b = body(); changed = []
    if isinstance(b.get('allowed_ranges'), list):
        ok = []
        for r in b['allowed_ranges']:
            try:
                n = ipaddress.ip_network(str(r), strict=False)
                if n.version == 4: ok.append(str(n))
            except ValueError: return err(f'Invalid range: {r}')
        db.set_setting('allowed_ranges', ok); changed.append('allowed_ranges')
    if isinstance(b.get('max_targets_per_task'), int) and 1 <= b['max_targets_per_task'] <= 50: db.set_setting('max_targets_per_task', b['max_targets_per_task']); changed.append('max_targets_per_task')
    if isinstance(b.get('thresholds'), dict):
        t = db.get_setting('thresholds')
        for k in ('cpu', 'mem', 'loss', 'latency_ms'):
            if isinstance(b['thresholds'].get(k), (int, float)) and 0 < b['thresholds'][k] <= 10000: t[k] = b['thresholds'][k]
        db.set_setting('thresholds', t); changed.append('thresholds')
    if isinstance(b.get('save_after_change'), bool):
        db.set_setting('save_after_change', b['save_after_change']); changed.append('save_after_change')
    db.audit(actor(), 'settings_changed', ', '.join(changed) or 'no valid changes', 'warning'); return settings()
