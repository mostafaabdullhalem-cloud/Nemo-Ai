"""SQLite storage. One short-lived connection per call (thread-safe, simple)."""
from __future__ import annotations
import json, sqlite3, uuid
from datetime import datetime, timezone
from pathlib import Path
from . import config

_path: Path | None = None


def set_path(p) -> None:
    global _path
    _path = Path(p)


def path() -> Path:
    return _path or (config.data_dir() / 'nemo.db')


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def uid() -> str:
    return uuid.uuid4().hex


def conn() -> sqlite3.Connection:
    c = sqlite3.connect(path(), timeout=15)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    return c


def run(sql: str, args=()) -> int:
    c = conn()
    try:
        cur = c.execute(sql, args)
        c.commit()
        return cur.rowcount
    finally:
        c.close()


def insert(sql: str, args=()) -> int:
    c = conn()
    try:
        cur = c.execute(sql, args)
        c.commit()
        return cur.lastrowid
    finally:
        c.close()


def rows(sql: str, args=()) -> list[dict]:
    c = conn()
    try:
        return [dict(r) for r in c.execute(sql, args).fetchall()]
    finally:
        c.close()


def row(sql: str, args=()) -> dict | None:
    r = rows(sql, args)
    return r[0] if r else None


def jd(x) -> str: return json.dumps(x, ensure_ascii=False)


def jl(s, default=None):
    if s is None or s == '':
        return default
    try:
        return json.loads(s)
    except (TypeError, ValueError):
        return default


SCHEMA = """
CREATE TABLE IF NOT EXISTS roles(name TEXT PRIMARY KEY, description TEXT NOT NULL, permissions TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
  role TEXT NOT NULL REFERENCES roles(name), active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, last_login TEXT,
  pw_version INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, hostname TEXT NOT NULL UNIQUE, ip TEXT, mac TEXT, vendor TEXT, model TEXT,
  device_type TEXT NOT NULL DEFAULT 'unknown', layer TEXT, os_version TEXT, adapter TEXT NOT NULL DEFAULT 'none',
  source TEXT NOT NULL DEFAULT 'manual', ssh_port INTEGER NOT NULL DEFAULT 22, cpu REAL, mem REAL, available INTEGER,
  approved INTEGER NOT NULL DEFAULT 1, managed INTEGER NOT NULL DEFAULT 1, last_discovery TEXT, last_seen TEXT, extra TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS ux_devices_ip ON devices(ip) WHERE ip IS NOT NULL;
CREATE TABLE IF NOT EXISTS credentials(device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, username TEXT NOT NULL, secret_enc BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS interfaces(id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  name TEXT NOT NULL, status TEXT, protocol TEXT, mode TEXT, vlan INTEGER, allowed_vlans TEXT, ip TEXT, mac TEXT, description TEXT,
  UNIQUE(device_id,name));
CREATE TABLE IF NOT EXISTS connections(id INTEGER PRIMARY KEY AUTOINCREMENT, a_device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE, a_if TEXT,
  b_device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE, b_if TEXT, status TEXT NOT NULL DEFAULT 'up',
  confirmed INTEGER NOT NULL DEFAULT 0, source TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS vlans(id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  vlan_id INTEGER NOT NULL, name TEXT, UNIQUE(device_id,vlan_id));
CREATE TABLE IF NOT EXISTS network_metrics(id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  ts TEXT NOT NULL, metric TEXT NOT NULL, iface TEXT, value REAL NOT NULL);
CREATE INDEX IF NOT EXISTS ix_metrics ON network_metrics(device_id, metric, ts);
CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, ts TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, details TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open', device_id TEXT, source TEXT NOT NULL DEFAULT 'monitoring');
CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, ts TEXT NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
  source_ip TEXT, device_id TEXT, status TEXT NOT NULL DEFAULT 'open', evidence TEXT NOT NULL, proposed_action TEXT,
  deadline TEXT, decision TEXT, decided_by TEXT, decided_at TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS automation_tasks(id TEXT PRIMARY KEY, ts TEXT NOT NULL, requester TEXT NOT NULL, request_text TEXT, task TEXT NOT NULL,
  plan TEXT NOT NULL, status TEXT NOT NULL, risk TEXT NOT NULL, requires_super INTEGER NOT NULL DEFAULT 0, approved_by TEXT, approved_at TEXT,
  incident_id TEXT);
CREATE TABLE IF NOT EXISTS task_results(id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL REFERENCES automation_tasks(id) ON DELETE CASCADE,
  device_id TEXT, ts TEXT NOT NULL, success INTEGER NOT NULL, rolled_back INTEGER NOT NULL DEFAULT 0, pre_cfg INTEGER, post_cfg INTEGER,
  verification TEXT, output TEXT);
CREATE TABLE IF NOT EXISTS audit_logs(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  detail TEXT NOT NULL, level TEXT NOT NULL DEFAULT 'info', ip TEXT);
CREATE TABLE IF NOT EXISTS security_events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, kind TEXT NOT NULL, src TEXT, dst TEXT,
  device_id TEXT, data TEXT, detected_as TEXT, incident_id TEXT);
CREATE INDEX IF NOT EXISTS ix_secev ON security_events(kind, src, ts);
CREATE TABLE IF NOT EXISTS configurations(id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  ts TEXT NOT NULL, kind TEXT NOT NULL, content_enc BLOB NOT NULL, task_id TEXT);
CREATE TABLE IF NOT EXISTS arp_bindings(ip TEXT PRIMARY KEY, mac TEXT NOT NULL, first_seen TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS port_watch(device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, first_seen TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS network_scans(cidr TEXT PRIMARY KEY, first_scan TEXT NOT NULL, last_scan TEXT NOT NULL, hosts INTEGER NOT NULL DEFAULT 0, new_hosts INTEGER NOT NULL DEFAULT 0, ssh_hosts INTEGER NOT NULL DEFAULT 0, gateway TEXT);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

ROLES = {
    'super_admin': ('Full system control', ['view', 'ai', 'plan', 'approve', 'approve_broad', 'execute', 'devices', 'security', 'incidents', 'users', 'audit', 'settings']),
    'network_admin': ('Network management', ['view', 'ai', 'plan', 'approve', 'execute', 'devices', 'audit']),
    'security_admin': ('Security management', ['view', 'ai', 'security', 'incidents', 'audit']),
    'operator': ('Monitoring and approved operations', ['view', 'ai', 'plan', 'execute']),
    'viewer': ('Read-only access', ['view']),
}

DEFAULT_SETTINGS = {
    'allowed_ranges': [],
    'auto_response_enabled': True,
    'auto_response_kinds': ['port_scan', 'brute_force', 'arp_spoof'],
    'max_targets_per_task': 5,
    'thresholds': {'cpu': 85, 'mem': 90, 'loss': 5, 'latency_ms': 150},
    'denied_ports': [23],
    'scan_window_s': 60, 'scan_ports': 15, 'scan_hosts': 10, 'brute_failures': 5,
    'slow_window_s': 600, 'slow_scan_ports': 18, 'slow_brute_failures': 10, 'save_after_change': True,          # second, long window for low-and-slow attacks
}


def init_db() -> None:
    c = conn()
    try:
        c.executescript(SCHEMA)
        if 'pw_version' not in {r[1] for r in c.execute('PRAGMA table_info(users)').fetchall()}:
            c.execute('ALTER TABLE users ADD COLUMN pw_version INTEGER NOT NULL DEFAULT 0')
        if 'display_name' not in {r[1] for r in c.execute('PRAGMA table_info(devices)').fetchall()}:
            c.execute('ALTER TABLE devices ADD COLUMN display_name TEXT')
        for name, (desc, perms) in ROLES.items():
            c.execute('INSERT INTO roles(name,description,permissions) VALUES(?,?,?) '
                      'ON CONFLICT(name) DO UPDATE SET description=excluded.description, permissions=excluded.permissions',
                      (name, desc, jd(perms)))
        for k, v in DEFAULT_SETTINGS.items():
            c.execute('INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)', (k, jd(v)))
        c.commit()
    finally:
        c.close()
    purge_simulation()


def purge_simulation() -> int:
    """Removes what the built-in lab simulator left in older databases: devices stored with source 'simulation', the
    alerts, incidents and security events that point at them, and the ARP baseline learned from the lab (it is rebuilt
    from real traffic). Runs at every start and does nothing once that data is gone."""
    ids = [r['id'] for r in rows("SELECT id FROM devices WHERE source='simulation'")]
    if not ids: return 0
    c = conn()
    try:
        q = ','.join('?' * len(ids))
        for table in ('alerts', 'incidents', 'security_events'):
            c.execute(f'DELETE FROM {table} WHERE device_id IN ({q})', ids)
        c.execute(f'DELETE FROM devices WHERE id IN ({q})', ids)       # cascades: interfaces, VLANs, links, metrics, configs
        c.execute('DELETE FROM arp_bindings')
        c.commit()
    finally:
        c.close()
    audit('system', 'simulation_removed', f'{len(ids)} simulated devices and their records were removed', 'warning')
    return len(ids)


def get_setting(key: str):
    r = row('SELECT value FROM settings WHERE key=?', (key,))
    return jl(r['value']) if r else DEFAULT_SETTINGS.get(key)


def set_setting(key: str, value) -> None:
    run('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (key, jd(value)))


def audit(actor: str, action: str, detail: str, level: str = 'info', ip: str | None = None) -> None:
    run('INSERT INTO audit_logs(ts,actor,action,detail,level,ip) VALUES(?,?,?,?,?,?)', (now(), actor, action, detail[:2000], level, ip))
