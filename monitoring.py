"""Monitoring: scheduled polling -> normalisation -> storage -> threshold/anomaly detection -> live updates."""
from __future__ import annotations
import statistics
from datetime import datetime, timedelta, timezone
from . import bus, db, inventory as inv
from .adapters.base import AdapterError


def raise_alert(severity: str, title: str, details: str, device_id: str | None = None, source: str = 'monitoring') -> dict | None:
    if db.row("SELECT 1 FROM alerts WHERE status='open' AND title=? AND COALESCE(device_id,'')=COALESCE(?,'')", (title, device_id)): return None
    aid = db.uid()
    db.run('INSERT INTO alerts(id,ts,severity,title,details,status,device_id,source) VALUES(?,?,?,?,?,?,?,?)', (aid, db.now(), severity, title, details, 'open', device_id, source))
    bus.publish('alert', {'id': aid, 'severity': severity, 'title': title, 'details': details, 'device_id': device_id})
    return {'id': aid}


def resolve_alerts(device_id: str, title_like: str) -> None:
    db.run("UPDATE alerts SET status='resolved' WHERE status='open' AND device_id=? AND title LIKE ?", (device_id, title_like))


def _store(dev_id: str, ts: str, rows: list[tuple]) -> None:
    c = db.conn()
    try:
        c.executemany('INSERT INTO network_metrics(device_id,ts,metric,iface,value) VALUES(?,?,?,?,?)', [(dev_id, ts, m, i, v) for m, i, v in rows])
        c.commit()
    finally: c.close()


def _history(dev_id: str, iface: str, n: int = 60) -> list[float]:
    return [r['value'] for r in db.rows("SELECT value FROM network_metrics WHERE device_id=? AND metric='in_bps' AND iface=? ORDER BY id DESC LIMIT ?", (dev_id, iface, n))]


def anomaly(history: list[float], value: float) -> dict | None:
    """Statistical rule: value far above the interface's own recent baseline (>=12 samples, > mean + 4*max(std, 15% of mean)) and above a 5 Mbit/s floor."""
    if len(history) < 12: return None
    mean, sd = statistics.fmean(history), statistics.pstdev(history)
    thr = mean + 4 * max(sd, 0.15 * mean)
    return {'mean': round(mean), 'threshold': round(thr), 'value': int(value)} if value > thr and value > 5_000_000 else None


def poll_device(dev: dict) -> dict:
    th = db.get_setting('thresholds') or {}
    ts = db.now(); out = {'hostname': dev['hostname'], 'available': True}
    try:
        ad = inv.get_adapter(dev)
    except AdapterError:
        return {'hostname': dev['hostname'], 'skipped': True}
    try:
        m = ad.metrics()
        prev = {i['name']: i for i in inv.interfaces_of(dev['id'])}
        ifs = ad.interfaces()
    except AdapterError as e:
        db.run('UPDATE devices SET available=0 WHERE id=?', (dev['id'],))
        _store(dev['id'], ts, [('availability', None, 0.0)])
        raise_alert('critical', f"{dev['hostname']} is unreachable", str(e), dev['id'])
        bus.publish('device_updated', {'id': dev['id'], 'hostname': dev['hostname']})
        return {'hostname': dev['hostname'], 'available': False}
    finally:
        ad.close()
    rows = [('availability', None, 1.0)]
    for k in ('cpu', 'mem', 'latency_ms', 'loss_pct', 'temperature'):
        if m.get(k) is not None: rows.append((k, None, float(m[k])))
    for n, v in m['interfaces'].items():
        for k in ('in_bps', 'out_bps', 'in_errors', 'out_errors'):
            if v.get(k) is not None: rows.append((k, n, float(v[k])))
    from . import cyber
    for n, v in m['interfaces'].items():                      # anomaly check BEFORE storing the new sample
        if v.get('in_bps') is None: continue
        a = anomaly(_history(dev['id'], n), v['in_bps'])
        if a: cyber.ingest({'kind': 'abnormal_traffic', 'src': None, 'device_id': dev['id'], 'data': {'interface': n, **a}})
    _store(dev['id'], ts, rows)
    db.run('UPDATE devices SET cpu=?, mem=?, available=1, last_seen=? WHERE id=?', (m.get('cpu'), m.get('mem'), ts, dev['id']))
    resolve_alerts(dev['id'], '% is unreachable')
    if m.get('cpu') is not None and m['cpu'] >= th.get('cpu', 85): raise_alert('warning', f"High CPU on {dev['hostname']}", f"CPU {m['cpu']}% (threshold {th.get('cpu', 85)}%)", dev['id'])
    elif m.get('cpu') is not None: resolve_alerts(dev['id'], 'High CPU%')
    if m.get('mem') is not None and m['mem'] >= th.get('mem', 90): raise_alert('warning', f"High memory on {dev['hostname']}", f"Memory {m['mem']}% (threshold {th.get('mem', 90)}%)", dev['id'])
    if m.get('loss_pct') is not None and m['loss_pct'] >= th.get('loss', 5): raise_alert('warning', f"Packet loss on {dev['hostname']}", f"{m['loss_pct']}% loss", dev['id'])
    for i in ifs:                                              # status transitions
        old = prev.get(i['name'])
        if old and old['status'] == 'up' and i['status'] != 'up':
            uplink = db.row('SELECT 1 FROM connections WHERE confirmed=1 AND ((a_device=? AND a_if=?) OR (b_device=? AND b_if=?))', (dev['id'], i['name'], dev['id'], i['name']))
            raise_alert('critical' if uplink else 'warning', f"Interface {i['name']} down on {dev['hostname']}", f"Changed from up to {i['status']}" + (' (infrastructure link)' if uplink else ''), dev['id'])
        if old and old['status'] != 'up' and i['status'] == 'up': resolve_alerts(dev['id'], f"Interface {i['name']} down%")
    inv.sync_state(dev, _Snapshot(ifs, dev))
    bus.publish('metrics', {'id': dev['id'], 'hostname': dev['hostname'], 'cpu': m.get('cpu'), 'mem': m.get('mem')})
    return out


class _Snapshot:
    """Adapter-shaped view over data we already fetched, so sync_state does not poll the device twice."""
    capabilities = frozenset({'read'})
    def __init__(self, ifs, dev):
        self._i = ifs; self._dev = dev
    def interfaces(self): return self._i
    def vlans(self): return None                # VLANs are read on add and on refresh, not on every poll


def poll_all() -> list[dict]:
    res = []
    for d in inv.list_devices():
        if d['adapter'] in inv.SSH_ADAPTERS and d['managed']:
            try: res.append(poll_device(d))
            except Exception as e: db.audit('system', 'poll_error', f"{d['hostname']}: {type(e).__name__}", 'error')
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec='seconds')
    db.run('DELETE FROM network_metrics WHERE ts < ?', (cutoff,))
    return res


def series(dev_id: str, metric: str, iface: str | None = None, limit: int = 120) -> list[dict]:
    if iface: r = db.rows('SELECT ts,value FROM network_metrics WHERE device_id=? AND metric=? AND iface=? ORDER BY id DESC LIMIT ?', (dev_id, metric, iface, limit))
    else: r = db.rows('SELECT ts,value FROM network_metrics WHERE device_id=? AND metric=? AND iface IS NULL ORDER BY id DESC LIMIT ?', (dev_id, metric, limit))
    return r[::-1]
