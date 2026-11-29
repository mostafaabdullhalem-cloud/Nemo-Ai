"""Topology for the 3D map and API. Confirmed (CDP/LLDP) vs inferred (MAC+ARP) links are kept distinct."""
from __future__ import annotations
from . import db, inventory as inv

LAYER_Y = {'edge': 4.4, 'core': 3.0, 'distribution': 1.5, 'access': 0.0, 'endpoint': -1.6, 'unknown': -1.6}


def build() -> dict:
    devs = inv.list_devices()
    nodes, by_layer = [], {}
    for d in devs: by_layer.setdefault(d['layer'] or 'unknown', []).append(d)
    pos = {}
    for layer, items in by_layer.items():
        items.sort(key=lambda x: x['hostname'])
        n = len(items)
        for k, d in enumerate(items):
            pos[d['id']] = {'x': round((k - (n - 1) / 2) * 2.4, 2), 'y': LAYER_Y.get(layer, -1.8), 'z': 0.0}
    conns = db.rows('SELECT * FROM connections')
    # spread z so overlapping layers do not hide each other: edge/AP slightly forward
    for d in devs:
        if d['device_type'] == 'firewall': pos[d['id']]['z'] = 1.5
        if d['device_type'] == 'ap': pos[d['id']]['z'] = -1.5
    open_inc = {r['device_id'] for r in db.rows("SELECT device_id FROM incidents WHERE status IN ('open','handling') AND device_id IS NOT NULL")}
    open_alert = {r['device_id'] for r in db.rows("SELECT device_id FROM alerts WHERE status='open' AND device_id IS NOT NULL")}
    for d in devs:
        health = 'down' if d['available'] == 0 else ('incident' if d['id'] in open_inc else ('warning' if d['id'] in open_alert else ('unapproved' if not d['approved'] else 'ok')))
        nodes.append({'id': d['id'], 'hostname': d['hostname'], 'name': d.get('display_name') or d['hostname'], 'ip': d['ip'], 'device_type': d['device_type'], 'layer': d['layer'], 'vendor': d['vendor'],
                      'model': d['model'], 'source': d['source'], 'health': health, **pos[d['id']]})
    edges = [{'id': c['id'], 'a': c['a_device'], 'b': c['b_device'], 'a_if': c['a_if'], 'b_if': c['b_if'], 'status': c['status'],
              'confirmed': bool(c['confirmed']), 'source': c['source']} for c in conns]
    return {'nodes': nodes, 'edges': edges}
