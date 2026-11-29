"""Security detection evaluation on SYNTHETIC labelled scenarios (not real traffic).
Reports precision, recall, false-positive rate and detection delay (in simulated seconds).
Includes evasive attacks and tricky benign cases on purpose, so misses and false alarms are visible.
Run:  python tools/evaluate_security.py [--json out.json] [--seed N]"""
import json, os, random, statistics, sys, tempfile
from datetime import datetime, timedelta, timezone
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('NEMO_PBKDF2_ITER', '1000')
os.environ['NEMO_DATA_DIR'] = tempfile.mkdtemp(prefix='nemo_sec_')
from nemo import cyber, db

T0 = datetime(2026, 3, 1, 9, 0, 0, tzinfo=timezone.utc)
seed = int(sys.argv[sys.argv.index('--seed') + 1]) if '--seed' in sys.argv else 2026
R = random.Random(seed)
_n = [0]


def new_src():
    _n[0] += 1; return f'10.77.{_n[0] // 250}.{_n[0] % 250 + 1}'


def ts(sec): return (T0 + timedelta(seconds=sec)).isoformat(timespec='seconds')


def scenario(kind, label, expect, fn):
    return {'kind': kind, 'label': label, 'expect': expect, 'fn': fn}


def S():
    sc = []
    def scan_fast(src, base):
        n = R.randint(20, 200); dur = R.randint(5, 40); evs = []
        for i in range(n): evs.append(({'kind': 'conn_attempt', 'src': src, 'dst': '10.0.30.10', 'data': {'dport': 1000 + i}}, base + dur * i / n))
        return evs
    def scan_sweep(src, base):                       # one port on many hosts
        return [({'kind': 'conn_attempt', 'src': src, 'dst': f'10.0.30.{h}', 'data': {'dport': 445}}, base + h) for h in range(1, R.randint(15, 60))]
    def scan_slow(src, base): return [({'kind': 'conn_attempt', 'src': src, 'dst': '10.0.30.10', 'data': {'dport': 2000 + i}}, base + 30 * i) for i in range(30)]
    def brute(src, base):
        n = R.randint(6, 30); return [({'kind': 'auth_failure', 'src': src, 'dst': '10.0.99.11', 'data': {'service': 'ssh'}}, base + R.uniform(0, 50) * i / n) for i in range(n)]
    def brute_slow(src, base): return [({'kind': 'auth_failure', 'src': src, 'dst': '10.0.99.11', 'data': {'service': 'ssh'}}, base + 20 * i) for i in range(12)]
    def arp_spoof(src, base):
        ip = f'10.0.10.{R.randint(100, 250)}'; db.run('INSERT OR REPLACE INTO arp_bindings(ip,mac,first_seen) VALUES(?,?,?)', (ip, 'aa:00:00:00:00:01', ts(0)))
        return [({'kind': 'arp', 'src': src, 'data': {'ip': ip, 'mac': 'bb:00:00:00:00:02'}}, base)]
    def web(src, base):
        return [({'kind': 'conn_attempt', 'src': src, 'dst': f'10.0.30.{R.randint(1, 5)}', 'data': {'dport': R.choice([80, 443, 53])}}, base + R.uniform(0, 60)) for _ in range(R.randint(5, 40))]
    def fileserver(src, base): return [({'kind': 'conn_attempt', 'src': src, 'dst': '10.0.30.10', 'data': {'dport': 445}}, base + i) for i in range(R.randint(20, 80))]
    def typos(src, base): return [({'kind': 'auth_failure', 'src': src, 'dst': '10.0.99.11', 'data': {'service': 'ssh'}}, base + 10 * i) for i in range(R.randint(1, 3))]
    def poller(src, base): return [({'kind': 'conn_attempt', 'src': src, 'dst': f'10.0.50.{h}', 'data': {'dport': 161}}, base + h) for h in range(1, 9)]         # 8 hosts: legit NMS
    def backup_job(src, base): return [({'kind': 'conn_attempt', 'src': src, 'dst': f'10.0.99.{h}', 'data': {'dport': 22}}, base + 2 * h) for h in range(11, 19)]
    def arp_refresh(src, base):
        ip = f'10.0.10.{R.randint(100, 250)}'; db.run('INSERT OR REPLACE INTO arp_bindings(ip,mac,first_seen) VALUES(?,?,?)', (ip, 'aa:00:00:00:00:09', ts(0)))
        return [({'kind': 'arp', 'src': src, 'data': {'ip': ip, 'mac': 'aa:00:00:00:00:09'}}, base + 30 * i) for i in range(3)]
    def dhcp_new(src, base): return [({'kind': 'arp', 'src': src, 'data': {'ip': f'10.0.60.{R.randint(1, 250)}', 'mac': 'cc:00:00:00:00:%02x' % R.randint(0, 255)}}, base)]
    def nic_swap(src, base):                          # legitimate hardware replacement: indistinguishable from spoofing for a rule-based detector
        ip = f'10.0.10.{R.randint(100, 250)}'; db.run('INSERT OR REPLACE INTO arp_bindings(ip,mac,first_seen) VALUES(?,?,?)', (ip, 'aa:00:00:00:00:0a', ts(0)))
        return [({'kind': 'arp', 'src': src, 'data': {'ip': ip, 'mac': 'dd:00:00:00:00:0b'}}, base)]
    for _ in range(30): sc.append(scenario('port_scan (fast, one host)', 1, 'port_scan', scan_fast))
    for _ in range(15): sc.append(scenario('port_scan (host sweep)', 1, 'port_scan', scan_sweep))
    for _ in range(30): sc.append(scenario('brute_force (fast)', 1, 'brute_force', brute))
    for _ in range(30): sc.append(scenario('arp_spoof', 1, 'arp_spoof', arp_spoof))
    for _ in range(10): sc.append(scenario('EVASIVE slow port scan (1 port/30 s)', 1, 'port_scan', scan_slow))
    for _ in range(10): sc.append(scenario('EVASIVE low-and-slow brute force (1 try/20 s)', 1, 'brute_force', brute_slow))
    for fn, name, n in ((web, 'benign web browsing', 30), (fileserver, 'benign file-server session', 20), (typos, 'benign password typos (1-3)', 20), (poller, 'benign SNMP poller (8 hosts)', 10),
                        (backup_job, 'benign backup job (8 hosts)', 10), (arp_refresh, 'benign ARP refresh', 15), (dhcp_new, 'benign DHCP new lease', 15), (nic_swap, 'benign NIC replacement', 10)):
        for _ in range(n): sc.append(scenario(name, 0, None, fn))
    return sc


def main():
    db.set_path(os.path.join(os.environ['NEMO_DATA_DIR'], 's.db')); db.init_db()
    rows, per = [], {}
    for k, s in enumerate(S()):
        src = new_src(); base = k * 900; evs = sorted(s['fn'](src, base), key=lambda e: e[1])
        for e, t in evs: cyber.ingest({**e, 'ts': ts(t)})
        inc = db.rows('SELECT * FROM incidents WHERE source_ip=? ORDER BY ts', (src,))
        kinds = {d['kind'] for i in inc for d in db.jl(i['evidence'], {}).get('detections', [])}
        detected = bool(inc) if s['label'] == 0 else (s['expect'] in kinds)
        delay = None
        if s['label'] == 1 and detected:
            first = min(t for _, t in evs); hit = min(datetime.fromisoformat(i['ts']) for i in inc); delay = (hit - T0).total_seconds() - first
        rows.append({'scenario': s['kind'], 'attack': s['label'] == 1, 'detected': detected, 'delay_s': delay})
    out = {'seed': seed, 'scenarios': len(rows), 'note': 'synthetic labelled scenarios, simulated time - validates the detection pipeline, NOT a real-network result'}
    A = [r for r in rows if r['attack']]; B = [r for r in rows if not r['attack']]
    tp = sum(r['detected'] for r in A); fn = len(A) - tp; fp = sum(r['detected'] for r in B); tn = len(B) - fp
    out['overall'] = {'attack_scenarios': len(A), 'benign_scenarios': len(B), 'TP': tp, 'FN': fn, 'FP': fp, 'TN': tn, 'precision_pct': round(100 * tp / (tp + fp), 1) if tp + fp else None,
                      'recall_pct': round(100 * tp / len(A), 1), 'false_positive_rate_pct': round(100 * fp / len(B), 1)}
    dl = [r['delay_s'] for r in A if r['delay_s'] is not None]
    out['detection_delay_s'] = {'median': round(statistics.median(dl), 1), 'p95': round(sorted(dl)[int(0.95 * len(dl)) - 1], 1), 'max': round(max(dl), 1)}
    for r in rows: per.setdefault(r['scenario'], []).append(r)
    out['per_scenario'] = [{'scenario': k, 'n': len(v), 'detected': sum(x['detected'] for x in v), 'attack': v[0]['attack']} for k, v in per.items()]
    print(json.dumps({k: v for k, v in out.items() if k != 'per_scenario'}, indent=1))
    print(f"\n{'scenario':50} {'n':>3} {'flagged':>8}")
    for p in out['per_scenario']: print(f"{p['scenario']:50} {p['n']:>3} {p['detected']:>8}   {'(attack)' if p['attack'] else '(benign)'}")
    if '--json' in sys.argv: open(sys.argv[sys.argv.index('--json') + 1], 'w').write(json.dumps(out, indent=1))
    return out


if __name__ == '__main__': main()
