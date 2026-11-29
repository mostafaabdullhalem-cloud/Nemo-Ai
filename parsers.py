"""Parsers for Cisco IOS / IOS XE CLI output. Pure functions, unit-tested against sample output.
NOTE: validated on sample text only - not yet validated on physical hardware."""
from __future__ import annotations
import re
from .. import netutil as nu


def parse_ip_int_brief(text: str) -> list[dict]:
    out = []
    pat = re.compile(r'^(\S+)\s+(\S+)\s+(?:YES|NO)\s+\S+\s+(administratively down|up|down|deleted|\S+)\s+(up|down)\s*$', re.I)
    for line in text.splitlines():
        m = pat.match(line.strip())
        if not m or m.group(1).lower() == 'interface': continue
        st = m.group(3).lower().replace('administratively down', 'admin_down')
        out.append({'name': m.group(1), 'ip': None if m.group(2).lower() == 'unassigned' else m.group(2), 'status': st, 'protocol': m.group(4).lower()})
    return out


def parse_vlan_brief(text: str) -> list[dict]:
    vlans, cur = [], None
    for line in text.splitlines():
        m = re.match(r'^(\d+)\s+(\S+)\s+(active|act/unsup|suspended|\S+)\s*(.*)$', line)
        if m and not line.startswith(' '):
            vid = int(m.group(1))
            cur = {'vlan_id': vid, 'name': m.group(2), 'ports': [p.strip() for p in m.group(4).split(',') if p.strip()]}
            if not 1002 <= vid <= 1005: vlans.append(cur)
            else: cur = None
        elif cur and line.startswith(' ') and line.strip():
            cur['ports'] += [p.strip() for p in line.split(',') if p.strip()]
    return vlans


def parse_cdp_detail(text: str) -> list[dict]:
    out = []
    for blk in re.split(r'-{10,}', text):
        dev = re.search(r'Device ID:\s*(\S+)', blk)
        intf = re.search(r'Interface:\s*([^,\s]+),\s*Port ID \(outgoing port\):\s*(\S+)', blk)
        if not (dev and intf): continue
        ip = re.search(r'IP(?:v4)? [Aa]ddress:\s*(\d+\.\d+\.\d+\.\d+)', blk)
        out.append({'local_if': intf.group(1), 'remote_host': dev.group(1).split('.')[0], 'remote_if': intf.group(2),
                    'remote_ip': ip.group(1) if ip else None, 'protocol': 'CDP'})
    return out


def parse_lldp_detail(text: str) -> list[dict]:
    out = []
    for blk in re.split(r'-{10,}', text):
        li = re.search(r'Local Intf:\s*(\S+)', blk); pid = re.search(r'Port id:\s*(\S+)', blk); sn = re.search(r'System Name:\s*(\S+)', blk)
        if not (li and sn): continue
        ip = re.search(r'IP:\s*(\d+\.\d+\.\d+\.\d+)', blk)
        out.append({'local_if': li.group(1), 'remote_host': sn.group(1).split('.')[0], 'remote_if': pid.group(1) if pid else '?',
                    'remote_ip': ip.group(1) if ip else None, 'protocol': 'LLDP'})
    return out


def parse_version(text: str) -> dict:
    host = re.search(r'^(\S+) uptime is', text, re.M)
    model = re.search(r'Model [Nn]umber\s*:\s*(\S+)', text) or re.search(r'[Cc]isco (\S+) \(.*?\) processor', text) or re.search(r'^cisco (\S+)', text, re.M)
    ver = re.search(r'Version ([\w.()]+)', text)
    return {'hostname': host.group(1) if host else None, 'model': model.group(1) if model else None, 'os_version': ver.group(1) if ver else None}


def parse_cpu(text: str) -> float | None:
    m = re.search(r'five seconds:\s*(\d+)%', text)
    return float(m.group(1)) if m else None


def parse_memory(text: str) -> float | None:
    m = re.search(r'Processor Pool Total:\s*(\d+)\s+Used:\s*(\d+)', text)
    return round(int(m.group(2)) * 100 / int(m.group(1)), 1) if m and int(m.group(1)) else None


def parse_mac_table(text: str, port_names: list[str]) -> list[dict]:
    byn = {nu.normalize_iface(n): n for n in port_names}
    out = []
    for line in text.splitlines():
        m = re.match(r'^\s*(\d+)\s+([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\s+\S+\s+(\S+)\s*$', line, re.I)
        if m:
            raw = m.group(2).replace('.', '').lower()
            out.append({'vlan': int(m.group(1)), 'mac': ':'.join(raw[i:i + 2] for i in range(0, 12, 2)), 'port': byn.get(nu.normalize_iface(m.group(3)), m.group(3))})
    return out


def parse_arp(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        m = re.match(r'^Internet\s+(\d+\.\d+\.\d+\.\d+)\s+\S+\s+([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\s+ARPA\s+(\S+)', line.strip(), re.I)
        if m:
            raw = m.group(2).replace('.', '').lower()
            out.append({'ip': m.group(1), 'mac': ':'.join(raw[i:i + 2] for i in range(0, 12, 2)), 'interface': m.group(3)})
    return out


def _vlan_or_none(word: str) -> int | None:
    """'10' -> 10. Keywords such as 'dynamic' (VMPS) are not VLAN numbers: they become None."""
    return int(word) if word.isdigit() else None


def parse_running_interfaces(text: str) -> dict[str, dict]:
    """Per-interface config facts from 'show running-config'."""
    res, cur = {}, None
    for line in text.splitlines():
        m = re.match(r'^interface (\S+)', line)
        if m:
            cur = res.setdefault(m.group(1), {'mode': 'access', 'vlan': 1, 'allowed': None, 'description': '', 'shutdown': False, 'ip': None, 'mask': None})
            continue
        if not line.startswith(' '):
            cur = None if line.strip() and not line.startswith('!') else cur
            if line.startswith('!'): cur = None
            continue
        if cur is None: continue
        s = line.strip()
        if s == 'switchport mode trunk': cur['mode'] = 'trunk'
        elif s.startswith('switchport access vlan '): cur['vlan'] = _vlan_or_none(s.split()[-1])
        elif s.startswith('switchport trunk allowed vlan '):
            v = s[len('switchport trunk allowed vlan '):].strip()
            if v.startswith('add '): v = v[4:]
            cur['allowed'] = nu.parse_vlan_list(v) if v not in ('all', 'none') else (set() if v == 'none' else None)
        elif s.startswith('description '): cur['description'] = s[12:]
        elif s == 'shutdown': cur['shutdown'] = True
        elif s.startswith('encapsulation dot1Q ') or s.startswith('encapsulation dot1q '):
            cur['mode'] = 'routed'; cur['vlan'] = _vlan_or_none(s.split()[2]) if len(s.split()) > 2 else None
        else:
            m2 = re.match(r'ip address (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)', s)
            if m2: cur['ip'], cur['mask'] = m2.group(1), m2.group(2)
    return res


def parse_interface_rates(text: str) -> dict[str, dict]:
    res, cur = {}, None
    for line in text.splitlines():
        m = re.match(r'^(\S+) is (?:administratively )?(?:up|down)', line)
        if m: cur = res.setdefault(m.group(1), {'in_bps': 0, 'out_bps': 0, 'in_errors': 0, 'out_errors': 0}); continue
        if not cur: continue
        a = re.search(r'input rate (\d+) bits/sec', line); b = re.search(r'output rate (\d+) bits/sec', line)
        if a: cur['in_bps'] = int(a.group(1))
        if b: cur['out_bps'] = int(b.group(1))
        c = re.search(r'(\d+) input errors', line); d = re.search(r'(\d+) output errors', line)
        if c: cur['in_errors'] = int(c.group(1))
        if d: cur['out_errors'] = int(d.group(1))
    return res


_CLI_ERR = re.compile(r'Invalid|Incomplete|Ambiguous|Unknown|not found|denied|Unrecognized|does not exist|not support', re.I)


def cli_error(output: str) -> str | None:
    """First line that the device reports as an error (Cisco '%' messages and Comware 'Error:' lines)."""
    for line in output.splitlines():
        s = line.strip()
        if s.startswith('%') and _CLI_ERR.search(s):
            return s
        if s.lower().startswith('error:'):
            return s
    return None
