"""Parsers for 3Com / H3C Comware CLI output ('display ...').
Written from the Comware command format and covered by sample-text tests only.
Run tools/probe_device.py on a real switch and check the parsed result before trusting it."""
from __future__ import annotations
import re
from .. import netutil as nu
from .parsers import cli_error  # noqa: F401  (re-exported for the adapter)

IFACE = r'[A-Za-z][A-Za-z\-]*\d+(?:/\d+)+'
_BRIEF = re.compile(rf'^\s*({IFACE})\s+(UP|DOWN|ADM|STBY)\s+(\S+)\s+(\S+)\s+([ATH])\s+(\d+)\s*(.*)$', re.I)
_IPB = re.compile(r'^\s*(Vlan-interface\d+|Vlan\d+)\s+(\S+)\s+(\S+)\s+(\d+\.\d+\.\d+\.\d+)/(\d+)', re.I)
_MAC = re.compile(r'^\s*([0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4})\s+(\d+)\s+(\S+)\s+(\S+)', re.I)
_ARP = re.compile(r'(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4})(.*)$', re.I)
_IFACE_ANY = re.compile(IFACE)


def _long(name: str | None) -> str | None:
    """'GE1/0/1' -> 'GigabitEthernet1/0/1' so MAC/ARP ports use the same names as the interface list."""
    if not name:
        return name
    m = re.match(r'^(GE|XGE)(\d.*)$', name)
    if not m:
        return name
    return ('GigabitEthernet' if m.group(1) == 'GE' else 'Ten-GigabitEthernet') + m.group(2)


def _colon_mac(dotted: str) -> str:
    raw = dotted.replace('-', '').lower()
    return ':'.join(raw[i:i + 2] for i in range(0, 12, 2))


def parse_vlan_tokens(s: str) -> set[int] | None:
    """'10 20' -> {10, 20};  '2 to 4 9' -> {2, 3, 4, 9}; anything unparseable -> None."""
    out, prev, in_range = set(), None, False
    for t in s.replace(',', ' ').split():
        if t.lower() == 'to':
            in_range = True
            continue
        if not t.isdigit():
            return None
        v = int(t)
        if in_range and prev is not None:
            out.update(range(prev, v + 1))
            in_range = False
        else:
            out.add(v)
        prev = v
    return out


def parse_brief(text: str) -> list[dict]:
    """'display interface brief' -> link state, port type (A/T/H), PVID, description."""
    out = []
    for line in text.splitlines():
        m = _BRIEF.match(line)
        if m:
            out.append({'name': m.group(1), 'link': m.group(2).upper(), 'type': m.group(5).upper(),
                        'pvid': int(m.group(6)), 'description': m.group(7).strip()})
    return out


def parse_ip_brief(text: str) -> list[dict]:
    """'display ip interface brief' -> SVI state and IPv4 address."""
    out = []
    for line in text.splitlines():
        m = _IPB.match(line)
        if m:
            phys = m.group(2).lower()
            status = 'admin_down' if phys.startswith('*') else ('up' if phys == 'up' else 'down')
            out.append({'name': m.group(1), 'status': status, 'ip': m.group(4),
                        'mask': nu.prefix_to_mask(int(m.group(5)))})
    return out


def parse_running(text: str) -> dict:
    """'display current-configuration' -> sysname, VLAN names, per-interface link type, VLANs, trunk permits, IP."""
    res = {'sysname': None, 'interfaces': {}, 'vlans': {}}
    for blk in re.split(r'^#[ \t]*$', text, flags=re.M):
        lines = [l.rstrip() for l in blk.splitlines() if l.strip()]
        if not lines:
            continue
        head, body = lines[0].strip(), [l.strip() for l in lines[1:]]
        m = re.match(r'^sysname\s+(\S+)$', head)
        if m:
            res['sysname'] = m.group(1)
            continue
        m = re.match(r'^vlan\s+(\d+)$', head)
        if m:
            name = None
            for s in body:
                mm = re.match(r'^name\s+(.+)$', s)
                if mm:
                    name = mm.group(1).strip()
            res['vlans'][int(m.group(1))] = name
            continue
        m = re.match(r'^interface\s+(\S+)\s*$', head, re.I)
        if not m:
            continue
        c = {'link_type': 'access', 'access_vlan': None, 'permit': None, 'description': '',
             'shutdown': False, 'ip': None, 'mask': None}
        for s in body:
            if s in ('port link-type trunk', 'port link-type hybrid', 'port link-type access'):
                c['link_type'] = s.split()[-1]
            elif s == 'shutdown':
                c['shutdown'] = True
            elif s.startswith('description '):
                c['description'] = s[len('description '):].strip()
            elif re.match(r'^port access vlan \d+$', s):
                c['access_vlan'] = int(s.split()[-1])
            elif s.startswith('port trunk permit vlan '):
                arg = s[len('port trunk permit vlan '):].strip()
                if arg.lower() == 'all':
                    c['permit'] = 'all'
                elif c['permit'] != 'all':
                    vl = parse_vlan_tokens(arg)
                    if vl is not None:
                        c['permit'] = (c['permit'] or set()) | vl
            else:
                mm = re.match(r'^ip address (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)$', s)
                if mm:
                    c['ip'], c['mask'] = mm.group(1), mm.group(2)
        if c['permit'] is None:
            c['trunk_permit'] = [1]                      # Comware default: a trunk permits VLAN 1 only
        elif c['permit'] == 'all':
            c['trunk_permit'] = 'all'
        else:
            c['trunk_permit'] = sorted(c['permit'])
        del c['permit']
        res['interfaces'][m.group(1)] = c
    return res


def parse_vlans(text: str) -> list[dict]:
    """'display vlan' -> VLAN id, name and member ports (tagged + untagged)."""
    out = []
    for blk in re.split(r'(?=^\s*VLAN ID:\s*\d+)', text, flags=re.M):
        m = re.match(r'^\s*VLAN ID:\s*(\d+)', blk)
        if not m:
            continue
        name = re.search(r'^\s*Name:\s*(.+?)\s*$', blk, re.M)
        vid = int(m.group(1))
        out.append({'vlan_id': vid, 'name': name.group(1) if name else f'VLAN {vid:04d}',
                    'ports': re.findall(IFACE, blk)})
    return out


def parse_lldp(text: str) -> list[dict]:
    """'display lldp neighbor-information verbose' -> one entry per neighbour (a confirmed link)."""
    out, local, cur = [], None, None
    for line in text.splitlines():
        m = re.match(r'^\s*Interface\s+(\S+?)\s+has\s+\d+\s+LLDP neighbor', line, re.I)
        if m:
            local, cur = m.group(1), None
            continue
        if re.match(r'^\s*LLDP neighbor index\s*:', line, re.I):
            if local is None:
                continue
            cur = {'local_if': local, 'remote_host': None, 'remote_if': None, 'remote_ip': None, 'protocol': 'LLDP'}
            out.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r'^\s*System name\s*:\s*(.+?)\s*$', line, re.I)
        if m:
            cur['remote_host'] = m.group(1).split('.')[0]
            continue
        m = re.match(r'^\s*Port ID\s*:\s*(.+?)\s*$', line, re.I)
        if m:
            cur['remote_if'] = m.group(1)
            continue
        m = re.match(r'^\s*Management address\s*:\s*(\d+\.\d+\.\d+\.\d+)', line, re.I)
        if m:
            cur['remote_ip'] = m.group(1)
    return [n for n in out if n['remote_host']]


def parse_mac(text: str) -> list[dict]:
    """'display mac-address' -> VLAN, MAC and port of each entry."""
    out = []
    for line in text.splitlines():
        m = _MAC.match(line)
        if m:
            out.append({'vlan': int(m.group(2)), 'mac': _colon_mac(m.group(1)), 'port': _long(m.group(4))})
    return out


def parse_arp(text: str) -> list[dict]:
    """'display arp' -> IP, MAC and (when printed) the interface."""
    out = []
    for line in text.splitlines():
        m = _ARP.search(line)
        if m:
            fm = _IFACE_ANY.search(m.group(3))
            out.append({'ip': m.group(1), 'mac': _colon_mac(m.group(2)), 'interface': _long(fm.group(0)) if fm else None})
    return out


def parse_cpu(text: str) -> float | None:
    m = re.search(r'(\d+(?:\.\d+)?)\s*%', text)
    return float(m.group(1)) if m else None


def parse_mem(text: str) -> float | None:
    m = re.search(r'(?:used rate|utilization|usage)[^\d%\n]*(\d+(?:\.\d+)?)\s*%', text, re.I)
    return float(m.group(1)) if m else None


def parse_version(text: str) -> dict:
    host = re.search(r'^\s*(\S+)\s+uptime is', text, re.M)
    model = (re.search(r'^\s*(?:H3C|3Com)\s+(\S+)\s+(?:Switch|Router)', text, re.M | re.I)
             or re.search(r'Device model\s*:\s*(\S+)', text, re.I))
    ver = re.search(r'Version\s+([\w.]+)', text)
    return {'hostname': host.group(1) if host else None, 'model': model.group(1) if model else None,
            'os_version': ver.group(1) if ver else None}
