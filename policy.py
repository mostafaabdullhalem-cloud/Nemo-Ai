"""Safety policy: per-vendor command allowlists, hard blocks, management-interface protection, risk grading.
The allowlist is the real guard: anything not explicitly listed for the device's dialect is refused."""
from __future__ import annotations
import re
from . import netutil as nu
from .adapters.dlink_parsers import expand_ports

RISK = ['low', 'medium', 'high', 'critical']
_IPA = r'\d{1,3}(?:\.\d{1,3}){3}'

# ---------------- Cisco IOS / IOS XE ----------------
_CISCO_READ = re.compile(
    r'^(show (running-config|startup-config|version|vlan( brief)?|interfaces?( status| trunk| switchport| description)?( \S+)?|'
    r'ip (interface brief|route|arp)|mac address-table( dynamic)?|cdp neighbors( detail)?|lldp neighbors( detail)?|'
    r'processes (cpu|memory)( sorted)?|logging)|ping \S+|traceroute \S+|terminal length 0)$', re.I)
_CISCO_CONFIG = [
    (r'^configure terminal$|^conf t$|^end$|^exit$', 'low'),
    (r'^interface (range )?[A-Za-z][A-Za-z\-]*\s*\d[\d/.:, \-A-Za-z]*$', 'low'),
    (r'^vlan \d{1,4}$', 'medium'), (r'^name [A-Za-z0-9_\-]{1,32}$', 'medium'), (r'^no vlan \d{1,4}$', 'high'),
    (r'^switchport mode access$', 'medium'), (r'^switchport access vlan \d{1,4}$', 'medium'),
    (r'^switchport mode trunk$', 'high'), (r'^switchport trunk allowed vlan (all|none|(add |remove |except )?[\d,\-]+)$', 'high'),
    (r'^switchport nonegotiate$', 'low'),
    (r'^shutdown$', 'high'), (r'^no shutdown$', 'medium'),
    (r'^description [\w .:/#\-]{1,80}$', 'low'), (r'^no description$', 'low'),
    (rf'^ip address {_IPA} {_IPA}$', 'high'), (r'^no ip address$', 'high'), (r'^encapsulation dot1q \d{1,4}$', 'high'),
    (r'^write memory$|^copy running-config startup-config$', 'low'),
]
_CISCO_BLOCK = re.compile(r'\b(erase|format|delete|reload|debug|clear|username|aaa|secret|password|snmp-server|crypto|tftp|ftp|scp|'
                          r'boot|line|banner|tacacs|radius|archive|kron|event|tclsh|license|install)\b', re.I)

# ---------------- 3Com / H3C Comware ----------------
_IFN = (r'(?:GigabitEthernet|GE|Ten-GigabitEthernet|XGE|FortyGigE|Vlan-interface|Bridge-Aggregation|'
        r'Route-Aggregation|Eth-Trunk)\s?\d+(?:/\d+)*')
_VL = r'(?:all|(?:\d+|to)(?: (?:\d+|to))*)'          # Comware VLAN list: "10 20", "2 to 9 12", "all"
_CMW_READ = re.compile(
    r'^(display (version|current-configuration|interface brief|ip interface brief|vlan( \d+)?|'
    r'lldp neighbor-information( verbose)?|mac-address( dynamic)?|arp|cpu-usage|memory( summary)?|logbuffer)|'
    r'ping \S+)$', re.I)
_CMW_CONFIG = [
    (r'^(system-view|quit|return)$', 'low'),
    (rf'^interface {_IFN}$', 'low'),
    (r'^vlan \d{1,4}$', 'medium'), (r'^name [A-Za-z0-9_\-]{1,32}$', 'medium'), (r'^undo vlan \d{1,4}$', 'high'),
    (r'^port link-type access$', 'medium'), (r'^port link-type trunk$', 'high'),
    (r'^port access vlan \d{1,4}$', 'medium'),
    (rf'^(undo )?port trunk permit vlan {_VL}$', 'high'),
    (r'^shutdown$', 'high'), (r'^undo shutdown$', 'medium'),
    (r'^description [\w .:/#\-]{1,80}$', 'low'), (r'^undo description$', 'low'),
    (rf'^ip address {_IPA} {_IPA}$', 'high'), (r'^undo ip address$', 'high'),
    (r'^save force$', 'low'),
]
_CMW_HARD_FIRST = {'reboot', 'reset', 'format', 'delete', 'local-user', 'password', 'super', 'ssh', 'telnet',
                   'snmp-agent', 'user-interface', 'aaa', 'ftp', 'tftp', 'sftp', 'scp', 'boot', 'install', 'startup',
                   'restore', 'license', 'erase', 'clock'}


def _cisco_blocked(c: str) -> bool:
    return bool(_CISCO_BLOCK.search(c))


def _cmw_blocked(c: str) -> bool:
    parts = c.split()
    return bool(parts) and parts[0].lower() in _CMW_HARD_FIRST


_DIALECTS = {
    'cisco': {'read': _CISCO_READ, 'config': [(re.compile(p, re.I), r) for p, r in _CISCO_CONFIG],
              'blocked': _cisco_blocked, 'exits': ('exit', 'end'),
              'risky': ('ip address', 'no ip address', 'switchport mode', 'switchport access', 'switchport trunk')},
    'comware': {'read': _CMW_READ, 'config': [(re.compile(p, re.I), r) for p, r in _CMW_CONFIG],
                'blocked': _cmw_blocked, 'exits': ('quit', 'return', 'system-view'),
                'risky': ('ip address', 'undo ip address', 'port link-type', 'port access vlan',
                          'port trunk permit', 'undo port trunk permit')},
}


# ---------------- D-Link DGS-3000 / DES-3200: flat CLI (no config mode), one command per line ----------------
_DN = r'[A-Za-z0-9_\-]{1,32}'                                 # VLAN name
_DP = r'\d{1,2}(?:-\d{1,2})?(?:,\d{1,2}(?:-\d{1,2})?)*'        # port list on a single unit
_DLINK_READ = re.compile(
    r'^(show (switch|vlan( ' + _DN + r')?|ports( ' + _DP + r')?|fdb|lldp remote_ports( ' + _DP + r')?|'
    r'arpentry|config current_config|utilization cpu)|disable clipaging)$', re.I)
_DLINK_CONFIG = [
    (re.compile(r'^create vlan ' + _DN + r' tag \d{1,4}$', re.I), 'medium'),
    (re.compile(r'^delete vlan ' + _DN + r'$', re.I), 'high'),
    (re.compile(r'^config vlan ' + _DN + r' add untagged ' + _DP + r'$', re.I), 'medium'),
    (re.compile(r'^config vlan ' + _DN + r' add tagged ' + _DP + r'$', re.I), 'high'),
    (re.compile(r'^config vlan ' + _DN + r' delete ' + _DP + r'$', re.I), 'high'),
    (re.compile(r'^config ports ' + _DP + r' state enable$', re.I), 'medium'),
    (re.compile(r'^config ports ' + _DP + r' state disable$', re.I), 'high'),
    (re.compile(r'^save$', re.I), 'low'),
]
_DLINK_BLOCK = ('reset', 'reboot', 'reload', 'erase', 'download', 'upload', 'config firmware', 'delete firmware',
                'create account', 'config account', 'delete account', 'create administrator',
                'config administrator', 'delete administrator', 'enable ssh', 'disable ssh', 'config ssh',
                'enable telnet', 'disable telnet', 'create trusted_host', 'delete trusted_host',
                'config trusted_host', 'config snmp', 'create snmp', 'delete snmp', 'config password',
                'enable password_encryption', 'disable password_encryption', 'enable web', 'disable web',
                'config web', 'config stack', 'debug', 'clear', 'create ipif', 'delete ipif', 'config ipif')


def _dlink_blocked(c: str) -> bool:
    return ' '.join(c.lower().split()).startswith(_DLINK_BLOCK)


_DIALECTS['dlink'] = {'read': _DLINK_READ, 'config': _DLINK_CONFIG, 'blocked': _dlink_blocked,
                      'exits': (), 'risky': ()}


def find_dlink_risks(commands: list[str], prot: dict) -> list[str]:
    """Refuse D-Link commands that would disable a port carrying the management VLAN, or take it out of that VLAN."""
    risks = []
    ports, mv = prot.get('ports') or set(), (prot.get('vlan_name') or '')
    for raw in commands:
        c = ' '.join(raw.strip().split())
        low = c.lower()
        m = re.match(r'^config ports (' + _DP + r') state disable$', low)
        if m:
            hit = [p for p in (expand_ports(m.group(1)) or set()) if nu.normalize_iface(f'Ethernet1/{p}') in ports]
            if hit:
                risks.append(f"'{c}' would disable port(s) {', '.join(sorted(hit, key=int))} "
                             f"that carry the management VLAN '{mv}'.")
            continue
        m = re.match(r'^config vlan (' + _DN + r') delete (' + _DP + r')$', low)
        if m and m.group(1) == mv.lower():
            hit = [p for p in (expand_ports(m.group(2)) or set()) if nu.normalize_iface(f'Ethernet1/{p}') in ports]
            if hit:
                risks.append(f"'{c}' would take port(s) {', '.join(sorted(hit, key=int))} "
                             f"out of the management VLAN '{mv}'.")
            continue
        m = re.match(r'^delete vlan (' + _DN + r')$', low)
        if m and m.group(1) == mv.lower():
            risks.append(f"VLAN '{mv}' is the management VLAN and cannot be deleted.")
    return risks


def classify(cmd: str, dialect: str = 'cisco') -> tuple[str | None, str]:
    """('read'|'config'|None, risk) for one command in the given dialect."""
    d = _DIALECTS[dialect]
    c = cmd.strip()
    if d['read'].match(c):
        return 'read', 'low'
    for rx, risk in d['config']:
        if rx.match(c):
            return 'config', risk
    return None, 'low'


def validate(commands: list[str], mgmt_iface: str | None = None, dialect: str = 'cisco',
             protected: dict | None = None) -> dict:
    d = _DIALECTS[dialect]
    errors, kinds, risk = [], set(), 'low'
    if not commands:
        errors.append('No commands.')
    if len(commands) > 200:
        errors.append('Too many commands in one step (max 200).')
    for raw in commands[:200]:
        c = raw.strip()
        if not c or len(c) > 200 or any(ch in c for ch in '\r\n;|'):
            errors.append(f'Invalid command format: {c[:60]!r}')
            continue
        if d['blocked'](c):
            errors.append(f'Blocked (potentially destructive or sensitive): {c}')
            continue
        kind, r = classify(c, dialect)
        if kind is None:
            errors.append(f'Outside the Nemo allowlist: {c}')
            continue
        kinds.add(kind)
        if RISK.index(r) > RISK.index(risk):
            risk = r
    if len(kinds) > 1:
        errors.append('Do not mix read-only and configuration commands in one operation.')
    if not errors:
        errors += find_mgmt_risks(commands, mgmt_iface, dialect)
        if protected and dialect == 'dlink':
            errors += find_dlink_risks(commands, protected)
    return {'errors': errors, 'risk': risk, 'read_only': kinds == {'read'}}


def find_mgmt_risks(commands: list[str], mgmt_iface: str | None, dialect: str = 'cisco') -> list[str]:
    """Problems if commands would shut down, re-address or re-VLAN the interface Nemo manages the device through."""
    if not mgmt_iface:
        return []
    d = _DIALECTS[dialect]
    mg = nu.normalize_iface(mgmt_iface)
    risks, in_iface, ifaces = [], False, set()
    for raw in commands:
        cmd = raw.strip()
        low = cmd.lower()
        if low.startswith('interface range '):
            in_iface, ifaces = True, nu.expand_range(cmd[len('interface range '):])
            continue
        if low.startswith('interface '):
            n = nu.normalize_iface(cmd[len('interface '):])
            in_iface, ifaces = True, ({n} if n else None)
            continue
        if low in d['exits'] or low.startswith(('vlan ', 'no vlan ', 'undo vlan ')):
            in_iface = False
            continue
        if not in_iface:
            continue
        if (low == 'shutdown' or low.startswith(d['risky'])) and (ifaces is None or mg in ifaces):
            why = 'could not be parsed and may include' if ifaces is None else 'applies to'
            risks.append(f"'{cmd}' {why} the management interface ({mgmt_iface}) that Nemo uses to manage this device.")
    return risks


def bump_for_layer(risk: str, layer: str | None) -> str:
    """Changes on core/edge devices are one level riskier."""
    if layer in ('core', 'edge') and risk != 'low':
        return RISK[min(RISK.index(risk) + 1, 3)]
    return risk


def max_risk(*rs: str) -> str:
    return max(rs, key=RISK.index) if rs else 'low'
