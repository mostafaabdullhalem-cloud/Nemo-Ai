"""Parsers for D-Link DGS-3000 / DES-3200 CLI output.

Written from the layout this CLI family is documented with, and tested only on sample text and on
tests/fake_dlink.py. A parser returns nothing (never a guess) when a line does not match.
Validate on a real switch with:  python tools/probe_device.py --driver dlink_ds"""
from __future__ import annotations

import re

_MAC = r'((?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2})'


def port_key(p: str):
    return (0, int(p), '') if p.isdigit() else (1, 0, p)


def expand_ports(s: str | None) -> set[str] | None:
    """'1-3,5' -> {'1', '2', '3', '5'}. None when the text is not a valid port list."""
    out: set[str] = set()
    for part in (s or '').replace(' ', '').split(','):
        if not part:
            continue
        if '-' in part:
            a, _, b = part.partition('-')
            if not (a.isdigit() and b.isdigit()) or int(a) > int(b) or int(b) - int(a) > 512:
                return None
            out.update(str(n) for n in range(int(a), int(b) + 1))
        elif part.isdigit():
            out.add(part)
        else:
            return None
    return out


def _field(text: str, label: str) -> str | None:
    m = re.search(re.escape(label) + r'[ \t]*:[ \t]*(\S+)', text)
    return m.group(1) if m else None


def parse_switch(text: str) -> dict:
    mac = re.search(r'MAC Address[ \t]*:[ \t]*' + _MAC, text)
    return {'model': _field(text, 'Device Type'), 'hostname': _field(text, 'System Name'),
            'firmware': _field(text, 'Firmware Version'),
            'mac': mac.group(1).replace('-', ':').lower() if mac else None}


def parse_vlan(text: str) -> list[dict]:
    out = []
    for blk in re.split(r'(?m)^(?=[ \t]*VID[ \t]*:)', text):
        vid = re.search(r'VID[ \t]*:[ \t]*(\d{1,4})', blk)
        if not vid:
            continue
        name = re.search(r'VLAN Name[ \t]*:[ \t]*(\S+)', blk)
        static = (re.search(r'Static Ports[ \t]*:[ \t]*([0-9,\- \t]*)', blk)
                  or re.search(r'Member Ports[ \t]*:[ \t]*([0-9,\- \t]*)', blk))
        untag = (re.search(r'Current Untagged Ports[ \t]*:[ \t]*([0-9,\- \t]*)', blk)
                 or re.search(r'Static Untagged Ports[ \t]*:[ \t]*([0-9,\- \t]*)', blk))
        unt = expand_ports(untag.group(1) if untag else '') or set()
        ports = (expand_ports(static.group(1) if static else '') or set()) | unt
        out.append({'vid': int(vid.group(1)), 'name': name.group(1) if name else None,
                    'ports': ports, 'untagged': unt})
    return out


def parse_ports(text: str) -> dict[str, dict]:
    out = {}
    for line in text.splitlines():
        m = re.match(r'^[ \t]*(\d{1,2})[ \t]+(Enabled|Disabled)\b', line, re.I)
        if not m:
            continue
        rest = line[m.end():]
        if re.search(r'Link[ \t]*Down|Disconnected|\bDown\b', rest, re.I):
            link = 'down'
        elif re.search(r'Link[ \t]*Up|\b\d+M/|\b\d+G/|\bConnected\b', rest, re.I):
            link = 'up'
        else:
            link = 'down'
        out[m.group(1)] = {'state': m.group(2).lower(), 'link': link}
    return out


def parse_lldp(text: str) -> list[dict]:
    out, local, remote_port = [], None, None
    for line in text.splitlines():
        m = re.match(r'^Port ID[ \t]*:[ \t]*(\S+)', line)
        if m:
            local, remote_port = m.group(1), None
            continue
        m = re.match(r'^[ \t]+Port ID[ \t]*:[ \t]*(\S+)', line)
        if m:
            remote_port = m.group(1)
            continue
        m = re.match(r'^[ \t]*System Name[ \t]*:[ \t]*(\S+)', line)
        if m and local and remote_port:
            out.append({'local_port': local, 'remote_host': m.group(1).split('.')[0], 'remote_port': remote_port})
    return out


def parse_fdb(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        m = re.match(r'^[ \t]*(\d{1,4})[ \t]+\S+[ \t]+' + _MAC + r'[ \t]+(\d{1,2})\b', line)
        if m:
            out.append({'vlan': int(m.group(1)), 'mac': m.group(2).replace('-', ':').lower(), 'port': m.group(3)})
    return out


def parse_arp(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        m = re.search(r'(\d{1,3}(?:\.\d{1,3}){3})[ \t]+' + _MAC, line)
        if m:
            out.append({'ip': m.group(1), 'mac': m.group(2).replace('-', ':').lower(), 'interface': None})
    return out


def dlink_error(text: str | None) -> str | None:
    for line in (text or '').splitlines():
        s = line.strip()
        if re.match(r'^(Error|Fail)', s, re.I):
            return s
    return None
