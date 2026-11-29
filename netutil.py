"""Pure helpers (no framework imports): interface names, VLAN lists, IPs."""
from __future__ import annotations
import ipaddress, re

_FULL = ('gigabitethernet', 'fastethernet', 'tengigabitethernet', 'ethernet', 'vlan', 'loopback', 'port-channel', 'serial')
_IFACE_RE = re.compile(r'^([a-z][a-z\-]*?)\s*(\d[\d/.:]*)$')


_ALIAS = {'ge': 'gigabitethernet', 'xge': 'tengigabitethernet', 'ten-gigabitethernet': 'tengigabitethernet',
          'vlan-interface': 'vlan', 'vlan-int': 'vlan', 'eth-trunk': 'port-channel',
          'bridge-aggregation': 'port-channel', 'route-aggregation': 'port-channel'}


def normalize_iface(name: str) -> str | None:
    """'Gi0/1', 'GE1/0/1', 'GigabitEthernet 1/0/1', 'Vlan-interface20' -> canonical key. None if not recognised."""
    m = _IFACE_RE.match((name or '').strip().lower())
    if not m:
        return None
    prefix, rest = m.groups()
    if prefix in _ALIAS:
        full = _ALIAS[prefix]
    elif prefix in _FULL:
        full = prefix
    else:
        cands = [f for f in _FULL if f.startswith(prefix)] if len(prefix) >= 2 else []
        if len(cands) != 1:
            return None
        full = cands[0]
    return full + rest


_RANGE_RE = re.compile(r'^([a-z][a-z\-]*)\s*(\d+)/(\d+)\s*-\s*(?:[a-z][a-z\-]*\s*)?(?:\d+/)?(\d+)$')


def expand_range(spec: str) -> set[str] | None:
    """Expand 'gi0/1 - 48', 'fa0/1 - fa0/10', 'gi0/1 - 3, gi0/8'. None if any part is unparseable."""
    out: set[str] = set()
    for part in spec.lower().split(','):
        part = part.strip()
        m = _RANGE_RE.match(part)
        if m:
            prefix, slot, first, last = m.groups()
            first, last = int(first), int(last)
            if last < first or last - first > 512:
                return None
            for n in range(first, last + 1):
                norm = normalize_iface(f'{prefix}{slot}/{n}')
                if norm is None:
                    return None
                out.add(norm)
            continue
        norm = normalize_iface(part)
        if norm is None:
            return None
        out.add(norm)
    return out


def parse_vlan_list(s: str) -> set[int] | None:
    """'10,20,30-32' -> {10,20,30,31,32}. None if invalid."""
    out: set[int] = set()
    for part in s.replace(' ', '').split(','):
        if not part: return None
        if '-' in part:
            a, _, b = part.partition('-')
            if not (a.isdigit() and b.isdigit()) or int(a) > int(b): return None
            out.update(range(int(a), int(b) + 1))
        elif part.isdigit():
            out.add(int(part))
        else:
            return None
    if any(v < 1 or v > 4094 for v in out): return None
    return out


def format_vlan_list(vlans) -> str:
    v = sorted(vlans)
    if not v: return 'none'
    parts, start, prev = [], v[0], v[0]
    for x in v[1:]:
        if x == prev + 1: prev = x; continue
        parts.append(f'{start}-{prev}' if prev > start else str(start)); start = prev = x
    parts.append(f'{start}-{prev}' if prev > start else str(start))
    return ','.join(parts)


def valid_ip(s: str) -> bool:
    try:
        ipaddress.IPv4Address(s); return True
    except ValueError:
        return False


def valid_mask(s: str) -> bool:
    try:
        ipaddress.IPv4Network(f'0.0.0.0/{s}'); return True
    except ValueError:
        return False


def mask_to_prefix(mask: str) -> int:
    return ipaddress.IPv4Network(f'0.0.0.0/{mask}').prefixlen


def prefix_to_mask(p: int) -> str:
    return str(ipaddress.IPv4Network(f'0.0.0.0/{p}').netmask)


def same_subnet(ip: str, other_ip: str, mask: str) -> bool:
    try:
        return ipaddress.IPv4Address(ip) in ipaddress.IPv4Network(f'{other_ip}/{mask}', strict=False)
    except ValueError:
        return False


def mgmt_interface_for(interfaces: list[dict], device_ip: str | None) -> str | None:
    """Name of the interface holding the IP Nemo manages the device through."""
    if not device_ip: return None
    for i in interfaces:
        if i.get('ip') == device_ip: return i['name']
    return None


def is_valid_hostname(s: str) -> bool:
    return bool(re.match(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$', s or ''))


def format_comware_list(vlans) -> str:
    """{1, 2, 3, 7} -> '1 to 3 7' (Comware 'port trunk permit vlan' syntax)."""
    v = sorted(set(vlans))
    parts, i = [], 0
    while i < len(v):
        j = i
        while j + 1 < len(v) and v[j + 1] == v[j] + 1:
            j += 1
        parts.append(str(v[i]) if j == i else f'{v[i]} to {v[j]}')
        i = j + 1
    return ' '.join(parts)


_DISPLAY_NAME = re.compile(r'^[\w\u0300-\u036f\u064b-\u065f\u0670 .()\-]{1,48}$')   # \w + combining marks (Arabic harakat)


def is_valid_display_name(name: str) -> bool:
    """A friendly device name: 1 to 48 letters (any language), digits, spaces, dots, dashes, underscores or brackets.
    Angle brackets, quotes, slashes and control characters are refused, so a name can never carry markup."""
    return bool(_DISPLAY_NAME.fullmatch(name))
