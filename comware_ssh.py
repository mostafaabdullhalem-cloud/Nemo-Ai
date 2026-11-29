"""3Com / H3C Comware switches over SSH (Netmiko driver 'hp_comware').

Covers: VLAN create/rename/delete, access and trunk ports, port up/down, SVI IP addresses,
config backup and compare, LLDP neighbours, MAC and ARP tables, CPU/memory when reported.
NOT covered: old 3Com OS (SuperStack / Baseline menu CLI), routing, OSPF, DHCP, ACL, traffic counters.
Validated only against sample output modelled on the Comware CLI - run tools/probe_device.py on a real switch first."""
from __future__ import annotations
import re
from .base import AdapterError, DeviceAdapter
from . import comware_parsers as P
from .. import netutil as nu

_STATUS = {'UP': ('up', 'up'), 'DOWN': ('down', 'down'), 'ADM': ('admin_down', 'down'), 'STBY': ('standby', 'down')}


def _kind(name: str) -> str:
    if name.lower().startswith('vlan'):
        return 'svi'
    return 'sub' if '.' in name else 'phys'


def _row(name, status, proto, c, pvid, desc):
    kind = _kind(name)
    mode = c.get('link_type', 'access') if kind == 'phys' else kind
    if c.get('access_vlan') is not None:
        vlan = c['access_vlan']
    else:
        vlan = pvid if pvid is not None else 1
    allowed = None
    if mode == 'trunk':
        tp = c.get('trunk_permit', [1])
        allowed = None if tp == 'all' else sorted(tp)
    return {'name': name, 'status': status, 'protocol': proto, 'mode': mode, 'vlan': vlan,
            'allowed_vlans': allowed, 'ip': c.get('ip'), 'mask': c.get('mask'), 'mac': None,
            'description': c.get('description') or desc or '', 'kind': kind}


def merge_interfaces(brief: list, run: dict, ipb: list) -> list[dict]:
    """Combine link state (brief), mode/VLAN/IP (running-config) and SVI state (ip brief).
    Names are matched after normalisation, because Comware prints 'GE1/0/1' in one place and 'GigabitEthernet1/0/1' in another."""
    cfg = {}
    for full, c in run['interfaces'].items():
        k = nu.normalize_iface(full)
        if k:
            cfg[k] = (full, c)
    ipmap = {nu.normalize_iface(i['name']): i for i in ipb if nu.normalize_iface(i['name'])}
    rows, seen = [], set()
    for b in brief:
        k = nu.normalize_iface(b['name'])
        if not k:
            continue
        full, c = cfg.get(k, (b['name'], {}))
        st, pr = _STATUS.get(b['link'], ('unknown', 'unknown'))
        rows.append(_row(full, st, pr, c, b['pvid'], b['description']))
        seen.add(k)
    for k, (full, c) in cfg.items():
        if k in seen or _kind(full) != 'svi':
            continue
        ip = ipmap.get(k)
        st = ip['status'] if ip else ('admin_down' if c.get('shutdown') else 'unknown')
        pr = 'up' if st == 'up' else ('down' if st in ('admin_down', 'down') else 'unknown')
        rows.append(_row(full, st, pr, c, None, ''))
        seen.add(k)
    for k, i in ipmap.items():
        if k not in seen:
            rows.append(_row(i['name'], i['status'], 'up' if i['status'] == 'up' else 'down',
                             {'ip': i['ip'], 'mask': i['mask']}, None, ''))
    return rows


class ComwareSSHAdapter(DeviceAdapter):
    name = 'comware-ssh'
    capabilities = frozenset({'read', 'configure', 'neighbors', 'metrics', 'mac_table', 'arp_table'})
    can_save = True

    def __init__(self, host, username, password, port=22, driver='hp_comware', vendor='3Com', timeout=12):
        self.host, self.username, self._password = host, username, password
        self.port, self.driver, self.vendor, self.timeout = port, driver, vendor, timeout
        self._c = None

    # ---- connection
    def _conn(self):
        if self._c is None:
            try:
                from netmiko import ConnectHandler
            except ImportError as e:
                raise AdapterError('Netmiko is not installed (pip install netmiko). SSH devices are unavailable.') from e
            try:
                self._c = ConnectHandler(device_type=self.driver, host=self.host, username=self.username,
                                         password=self._password, port=self.port, conn_timeout=self.timeout,
                                         auth_timeout=self.timeout, banner_timeout=self.timeout)
            except Exception as e:
                raise AdapterError(f'SSH connection to {self.host} failed: {type(e).__name__}') from e
        return self._c

    def _cmd(self, c: str, read_timeout: int = 30) -> str:
        try:
            return self._conn().send_command(c, read_timeout=read_timeout)
        except AdapterError:
            raise
        except Exception as e:
            raise AdapterError(f'Command failed on {self.host}: {type(e).__name__}') from e

    def close(self):
        if self._c is not None:
            try:
                self._c.disconnect()
            except Exception:
                pass
            self._c = None

    # ---- read
    def facts(self) -> dict:
        v = P.parse_version(self._cmd('display version'))
        run = P.parse_running(self._cmd('display current-configuration', 45))
        host = v['hostname'] or run['sysname']
        if not host:
            raise AdapterError(f'Could not read the hostname from {self.host}.')
        model = v['model']
        dtype = 'router' if model and re.search(r'MSR|ER\d|Router', model, re.I) else 'switch'
        return {'hostname': host, 'vendor': self.vendor, 'model': model, 'os_version': v['os_version'],
                'ip': self.host, 'mac': None, 'device_type': dtype}

    def interfaces(self) -> list[dict]:
        brief = P.parse_brief(self._cmd('display interface brief'))
        run = P.parse_running(self._cmd('display current-configuration', 45))
        try:
            ipb = P.parse_ip_brief(self._cmd('display ip interface brief'))
        except AdapterError:
            ipb = []
        return merge_interfaces(brief, run, ipb)

    def vlans(self) -> list[dict]:
        return P.parse_vlans(self._cmd('display vlan', 45))

    def neighbors(self) -> list[dict]:
        return P.parse_lldp(self._cmd('display lldp neighbor-information verbose', 45))

    def mac_table(self) -> list[dict]:
        return P.parse_mac(self._cmd('display mac-address', 45))

    def arp_table(self) -> list[dict]:
        return P.parse_arp(self._cmd('display arp', 45))

    def metrics(self) -> dict:
        def soft(fn):
            try:
                return fn()
            except AdapterError:
                return None
        cpu = soft(lambda: P.parse_cpu(self._cmd('display cpu-usage')))
        mem = soft(lambda: P.parse_mem(self._cmd('display memory')))
        # Traffic counters are not collected for Comware yet: reported as None, never guessed.
        return {'cpu': cpu, 'mem': mem, 'temperature': None, 'available': True, 'latency_ms': None,
                'loss_pct': None,
                'interfaces': {i['name']: {'status': i['status'], 'in_bps': None, 'out_bps': None,
                                           'in_errors': None, 'out_errors': None} for i in self.interfaces()}}

    def running_config(self) -> str:
        return self._cmd('display current-configuration', 45)

    # ---- write
    def apply(self, commands: list[str]) -> str:
        lines = [c for c in commands if c.strip().lower() not in ('system-view', 'sys', 'return')]
        try:
            out = self._conn().send_config_set(lines, read_timeout=60)
        except AdapterError:
            raise
        except Exception as e:
            raise AdapterError(f'Configuration failed on {self.host}: {type(e).__name__}') from e
        err = P.cli_error(out)
        if err:
            raise AdapterError(f'Device rejected a command: {err}')
        return out

    def save(self) -> str:
        c = self._conn()
        try:
            out = c.send_command_timing('save force', read_timeout=60)
            if re.search(r'Y/N|\(y/n\)|continue\?', out, re.I):
                out += c.send_command_timing('Y', read_timeout=60)
        except Exception as e:
            raise AdapterError(f'Save failed on {self.host}: {type(e).__name__}') from e
        if re.search(r'error|fail', out, re.I) or not re.search(r'success|saved|\bok\b', out, re.I):
            raise AdapterError(f'Could not confirm the save: {out.strip()[:160]}')
        return out
