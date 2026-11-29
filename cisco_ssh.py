"""Cisco IOS / IOS XE over SSH (Netmiko). Same contract as every SSH adapter.
NOT yet validated on physical hardware - see docs. Requires: pip install netmiko."""
from __future__ import annotations
from .base import AdapterError, DeviceAdapter
from . import parsers as P
from .. import netutil as nu


class CiscoSSHAdapter(DeviceAdapter):
    name = 'cisco-ssh'
    capabilities = frozenset({'read', 'configure', 'neighbors', 'metrics', 'mac_table', 'arp_table'})

    def __init__(self, host: str, username: str, password: str, port: int = 22, driver: str = 'cisco_ios', timeout: int = 12):
        self.host, self.username, self._password, self.port, self.driver, self.timeout = host, username, password, port, driver, timeout
        self._c = None

    def _conn(self):
        if self._c is None:
            try:
                from netmiko import ConnectHandler
            except ImportError as e:
                raise AdapterError('Netmiko is not installed (pip install netmiko). SSH devices are unavailable.') from e
            try:
                self._c = ConnectHandler(device_type=self.driver, host=self.host, username=self.username, password=self._password, port=self.port,
                                         conn_timeout=self.timeout, auth_timeout=self.timeout, banner_timeout=self.timeout)
            except Exception as e:
                if 'TCP connection' in str(e):          # netmiko: this PC could not open the SSH port at all
                    raise AdapterError(f'SSH connection to {self.host} failed: no TCP connection to port {self.port}. '
                                       'Use "Check reachability" in the device window.') from e
                raise AdapterError(f'SSH connection to {self.host} failed: {type(e).__name__}: {str(e)[:160]}') from e
        return self._c

    def _cmd(self, c: str, read_timeout: int = 30) -> str:
        try:
            return self._conn().send_command(c, read_timeout=read_timeout)
        except AdapterError: raise
        except Exception as e:
            raise AdapterError(f'Command "{c}" failed on {self.host}: {type(e).__name__}: {str(e)[:160]}') from e

    def close(self):
        if self._c is not None:
            try: self._c.disconnect()
            except Exception: pass
            self._c = None

    def facts(self):
        v = P.parse_version(self._cmd('show version'))
        return {'hostname': v['hostname'], 'vendor': 'Cisco', 'model': v['model'], 'os_version': v['os_version'], 'ip': self.host,
                'mac': None, 'device_type': 'switch' if v['model'] and v['model'].upper().startswith(('WS-', 'C9', 'C3', 'C2')) else 'router'}

    def interfaces(self):
        brief = P.parse_ip_int_brief(self._cmd('show ip interface brief'))
        cfg = P.parse_running_interfaces(self._cmd('show running-config'))
        out = []
        for b in brief:
            c = cfg.get(b['name'], {})
            out.append({'name': b['name'], 'status': b['status'], 'protocol': b['protocol'], 'mode': c.get('mode', 'access'), 'vlan': c.get('vlan', 1),
                        'allowed_vlans': None if c.get('allowed') is None else sorted(c['allowed']), 'ip': b['ip'], 'mask': c.get('mask'), 'mac': None,
                        'description': c.get('description', ''), 'kind': 'svi' if b['name'].lower().startswith('vlan') else ('sub' if '.' in b['name'] else 'phys')})
        return out

    def vlans(self):
        return P.parse_vlan_brief(self._cmd('show vlan brief'))      # errors propagate: a failed read must never empty the table

    def neighbors(self):
        out = P.parse_cdp_detail(self._cmd('show cdp neighbors detail'))
        try: out += P.parse_lldp_detail(self._cmd('show lldp neighbors detail'))
        except AdapterError: pass
        return out

    def mac_table(self):
        return P.parse_mac_table(self._cmd('show mac address-table dynamic'), [i['name'] for i in P.parse_ip_int_brief(self._cmd('show ip interface brief'))])

    def arp_table(self): return P.parse_arp(self._cmd('show ip arp'))

    def metrics(self):
        cpu = P.parse_cpu(self._cmd('show processes cpu'))
        mem = P.parse_memory(self._cmd('show processes memory'))
        rates = P.parse_interface_rates(self._cmd('show interfaces', 60))
        st = {i['name']: i['status'] for i in P.parse_ip_int_brief(self._cmd('show ip interface brief'))}
        return {'cpu': cpu, 'mem': mem, 'temperature': None, 'available': True, 'latency_ms': None, 'loss_pct': None,
                'interfaces': {n: {'status': st.get(n, 'unknown'), **r} for n, r in rates.items()}}

    def running_config(self): return self._cmd('show running-config', 45)

    can_save = True

    def save(self):
        out = self._cmd('write memory', 60)
        if P.cli_error(out) or 'error' in out.lower():
            raise AdapterError(f'Could not save on {self.host}: {out.strip()[:160]}')
        return out

    def apply(self, commands):
        lines = [c for c in commands if c.strip().lower() not in ('configure terminal', 'conf t', 'end')]
        try:
            out = self._conn().send_config_set(lines, read_timeout=45)
        except AdapterError: raise
        except Exception as e:
            raise AdapterError(f'Configuration failed on {self.host}: {type(e).__name__}') from e
        err = P.cli_error(out)
        if err: raise AdapterError(f'Device rejected a command: {err}')
        return out
