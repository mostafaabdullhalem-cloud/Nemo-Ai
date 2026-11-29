"""D-Link DGS-3000 / DES-3200 managed switches over SSH (Netmiko driver 'dlink_ds' - verify on install).

Supported: VLAN create and delete, access (untagged) ports, trunk (tagged) membership, port enable/disable,
LLDP neighbours, MAC and ARP tables, configuration backup and live comparison, save.
Not supported: IP interfaces, routing, ACL, SNMP, stacking (single unit only), DGS-1210 / DGS-1510 smart models.
Commands are sent one per line; the first line the switch rejects stops the batch and the caller rolls back.
Validated only against sample output and a test double: run tools/probe_device.py --driver dlink_ds first."""
from __future__ import annotations

import re

from . import dlink_parsers as P
from .base import AdapterError, DeviceAdapter

UNIT = 1


def canon(port: str) -> str:
    """Device port '5' -> the name used everywhere else in Nemo: 'Ethernet1/5'."""
    return f'Ethernet{UNIT}/{port}'


class DLinkSSHAdapter(DeviceAdapter):
    name = 'dlink-ssh'
    capabilities = frozenset({'read', 'configure', 'neighbors', 'metrics', 'mac_table', 'arp_table'})
    can_save = True

    def __init__(self, host, username, password, port=22, driver='dlink_ds', mgmt_vlan='default', timeout=12):
        self.host, self.username, self._password = host, username, password
        self.port, self.driver, self.mgmt_vlan, self.timeout = port, driver, mgmt_vlan, timeout
        self._c = None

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
            except ValueError as e:
                raise AdapterError(f"Netmiko refused device type '{self.driver}' "
                                   f"(check the driver name and the installed version): {e}") from e
            except Exception as e:
                raise AdapterError(f'SSH connection to {self.host} failed: {type(e).__name__}') from e
            try:
                self._c.send_command('disable clipaging', read_timeout=15)   # stops "--More--" pauses
            except Exception:
                pass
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
        sw = P.parse_switch(self._cmd('show switch'))
        if not sw['hostname']:
            raise AdapterError(f'Could not read the system name from {self.host}.')
        return {'hostname': sw['hostname'], 'vendor': 'D-Link', 'model': sw['model'],
                'os_version': sw['firmware'], 'ip': self.host, 'mac': sw['mac'], 'device_type': 'switch'}

    def _vlan_table(self) -> list[dict]:
        return P.parse_vlan(self._cmd('show vlan', 45))

    def _port_table(self) -> dict:
        return P.parse_ports(self._cmd('show ports', 45))

    def interfaces(self) -> list[dict]:
        vt, ports = self._vlan_table(), self._port_table()
        allp = set(ports) | {p for v in vt for p in v['ports']}
        rows = []
        for p in sorted(allp, key=P.port_key):
            untag = [v['vid'] for v in vt if p in v['untagged']]
            tag = sorted(v['vid'] for v in vt if p in v['ports'] and p not in v['untagged'])
            st = ports.get(p, {})
            status = 'admin_down' if st.get('state') == 'disabled' else ('up' if st.get('link') == 'up' else 'down')
            rows.append({'name': canon(p), 'status': status, 'protocol': 'up' if status == 'up' else 'down',
                         'mode': 'trunk' if tag else 'access', 'vlan': untag[0] if untag else None,
                         'allowed_vlans': tag or None, 'ip': None, 'mask': None, 'mac': None,
                         'description': '', 'kind': 'phys'})
        return rows

    def vlans(self) -> list[dict]:
        return [{'vlan_id': v['vid'], 'name': v['name'] or f"VLAN{v['vid']}",
                 'ports': [canon(p) for p in sorted(v['ports'], key=P.port_key)]}
                for v in self._vlan_table()]

    def neighbors(self) -> list[dict]:
        return [{'local_if': canon(n['local_port']), 'remote_host': n['remote_host'],
                 'remote_if': n['remote_port'], 'remote_ip': None, 'protocol': 'LLDP'}
                for n in P.parse_lldp(self._cmd('show lldp remote_ports', 45))]

    def mac_table(self) -> list[dict]:
        return [{'vlan': e['vlan'], 'mac': e['mac'], 'port': canon(e['port'])}
                for e in P.parse_fdb(self._cmd('show fdb', 45))]

    def arp_table(self) -> list[dict]:
        return P.parse_arp(self._cmd('show arpentry', 45))

    def metrics(self) -> dict:
        # CPU, memory and traffic counters are not collected for this family yet: None, never guessed.
        return {'cpu': None, 'mem': None, 'temperature': None, 'available': True,
                'latency_ms': None, 'loss_pct': None,
                'interfaces': {i['name']: {'status': i['status'], 'in_bps': None, 'out_bps': None,
                                           'in_errors': None, 'out_errors': None}
                               for i in self.interfaces()}}

    def running_config(self) -> str:
        return self._cmd('show config current_config', 60)

    # ---- write
    def apply(self, commands: list[str]) -> str:
        outs = []
        for line in commands:
            c = ' '.join(line.split())
            if not c:
                continue
            try:
                out = self._conn().send_command(c, read_timeout=45)
            except AdapterError:
                raise
            except Exception as e:
                raise AdapterError(f'Command failed on {self.host}: {type(e).__name__}') from e
            err = P.dlink_error(out)
            if err:
                raise AdapterError(f'Device rejected "{c}": {err}')
            outs.append(out)
        return '\n'.join(outs)

    def save(self) -> str:
        try:
            out = self._conn().send_command('save', read_timeout=90)
        except AdapterError:
            raise
        except Exception as e:
            raise AdapterError(f'Save failed on {self.host}: {type(e).__name__}') from e
        if P.dlink_error(out) or not re.search(r'done|success', out, re.I):
            raise AdapterError(f'Could not confirm the save: {out.strip()[:160]}')
        return out
