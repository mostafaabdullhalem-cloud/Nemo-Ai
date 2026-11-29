"""READ-ONLY switch discovery probe. It prints interface, neighbor, MAC and ARP data; it never writes device config."""
from __future__ import annotations
import argparse
import getpass
import sys

COMMANDS = {
    'cisco_ios': ['show version', 'show ip interface brief', 'show cdp neighbors detail',
                  'show lldp neighbors detail', 'show mac address-table dynamic', 'show ip arp'],
    'hp_comware': ['display version', 'display ip interface brief', 'display lldp neighbor-information verbose',
                   'display mac-address', 'display arp'],
    'dlink_ds': ['show switch', 'show ports', 'show lldp remote_ports', 'show fdb', 'show arpentry'],
}


def collect(connection, driver: str) -> list[tuple[str, str]]:
    """Run only the selected driver's fixed read-only discovery commands."""
    if driver not in COMMANDS:
        raise ValueError('Unsupported read-only probe driver.')
    return [(command, connection.send_command(command, read_timeout=60)) for command in COMMANDS[driver]]


def main() -> int:
    parser = argparse.ArgumentParser(description='Read-only network discovery probe for a test switch')
    parser.add_argument('--host', required=True)
    parser.add_argument('--user', required=True)
    parser.add_argument('--driver', default='cisco_ios', choices=sorted(COMMANDS))
    parser.add_argument('--port', type=int, default=22)
    args = parser.parse_args()
    try:
        from netmiko import ConnectHandler
    except ImportError:
        print('Netmiko is required: install requirements.txt', file=sys.stderr)
        return 1
    password = getpass.getpass('SSH password (not stored): ')
    try:
        with ConnectHandler(device_type=args.driver, host=args.host, username=args.user,
                            password=password, port=args.port, conn_timeout=12) as connection:
            print(f'Read-only discovery data from {args.host} ({args.driver})')
            for command, output in collect(connection, args.driver):
                print(f'\n===== {command} =====\n{output}')
    except Exception as exc:
        print(f'Probe failed: {type(exc).__name__}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
