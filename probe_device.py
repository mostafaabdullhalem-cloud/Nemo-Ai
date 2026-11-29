"""READ-ONLY probe of a REAL switch: runs display/show commands and saves the raw output to a file.

Why: the Comware and Cisco parsers were written from the documented command format and tested on sample text.
Run this once against your own switch, then send the output file to the developer so the parsers can be checked
against the real device.  It never sends configuration commands.

Usage:
  python tools/probe_device.py --host 10.0.0.2 --user admin --driver hp_comware
  python tools/probe_device.py --host 10.0.0.1 --user admin --driver cisco_ios --out docs/probe_core.txt
The password is asked for interactively; it is not stored and not put on the command line."""
import argparse, datetime, getpass, sys

COMMANDS = {
    'dlink_ds': ['show switch', 'show vlan', 'show ports', 'show fdb', 'show lldp remote_ports',
                 'show arpentry', 'show config current_config'],
    'hp_comware': ['display version', 'display current-configuration', 'display interface brief',
                   'display ip interface brief', 'display vlan', 'display lldp neighbor-information verbose',
                   'display mac-address', 'display arp', 'display cpu-usage', 'display memory'],
    'cisco_ios': ['show version', 'show running-config', 'show ip interface brief', 'show vlan brief',
                  'show interfaces status', 'show cdp neighbors detail', 'show lldp neighbors detail',
                  'show mac address-table dynamic', 'show ip arp', 'show processes cpu', 'show processes memory'],
}


def main():
    ap = argparse.ArgumentParser(description='Read-only probe of a real switch')
    ap.add_argument('--host', required=True)
    ap.add_argument('--user', required=True)
    ap.add_argument('--driver', default='hp_comware', choices=sorted(COMMANDS))
    ap.add_argument('--port', type=int, default=22)
    ap.add_argument('--out')
    a = ap.parse_args()
    try:
        from netmiko import ConnectHandler
    except ImportError:
        print('Netmiko is required: pip install netmiko'); sys.exit(1)
    pw = getpass.getpass('SSH password (not stored): ')
    out = a.out or f'probe_{a.host}_{datetime.date.today()}.txt'
    with ConnectHandler(device_type=a.driver, host=a.host, username=a.user, password=pw, port=a.port, conn_timeout=12) as c:
        with open(out, 'w', encoding='utf-8') as f:
            f.write(f'# Nemo probe  driver={a.driver}  host={a.host}  {datetime.datetime.now().isoformat()}\n')
            f.write('# READ-ONLY commands only. Please send this file to the developer.\n')
            for cmd in COMMANDS[a.driver]:
                f.write(f'\n\n===== {cmd} =====\n')
                try:
                    f.write(c.send_command(cmd, read_timeout=60))
                except Exception as e:
                    f.write(f'[error: {type(e).__name__}]')
    print('written', out)


if __name__ == '__main__':
    main()
