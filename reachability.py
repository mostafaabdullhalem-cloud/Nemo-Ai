"""Can this PC reach a device's SSH port, and if not, which step fails?

The check takes the steps a technician would take by hand: a ping, a TCP connection to the SSH port, and the
identification line an SSH server sends as soon as a client connects. It never logs in and changes nothing on the
device. The verdict names the first step that failed, so the next check is clear."""
from __future__ import annotations
import errno, ipaddress, socket
from . import discovery as disc
from . import netscan

_NO_ROUTE = {errno.EHOSTUNREACH, errno.ENETUNREACH, 10065, 10051}      # Linux and Windows codes for "no route"


def _tcp(ip: str, port: int, timeout: float) -> tuple[str, str | None]:
    """('open', banner) when the port accepts a connection. Otherwise ('refused' | 'timeout' | 'no_route' | 'error', detail)."""
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
    except ConnectionRefusedError:
        return 'refused', None
    except (TimeoutError, socket.timeout):
        return 'timeout', None
    except OSError as e:
        return ('no_route' if e.errno in _NO_ROUTE else 'error'), f'{type(e).__name__}: {e}'
    try:
        s.settimeout(timeout)
        banner = s.recv(255).decode('ascii', 'replace').split('\n')[0].strip()
    except OSError:
        banner = ''
    finally:
        s.close()
    return 'open', banner or None


def _local_network_of(ip: str) -> str | None:
    """The network of this PC that contains ip, if there is one."""
    addr = ipaddress.IPv4Address(ip)
    for n in netscan.local_networks():
        if addr in ipaddress.ip_network(n['cidr']): return n['cidr']
    return None


def check(ip: str, port: int = 22, timeout: float = 3.0) -> dict:
    """Runs the steps in order and returns the result with a verdict key (see the reach_* texts in the web UI)."""
    ipaddress.IPv4Address(ip)                       # raises ValueError when ip is not an IPv4 address
    ping = disc._ping(ip)
    tcp, detail = _tcp(ip, port, timeout)
    local = _local_network_of(ip)
    if tcp == 'open':
        verdict = 'ssh_ok' if detail and detail.startswith('SSH-') else 'not_ssh'
    elif tcp == 'refused':
        verdict = 'refused'
    elif tcp == 'no_route':
        verdict = 'no_route'
    elif tcp == 'timeout':
        verdict = 'outside' if local is None else ('filtered' if ping else 'no_reply')
    else:
        verdict = 'error'
    return {'ip': ip, 'port': port, 'ping': ping, 'tcp': tcp, 'detail': detail, 'local_network': local, 'verdict': verdict}
