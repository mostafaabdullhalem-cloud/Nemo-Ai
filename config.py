"""Server-side configuration. Values come from environment / .env (owner-controlled).
Nothing here is ever returned by the API (no AI keys in customer settings)."""
from __future__ import annotations
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_env_file(path: Path | None = None) -> None:
    p = path or ROOT / '.env'
    if not p.exists():
        return
    for line in p.read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        k, v = line.split('=', 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def env(name: str, default, cast=str):
    raw = os.getenv(name)
    if raw is None or raw == '':
        return default
    try:
        return cast(raw)
    except (TypeError, ValueError):
        return default


def data_dir() -> Path:
    d = Path(env('NEMO_DATA_DIR', str(ROOT / 'data')))
    d.mkdir(parents=True, exist_ok=True)
    return d


def host() -> str: return env('NEMO_HOST', '127.0.0.1')
def port() -> int: return env('NEMO_PORT', 8000, int)
def incident_timeout() -> int: return max(1, env('NEMO_INCIDENT_TIMEOUT', 30, int))   # auto-response window: 30 s
def poll_interval() -> int: return env('NEMO_POLL_INTERVAL', 10, int)
def port_watch_interval() -> int: return max(5, env('NEMO_PORT_WATCH_INTERVAL', 30, int))   # seconds between MAC-table reads
def auto_discover_networks() -> bool: return env('NEMO_AUTO_DISCOVER', '1') not in ('0', 'false', 'no')   # scan AUTHORISED networks by itself
def network_scan_interval() -> int: return max(60, env('NEMO_NETWORK_SCAN_INTERVAL', 900, int))         # seconds between scans of one network
def token_ttl_minutes() -> int: return env('NEMO_TOKEN_TTL_MIN', 480, int)
def pbkdf2_iterations() -> int: return env('NEMO_PBKDF2_ITER', 390_000, int)
