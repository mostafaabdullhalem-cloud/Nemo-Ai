"""Download page for Nemo AI: a page a phone opens by scanning a QR code.

  /download            the page: a welcome line and three choices (open the web app, the Windows package, Android)
  /download/windows    the Windows package: this installation as a zip, without .env, data/, tests/ or any log
  /api/download/info   the addresses the page and the QR code use (needs the 'view' permission)

The page needs no login, because the person scanning the code may not have an account. It is meant for a trusted local
network: there is no TLS in this build, so the code points to plain http."""
from __future__ import annotations
import io, ipaddress, os, zipfile
from pathlib import Path
from flask import Blueprint, Response, jsonify, request, send_from_directory
from . import auth, config
from . import discovery as disc

bp = Blueprint('download', __name__)
ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / 'static'
PACKAGE_DIR = 'Nemo-AI'
SKIP_DIRS = {'__pycache__', '.venv', 'data', 'tests', '.git', '.pytest_cache'}
SKIP_FILES = {'.env', 'ACCOUNTS.txt'}
SKIP_SUFFIXES = ('.pyc', '.log', '.db')


def lan_address() -> str | None:
    """This PC's first private IPv4 address: the one a phone on the same network can reach."""
    for entry in disc.local_networks():
        ip = ipaddress.IPv4Address(entry['ip'])
        if ip.is_private and not ip.is_loopback and not ip.is_link_local:
            return str(ip)
    return None


def public_base_url(host_header: str = '') -> str:
    """The address phones should use: NEMO_PUBLIC_URL when set, otherwise this PC's LAN address on the server port."""
    configured = str(config.env('NEMO_PUBLIC_URL', '')).strip().rstrip('/')
    if configured: return configured
    ip = lan_address()
    if ip: return f'http://{ip}:{config.port()}'
    return f'http://{host_header or "localhost"}'


def warnings() -> list[str]:
    out = []
    if config.host() in ('127.0.0.1', 'localhost', '::1'): out.append('host_local')          # phones cannot reach it
    if not str(config.env('NEMO_PUBLIC_URL', '')).strip() and lan_address() is None: out.append('no_lan_address')
    return out


def windows_package() -> bytes:
    """The product as a zip for Windows. run.bat installs what it needs; secrets, data and developer files are left out."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        for dirpath, dirnames, filenames in os.walk(ROOT):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                if name in SKIP_FILES or name.endswith(SKIP_SUFFIXES): continue
                full = Path(dirpath) / name
                z.write(full, f'{PACKAGE_DIR}/{full.relative_to(ROOT).as_posix()}')
    return buf.getvalue()


@bp.get('/download')
def download_page():
    return send_from_directory(STATIC, 'download.html')


@bp.get('/download/windows')
def download_windows():
    return Response(windows_package(), mimetype='application/zip',
                    headers={'Content-Disposition': 'attachment; filename="Nemo-AI-Windows.zip"'})


@bp.get('/api/download/info')
@auth.require('view')
def download_info():
    base = public_base_url(request.host)
    website = str(config.env('NEMO_WEBSITE_URL', '')).strip() or f'{base}/'
    return jsonify({'download_url': f'{base}/download', 'app_url': f'{base}/', 'website_url': website,
                    'warnings': warnings()})
