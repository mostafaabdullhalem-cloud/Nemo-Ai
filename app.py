"""Flask application factory + background scheduler."""
from __future__ import annotations
import ipaddress, os, threading, time
from pathlib import Path
from flask import Flask, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException
from . import auth, config, db, incidents, monitoring, netscan, portwatch, VERSION

STATIC = Path(__file__).resolve().parent.parent / 'static'
_started = False


def _host_ok(host_header: str) -> bool:
    h = host_header.rsplit(':', 1)[0] if not host_header.startswith('[') else host_header.split(']')[0] + ']'
    h = h.strip('[]').lower()
    if h in ('localhost', '127.0.0.1', '::1'): return True
    extra = {x.strip().lower() for x in os.getenv('NEMO_ALLOWED_HOSTS', '').split(',') if x.strip()}
    if h in extra: return True
    try: ipaddress.ip_address(h); return True          # IP-literal hosts cannot be DNS-rebinding targets
    except ValueError: return False


def create_app(testing: bool = False) -> Flask:
    config.load_env_file()
    app = Flask(__name__, static_folder=None)
    app.config['MAX_CONTENT_LENGTH'] = 1_000_000
    db.init_db()
    from .api import bp
    app.register_blueprint(bp)
    from .download import bp as download_bp
    app.register_blueprint(download_bp)

    @app.before_request
    def guard():
        if not _host_ok(request.host): return jsonify(error='Host not allowed.'), 400
        if request.path.startswith('/api/') and request.endpoint != 'api.stream':
            if not auth.limiter.hit(f'api|{request.remote_addr}', 900, 60): return jsonify(error='Rate limit exceeded.'), 429

    @app.after_request
    def headers(r):
        r.headers['X-Content-Type-Options'] = 'nosniff'; r.headers['X-Frame-Options'] = 'DENY'; r.headers['Referrer-Policy'] = 'no-referrer'
        r.headers['Content-Security-Policy'] = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
        if request.path.startswith('/api/'): r.headers['Cache-Control'] = 'no-store'
        return r

    @app.errorhandler(Exception)
    def handle(e):
        if isinstance(e, HTTPException): return jsonify(error=e.description), e.code
        db.audit('system', 'server_error', f'{type(e).__name__} on {request.path}', 'error')
        return jsonify(error='Internal server error.'), 500

    @app.get('/')
    def index(): return send_from_directory(STATIC, 'index.html')

    @app.get('/<path:name>')
    def static_files(name):
        if name.startswith('api/'): return jsonify(error='Not found.'), 404
        return send_from_directory(STATIC, name)

    if not testing: bootstrap()
    return app


def bootstrap() -> None:
    created = auth.bootstrap_accounts()
    if created:
        f = config.data_dir() / 'ACCOUNTS.txt'
        f.write_text(auth.accounts_text(created, 'built-in accounts (first run)'), encoding='utf-8')
        try: os.chmod(f, 0o600)
        except OSError: pass
        print('\n' + '=' * 64 + '\n  First run - built-in accounts (shown once)\n'
              f"  admin : {created['admin']}     <- full control, approves changes\n"
              f"  user  : {created['user']}     <- plans work, cannot approve\n"
              f'  Also saved to {f}\n' + '=' * 64 + '\n')


_stop = threading.Event()
_thread: threading.Thread | None = None


def start_background() -> None:
    """Start the scheduler (incident deadlines every 2 s, monitoring every NEMO_POLL_INTERVAL s). Idempotent."""
    global _started, _thread
    if _started and _thread is not None and _thread.is_alive(): return
    _started = True; _stop.clear()

    def loop():
        last_poll = 0.0
        last_watch = time.time()          # the first port check comes one interval after start-up
        last_net = 0.0                    # the first look at authorised networks comes right after start-up
        while not _stop.is_set():
            try:
                incidents.check_deadlines()
                if time.time() - last_poll >= config.poll_interval(): monitoring.poll_all(); last_poll = time.time()
            except Exception as e:
                try: db.audit('system', 'scheduler_error', type(e).__name__, 'error')
                except Exception: pass
            if time.time() - last_watch >= config.port_watch_interval():
                last_watch = time.time()
                try: portwatch.watch('system')
                except Exception as e:
                    try: db.audit('system', 'port_watch_error', type(e).__name__, 'error')
                    except Exception: pass
            if config.auto_discover_networks() and time.time() - last_net >= 60:
                last_net = time.time()
                netscan.start_auto_scan('system')
            _stop.wait(2)
    _thread = threading.Thread(target=loop, daemon=True, name='nemo-scheduler'); _thread.start()


def stop_background() -> None:
    global _started
    _stop.set(); _started = False
    if _thread is not None: _thread.join(timeout=10)
