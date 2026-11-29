"""Nemo AI 3.1 launcher."""
import logging, sys
from nemo import VERSION, config
from nemo.app import create_app, start_background

if __name__ == '__main__':
    config.load_env_file()
    app = create_app()
    start_background()
    host, port = config.host(), config.port()
    print(f'Nemo AI {VERSION} - http://{"localhost" if host in ("127.0.0.1", "0.0.0.0") else host}:{port}   (Ctrl+C to stop)')
    print('Real devices only: add your switches in the web UI (Devices -> Add an SSH-managed switch).')
    if host != '127.0.0.1': print('WARNING: listening on the network. Use only on a trusted LAN.')
    logging.getLogger('werkzeug').setLevel(logging.WARNING)            # keep the console readable (audit log has the details)
    from werkzeug.serving import run_simple
    run_simple(host, port, app, threaded=True, use_reloader=False)
