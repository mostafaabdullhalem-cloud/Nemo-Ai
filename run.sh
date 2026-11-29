#!/usr/bin/env sh
# Linux / macOS launcher
cd "$(dirname "$0")" || exit 1
[ -d .venv ] || python3 -m venv .venv || exit 1
if [ ! -f .venv/.deps_ok ] || ! .venv/bin/python -c "import psutil" >/dev/null 2>&1; then
  .venv/bin/pip install -q -r requirements.txt && touch .venv/.deps_ok || exit 1
fi
[ -f .env ] || cp .env.example .env
exec .venv/bin/python run.py
