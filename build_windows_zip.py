#!/usr/bin/env python3
"""Make the Windows package (Nemo-AI-Windows.zip): the product, ready to unzip and start with run.bat.
Secrets (.env), data, logs, tests, caches and git history are left out."""
import argparse, pathlib, sys, zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SKIP_DIRS = {'.git', '.github', '__pycache__', 'data', 'logs', 'tests', 'site', '_site', 'dist', 'outputs', '.venv', 'venv'}
SKIP_NAMES = {'.env', '.DS_Store', 'Thumbs.db'}
SKIP_SUFFIXES = {'.pyc', '.pyo', '.db', '.sqlite', '.sqlite3', '.log'}


def package_files():
    for p in sorted(ROOT.rglob('*')):
        rel = p.relative_to(ROOT)
        if not p.is_file() or any(part in SKIP_DIRS for part in rel.parts):
            continue
        if p.name in SKIP_NAMES or p.suffix in SKIP_SUFFIXES:
            continue
        yield p, rel


def build(out: pathlib.Path) -> int:
    out.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
        for p, rel in package_files():
            z.write(p, f'Nemo-AI/{rel.as_posix()}')
            count += 1
    return count


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--out', default='dist/Nemo-AI-Windows.zip')
    a = ap.parse_args()
    n = build(pathlib.Path(a.out).resolve())
    if not any(rel.name == 'run.bat' for _, rel in package_files()):
        print('run.bat is missing from the package'); sys.exit(1)
    print(f'Windows package: {a.out} ({n} files)')
