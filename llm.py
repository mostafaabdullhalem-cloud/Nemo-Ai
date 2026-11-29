"""Language models for Nemo AI: two local tiers and one global tier, used in that order.

  1. local rules   always on, no network (nemo/ai.py rule_extract)
  2. local model   Ollama on this PC (OLLAMA_URL, OLLAMA_MODEL); tasks and free-text answers
  3. global model  any OpenAI-compatible cloud API (NEMO_GLOBAL_AI_URL, NEMO_GLOBAL_AI_KEY, NEMO_GLOBAL_AI_MODEL).
                   Free-text answers only, and only when the local tiers cannot answer. It never sees the device
                   inventory: every prompt is redacted first (addresses, MAC addresses, device names, e-mail addresses
                   and secrets are replaced). It cannot create tasks or change anything; its answer is shown as text.

Safety rules of this module:
  - a remote global API must use https (the key must never travel in clear text); plain http is accepted for
    localhost only, for a local gateway;
  - the key is read from the environment only; it is never stored, logged, or returned by the API;
  - failures are recorded by exception type only, never with the request or the key.
"""
from __future__ import annotations
import json, re, urllib.error, urllib.parse, urllib.request
from . import config, db

LOCAL_HOSTS = ('localhost', '127.0.0.1', '::1')
MAX_PROMPT = 1500          # characters sent to the global model, after redaction
MAX_ANSWER = 1500          # characters shown from the global model
MAX_RESPONSE = 64 * 1024   # bytes read from the global model

_IPV4 = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b')
_MAC = re.compile(r'\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b|\b[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\b')
_EMAIL = re.compile(r'\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b')
_SECRET = re.compile(r'(password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*\S+', re.I)
_LONG = re.compile(r'\b[A-Za-z0-9_\-]{32,}\b')
_CONTROL = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')


def settings() -> dict:
    return {'url': str(config.env('NEMO_GLOBAL_AI_URL', '')).strip().rstrip('/'),
            'key': str(config.env('NEMO_GLOBAL_AI_KEY', '')).strip(),
            'model': str(config.env('NEMO_GLOBAL_AI_MODEL', 'llama-3.1-8b-instant')).strip(),
            'timeout': max(5, min(60, int(config.env('NEMO_GLOBAL_AI_TIMEOUT', 20, int))))}


def secure_url(url: str) -> bool:
    """https always; plain http only for this machine (a local gateway)."""
    u = urllib.parse.urlsplit(url)
    return u.scheme == 'https' or (u.scheme == 'http' and u.hostname in LOCAL_HOSTS)


def global_configured() -> bool:
    s = settings()
    return bool(s['url'] and s['key'] and s['model'] and secure_url(s['url']))


def redact(text: str, names=()) -> str:
    """Replace everything that identifies this network before a prompt leaves the machine."""
    out = _CONTROL.sub(' ', str(text or ''))
    out = _EMAIL.sub('[email]', out)
    out = _SECRET.sub(lambda m: f'{m.group(1)}=[removed]', out)
    out = _MAC.sub('[mac]', out)
    out = _IPV4.sub('[address]', out)
    for n in sorted({str(x) for x in names if x}, key=len, reverse=True):
        out = re.sub(re.escape(n), '[device]', out, flags=re.I)
    out = _LONG.sub('[token]', out)
    return out[:MAX_PROMPT]


def status(local_running: bool) -> dict:
    s = settings()
    return {
        'rules': {'tier': 1, 'kind': 'local', 'available': True},
        'local_model': {'tier': 2, 'kind': 'local', 'available': bool(local_running), 'model': str(config.env('OLLAMA_MODEL', 'qwen2.5:3b'))},
        'global_model': {'tier': 3, 'kind': 'global', 'configured': global_configured(), 'key_set': bool(s['key']),
                         'host': urllib.parse.urlsplit(s['url']).hostname or '' if s['url'] else '', 'model': s['model'],
                         'secure': secure_url(s['url']) if s['url'] else False},
    }


def global_text(prompt: str, names=()) -> str | None:
    """A plain-text answer from the global model, or None. The prompt is redacted before it is sent."""
    s = settings()
    if not (s['url'] and s['key'] and s['model']):
        return None
    if not secure_url(s['url']):
        db.audit('system', 'global_ai_refused', 'the global AI address is not https; nothing was sent', 'warning')
        return None
    body = {'model': s['model'], 'temperature': 0.2, 'max_tokens': 400,
            'messages': [{'role': 'system', 'content': 'You are Nemo AI, a network assistant. Answer briefly and plainly. '
                                                       'You cannot run commands, change devices or approve anything.'},
                         {'role': 'user', 'content': redact(prompt, names)}]}
    req = urllib.request.Request(s['url'] + '/chat/completions', json.dumps(body).encode(),
                                 {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + s['key'], 'User-Agent': 'NemoAI'})
    try:
        with urllib.request.urlopen(req, timeout=s['timeout']) as r:
            data = json.loads(r.read(MAX_RESPONSE))
        text = str(data['choices'][0]['message']['content'])
    except Exception as e:
        db.audit('system', 'global_ai_error', f'{type(e).__name__}', 'warning')
        return None
    text = _CONTROL.sub(' ', text).strip()[:MAX_ANSWER]
    return text or None
