"""Authentication, RBAC, credential encryption, rate limiting."""
from __future__ import annotations
import base64, hashlib, hmac, os, re, secrets, threading, time
from collections import defaultdict, deque
from functools import wraps
import jwt
from cryptography.fernet import Fernet, InvalidToken
from flask import g, jsonify, request
from . import config, db

_keys: dict[str, bytes] = {}
_revoked: set[str] = set()
_lock = threading.Lock()
USERNAME_RE = re.compile(r'^[A-Za-z0-9_.-]{3,32}$')


# ---------- keys & encryption ----------
def reset_keys() -> None:
    _keys.clear(); _revoked.clear()


def _key_file(name: str, make) -> bytes:
    if name in _keys:
        return _keys[name]
    p = config.data_dir() / name
    if p.exists():
        k = p.read_bytes()
    else:
        k = make()
        p.write_bytes(k)
        try: os.chmod(p, 0o600)
        except OSError: pass
    _keys[name] = k
    return k


def _jwt_secret() -> bytes:
    env_key = os.getenv('NEMO_SECRET_KEY')
    return env_key.encode() if env_key else _key_file('secret.key', lambda: secrets.token_bytes(48))


def _fernet() -> Fernet:
    return Fernet(_key_file('fernet.key', Fernet.generate_key))


def encrypt_text(s: str) -> bytes:
    return _fernet().encrypt(s.encode('utf-8'))


def decrypt_text(b: bytes) -> str:
    try:
        return _fernet().decrypt(bytes(b)).decode('utf-8')
    except InvalidToken as e:
        raise ValueError('stored secret cannot be decrypted (wrong data/fernet.key?)') from e


# ---------- passwords ----------
def hash_password(pw: str) -> str:
    it = config.pbkdf2_iterations()
    salt = secrets.token_bytes(16)
    h = hashlib.pbkdf2_hmac('sha256', pw.encode('utf-8'), salt, it)
    return f'pbkdf2${it}${salt.hex()}${h.hex()}'


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, it, salt, h = stored.split('$')
        calc = hashlib.pbkdf2_hmac('sha256', pw.encode('utf-8'), bytes.fromhex(salt), int(it))
        return hmac.compare_digest(calc.hex(), h)
    except (ValueError, TypeError):
        return False


_DUMMY = None


def password_problem(pw: str, username: str = '') -> str | None:
    if len(pw) < 10: return 'Password must be at least 10 characters.'
    if username and username.lower() in pw.lower(): return 'Password must not contain the username.'
    if pw.lower() in ('password123', '1234567890', 'qwertyuiop'): return 'Password is too common.'
    if len(set(pw)) < 5: return 'Password is too repetitive.'
    return None


# ---------- users ----------
def create_user(username: str, password: str, role: str) -> dict:
    if not USERNAME_RE.match(username or ''): raise ValueError('Username must be 3-32 chars: letters, digits, . _ -')
    p = password_problem(password, username)
    if p: raise ValueError(p)
    if not db.row('SELECT 1 FROM roles WHERE name=?', (role,)): raise ValueError('Unknown role.')
    if db.row('SELECT 1 FROM users WHERE username=?', (username,)): raise ValueError('Username already exists.')
    uid = db.uid()
    db.run('INSERT INTO users(id,username,password_hash,role,active,created_at) VALUES(?,?,?,?,1,?)',
           (uid, username, hash_password(password), role, db.now()))
    return {'id': uid, 'username': username, 'role': role}


def public_user(u: dict) -> dict:
    return {k: u[k] for k in ('id', 'username', 'role', 'active', 'created_at', 'last_login')}


# ---------- built-in accounts ----------
BUILTIN = {'admin': ('super_admin', 'NEMO_ADMIN_PASSWORD', 'full control, approves changes'),
           'user': ('operator', 'NEMO_USER_PASSWORD', 'plans work and runs approved tasks, cannot approve')}


def _random_password(username: str) -> str:
    for _ in range(50):
        pw = secrets.token_urlsafe(12)
        if not password_problem(pw, username):
            return pw
    raise RuntimeError('could not generate a password')


def bootstrap_accounts() -> dict | None:
    """First run only (no users yet): creates 'admin' (super_admin) and 'user' (operator).
    A password comes from NEMO_ADMIN_PASSWORD / NEMO_USER_PASSWORD when it passes the policy, otherwise it is random.
    Returns {username: password} to show once, or None when accounts already exist."""
    if db.row('SELECT 1 FROM users LIMIT 1'):
        return None
    created = {}
    for name, (role, env_name, _note) in BUILTIN.items():
        pw = os.getenv(env_name) or None
        problem = password_problem(pw, name) if pw else None
        if problem:
            print(f'WARNING: {env_name} was rejected ({problem}) - a random password is used instead.')
            pw = None
        pw = pw or _random_password(name)
        create_user(name, pw, role)
        created[name] = pw
    db.audit('system', 'bootstrap', 'Initial accounts created: admin (super_admin), user (operator)')
    return created


def bootstrap_admin() -> str | None:
    """Compatibility wrapper: the admin password when accounts were just created, else None."""
    created = bootstrap_accounts()
    return created['admin'] if created else None


def reset_password(username: str, password: str | None = None) -> str:
    """Set a new password for an existing account: the given one, or a random one.
    Bumps the password version, so every token issued before the change is refused.
    Raises ValueError when the given password fails the policy."""
    u = db.row('SELECT id FROM users WHERE username=?', (username,))
    if not u:
        raise LookupError(f'No account named {username!r}.')
    if password is not None:
        problem = password_problem(password, username)
        if problem:
            raise ValueError(problem)
    pw = password if password is not None else _random_password(username)
    db.run('UPDATE users SET password_hash=?, pw_version=pw_version+1 WHERE id=?', (hash_password(pw), u['id']))
    db.audit('system', 'password_reset', f'{username}: password changed; existing sessions ended', 'warning')
    return pw


def accounts_text(passwords: dict, title: str) -> str:
    lines = [f'Nemo AI - {title}', f'Time: {db.now()}', '']
    for name, pw in passwords.items():
        note = BUILTIN.get(name, (None, None, ''))[2]
        lines += [f'{name}  ({note})' if note else name, f'  password: {pw}', '']
    lines += ['To change them: set NEMO_ADMIN_PASSWORD / NEMO_USER_PASSWORD in .env, then run tools/reset_passwords.py',
              'Delete this file once you have noted the passwords.']
    return '\n'.join(lines) + '\n'


def perms_for(role: str) -> list[str]:
    r = db.row('SELECT permissions FROM roles WHERE name=?', (role,))
    return db.jl(r['permissions'], []) if r else []


# ---------- tokens ----------
def issue_token(user: dict) -> str:
    now = int(time.time())
    return jwt.encode({'sub': user['id'], 'usr': user['username'], 'role': user['role'], 'iat': now,
                       'exp': now + config.token_ttl_minutes() * 60, 'jti': secrets.token_hex(8), 'pwv': int(user.get('pw_version') or 0)}, _jwt_secret(), algorithm='HS256')


def revoke(jti: str) -> None:
    with _lock: _revoked.add(jti)


def _decode(tok: str) -> dict | None:
    try:
        claims = jwt.decode(tok, _jwt_secret(), algorithms=['HS256'])
    except jwt.PyJWTError:
        return None
    return None if claims.get('jti') in _revoked else claims


def current_user() -> dict | None:
    h = request.headers.get('Authorization', '')
    if not h.startswith('Bearer '): return None
    claims = _decode(h[7:].strip())
    if not claims: return None
    u = db.row('SELECT * FROM users WHERE id=?', (claims['sub'],))
    if not u or not u['active']: return None
    if int(claims.get('pwv', 0)) != int(u.get('pw_version') or 0): return None   # password changed after this token was issued
    u['perms'] = perms_for(u['role']); u['jti'] = claims['jti']
    return u


def require(perm: str | None = None):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **k):
            u = current_user()
            if not u: return jsonify(error='Authentication required.'), 401
            if perm and not can(u, perm):
                return jsonify(error=f"Your role ({u['role']}) is not allowed to do this."), 403
            g.user = u
            return fn(*a, **k)
        return wrapper
    return deco


def can(user: dict, perm: str) -> bool:
    return perm in user['perms'] or user['role'] == 'super_admin'


# ---------- rate limiting ----------
class RateLimiter:
    def __init__(self): self.h: dict = defaultdict(deque); self.l = threading.Lock()

    def hit(self, key: str, limit: int, window: int) -> bool:
        """Record a hit; True if still within the limit."""
        t = time.monotonic()
        with self.l:
            q = self.h[key]
            while q and t - q[0] > window: q.popleft()
            q.append(t)
            return len(q) <= limit

    def count(self, key: str, window: int) -> int:
        t = time.monotonic()
        with self.l:
            q = self.h[key]
            while q and t - q[0] > window: q.popleft()
            return len(q)

    def clear(self, key: str) -> None:
        with self.l: self.h.pop(key, None)

    def reset(self) -> None:
        with self.l: self.h.clear()


limiter = RateLimiter()
LOGIN_MAX, LOGIN_WINDOW = 5, 300


def login(username: str, password: str, ip: str) -> tuple[dict | None, str | None]:
    key = f'login|{ip}|{(username or "").lower()}'
    if limiter.count(key, LOGIN_WINDOW) >= LOGIN_MAX:
        db.audit(username or '?', 'login_locked', 'Too many failed attempts', 'warning', ip)
        return None, 'Too many failed attempts. Try again in a few minutes.'
    u = db.row('SELECT * FROM users WHERE username=?', (username or '',))
    ok = verify_password(password or '', u['password_hash'] if u else 'pbkdf2$1$00$00')
    if not (u and ok and u['active']):
        limiter.hit(key, LOGIN_MAX, LOGIN_WINDOW)
        db.audit(username or '?', 'login_failed', 'Invalid credentials', 'warning', ip)
        return None, 'Invalid username or password.'
    limiter.clear(key)
    db.run('UPDATE users SET last_login=? WHERE id=?', (db.now(), u['id']))
    db.audit(u['username'], 'login', 'Login successful', 'info', ip)
    return u, None
