"""Login, users and permissions per client.

Roles: an admin (global) may do everything. Other users get a grant per client: "full" (manages that client: tenants,
credentials, schedules, retention, privacy, deletion, its users) or "read" (views only; optionally pseudonymised,
then addresses, user names and subjects are masked as in pseudonymised reports).

Passwords: scrypt (standard library). Sessions: random token in an HttpOnly cookie, only its SHA-256 is stored.
WATCHPOST_AUTH=off switches the login off (everyone works as an admin named "local", as in 1.0).
"""
import base64
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import threading
import time

import esc_db
from wpenv import env

COOKIE = "wp_session"
IDLE_SECONDS = int(float(env("SESSION_IDLE_HOURS", "8")) * 3600)
MAX_SECONDS = int(float(env("SESSION_MAX_HOURS", "24")) * 3600)
MIN_PASSWORD = 12
LOCK_AFTER, LOCK_SECONDS = 5, 15 * 60          # failed logins per account before it is locked, and for how long
IP_WINDOW, IP_MAX = 15 * 60, 30                # failed logins per client IP in the window
SETUP_TOKEN_PATH = os.path.join(esc_db.DATA_DIR, "setup_token")
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._@-]{1,63}$")
ROLES = ("read", "full")
KINDS = ("internal", "external")
SCRYPT = dict(n=2 ** 15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)

_fail_ip = {}             # ip -> [timestamps of failed logins]
_lock = threading.Lock()


def enabled():
    return (env("AUTH", "on") or "on").strip().lower() not in ("off", "0", "false", "no")


# ---------------- passwords ----------------

def hash_password(pw):
    salt = os.urandom(16)
    dk = hashlib.scrypt(pw.encode("utf-8"), salt=salt, **SCRYPT)
    return "scrypt$%d$%d$%d$%s$%s" % (SCRYPT["n"], SCRYPT["r"], SCRYPT["p"],
                                       base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def verify_password(pw, stored):
    try:
        kind, n, r, p, salt, dk = (stored or "").split("$")
        if kind != "scrypt":
            return False
        got = hashlib.scrypt(pw.encode("utf-8"), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                             maxmem=SCRYPT["maxmem"], dklen=len(base64.b64decode(dk)))
        return hmac.compare_digest(got, base64.b64decode(dk))
    except (ValueError, TypeError):
        return False


_DUMMY = None


def _burn(pw):
    """Same work for an unknown user name as for a wrong password (no user name probing by timing)."""
    global _DUMMY
    if _DUMMY is None:
        _DUMMY = hash_password(secrets.token_hex(8))
    verify_password(pw, _DUMMY)


def password_problem(pw, username=""):
    if not isinstance(pw, str) or len(pw) < MIN_PASSWORD:
        return f"The password must have at least {MIN_PASSWORD} characters."
    if len(pw) > 256:
        return "The password is too long."
    if username and pw.lower() == username.lower():
        return "The password must not be the user name."
    return None


# ---------------- principal ----------------

class Principal:
    """The signed-in user and their grants: {client_id: {"role": "read"|"full", "pseudo": bool}}."""

    def __init__(self, row=None, grants=None, local=False):
        self.local = local
        if local:
            self.id, self.username, self.display_name, self.is_admin = 0, "local", "local", True
            self.kind, self.must_change_pw, self.grants = "internal", False, {}
            return
        self.id = row["id"]
        self.username = row["username"]
        self.display_name = row["display_name"] or row["username"]
        self.is_admin = bool(row["is_admin"])
        self.kind = row["kind"] or "internal"
        self.must_change_pw = bool(row["must_change_pw"])
        self.grants = grants or {}

    def role(self, client_id):
        if self.is_admin:
            return "full"
        g = self.grants.get(client_id or "")
        return g["role"] if g else None

    def can(self, client_id, need="read"):
        if need == "admin":
            return self.is_admin
        r = self.role(client_id)
        return r == "full" or (r == "read" and need == "read")

    def pseudo(self, client_id):
        if self.is_admin:
            return False
        g = self.grants.get(client_id or "")
        return bool(g and g["role"] == "read" and g["pseudo"])

    def clients(self, need="read"):
        """Allowed client IDs, or None for all (admin)."""
        if self.is_admin:
            return None
        return {c for c, g in self.grants.items() if g["role"] == "full" or need == "read"}

    def public(self):
        return {"id": self.id, "username": self.username, "display_name": self.display_name, "is_admin": self.is_admin,
                "kind": self.kind, "must_change_pw": self.must_change_pw, "local": self.local,
                "grants": {c: dict(g) for c, g in self.grants.items()}}


LOCAL = Principal(local=True)


def grants_of(con, user_id):
    return {r["client_id"]: {"role": r["role"], "pseudo": bool(r["pseudo"])}
            for r in con.execute("SELECT client_id, role, pseudo FROM user_grant WHERE user_id=?", (user_id,))}


def principal(con, row):
    return Principal(row, grants_of(con, row["id"]))


# ---------------- users ----------------

def count_users(con):
    return con.execute("SELECT COUNT(*) FROM app_user").fetchone()[0]


def get_user(con, uid):
    return con.execute("SELECT * FROM app_user WHERE id=?", (uid,)).fetchone()


def get_user_by_name(con, username):
    return con.execute("SELECT * FROM app_user WHERE username=?", ((username or "").strip().lower(),)).fetchone()


def user_public(con, row, only_clients=None):
    g = grants_of(con, row["id"])
    if only_clients is not None:
        g = {c: v for c, v in g.items() if c in only_clients}
    return {"id": row["id"], "username": row["username"], "display_name": row["display_name"] or "", "email": row["email"] or "",
            "is_admin": bool(row["is_admin"]), "active": bool(row["active"]), "kind": row["kind"] or "internal",
            "must_change_pw": bool(row["must_change_pw"]), "locked": bool(row["locked_until"] and row["locked_until"] > time.time()),
            "created_at": row["created_at"], "last_login_at": row["last_login_at"],
            "grants": [{"client_id": c, "role": v["role"], "pseudo": v["pseudo"]} for c, v in sorted(g.items())]}


def create_user(con, username, password, is_admin=False, display_name="", email="", kind="internal", must_change=False):
    username = (username or "").strip().lower()
    if not USERNAME_RE.match(username):
        return None, "User name: 2-64 characters, lowercase letters, digits and . _ @ -"
    if get_user_by_name(con, username):
        return None, f"The user '{username}' already exists."
    err = password_problem(password, username)
    if err:
        return None, err
    kind = kind if kind in KINDS else "internal"
    if kind == "external" and is_admin:
        return None, "An external user cannot be an admin."
    now = int(time.time())
    uid = con.execute("""INSERT INTO app_user(username, display_name, email, pw_hash, is_admin, active, kind, auth_source,
                         must_change_pw, failed_count, created_at, updated_at) VALUES (?,?,?,?,?,1,?,'local',?,0,?,?)""",
                      (username, (display_name or "").strip()[:100], (email or "").strip()[:200], hash_password(password),
                       int(bool(is_admin)), kind, int(bool(must_change)), now, now)).lastrowid
    return get_user(con, uid), None


def set_password(con, uid, password, must_change=False):
    con.execute("UPDATE app_user SET pw_hash=?, must_change_pw=?, failed_count=0, locked_until=NULL, updated_at=? WHERE id=?",
                (hash_password(password), int(bool(must_change)), int(time.time()), uid))
    revoke_sessions(con, uid)


def set_grants(con, uid, grants, only_clients=None):
    """grants: [{client_id, role, pseudo}]. only_clients: replace grants only on these clients (others stay)."""
    if only_clients is None:
        con.execute("DELETE FROM user_grant WHERE user_id=?", (uid,))
    else:
        for c in only_clients:
            con.execute("DELETE FROM user_grant WHERE user_id=? AND client_id=?", (uid, c))
    for g in grants:
        con.execute("INSERT OR REPLACE INTO user_grant(user_id, client_id, role, pseudo) VALUES (?,?,?,?)",
                    (uid, g["client_id"], g["role"], int(bool(g.get("pseudo")) and g["role"] == "read")))


def admins(con, active_only=True):
    return con.execute("SELECT COUNT(*) FROM app_user WHERE is_admin=1" + (" AND active=1" if active_only else "")).fetchone()[0]


# ---------------- sessions ----------------

def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(con, uid, ip="", ua=""):
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    con.execute("DELETE FROM user_session WHERE expires_at<? OR last_seen<?", (now, now - IDLE_SECONDS))
    con.execute("INSERT INTO user_session(token_sha256, user_id, created_at, last_seen, expires_at, ip, user_agent) VALUES (?,?,?,?,?,?,?)",
                (_hash(token), uid, now, now, now + MAX_SECONDS, ip[:64], (ua or "")[:200]))
    con.execute("UPDATE app_user SET last_login_at=?, failed_count=0, locked_until=NULL WHERE id=?", (now, uid))
    return token


def session_user(con, token, touch=True):
    """Principal for a valid session token, otherwise None. touch=False (automatic refresh of an open page)
    does not count as activity, so an unattended console still signs out after IDLE_SECONDS."""
    if not token or len(token) > 100:
        return None
    now = int(time.time())
    s = con.execute("SELECT * FROM user_session WHERE token_sha256=?", (_hash(token),)).fetchone()
    if not s:
        return None
    if s["expires_at"] < now or s["last_seen"] < now - IDLE_SECONDS:
        con.execute("DELETE FROM user_session WHERE token_sha256=?", (s["token_sha256"],))
        con.commit()
        return None
    u = get_user(con, s["user_id"])
    if not u or not u["active"]:
        return None
    if touch and now - s["last_seen"] > 60:   # write at most once a minute
        con.execute("UPDATE user_session SET last_seen=? WHERE token_sha256=?", (now, s["token_sha256"]))
        con.commit()
    return principal(con, u)


def delete_session(con, token):
    if token:
        con.execute("DELETE FROM user_session WHERE token_sha256=?", (_hash(token),))


def revoke_sessions(con, uid, keep_token=None):
    if keep_token:
        con.execute("DELETE FROM user_session WHERE user_id=? AND token_sha256!=?", (uid, _hash(keep_token)))
    else:
        con.execute("DELETE FROM user_session WHERE user_id=?", (uid,))


def session_count(con, uid):
    return con.execute("SELECT COUNT(*) FROM user_session WHERE user_id=? AND expires_at>=? AND last_seen>=?",
                       (uid, int(time.time()), int(time.time()) - IDLE_SECONDS)).fetchone()[0]


# ---------------- login ----------------

def ip_blocked(ip):
    now = time.time()
    with _lock:
        lst = [t for t in _fail_ip.get(ip, []) if now - t < IP_WINDOW]
        _fail_ip[ip] = lst
        return len(lst) >= IP_MAX


def _ip_fail(ip):
    with _lock:
        _fail_ip.setdefault(ip, []).append(time.time())
        if len(_fail_ip) > 10000:
            _fail_ip.clear()


def login(con, username, password, ip=""):
    """Returns (user_row, None) or (None, error). The error text does not say whether the user exists."""
    bad = "Wrong user name or password."
    if ip_blocked(ip):
        return None, "Too many failed logins from this address. Try again later."
    u = get_user_by_name(con, username)
    if not u or not u["active"] or u["auth_source"] != "local":
        _burn(password or "")
        _ip_fail(ip)
        return None, bad
    now = int(time.time())
    if u["locked_until"] and u["locked_until"] > now:
        _burn(password or "")
        return None, "The account is locked after too many failed logins. Try again in 15 minutes."
    if not verify_password(password or "", u["pw_hash"]):
        _ip_fail(ip)
        n = (u["failed_count"] or 0) + 1
        lock = now + LOCK_SECONDS if n >= LOCK_AFTER else None
        con.execute("UPDATE app_user SET failed_count=?, locked_until=? WHERE id=?", (0 if lock else n, lock, u["id"]))
        return None, ("The account is locked after too many failed logins. Try again in 15 minutes." if lock else bad)
    return u, None


# ---------------- first admin ----------------

def setup_token(create=True):
    """One-time token for creating the first admin (printed in the log, kept in DATA_DIR/setup_token)."""
    try:
        with open(SETUP_TOKEN_PATH, encoding="utf-8") as fh:
            tok = fh.read().strip()
            if tok:
                return tok
    except OSError:
        pass
    if not create:
        return None
    tok = secrets.token_urlsafe(18)
    os.makedirs(os.path.dirname(SETUP_TOKEN_PATH), exist_ok=True)
    fd = os.open(SETUP_TOKEN_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(tok)
    return tok


def announce_setup(con):
    """On start: no users yet and login on -> print the setup token."""
    if not enabled() or count_users(con):
        return
    tok = setup_token()
    print("=" * 72, flush=True)
    print("Watchpost: no users yet. Open the console and create the first admin with this", flush=True)
    print(f"one-time setup token:  {tok}", flush=True)
    print(f"(also in {SETUP_TOKEN_PATH}; it is deleted once the admin exists)", flush=True)
    print("=" * 72, flush=True)


def check_setup_token(tok):
    real = setup_token(create=False)
    return bool(real and tok and hmac.compare_digest(real.encode(), str(tok).strip().encode()))


def drop_setup_token():
    try:
        os.remove(SETUP_TOKEN_PATH)
    except OSError:
        pass


# ---------------- client address ----------------

def _nets(v):
    out = []
    for x in (v or "").split(","):
        x = x.strip()
        if x:
            try:
                out.append(ipaddress.ip_network(x, strict=False))
            except ValueError:
                pass
    return out


TRUSTED_PROXIES = _nets(env("TRUSTED_PROXIES", ""))


def client_ip(remote, forwarded_for):
    """The peer address; X-Forwarded-For only when the peer is a trusted proxy (WATCHPOST_TRUSTED_PROXIES)."""
    try:
        peer = ipaddress.ip_address(remote)
    except ValueError:
        return remote or ""
    if forwarded_for and any(peer in n for n in TRUSTED_PROXIES):
        last = forwarded_for.split(",")[-1].strip()
        try:
            return str(ipaddress.ip_address(last))
        except ValueError:
            pass
    return str(peer)


# ---------------- pseudonymised responses ----------------

_EMAIL = re.compile(r"([A-Za-z0-9._%+\-']+)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")
ADDR_KEYS = {"env_from", "env_to", "sender", "recipient", "recipients", "hdr_from", "from", "to", "rcpt", "mail_from", "email"}
USER_KEYS = {"user_name", "user", "username"}
HIDE_KEYS = {"subject"}
PATH_KEYS = {"file_path", "path"}
DROP_KEYS = {"raw", "payload"}


def _mask_local(m):
    local = m.group(1)
    return f"{local[:1]}***@{m.group(2)}"


def _mask_user(v):
    if not isinstance(v, str) or not v or v == "-":
        return v
    if "\\" in v:
        dom, name = v.rsplit("\\", 1)
        return f"{dom}\\{name[:1]}***"
    if "@" in v:
        return _EMAIL.sub(_mask_local, v)
    return v[:1] + "***"


def _mask_path(v):
    if not isinstance(v, str):
        return v
    return re.sub(r"(?i)([\\/](?:users|home|documents and settings)[\\/])[^\\/]+", r"\1***", v)


def mask(obj, key=None, parent=None):
    """Masks personal data in an API response for a pseudonymised read user (same rules as pseudonymised reports:
    addresses and user names masked, subjects hidden, user folders in paths masked, raw events left out)."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            lk = str(k).lower()
            if lk in DROP_KEYS:
                out[k] = None
            elif lk in HIDE_KEYS and v:
                out[k] = "(hidden)"
            elif lk in USER_KEYS:
                out[k] = _mask_user(v) if isinstance(v, str) else mask(v, lk)
            elif lk in PATH_KEYS:
                out[k] = _mask_path(v) if isinstance(v, str) else mask(v, lk)
            elif lk == "k" and key == "users":   # top lists: SES users (ESC addresses are masked as text)
                out[k] = _mask_user(v)
            else:
                out[k] = mask(v, lk, key)
        return out
    if isinstance(obj, list):
        return [mask(x, key, parent) for x in obj]
    if isinstance(obj, str):
        if key in USER_KEYS:
            return _mask_user(obj)
        return _EMAIL.sub(_mask_local, obj)
    return obj
