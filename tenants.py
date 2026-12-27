"""Clients and tenants: the central control database and per-tenant data.

The control database (control.sqlite) holds clients, tenants, encrypted passwords and report schedules.
Each tenant's data lives in its own SQLite database: <DATA_DIR>/tenants/<id>/esc.sqlite
(physical isolation: a query for one tenant cannot read another tenant's data).
"""
import json
import os
import re
import shutil
import sqlite3
import threading
import time

import esc_db
import secretbox

CONTROL_PATH = os.path.join(esc_db.DATA_DIR, "control.sqlite")
TENANTS_DIR = os.path.join(esc_db.DATA_DIR, "tenants")
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REQUEST = threading.local()   # the web server sets REQUEST.ip per request (written to the audit log)

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenant (
    id TEXT PRIMARY KEY,               -- short ID, e.g. acme
    name TEXT NOT NULL,
    esc_user TEXT,
    esc_password_enc TEXT,             -- AES-GCM, see secretbox.py
    own_domains TEXT DEFAULT '[]',     -- JSON list
    feeds TEXT DEFAULT '["all"]',
    report_recipients TEXT DEFAULT '[]',
    report_enabled INTEGER DEFAULT 0,
    report_weekday INTEGER DEFAULT 0,  -- 0 = Monday
    report_hour INTEGER DEFAULT 7,
    report_days INTEGER DEFAULT 7,
    active INTEGER DEFAULT 1,
    collect_every INTEGER DEFAULT 5,   -- minutes between collections; 0 = manual only
    data_dir TEXT,                     -- only for a tenant moved from the old single-tenant version
    last_collect_at INTEGER, last_collect_status TEXT,
    last_report_at INTEGER, last_report_status TEXT,
    created_at INTEGER, updated_at INTEGER
);
CREATE TABLE IF NOT EXISTS report_job (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL REFERENCES tenant(id),
    name TEXT,
    period_kind TEXT DEFAULT 'days',   -- days / prev_week / prev_month
    period_days INTEGER DEFAULT 7,
    in_domains TEXT,                   -- JSON list or NULL (all)
    out_domains TEXT,
    fmt TEXT DEFAULT 'both',           -- html / pdf / both
    freq TEXT DEFAULT 'weekly',        -- daily / weekly / monthly
    weekday INTEGER DEFAULT 0,         -- 0 = Monday
    monthday INTEGER DEFAULT 1,
    hour INTEGER DEFAULT 7,
    recipients TEXT DEFAULT '[]',
    enabled INTEGER DEFAULT 1,
    lang TEXT DEFAULT 'en',            -- report language: en / hr
    next_run_at INTEGER, last_run_at INTEGER, last_status TEXT, last_files TEXT,
    created_at INTEGER, updated_at INTEGER
);
CREATE TABLE IF NOT EXISTS client (
    id TEXT PRIMARY KEY,               -- client (company); has one or more ESC and SES tenants
    name TEXT NOT NULL,
    description TEXT,
    created_at INTEGER, updated_at INTEGER
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER, actor TEXT, tenant_id TEXT, action TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS app_user (      -- console users (see auth.py)
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT, email TEXT,
    pw_hash TEXT,                          -- scrypt; NULL for users who sign in through OIDC (later)
    is_admin INTEGER DEFAULT 0,
    active INTEGER DEFAULT 1,
    kind TEXT DEFAULT 'internal',          -- internal (own staff) / external (client staff, never admin)
    auth_source TEXT DEFAULT 'local',      -- local / oidc
    oidc_sub TEXT,
    must_change_pw INTEGER DEFAULT 0,
    failed_count INTEGER DEFAULT 0, locked_until INTEGER,
    created_at INTEGER, updated_at INTEGER, last_login_at INTEGER
);
CREATE TABLE IF NOT EXISTS user_grant (    -- permission of a user on a client (all its ESC and SES tenants)
    user_id INTEGER NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL,
    role TEXT NOT NULL,                    -- read / full
    pseudo INTEGER DEFAULT 0,              -- read only: personal data masked
    PRIMARY KEY (user_id, client_id)
);
CREATE TABLE IF NOT EXISTS user_session (
    token_sha256 TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    created_at INTEGER, last_seen INTEGER, expires_at INTEGER, ip TEXT, user_agent TEXT
);
"""

COLLECT_CHOICES = (5, 30, 60, 180, 360, 720, 1440, 0)   # minutes; 0 = manual
PUBLIC_FIELDS = ("id", "client_id", "name", "esc_user", "own_domains", "feeds", "collect_every", "report_recipients", "report_enabled",
                 "report_weekday", "report_hour", "report_days", "active", "last_collect_at",
                 "last_collect_status", "last_report_at", "last_report_status", "created_at", "updated_at",
                 "retention_days")
EMAIL_RE = re.compile(r"^[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+$")
DOMAIN_RE = re.compile(r"^(?!-)[a-z0-9-]+(\.[a-z0-9-]+)+$")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,30}$")


def control():
    os.makedirs(esc_db.DATA_DIR, exist_ok=True)
    con = sqlite3.connect(CONTROL_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(SCHEMA)
    cols = {r[1] for r in con.execute("PRAGMA table_info(tenant)")}
    if "collect_every" not in cols:  # upgrade of an existing database
        con.execute("ALTER TABLE tenant ADD COLUMN collect_every INTEGER DEFAULT 5")
        con.commit()
    if "lang" not in {r[1] for r in con.execute("PRAGMA table_info(report_job)")}:
        con.execute("ALTER TABLE report_job ADD COLUMN lang TEXT DEFAULT 'en'")
        con.commit()
    if "client_id" not in {r[1] for r in con.execute("PRAGMA table_info(tenant)")}:
        con.execute("ALTER TABLE tenant ADD COLUMN client_id TEXT")
        con.commit()
    jcols = {r[1] for r in con.execute("PRAGMA table_info(report_job)")}
    if "kind" not in jcols:  # report kind: esc (per ESC tenant) / ses (Symantec Endpoint, per client)
        con.execute("ALTER TABLE report_job ADD COLUMN kind TEXT DEFAULT 'esc'")
        con.commit()
    if "client_id" not in jcols:
        con.execute("ALTER TABLE report_job ADD COLUMN client_id TEXT")
        con.commit()
    if "pseudonymize" not in jcols:   # GDPR: mask addresses and user names in the report
        con.execute("ALTER TABLE report_job ADD COLUMN pseudonymize INTEGER DEFAULT 0")
        con.commit()
    if "retention_days" not in {r[1] for r in con.execute("PRAGMA table_info(tenant)")}:
        con.execute("ALTER TABLE tenant ADD COLUMN retention_days INTEGER")   # NULL = global retention
        con.commit()
    if "ip" not in {r[1] for r in con.execute("PRAGMA table_info(audit)")}:
        con.execute("ALTER TABLE audit ADD COLUMN ip TEXT")
        con.commit()
    _migrate_clients(con)
    return con


def _migrate_clients(con):
    """An ESC tenant without a client gets a client with the same ID and name (first run of the version with clients)."""
    rows = con.execute("SELECT id, name FROM tenant WHERE client_id IS NULL OR client_id=''").fetchall()
    if not rows:
        return
    now = int(time.time())
    for r in rows:
        if not con.execute("SELECT 1 FROM client WHERE id=?", (r["id"],)).fetchone():
            con.execute("INSERT INTO client(id, name, description, created_at, updated_at) VALUES (?,?,?,?,?)",
                        (r["id"], r["name"], "", now, now))
        con.execute("UPDATE tenant SET client_id=? WHERE id=?", (r["id"], r["id"]))
        audit(con, r["id"], "migration", "ESC tenant linked to client")
    con.commit()


# ---------------- clients ----------------

def list_clients(con):
    return con.execute("SELECT * FROM client ORDER BY name").fetchall()


def get_client(con, cid):
    return con.execute("SELECT * FROM client WHERE id=?", (cid,)).fetchone()


def save_client(con, data, actor="local"):
    cid = str(data.get("id") or "").strip().lower()
    if not ID_RE.match(cid):
        return None, "Client ID: 2-31 characters, lowercase letters, digits and hyphen (e.g. acme)."
    name = str(data.get("name") or "").strip()
    if not name:
        return None, "Enter the client name."
    desc = str(data.get("description") or "").strip()[:2000]
    now = int(time.time())
    existing = get_client(con, cid)
    if data.get("is_new") and existing:
        return None, f"A client with ID '{cid}' already exists."
    if existing:
        con.execute("UPDATE client SET name=?, description=?, updated_at=? WHERE id=?", (name, desc, now, cid))
        audit(con, cid, "client updated", "", actor)
    else:
        con.execute("INSERT INTO client(id, name, description, created_at, updated_at) VALUES (?,?,?,?,?)",
                    (cid, name, desc, now, now))
        audit(con, cid, "client created", "", actor)
    con.commit()
    return get_client(con, cid), None


def delete_client(con, cid, actor="local"):
    if con.execute("SELECT COUNT(*) FROM tenant WHERE client_id=?", (cid,)).fetchone()[0]:
        return "The client has Email Security tenants. Delete them or move them to another client first."
    try:
        if con.execute("SELECT COUNT(*) FROM ses_tenant WHERE client_id=?", (cid,)).fetchone()[0]:
            return "The client has Symantec Endpoint tenants. Delete them or move them to another client first."
    except sqlite3.OperationalError:
        pass
    con.execute("DELETE FROM report_job WHERE kind='ses' AND client_id=?", (cid,))
    con.execute("DELETE FROM client WHERE id=?", (cid,))
    con.execute("DELETE FROM user_grant WHERE client_id=?", (cid,))
    audit(con, cid, "client deleted", "", actor)
    con.commit()
    return None


def audit(con, tenant_id, action, detail="", actor="local"):
    con.execute("INSERT INTO audit(ts, actor, tenant_id, action, detail, ip) VALUES (?,?,?,?,?,?)",
                (int(time.time()), actor, tenant_id, action, detail, getattr(REQUEST, "ip", None)))


def tenant_dir(t):
    return t["data_dir"] if t["data_dir"] else os.path.join(TENANTS_DIR, t["id"])


def tenant_db_path(t):
    return os.path.join(tenant_dir(t), "esc.sqlite")


def connect_tenant(t):
    return esc_db.connect(tenant_db_path(t))


def get(con, tid):
    return con.execute("SELECT * FROM tenant WHERE id=?", (tid,)).fetchone()


def list_all(con, only_active=False):
    sql = "SELECT * FROM tenant" + (" WHERE active=1" if only_active else "") + " ORDER BY name"
    return con.execute(sql).fetchall()


def public(t):
    d = {k: t[k] for k in PUBLIC_FIELDS}
    for k in ("own_domains", "feeds", "report_recipients"):
        d[k] = json.loads(d[k] or "[]")
    d["has_password"] = bool(t["esc_password_enc"])
    return d


def password(t):
    if not t["esc_password_enc"]:
        return None
    return secretbox.decrypt(t["esc_password_enc"], t["id"])


def _split(v):
    if isinstance(v, list):
        items = v
    else:
        items = re.split(r"[\s,;]+", str(v or ""))
    return [x.strip().lower() for x in items if x and x.strip()]


def save(con, data, actor="local"):
    """Creates or updates an ESC tenant. Returns (tenant_row, None) or (None, error_message)."""
    tid = str(data.get("id") or "").strip().lower()
    if not ID_RE.match(tid):
        return None, "Tenant ID: 2-31 characters, lowercase letters, digits and hyphen (e.g. acme)."
    name = str(data.get("name") or "").strip()
    if not name:
        return None, "Enter the tenant name."
    domains = _split(data.get("own_domains"))
    bad = [d for d in domains if not DOMAIN_RE.match(d)]
    if bad:
        return None, f"Invalid domain: {', '.join(bad)}"
    recips = _split(data.get("report_recipients"))
    bad = [r for r in recips if not EMAIL_RE.match(r)]
    if bad:
        return None, f"Invalid e-mail address: {', '.join(bad)}"
    feeds = _split(data.get("feeds")) or ["all"]
    try:
        weekday = int(data.get("report_weekday", 0)) % 7
        hour = min(max(int(data.get("report_hour", 7)), 0), 23)
        days = min(max(int(data.get("report_days", 7)), 1), 90)
    except (TypeError, ValueError):
        return None, "The report schedule is not valid."
    try:
        collect_every = int(data.get("collect_every", 5))
    except (TypeError, ValueError):
        collect_every = 5
    if collect_every not in COLLECT_CHOICES:
        return None, "Invalid collection frequency."
    esc_user = str(data.get("esc_user") or "").strip() or None
    now = int(time.time())
    existing = get(con, tid)
    import retention
    keep = existing["retention_days"] if existing else None
    if "retention_days" in data:   # absent = unchanged
        old_days = retention.effective_esc(existing) if existing else None
        keep, err = retention.parse_override(data.get("retention_days"), old_days, data.get("confirm_shrink"))
        if err:
            return None, err
        if keep is None and existing and existing["retention_days"] and not data.get("confirm_shrink") \
                and retention.get(con)["esc_detail"] < old_days:
            return None, retention.CONFIRM_MSG
    if data.get("is_new") and existing:
        return None, f"A tenant with ID '{tid}' already exists."
    if "is_new" in data and not data["is_new"] and not existing:
        return None, f"Tenant '{tid}' does not exist."
    client_id = str(data.get("client_id") or "").strip().lower() or (existing["client_id"] if existing else None)
    if client_id and not get_client(con, client_id):
        return None, "The selected client does not exist."
    if not client_id:   # new tenant without a client: a client with the same name
        client_id = tid if not get_client(con, tid) else None
        if client_id:
            con.execute("INSERT INTO client(id, name, description, created_at, updated_at) VALUES (?,?,?,?,?)",
                        (tid, name, "", now, now))
        else:
            client_id = tid
    fields = dict(client_id=client_id, name=name, esc_user=esc_user, own_domains=json.dumps(domains), feeds=json.dumps(feeds),
                  collect_every=collect_every,
                  report_recipients=json.dumps(recips), report_enabled=int(bool(data.get("report_enabled"))),
                  report_weekday=weekday, report_hour=hour, report_days=days,
                  active=int(data.get("active", 1) not in (0, "0", False)), retention_days=keep, updated_at=now)
    pw = data.get("esc_password")
    if pw:
        fields["esc_password_enc"] = secretbox.encrypt(str(pw), tid)
    if existing:
        sets = ", ".join(f"{k}=?" for k in fields)
        con.execute(f"UPDATE tenant SET {sets} WHERE id=?", (*fields.values(), tid))
        audit(con, tid, "tenant updated", "new password" if pw else "", actor)
    else:
        fields.update(id=tid, created_at=now)
        cols = ", ".join(fields)
        con.execute(f"INSERT INTO tenant({cols}) VALUES ({', '.join('?' * len(fields))})", tuple(fields.values()))
        audit(con, tid, "tenant created", "", actor)
    con.commit()
    return get(con, tid), None


def mark(con, tid, kind, status):
    con.execute(f"UPDATE tenant SET last_{kind}_at=?, last_{kind}_status=? WHERE id=?",
                (int(time.time()), str(status)[:300], tid))
    con.commit()


# ---------------- scheduled reports ----------------

JOB_FIELDS = ("id", "tenant_id", "name", "period_kind", "period_days", "in_domains", "out_domains", "fmt", "freq",
              "weekday", "monthday", "hour", "recipients", "enabled", "next_run_at", "last_run_at", "last_status",
              "last_files", "created_at", "updated_at", "lang", "kind", "client_id", "pseudonymize")
JOB_KINDS = ("esc", "ses")
WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
WEEKDAYS_HR = ["ponedjeljak", "utorak", "srijeda", "četvrtak", "petak", "subota", "nedjelja"]


def next_run(job, after=None):
    """Next local run time (epoch) after 'after'."""
    from datetime import datetime, timedelta
    now = datetime.fromtimestamp(after or time.time())
    cand = now.replace(minute=0, second=0, microsecond=0, hour=int(job["hour"]))
    for _ in range(400):
        ok = (job["freq"] == "daily" or (job["freq"] == "weekly" and cand.weekday() == int(job["weekday"]))
              or (job["freq"] == "monthly" and cand.day == int(job["monthday"])))
        if ok and cand > now:
            return int(cand.timestamp())
        cand += timedelta(days=1)
    return None


def job_public(j):
    d = {k: j[k] for k in JOB_FIELDS}
    for k in ("in_domains", "out_domains"):
        d[k] = json.loads(d[k]) if d[k] else None
    d["recipients"] = json.loads(d["recipients"] or "[]")
    d["last_files"] = json.loads(d["last_files"] or "[]")
    return d


def list_jobs(con, tenant_id=None, client_id=None):
    """ESC schedules of the selected ESC tenant + SES schedules of the selected client (both filters empty = all)."""
    if tenant_id or client_id:
        return con.execute("""SELECT * FROM report_job WHERE (COALESCE(kind,'esc')='esc' AND tenant_id=?)
                              OR (kind='ses' AND client_id=?) ORDER BY id""", (tenant_id or "", client_id or "")).fetchall()
    return con.execute("SELECT * FROM report_job ORDER BY id").fetchall()


def get_job(con, jid):
    return con.execute("SELECT * FROM report_job WHERE id=?", (jid,)).fetchone()


def _dom_list(v):
    if v is None:
        return None
    return json.dumps([d for d in _split(v) if DOMAIN_RE.match(d)])


def save_job(con, data, actor="local"):
    job_kind = data.get("kind") if data.get("kind") in JOB_KINDS else "esc"
    tid = str(data.get("tenant_id") or "")
    cid = str(data.get("client_id") or "")
    if job_kind == "ses":
        if not get_client(con, cid):
            return None, "Client does not exist."
        tid = ""  # the SES report is per client (all of its SES tenants)
        data = dict(data, in_domains=None, out_domains=None)
    elif not get(con, tid):
        return None, "Client does not exist."
    else:
        cid = get(con, tid)["client_id"]
    kind = data.get("period_kind") if data.get("period_kind") in ("days", "prev_week", "prev_month") else "days"
    fmt = data.get("fmt") if data.get("fmt") in ("html", "pdf", "both") else "both"
    freq = data.get("freq") if data.get("freq") in ("daily", "weekly", "monthly") else "weekly"
    recips = _split(data.get("recipients"))
    bad = [r for r in recips if not EMAIL_RE.match(r)]
    if bad:
        return None, f"Invalid e-mail address: {', '.join(bad)}"
    try:
        fields = dict(tenant_id=tid, kind=job_kind, client_id=cid, name=str(data.get("name") or "").strip()[:100] or "Report",
                      period_kind=kind, period_days=min(max(int(data.get("period_days") or 7), 1), 90),
                      in_domains=_dom_list(data.get("in_domains")), out_domains=_dom_list(data.get("out_domains")),
                      fmt=fmt, freq=freq, weekday=int(data.get("weekday") or 0) % 7,
                      monthday=min(max(int(data.get("monthday") or 1), 1), 28),
                      hour=min(max(int(data.get("hour") if data.get("hour") not in (None, "") else 7), 0), 23),
                      recipients=json.dumps(recips), enabled=int(bool(data.get("enabled", True))),
                      lang=data.get("lang") if data.get("lang") in ("en", "hr") else "en",
                      pseudonymize=int(data.get("pseudonymize") in (1, "1", True, "on")),
                      updated_at=int(time.time()))
    except (TypeError, ValueError):
        return None, "The schedule is not valid."
    fields["next_run_at"] = next_run(fields) if fields["enabled"] else None
    jid = data.get("id")
    if jid and get_job(con, int(jid)):
        sets = ", ".join(f"{k}=?" for k in fields)
        con.execute(f"UPDATE report_job SET {sets} WHERE id=?", (*fields.values(), int(jid)))
        audit(con, tid or cid, "schedule updated", fields["name"], actor)
    else:
        fields["created_at"] = fields["updated_at"]
        cols = ", ".join(fields)
        jid = con.execute(f"INSERT INTO report_job({cols}) VALUES ({', '.join('?' * len(fields))})",
                          tuple(fields.values())).lastrowid
        audit(con, tid or cid, "schedule created", fields["name"], actor)
    con.commit()
    return get_job(con, int(jid)), None


def delete_job(con, jid, actor="local"):
    j = get_job(con, jid)
    if j:
        con.execute("DELETE FROM report_job WHERE id=?", (jid,))
        audit(con, j["tenant_id"] or j["client_id"], "schedule deleted", j["name"], actor)
        con.commit()


def collect_due(t, now=None):
    """Whether the tenant is due for automatic collection (per collect_every)."""
    every = t["collect_every"] if t["collect_every"] is not None else 5
    if not every or not t["active"]:
        return False
    last = t["last_collect_at"] or 0
    return (now or time.time()) - last >= every * 60 - 30


def delete(con, tid, report_dir=None, actor="local"):
    """Deletes an ESC tenant: record, encrypted password, schedules, its database, feed cursor and reports.
    The audit entry about the deletion is kept."""
    t = get(con, tid)
    if t is None:
        return False
    d = tenant_dir(t)
    shared = os.path.exists(os.path.join(d, "ses.sqlite"))  # an SES tenant (from migration) shares the folder
    if t["data_dir"] or shared:
        # a tenant from the old version shares the root folder: only its own files are deleted
        for name in ("esc.sqlite", "esc.sqlite-wal", "esc.sqlite-shm"):
            p = os.path.join(d, name)
            if os.path.exists(p):
                os.remove(p)
        for sub in ("state", "raw"):
            shutil.rmtree(os.path.join(d, sub), ignore_errors=True)
    elif os.path.realpath(d).startswith(os.path.realpath(TENANTS_DIR) + os.sep):
        shutil.rmtree(d, ignore_errors=True)
    if report_dir:
        rd = os.path.realpath(os.path.join(report_dir, tid))
        if rd.startswith(os.path.realpath(report_dir) + os.sep):
            shutil.rmtree(rd, ignore_errors=True)
    con.execute("DELETE FROM report_job WHERE tenant_id=?", (tid,))
    con.execute("DELETE FROM tenant WHERE id=?", (tid,))
    audit(con, tid, "tenant deleted", t["name"], actor)
    con.commit()
    return True
