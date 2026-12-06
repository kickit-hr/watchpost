"""Klijenti (tenanti): središnja kontrolna baza i podaci po klijentu.

Kontrolna baza (control.sqlite) drži popis klijenata, šifrirane lozinke i raspored izvještaja.
Podaci svakog klijenta su u zasebnoj SQLite bazi: <DATA_DIR>/tenants/<id>/esc.sqlite
(fizička izolacija: upit za jednog klijenta ne može dohvatiti tuđe podatke).
"""
import json
import os
import re
import shutil
import sqlite3
import time

import esc_db
import secretbox

CONTROL_PATH = os.path.join(esc_db.DATA_DIR, "control.sqlite")
TENANTS_DIR = os.path.join(esc_db.DATA_DIR, "tenants")
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenant (
    id TEXT PRIMARY KEY,               -- kratka oznaka, npr. acme
    name TEXT NOT NULL,
    esc_user TEXT,
    esc_password_enc TEXT,             -- AES-GCM, vidi secretbox.py
    own_domains TEXT DEFAULT '[]',     -- JSON lista
    feeds TEXT DEFAULT '["all"]',
    report_recipients TEXT DEFAULT '[]',
    report_enabled INTEGER DEFAULT 0,
    report_weekday INTEGER DEFAULT 0,  -- 0 = ponedjeljak
    report_hour INTEGER DEFAULT 7,
    report_days INTEGER DEFAULT 7,
    active INTEGER DEFAULT 1,
    collect_every INTEGER DEFAULT 5,   -- minuta između dohvaćanja; 0 = samo ručno
    data_dir TEXT,                     -- samo za klijenta preseljenog iz stare jednokorisničke verzije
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
    in_domains TEXT,                   -- JSON lista ili NULL (sve)
    out_domains TEXT,
    fmt TEXT DEFAULT 'both',           -- html / pdf / both
    freq TEXT DEFAULT 'weekly',        -- daily / weekly / monthly
    weekday INTEGER DEFAULT 0,         -- 0 = ponedjeljak
    monthday INTEGER DEFAULT 1,
    hour INTEGER DEFAULT 7,
    recipients TEXT DEFAULT '[]',
    enabled INTEGER DEFAULT 1,
    lang TEXT DEFAULT 'en',            -- jezik izvještaja: en / hr
    next_run_at INTEGER, last_run_at INTEGER, last_status TEXT, last_files TEXT,
    created_at INTEGER, updated_at INTEGER
);
CREATE TABLE IF NOT EXISTS client (
    id TEXT PRIMARY KEY,               -- klijent (tvrtka); ima jedan ili više ESC i SES tenanata
    name TEXT NOT NULL,
    description TEXT,
    created_at INTEGER, updated_at INTEGER
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER, actor TEXT, tenant_id TEXT, action TEXT, detail TEXT
);
"""

COLLECT_CHOICES = (5, 30, 60, 180, 360, 720, 1440, 0)   # minuta; 0 = ručno
PUBLIC_FIELDS = ("id", "client_id", "name", "esc_user", "own_domains", "feeds", "collect_every", "report_recipients", "report_enabled",
                 "report_weekday", "report_hour", "report_days", "active", "last_collect_at",
                 "last_collect_status", "last_report_at", "last_report_status", "created_at", "updated_at")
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
    if "collect_every" not in cols:  # nadogradnja postojeće baze
        con.execute("ALTER TABLE tenant ADD COLUMN collect_every INTEGER DEFAULT 5")
        con.commit()
    if "lang" not in {r[1] for r in con.execute("PRAGMA table_info(report_job)")}:
        con.execute("ALTER TABLE report_job ADD COLUMN lang TEXT DEFAULT 'en'")
        con.commit()
    if "client_id" not in {r[1] for r in con.execute("PRAGMA table_info(tenant)")}:
        con.execute("ALTER TABLE tenant ADD COLUMN client_id TEXT")
        con.commit()
    jcols = {r[1] for r in con.execute("PRAGMA table_info(report_job)")}
    if "kind" not in jcols:  # vrsta izvještaja: esc (po ESC tenantu) / ses (Symantec Endpoint, po klijentu)
        con.execute("ALTER TABLE report_job ADD COLUMN kind TEXT DEFAULT 'esc'")
        con.commit()
    if "client_id" not in jcols:
        con.execute("ALTER TABLE report_job ADD COLUMN client_id TEXT")
        con.commit()
    _migrate_clients(con)
    return con


def _migrate_clients(con):
    """ESC tenant bez klijenta dobiva klijenta s istom oznakom i nazivom (prvo pokretanje verzije s klijentima)."""
    rows = con.execute("SELECT id, name FROM tenant WHERE client_id IS NULL OR client_id=''").fetchall()
    if not rows:
        return
    now = int(time.time())
    for r in rows:
        if not con.execute("SELECT 1 FROM client WHERE id=?", (r["id"],)).fetchone():
            con.execute("INSERT INTO client(id, name, description, created_at, updated_at) VALUES (?,?,?,?,?)",
                        (r["id"], r["name"], "", now, now))
        con.execute("UPDATE tenant SET client_id=? WHERE id=?", (r["id"], r["id"]))
        audit(con, r["id"], "migracija", "ESC tenant povezan s klijentom")
    con.commit()


# ---------------- klijenti ----------------

def list_clients(con):
    return con.execute("SELECT * FROM client ORDER BY name").fetchall()


def get_client(con, cid):
    return con.execute("SELECT * FROM client WHERE id=?", (cid,)).fetchone()


def save_client(con, data, actor="lokalno"):
    cid = str(data.get("id") or "").strip().lower()
    if not ID_RE.match(cid):
        return None, "Oznaka klijenta: 2-31 znak, mala slova, brojke i crtica (npr. acme)."
    name = str(data.get("name") or "").strip()
    if not name:
        return None, "Upišite naziv klijenta."
    desc = str(data.get("description") or "").strip()[:2000]
    now = int(time.time())
    existing = get_client(con, cid)
    if data.get("is_new") and existing:
        return None, f"Klijent s oznakom '{cid}' već postoji."
    if existing:
        con.execute("UPDATE client SET name=?, description=?, updated_at=? WHERE id=?", (name, desc, now, cid))
        audit(con, cid, "izmjena klijenta", "", actor)
    else:
        con.execute("INSERT INTO client(id, name, description, created_at, updated_at) VALUES (?,?,?,?,?)",
                    (cid, name, desc, now, now))
        audit(con, cid, "novi klijent", "", actor)
    con.commit()
    return get_client(con, cid), None


def delete_client(con, cid, actor="lokalno"):
    if con.execute("SELECT COUNT(*) FROM tenant WHERE client_id=?", (cid,)).fetchone()[0]:
        return "Klijent ima Email Security tenante. Najprije ih obrišite ili premjestite drugom klijentu."
    try:
        if con.execute("SELECT COUNT(*) FROM ses_tenant WHERE client_id=?", (cid,)).fetchone()[0]:
            return "Klijent ima Symantec Endpoint tenante. Najprije ih obrišite ili premjestite drugom klijentu."
    except sqlite3.OperationalError:
        pass
    con.execute("DELETE FROM report_job WHERE kind='ses' AND client_id=?", (cid,))
    con.execute("DELETE FROM client WHERE id=?", (cid,))
    audit(con, cid, "brisanje klijenta", "", actor)
    con.commit()
    return None


def audit(con, tenant_id, action, detail="", actor="lokalno"):
    con.execute("INSERT INTO audit(ts, actor, tenant_id, action, detail) VALUES (?,?,?,?,?)",
                (int(time.time()), actor, tenant_id, action, detail))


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


def save(con, data, actor="lokalno"):
    """Stvara ili ažurira klijenta. Vraća (tenant_row, None) ili (None, poruka_greške)."""
    tid = str(data.get("id") or "").strip().lower()
    if not ID_RE.match(tid):
        return None, "Oznaka tenanta: 2-31 znak, mala slova, brojke i crtica (npr. acme)."
    name = str(data.get("name") or "").strip()
    if not name:
        return None, "Upišite naziv tenanta."
    domains = _split(data.get("own_domains"))
    bad = [d for d in domains if not DOMAIN_RE.match(d)]
    if bad:
        return None, f"Neispravna domena: {', '.join(bad)}"
    recips = _split(data.get("report_recipients"))
    bad = [r for r in recips if not EMAIL_RE.match(r)]
    if bad:
        return None, f"Neispravna e-mail adresa: {', '.join(bad)}"
    feeds = _split(data.get("feeds")) or ["all"]
    try:
        weekday = int(data.get("report_weekday", 0)) % 7
        hour = min(max(int(data.get("report_hour", 7)), 0), 23)
        days = min(max(int(data.get("report_days", 7)), 1), 90)
    except (TypeError, ValueError):
        return None, "Raspored izvještaja nije ispravan."
    try:
        collect_every = int(data.get("collect_every", 5))
    except (TypeError, ValueError):
        collect_every = 5
    if collect_every not in COLLECT_CHOICES:
        return None, "Neispravna učestalost dohvaćanja."
    esc_user = str(data.get("esc_user") or "").strip() or None
    now = int(time.time())
    existing = get(con, tid)
    if data.get("is_new") and existing:
        return None, f"Tenant s oznakom '{tid}' već postoji."
    client_id = str(data.get("client_id") or "").strip().lower() or (existing["client_id"] if existing else None)
    if client_id and not get_client(con, client_id):
        return None, "Odabrani klijent ne postoji."
    if not client_id:   # novi tenant bez klijenta: klijent istog naziva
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
                  active=int(data.get("active", 1) not in (0, "0", False)), updated_at=now)
    pw = data.get("esc_password")
    if pw:
        fields["esc_password_enc"] = secretbox.encrypt(str(pw), tid)
    if existing:
        sets = ", ".join(f"{k}=?" for k in fields)
        con.execute(f"UPDATE tenant SET {sets} WHERE id=?", (*fields.values(), tid))
        audit(con, tid, "izmjena", "nova lozinka" if pw else "", actor)
    else:
        fields.update(id=tid, created_at=now)
        cols = ", ".join(fields)
        con.execute(f"INSERT INTO tenant({cols}) VALUES ({', '.join('?' * len(fields))})", tuple(fields.values()))
        audit(con, tid, "novi klijent", "", actor)
    con.commit()
    return get(con, tid), None


def mark(con, tid, kind, status):
    con.execute(f"UPDATE tenant SET last_{kind}_at=?, last_{kind}_status=? WHERE id=?",
                (int(time.time()), str(status)[:300], tid))
    con.commit()


# ---------------- zakazani izvještaji ----------------

JOB_FIELDS = ("id", "tenant_id", "name", "period_kind", "period_days", "in_domains", "out_domains", "fmt", "freq",
              "weekday", "monthday", "hour", "recipients", "enabled", "next_run_at", "last_run_at", "last_status",
              "last_files", "created_at", "updated_at", "lang", "kind", "client_id")
JOB_KINDS = ("esc", "ses")
WEEKDAYS = ["ponedjeljak", "utorak", "srijeda", "četvrtak", "petak", "subota", "nedjelja"]
WEEKDAYS_EN = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]


def next_run(job, after=None):
    """Sljedeće lokalno vrijeme izvođenja (epoch) nakon 'after'."""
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
    """ESC rasporedi odabranog ESC tenanta + SES rasporedi odabranog klijenta (oba filtra prazna = svi)."""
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


def save_job(con, data, actor="lokalno"):
    job_kind = data.get("kind") if data.get("kind") in JOB_KINDS else "esc"
    tid = str(data.get("tenant_id") or "")
    cid = str(data.get("client_id") or "")
    if job_kind == "ses":
        if not get_client(con, cid):
            return None, "Klijent ne postoji."
        tid = ""  # SES izvještaj je po klijentu (svi njegovi SES tenanti)
        data = dict(data, in_domains=None, out_domains=None)
    elif not get(con, tid):
        return None, "Klijent ne postoji."
    else:
        cid = get(con, tid)["client_id"]
    kind = data.get("period_kind") if data.get("period_kind") in ("days", "prev_week", "prev_month") else "days"
    fmt = data.get("fmt") if data.get("fmt") in ("html", "pdf", "both") else "both"
    freq = data.get("freq") if data.get("freq") in ("daily", "weekly", "monthly") else "weekly"
    recips = _split(data.get("recipients"))
    bad = [r for r in recips if not EMAIL_RE.match(r)]
    if bad:
        return None, f"Neispravna e-mail adresa: {', '.join(bad)}"
    try:
        fields = dict(tenant_id=tid, kind=job_kind, client_id=cid, name=str(data.get("name") or "").strip()[:100] or "Izvještaj",
                      period_kind=kind, period_days=min(max(int(data.get("period_days") or 7), 1), 90),
                      in_domains=_dom_list(data.get("in_domains")), out_domains=_dom_list(data.get("out_domains")),
                      fmt=fmt, freq=freq, weekday=int(data.get("weekday") or 0) % 7,
                      monthday=min(max(int(data.get("monthday") or 1), 1), 28),
                      hour=min(max(int(data.get("hour") if data.get("hour") not in (None, "") else 7), 0), 23),
                      recipients=json.dumps(recips), enabled=int(bool(data.get("enabled", True))),
                      lang=data.get("lang") if data.get("lang") in ("en", "hr") else "en",
                      updated_at=int(time.time()))
    except (TypeError, ValueError):
        return None, "Raspored nije ispravan."
    fields["next_run_at"] = next_run(fields) if fields["enabled"] else None
    jid = data.get("id")
    if jid and get_job(con, int(jid)):
        sets = ", ".join(f"{k}=?" for k in fields)
        con.execute(f"UPDATE report_job SET {sets} WHERE id=?", (*fields.values(), int(jid)))
        audit(con, tid or cid, "izmjena rasporeda", fields["name"], actor)
    else:
        fields["created_at"] = fields["updated_at"]
        cols = ", ".join(fields)
        jid = con.execute(f"INSERT INTO report_job({cols}) VALUES ({', '.join('?' * len(fields))})",
                          tuple(fields.values())).lastrowid
        audit(con, tid or cid, "novi raspored", fields["name"], actor)
    con.commit()
    return get_job(con, int(jid)), None


def delete_job(con, jid, actor="lokalno"):
    j = get_job(con, jid)
    if j:
        con.execute("DELETE FROM report_job WHERE id=?", (jid,))
        audit(con, j["tenant_id"] or j["client_id"], "brisanje rasporeda", j["name"], actor)
        con.commit()


def collect_due(t, now=None):
    """Je li klijentu vrijeme za automatsko dohvaćanje (prema collect_every)."""
    every = t["collect_every"] if t["collect_every"] is not None else 5
    if not every or not t["active"]:
        return False
    last = t["last_collect_at"] or 0
    return (now or time.time()) - last >= every * 60 - 30


def delete(con, tid, report_dir=None, actor="lokalno"):
    """Briše klijenta: zapis, šifriranu lozinku, rasporede, njegovu bazu, kursor feeda i izvještaje.
    Audit zapis o brisanju ostaje."""
    t = get(con, tid)
    if t is None:
        return False
    d = tenant_dir(t)
    shared = os.path.exists(os.path.join(d, "ses.sqlite"))  # SES tenant (iz migracije) dijeli mapu
    if t["data_dir"] or shared:
        # klijent iz stare verzije dijeli korijensku mapu: brišu se samo njegove datoteke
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
    audit(con, tid, "brisanje klijenta", t["name"], actor)
    con.commit()
    return True
