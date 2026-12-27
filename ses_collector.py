"""Collector for the Symantec Endpoint Security (SES / ICDm) Cloud API.

    python ses_collector.py                         # one pass over all SES tenants with credentials
    python ses_collector.py --tenant acme         # one SES tenant only
    python ses_collector.py --tenant acme --reset 72   # events from the last 72 h
    python ses_collector.py --tenant acme --test  # token + 1 device only

API (apidocs.securitycloud.symantec.com, category Endpoint Security, as of 04.12.2026):
  * token: POST /v1/oauth2/tokens, Authorization: Basic <OAuth Credentials>, grant_type=client_credentials, 3600 s
  * events: POST /v1/event-search (product SAEP, feature_name, Lucene query, start/end_date, limit, next),
    at most 10,000 events per search, quota 500 requests/h PER CUSTOMER (shared by all of the customer's integrations)
  * incidents: POST /v1/incidents (SES Complete, start_date at most 30 days back, limit up to 2000), quota 1000/h
  * devices: GET /v1/devices?limit=&offset=, quota 5000/h
The credentials (OAuth Credentials) are stored encrypted per tenant (AES-GCM, AAD "<id>:ses") in control.sqlite.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

import esc_collector
import secretbox
import ses_db
import tenants

REGIONS = {"us": "https://api.sep.securitycloud.symantec.com",
           "eu": "https://api.sep.eu.securitycloud.symantec.com",
           "in": "https://api.sep.in.securitycloud.symantec.com"}
CONSOLES = {"us": "https://sep.securitycloud.symantec.com",
            "eu": "https://sep.eu.securitycloud.symantec.com",
            "in": "https://sep.in.securitycloud.symantec.com"}
COLLECT_CHOICES = (5, 15, 30, 60, 180, 360, 1440, 0)
# How many event-search requests per hour we may use (out of the 500 the customer shares with SIEM and other tools).
EVENT_BUDGET = int(os.environ.get("SES_EVENT_BUDGET", "200"))
EVENT_PAGE = 1000
EVENT_MAX = 10000              # the API returns at most 10,000 events per search
WINDOW_MAX = 6 * 3600          # longest window of a single search (s)
OVERLAP = 5 * 60               # overlap with the previous pass (late-indexed events)
LAG = 60                       # skip the last minute
DEVICES_EVERY = 6 * 3600
INCIDENTS_RETRY_NO_LICENCE = 24 * 3600
DATEFMT = "%Y-%m-%dT%H:%M:%S.000Z"
log = esc_collector.log

CONFIG_SCHEMA = """
CREATE TABLE IF NOT EXISTS ses_tenant (
    id TEXT PRIMARY KEY,              -- SES tenant ID (AAD for the credentials = "<id>:ses")
    client_id TEXT NOT NULL,          -- client (client table); a client can have several SES tenants
    name TEXT NOT NULL,
    region TEXT DEFAULT 'eu',
    cred_enc TEXT,                    -- AES-GCM (secretbox)
    enabled INTEGER DEFAULT 1,
    collect_every INTEGER DEFAULT 15, -- minutes; 0 = manual
    query TEXT DEFAULT '',            -- extra Lucene filter for event-search (empty = all)
    customer_note TEXT,               -- e.g. Customer ID / Environment ID (not a secret)
    data_dir TEXT,                    -- only for a migrated tenant (the database stays where it was)
    last_collect_at INTEGER, last_collect_status TEXT, last_ok_at INTEGER,
    incidents_status TEXT,            -- ok / no_licence / error
    created_at INTEGER, updated_at INTEGER
);
"""
PUBLIC = ("id", "client_id", "name", "region", "enabled", "collect_every", "query", "customer_note", "last_collect_at",
          "last_collect_status", "last_ok_at", "incidents_status", "updated_at", "retention_days")
SES_DIR = os.path.join(tenants.esc_db.DATA_DIR, "ses")


class SesError(Exception):
    def __init__(self, status, msg):
        super().__init__(msg)
        self.status = status


# ---------------- SES tenants (control.sqlite) ----------------

def _ensure(ctl):
    ctl.executescript(CONFIG_SCHEMA)
    if "retention_days" not in {r[1] for r in ctl.execute("PRAGMA table_info(ses_tenant)")}:
        ctl.execute("ALTER TABLE ses_tenant ADD COLUMN retention_days INTEGER")   # NULL = global retention
        ctl.commit()
    _migrate(ctl)


def _migrate(ctl):
    """Previous version: ses_config table (one SES per ESC tenant). Copied into ses_tenant with the same id;
    the database stays in the ESC tenant folder, the credentials are untouched (same AAD). ses_config is kept for rollback."""
    if not ctl.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ses_config'").fetchone():
        return
    for c in ctl.execute("SELECT * FROM ses_config").fetchall():
        if ctl.execute("SELECT 1 FROM ses_tenant WHERE id=?", (c["tenant_id"],)).fetchone():
            continue
        t = tenants.get(ctl, c["tenant_id"])
        if t is None:
            continue
        ctl.execute("""INSERT INTO ses_tenant(id, client_id, name, region, cred_enc, enabled, collect_every, query, customer_note,
                       data_dir, last_collect_at, last_collect_status, last_ok_at, incidents_status, created_at, updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (c["tenant_id"], t["client_id"] or t["id"], t["name"], c["region"], c["cred_enc"], c["enabled"],
                     c["collect_every"], c["query"], c["customer_note"], tenants.tenant_dir(t), c["last_collect_at"],
                     c["last_collect_status"], c["last_ok_at"], c["incidents_status"], c["created_at"], int(time.time())))
        tenants.audit(ctl, c["tenant_id"], "migration", "SES settings -> standalone SES tenant")
    ctl.commit()


def get_config(ctl, sid):
    _ensure(ctl)
    return ctl.execute("SELECT * FROM ses_tenant WHERE id=?", (sid,)).fetchone()


def all_configs(ctl):
    _ensure(ctl)
    return {r["id"]: r for r in ctl.execute("SELECT * FROM ses_tenant ORDER BY name")}


def list_for_client(ctl, cid):
    _ensure(ctl)
    return ctl.execute("SELECT * FROM ses_tenant WHERE client_id=? ORDER BY name", (cid,)).fetchall()


def public(c):
    if c is None:
        return {"configured": False}
    d = {k: c[k] for k in PUBLIC}
    d["tenant_id"] = c["id"]
    d["configured"] = bool(c["cred_enc"])
    d["has_credentials"] = bool(c["cred_enc"])
    d["console"] = CONSOLES.get(c["region"])
    return d


def norm_credentials(v):
    """Accepts 'OAuth Credentials' from the console (with or without 'Basic ') or 'client_id:client_secret'."""
    v = re.sub(r"\s+", "", str(v or ""))
    if v.lower().startswith("basic"):
        v = v[5:]
    if ":" in v:
        v = base64.b64encode(v.encode()).decode()
    return v


def save_config(ctl, sid, data, actor="local"):
    """Creates or updates an SES tenant. data: client_id, name, region, credentials, collect_every, query, ..."""
    _ensure(ctl)
    sid = str(sid or "").strip().lower()
    if not tenants.ID_RE.match(sid):
        return None, "Tenant ID: 2-31 characters, lowercase letters, digits and hyphen (e.g. acme)."
    existing = get_config(ctl, sid)
    if data.get("is_new") and existing:
        return None, f"A tenant with ID '{sid}' already exists."
    if "is_new" in data and not data["is_new"] and not existing:
        return None, f"Tenant '{sid}' does not exist."
    client_id = str(data.get("client_id") or (existing["client_id"] if existing else "")).strip().lower()
    if not tenants.get_client(ctl, client_id):
        return None, "The selected client does not exist."
    name = str(data.get("name") or (existing["name"] if existing else "")).strip()
    if not name:
        return None, "Enter the tenant name."
    region = str(data.get("region") or "eu").lower()
    if region not in REGIONS:
        return None, "Unknown region (us / eu / in)."
    try:
        every = int(data.get("collect_every", 15))
    except (TypeError, ValueError):
        every = -1
    if every not in COLLECT_CHOICES:
        return None, "Invalid collection frequency."
    import retention
    keep = existing["retention_days"] if existing else None
    if "retention_days" in data:   # absent = unchanged
        old_days = retention.effective_ses(existing) if existing else None
        keep, err = retention.parse_override(data.get("retention_days"), old_days, data.get("confirm_shrink"))
        if err:
            return None, err
        if keep is None and existing and existing["retention_days"] and not data.get("confirm_shrink") \
                and retention.get(ctl)["ses_detail"] < old_days:
            return None, retention.CONFIRM_MSG
    now = int(time.time())
    fields = dict(client_id=client_id, name=name[:120], retention_days=keep, region=region, enabled=int(bool(data.get("enabled", True))),
                  collect_every=every, query=str(data.get("query") or "").strip()[:500],
                  customer_note=str(data.get("customer_note") or "").strip()[:200], updated_at=now)
    cred = norm_credentials(data.get("credentials"))
    if cred:
        fields["cred_enc"] = secretbox.encrypt(cred, f"{sid}:ses")
    if existing:
        sets = ", ".join(f"{k}=?" for k in fields)
        ctl.execute(f"UPDATE ses_tenant SET {sets} WHERE id=?", (*fields.values(), sid))
    else:
        fields.update(id=sid, created_at=now)
        ctl.execute(f"INSERT INTO ses_tenant({', '.join(fields)}) VALUES ({', '.join('?' * len(fields))})",
                    tuple(fields.values()))
    tenants.audit(ctl, sid, "SES tenant" + (" (new)" if not existing else ""), "new credentials" if cred else "", actor)
    ctl.commit()
    return get_config(ctl, sid), None


def delete_config(ctl, sid, actor="local", remove_data=True):
    """Deletes an SES tenant: the record, the encrypted credentials and (except for a migrated tenant) its database."""
    _ensure(ctl)
    st = get_config(ctl, sid)
    if st is None:
        return
    for suf in ("", "-wal", "-shm"):
        p = db_path(st) + suf
        if remove_data and os.path.exists(p):
            os.remove(p)
    if not st["data_dir"] and remove_data:
        d = os.path.realpath(os.path.join(SES_DIR, sid))
        if d.startswith(os.path.realpath(SES_DIR) + os.sep):
            import shutil
            shutil.rmtree(d, ignore_errors=True)
    ctl.execute("DELETE FROM ses_tenant WHERE id=?", (sid,))
    try:
        ctl.execute("DELETE FROM ses_config WHERE tenant_id=?", (sid,))   # old table (rollback)
    except sqlite3.OperationalError:
        pass
    tenants.audit(ctl, sid, "SES tenant deleted", st["name"], actor)
    ctl.commit()


def mark(ctl, sid, status, ok=False, incidents_status=None):
    now = int(time.time())
    ctl.execute("UPDATE ses_tenant SET last_collect_at=?, last_collect_status=?, last_ok_at=CASE WHEN ? THEN ? ELSE last_ok_at END,"
                " incidents_status=COALESCE(?, incidents_status) WHERE id=?",
                (now, str(status)[:300], int(ok), now, incidents_status, sid))
    ctl.commit()


def collect_due(cfg, now=None):
    if not cfg or not cfg["enabled"] or not cfg["cred_enc"] or not cfg["collect_every"]:
        return False
    return (now or time.time()) - (cfg["last_collect_at"] or 0) >= cfg["collect_every"] * 60 - 30


def db_path(st):
    """st = ses_tenant row."""
    return os.path.join(st["data_dir"] or os.path.join(SES_DIR, st["id"]), "ses.sqlite")


def connect_tenant(t):
    return ses_db.connect(db_path(t))


# ---------------- HTTP client ----------------

_TOKENS = {}  # (tenant, region, credential hash) -> (token, expires_at); process memory only


class Client:
    def __init__(self, tid, region, credentials, con=None):
        self.tid, self.base = tid, os.environ.get("SES_BASE_URL") or REGIONS[region]  # SES_BASE_URL for testing only
        # The credential hash is part of the key: after new credentials are saved, a token issued for the old
        # API client (possibly another SES domain) must not be reused by the long-running web/worker process.
        self.key = (tid, region, hashlib.sha256(credentials.encode()).hexdigest()[:16])
        self.auth = "Basic " + credentials
        self.con = con
        self.requests = 0
        self.prog = {}
        proxy = esc_collector.global_settings().get("proxy")
        handlers = []
        if proxy:
            p = proxy if "://" in proxy else "http://" + proxy
            handlers.append(urllib.request.ProxyHandler({"https": p, "http": p}))
        self.opener = urllib.request.build_opener(*handlers)

    def progress(self, **kw):
        """Collection state in ses_state['progress'] (visible to the other process: web <-> worker); also renews the lock."""
        if self.con is None:
            return
        self.prog.update(kw, requests=self.requests, updated=int(time.time()))
        ses_db.set_state(self.con, "progress", json.dumps(self.prog))
        if self.prog.get("running"):
            ses_db.set_state(self.con, "lock_until", int(time.time()) + 900)
        self.con.commit()

    def _http(self, method, path, headers, body=None):
        req = urllib.request.Request(self.base + path, data=body, method=method,
                                     headers={"Accept": "application/json", "User-Agent": "watchpost/0.1", **headers})
        try:
            with self.opener.open(req, timeout=120) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def token(self, force=False):
        tok = _TOKENS.get(self.key)
        if tok and not force and tok[1] - 300 > time.time():
            return tok[0]
        status, body = self._http("POST", "/v1/oauth2/tokens",
                                  {"Authorization": self.auth, "Content-Type": "application/x-www-form-urlencoded"},
                                  b"grant_type=client_credentials")
        if status != 200:
            raise SesError(status, {401: "token rejected: wrong credentials or wrong region",
                                    403: "token rejected: the application has no permissions",
                                    429: "token quota exhausted"}.get(status, f"token: HTTP {status}"))
        d = json.loads(body)
        _TOKENS[self.key] = (d["access_token"], time.time() + int(d.get("expires_in") or 3600))
        return d["access_token"]

    def call(self, method, path, payload=None, quota=None):
        """quota: request counter key (e.g. 'es') for tracking the hourly quota."""
        if quota and self.con is not None:
            if used(self.con, quota) >= budget(quota):
                raise SesError(429, f"local limit {budget(quota)}/h for {quota} reached, continuing next hour")
            count(self.con, quota)
        for attempt in (1, 2):
            hdr = {"Authorization": "Bearer " + self.token(force=attempt == 2)}
            body = None
            if payload is not None:
                hdr["Content-Type"] = "application/json"
                body = json.dumps(payload).encode()
            status, data = self._http(method, path, hdr, body)
            self.requests += 1
            if status == 401 and attempt == 1:
                continue
            break
        if status >= 400:
            msg = {401: "unauthorised (token)", 403: "no permission or licence", 429: "API quota exhausted",
                   400: "bad request"}.get(status, "error")
            detail = data[:200].decode("utf-8", "replace") if data else ""
            raise SesError(status, f"{path}: HTTP {status} {msg} {detail}".strip())
        return json.loads(data) if data and data.strip() else {}


# ---------------- hourly quota (counter in ses_state) ----------------

BUDGETS = {"es": EVENT_BUDGET, "inc": 300, "dev": 1000}


def budget(k):
    return BUDGETS.get(k, 100)


def _hour():
    return int(time.time() // 3600)


def used(con, k):
    v = ses_db.get_state(con, f"q_{k}", "")
    h, _, n = v.partition(":")
    return int(n) if h == str(_hour()) else 0


def count(con, k):
    ses_db.set_state(con, f"q_{k}", f"{_hour()}:{used(con, k) + 1}")
    con.commit()


# ---------------- fetching ----------------

def _fmt(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime(DATEFMT)


def search_window(cl, con, start, end, query, depth=0):
    """One time window, all pages. If there are more than 10,000 events, the window is split."""
    payload = {"product": "SAEP", "feature_name": "ALL", "start_date": _fmt(start), "end_date": _fmt(end),
               "limit": EVENT_PAGE}
    if query:
        payload["query"] = query
    n = 0
    nxt = None
    first = True
    while True:
        if nxt is not None:
            payload["next"] = nxt
        d = cl.call("POST", "/v1/event-search", payload, quota="es")
        total = int(d.get("total") or 0)
        if first and total > EVENT_MAX and end - start > 300 and depth < 8:
            mid = start + (end - start) // 2
            return (search_window(cl, con, start, mid, query, depth + 1)
                    + search_window(cl, con, mid, end, query, depth + 1))
        first = False
        evs = d.get("events") or []
        now = int(time.time())
        new = 0
        for ev in evs:
            new += ses_db.ingest_event(con, ev, now)
        n += new
        con.commit()
        cl.progress(events_seen=cl.prog.get("events_seen", 0) + len(evs), events_new=cl.prog.get("events_new", 0) + new,
                    window_total=total)
        nxt = d.get("next")
        if not evs or nxt in (None, "", 0) or len(evs) < EVENT_PAGE:
            break
    return n


def collect_events(cl, con, query="", reset_hours=None, initial_hours=24):
    now = int(time.time()) - LAG
    cursor = int(ses_db.get_state(con, "events_to", "0") or 0)
    if reset_hours is not None:
        start = now - int(float(reset_hours) * 3600)
    elif cursor:
        start = cursor - OVERLAP
    else:
        start = now - initial_hours * 3600
    start = max(start, now - 30 * 86400)
    total = 0
    cl.progress(phase="events", range_from=start, range_to=now)
    while start < now:
        end = min(start + WINDOW_MAX, now)
        cl.progress(window_from=start, window_to=end)
        total += search_window(cl, con, start, end, query)
        ses_db.set_state(con, "events_to", end)
        con.commit()
        cl.progress(cursor=end)
        start = end
    return total


def collect_incidents(cl, con):
    now = int(time.time())
    start = now - 30 * 86400 + 3600
    nxt, n = 0, 0
    for _ in range(20):
        d = cl.call("POST", "/v1/incidents", {"start_date": _fmt(start), "end_date": _fmt(now), "limit": 2000, "next": nxt},
                    quota="inc")
        items = d.get("incidents") or []
        cl.progress(phase="incidents", incidents=n + len(items))
        for inc in items:
            n += ses_db.ingest_incident(con, inc)
        con.commit()
        nxt = d.get("next")
        if not items or not nxt:
            break
    return n


def collect_devices(cl, con):
    off, n = 0, 0
    seen = []
    for _ in range(200):
        d = cl.call("GET", f"/v1/devices?limit=1000&offset={off}", quota="dev")
        items = d.get("devices") or []
        cl.progress(phase="devices", devices=n + len(items))
        for dev in items:
            n += ses_db.ingest_device(con, dev)
            seen.append(str(dev.get("id")))
        con.commit()
        off += len(items)
        if not items or off >= int(d.get("total") or 0):
            break
    if seen and off >= int(d.get("total") or 0):  # full list: remove devices that no longer exist
        con.execute(f"DELETE FROM ses_device WHERE id NOT IN ({', '.join('?' * len(seen))})", seen)
    ses_db.set_state(con, "devices_at", int(time.time()))
    con.commit()
    return n


def _lock(con, seconds=900):
    con.execute("BEGIN IMMEDIATE")
    until = int(ses_db.get_state(con, "lock_until", "0") or 0)
    if until > time.time():
        con.execute("ROLLBACK")
        return False
    ses_db.set_state(con, "lock_until", int(time.time()) + seconds)
    con.execute("COMMIT")
    return True


def _unlock(con):
    ses_db.set_state(con, "lock_until", 0)
    con.commit()


def collect_tenant(t, cfg, reset_hours=None, force_devices=False):
    """One pass for one SES tenant. t = cfg = ses_tenant row (t kept for signature compatibility).
    Returns (description, ok, incidents_status)."""
    if not cfg or not cfg["cred_enc"]:
        return "SES credentials missing", False, None
    try:
        cred = secretbox.decrypt(cfg["cred_enc"], f"{t['id']}:ses")
    except secretbox.SecretError as e:
        return str(e), False, None
    con = connect_tenant(t)
    if not _lock(con):
        con.close()
        return "collection already running", False, None
    cl = Client(t["id"], cfg["region"], cred, con)
    parts, ok, inc_status, recs = [], True, None, 0
    started = int(time.time())
    cl.progress(running=1, started=started, phase="token", events_seen=0, events_new=0, window_total=0,
                cursor=int(ses_db.get_state(con, "events_to", "0") or 0) or None, finished=None, message=None)
    try:
        try:
            n = collect_events(cl, con, cfg["query"] or "", reset_hours)
            recs += n
            seen = cl.prog.get("events_seen", 0)
            note = f"events: {n} new"
            if seen:
                note += f" of {seen} received"
                if ses_db.FILTER_ON and seen > n:
                    note += " (rest: duplicates or filtered low-level events)"
            elif not cl.prog.get("window_total"):
                note += " (the API returned no events for this period)"
            parts.append(note)
        except SesError as e:
            ok = False
            parts.append(f"events: {e}")
            if e.status in (401,) or str(e).startswith("token"):
                raise
        retry_inc = cfg["incidents_status"] != "no_licence" or time.time() - int(
            ses_db.get_state(con, "incidents_try", "0") or 0) > INCIDENTS_RETRY_NO_LICENCE
        if retry_inc:
            ses_db.set_state(con, "incidents_try", int(time.time()))
            try:
                n = collect_incidents(cl, con)
                parts.append(f"incidents: {n}")
                inc_status = "ok"
            except SesError as e:
                if e.status == 403:
                    inc_status = "no_licence"
                    parts.append("incidents: no permission or SES Complete licence")
                else:
                    ok = False
                    inc_status = "error"
                    parts.append(f"incidents: {e}")
        if force_devices or time.time() - int(ses_db.get_state(con, "devices_at", "0") or 0) > DEVICES_EVERY:
            try:
                n = collect_devices(cl, con)
                parts.append(f"devices: {n}")
            except SesError as e:
                ok = False
                parts.append(f"devices: {e}")
        import retention
        detail, agg = retention.ses_days(cfg)
        ses_db.apply_retention(con, detail, agg)
        ses_db.rebuild_daily(con, detail)
    except SesError as e:
        ok = False
        parts = [str(e)]
    except urllib.error.URLError as e:
        ok = False
        parts.append(f"network error: {e.reason}")
    finally:
        msg = "; ".join(parts)
        cl.progress(running=0, phase="done", finished=int(time.time()), message=msg[:300], ok=int(ok))
        con.execute("INSERT INTO ses_run(kind, started_at, status, records, requests, note) VALUES (?,?,?,?,?,?)",
                    ("collect", started, "ok" if ok else "error", recs, cl.requests, msg[:500]))
        _unlock(con)
        con.close()
    return msg, ok, inc_status


def test_connection(region, credentials):
    """Token + one device. Does not use the event-search quota. Returns (status, message)."""
    if region not in REGIONS:
        return 0, "Unknown region (us / eu / in)."
    cl = Client("test", region, credentials)
    try:
        cl.token(force=True)
        d = cl.call("GET", "/v1/devices?limit=1")
        return 200, f"connection successful: token OK, devices {d.get('total', '?')}"
    except SesError as e:
        return e.status, str(e)
    except urllib.error.URLError as e:
        return 0, f"network error: {e.reason}"


def run_one(ctl, st, reset_hours=None, force_devices=False):
    """st = ses_tenant row (or ID)."""
    cfg = get_config(ctl, st if isinstance(st, str) else st["id"])
    if cfg is None:
        return "SES tenant does not exist"
    msg, ok, inc = collect_tenant(cfg, cfg, reset_hours, force_devices)
    mark(ctl, cfg["id"], msg, ok, inc)
    log(f"[{cfg['id']}/ses] {msg}")
    return msg


def collect_all(ctl):
    """For the worker: SES tenants that are due according to their frequency."""
    for st in all_configs(ctl).values():
        if collect_due(st):
            try:
                run_one(ctl, st)
            except Exception as e:  # noqa: BLE001
                log(f"[{st['id']}/ses] error: {e}")
                mark(ctl, st["id"], f"error: {e}")


def main():
    ap = argparse.ArgumentParser(description="Symantec Endpoint Security (ICDm) API collector")
    ap.add_argument("--tenant", help="SES tenant ID (default: all)")
    ap.add_argument("--reset", type=float, metavar="HOURS")
    ap.add_argument("--test", action="store_true")
    args = ap.parse_args()
    ctl = tenants.control()
    rows = [get_config(ctl, args.tenant)] if args.tenant else list(all_configs(ctl).values())
    rows = [r for r in rows if r]
    if not rows:
        sys.exit("No SES tenants.")
    for st in rows:
        if not st["cred_enc"]:
            print(f"[{st['id']}] no SES credentials")
            continue
        if args.test:
            print(st["id"], test_connection(st["region"], secretbox.decrypt(st["cred_enc"], f"{st['id']}:ses")))
        else:
            run_one(ctl, st, args.reset, force_devices=True)
    ctl.close()


if __name__ == "__main__":
    main()
