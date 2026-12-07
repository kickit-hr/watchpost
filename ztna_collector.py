"""Collector for the Symantec ZTNA (Secure Access Cloud, formerly Luminate) API.

    python ztna_collector.py                         # one pass over all ZTNA tenants with credentials
    python ztna_collector.py --tenant kickit         # one ZTNA tenant only
    python ztna_collector.py --tenant kickit --reset 72   # logs from the last 72 h
    python ztna_collector.py --tenant kickit --test  # token + sites + one log search
    python ztna_collector.py --tenant kickit --fields     # field names seen in the logs (no values)

API (https://api.luminate.io/, linked from Help > API Doc in the ZTNA admin portal, as of 07.12.2026):
  * base: https://api.<tenant>.luminatesec.com
  * token: POST /v1/oauth/token with Basic <client_id:client_secret>, Bearer for 3600 s;
    or an API client of type "Token": a static Bearer token, no exchange. Either needs a role in Tenant Roles.
  * logs: POST /v2/logs/forensics and POST /v2/logs/audit, body {size<=1000, query{from_date, to_date (ms),
    free_text, match_or_fields}, search_after}; window at most 30 days, results ascending by date
  * inventory: GET /v2/sites, /v2/connectors, /v2/applications (page/size, size at most 100)
  * rate limit: 5 requests/s for the whole tenant (shared by all API clients), HTTP 429 -> wait 1 s
The credential (token or client_id:client_secret) is stored encrypted per tenant (AES-GCM, AAD "<id>:ztna").
"""
import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

import esc_collector
import secretbox
import tenants
import ztna_db

COLLECT_CHOICES = (5, 15, 30, 60, 180, 360, 1440, 0)
HOST_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
PAGE = 1000                  # logs per request (API maximum)
WINDOW_MAX = 30 * 86400      # longest window of a single log search (API limit)
INITIAL = 30 * 86400         # first collection: last 30 days (the tenant's own log retention is not documented)
OVERLAP = 10 * 60            # overlap with the previous pass (late-indexed logs)
LAG = 120                    # skip the last two minutes
INVENTORY_EVERY = 3600
MAX_PAGES = 500              # safety stop per window
MIN_GAP = 0.25               # at most 4 requests/s from this app (the tenant limit is 5/s for all clients)
KINDS = {"forensics": ("/v2/logs/forensics", ztna_db.ingest_access), "audit": ("/v2/logs/audit", ztna_db.ingest_audit)}
log = esc_collector.log

CONFIG_SCHEMA = """
CREATE TABLE IF NOT EXISTS ztna_tenant (
    id TEXT PRIMARY KEY,              -- Watchpost ID of the ZTNA tenant (AAD for the credential = "<id>:ztna")
    client_id TEXT NOT NULL,          -- client (client table)
    name TEXT NOT NULL,
    tenant_name TEXT NOT NULL,        -- ZTNA tenant name: <tenant_name>.luminatesec.com
    cred_enc TEXT,                    -- AES-GCM (secretbox): static token or client_id:client_secret
    enabled INTEGER DEFAULT 1,
    collect_every INTEGER DEFAULT 15, -- minutes; 0 = manual
    allowed_countries TEXT DEFAULT 'HR',
    retention_days INTEGER,           -- NULL = default (90)
    last_collect_at INTEGER, last_collect_status TEXT, last_ok_at INTEGER,
    created_at INTEGER, updated_at INTEGER
);
"""
PUBLIC = ("id", "client_id", "name", "tenant_name", "enabled", "collect_every", "allowed_countries", "retention_days",
          "last_collect_at", "last_collect_status", "last_ok_at", "updated_at")
ZTNA_DIR = os.path.join(tenants.esc_db.DATA_DIR, "ztna")


class ZtnaError(Exception):
    def __init__(self, status, msg):
        super().__init__(msg)
        self.status = status


# ---------------- ZTNA tenants (control.sqlite) ----------------

def _ensure(ctl):
    ctl.executescript(CONFIG_SCHEMA)


def get_config(ctl, zid):
    _ensure(ctl)
    return ctl.execute("SELECT * FROM ztna_tenant WHERE id=?", (zid,)).fetchone()


def all_configs(ctl):
    _ensure(ctl)
    return {r["id"]: r for r in ctl.execute("SELECT * FROM ztna_tenant ORDER BY name")}


def list_for_client(ctl, cid):
    _ensure(ctl)
    return ctl.execute("SELECT * FROM ztna_tenant WHERE client_id=? ORDER BY name", (cid,)).fetchall()


def api_base(tenant_name):
    return os.environ.get("ZTNA_BASE_URL") or f"https://api.{tenant_name}.luminatesec.com"   # ZTNA_BASE_URL: testing only


def public(c):
    if c is None:
        return {"configured": False}
    d = {k: c[k] for k in PUBLIC}
    d["configured"] = d["has_credentials"] = bool(c["cred_enc"])
    d["api"] = api_base(c["tenant_name"])
    d["console"] = f"https://admin.{c['tenant_name']}.luminatesec.com"
    return d


def norm_tenant_name(v):
    """Accepts 'kickit', 'kickit.luminatesec.com', 'admin.kickit.luminatesec.com', 'api.kickit...' or a URL."""
    v = str(v or "").strip().lower()
    v = re.sub(r"^https?://", "", v).split("/")[0]
    v = re.sub(r"\.luminatesec\.com$", "", v)
    v = re.sub(r"^(admin|api)\.", "", v)
    return v if HOST_RE.match(v) else ""


def norm_credential(v):
    """Static token (type Token) or 'client_id:client_secret' (type OAuth 2.0). 'Bearer ' is dropped."""
    v = re.sub(r"\s+", "", str(v or ""))
    if v.lower().startswith("bearer"):
        v = v[6:]
    return v


def norm_countries(v):
    items = re.split(r"[\s,;]+", str(v or "").upper())
    return ",".join(sorted({x for x in items if re.fullmatch(r"[A-Z]{2}", x)}))


def save_config(ctl, zid, data, actor="local"):
    _ensure(ctl)
    zid = str(zid or "").strip().lower()
    if not tenants.ID_RE.match(zid):
        return None, "Tenant ID: 2-31 characters, lowercase letters, digits and hyphen (e.g. acme)."
    existing = get_config(ctl, zid)
    if data.get("is_new") and existing:
        return None, f"A tenant with ID '{zid}' already exists."
    client_id = str(data.get("client_id") or (existing["client_id"] if existing else "")).strip().lower()
    if not tenants.get_client(ctl, client_id):
        return None, "The selected client does not exist."
    name = str(data.get("name") or (existing["name"] if existing else "")).strip()
    if not name:
        return None, "Enter the tenant name."
    tname = norm_tenant_name(data.get("tenant_name") or (existing["tenant_name"] if existing else ""))
    if not tname:
        return None, "Enter the ZTNA tenant name (the part before .luminatesec.com)."
    try:
        every = int(data.get("collect_every", 15))
    except (TypeError, ValueError):
        every = -1
    if every not in COLLECT_CHOICES:
        return None, "Invalid collection frequency."
    keep = existing["retention_days"] if existing else None
    if "retention_days" in data:
        v = str(data.get("retention_days") or "").strip()
        if not v:
            keep = None
        elif not v.isdigit() or not 7 <= int(v) <= 365:
            return None, "Data retention: 7-365 days, or empty for the default."
        else:
            keep = int(v)
    now = int(time.time())
    fields = dict(client_id=client_id, name=name[:120], tenant_name=tname, enabled=int(bool(data.get("enabled", True))),
                  collect_every=every, retention_days=keep,
                  allowed_countries=norm_countries(data.get("allowed_countries", existing["allowed_countries"] if existing else "HR")),
                  updated_at=now)
    cred = norm_credential(data.get("credentials"))
    if cred:
        fields["cred_enc"] = secretbox.encrypt(cred, f"{zid}:ztna")
    if existing:
        sets = ", ".join(f"{k}=?" for k in fields)
        ctl.execute(f"UPDATE ztna_tenant SET {sets} WHERE id=?", (*fields.values(), zid))
    else:
        fields.update(id=zid, created_at=now)
        ctl.execute(f"INSERT INTO ztna_tenant({', '.join(fields)}) VALUES ({', '.join('?' * len(fields))})",
                    tuple(fields.values()))
    tenants.audit(ctl, zid, "ZTNA tenant" + (" (new)" if not existing else ""), "new credentials" if cred else "", actor)
    ctl.commit()
    return get_config(ctl, zid), None


def delete_config(ctl, zid, actor="local"):
    _ensure(ctl)
    zt = get_config(ctl, zid)
    if zt is None:
        return
    d = os.path.realpath(os.path.join(ZTNA_DIR, zid))
    if d.startswith(os.path.realpath(ZTNA_DIR) + os.sep):
        import shutil
        shutil.rmtree(d, ignore_errors=True)
    ctl.execute("DELETE FROM ztna_tenant WHERE id=?", (zid,))
    tenants.audit(ctl, zid, "ZTNA tenant deleted", zt["name"], actor)
    ctl.commit()


def mark(ctl, zid, status, ok=False):
    now = int(time.time())
    ctl.execute("UPDATE ztna_tenant SET last_collect_at=?, last_collect_status=?, last_ok_at=CASE WHEN ? THEN ? ELSE last_ok_at END"
                " WHERE id=?", (now, str(status)[:300], int(ok), now, zid))
    ctl.commit()


def collect_due(cfg, now=None):
    if not cfg or not cfg["enabled"] or not cfg["cred_enc"] or not cfg["collect_every"]:
        return False
    return (now or time.time()) - (cfg["last_collect_at"] or 0) >= cfg["collect_every"] * 60 - 30


def db_path(zt):
    return os.path.join(ZTNA_DIR, zt["id"], "ztna.sqlite")


def connect_tenant(zt):
    return ztna_db.connect(db_path(zt))


def retention_days(zt):
    return int(zt["retention_days"] or ztna_db.RETENTION_DAYS)


# ---------------- HTTP client ----------------

_TOKENS = {}  # (tenant, credential hash) -> (token, expires_at); process memory only


class Client:
    def __init__(self, tid, tenant_name, credential, con=None):
        self.tid, self.base = tid, api_base(tenant_name)
        self.key = (tid, tenant_name, hashlib.sha256(credential.encode()).hexdigest()[:16])
        self.cred = credential
        self.oauth = ":" in credential          # client_id:client_secret -> OAuth 2.0; otherwise a static token
        self.con = con
        self.requests = 0
        self.prog = {}
        self._last = 0.0
        proxy = esc_collector.global_settings().get("proxy")
        handlers = []
        if proxy:
            p = proxy if "://" in proxy else "http://" + proxy
            handlers.append(urllib.request.ProxyHandler({"https": p, "http": p}))
        self.opener = urllib.request.build_opener(*handlers)

    def progress(self, **kw):
        if self.con is None:
            return
        self.prog.update(kw, requests=self.requests, updated=int(time.time()))
        ztna_db.set_state(self.con, "progress", json.dumps(self.prog))
        if self.prog.get("running"):
            ztna_db.set_state(self.con, "lock_until", int(time.time()) + 900)
        self.con.commit()

    def _http(self, method, path, headers, body=None):
        wait = MIN_GAP - (time.time() - self._last)
        if wait > 0:
            time.sleep(wait)
        req = urllib.request.Request(self.base + path, data=body, method=method,
                                     headers={"Accept": "application/json", "User-Agent": "watchpost/1.1", **headers})
        try:
            with self.opener.open(req, timeout=120) as resp:
                return resp.status, resp.read(), resp.headers.get("x-lum-request-id")
        except urllib.error.HTTPError as e:
            return e.code, e.read(), e.headers.get("x-lum-request-id") if e.headers else None
        finally:
            self._last = time.time()
            self.requests += 1

    def token(self, force=False):
        if not self.oauth:
            return self.cred
        tok = _TOKENS.get(self.key)
        if tok and not force and tok[1] - 300 > time.time():
            return tok[0]
        import base64
        basic = base64.b64encode(self.cred.encode()).decode()
        status, body, _ = self._http("POST", "/v1/oauth/token",
                                     {"Authorization": "Basic " + basic, "Content-Type": "application/x-www-form-urlencoded"},
                                     b"grant_type=client_credentials")
        if status != 200:
            raise ZtnaError(status, {400: "token rejected: wrong Client ID or Secret",
                                     401: "token rejected: wrong Client ID or Secret",
                                     403: "token rejected: the API client has no role (Settings › Tenant Roles)",
                                     429: "rate limit (5 requests/s per tenant)"}.get(status, f"token: HTTP {status}"))
        d = json.loads(body)
        _TOKENS[self.key] = (d["access_token"], time.time() + int(d.get("expires_in") or 3600))
        return d["access_token"]

    def call(self, method, path, payload=None):
        status, data, rid = 0, b"", None
        for attempt in range(5):
            hdr = {"Authorization": "Bearer " + self.token(force=attempt == 1 and status == 401)}
            body = None
            if payload is not None:
                hdr["Content-Type"] = "application/json"
                body = json.dumps(payload).encode()
            status, data, rid = self._http(method, path, hdr, body)
            if status == 429:            # tenant-wide limit: back off and retry
                time.sleep(1 + attempt)
                continue
            if status == 401 and attempt == 0 and self.oauth:
                continue
            break
        if status >= 400:
            msg = {401: "unauthorised (token)",
                   403: "no permission: check the API client's role in Tenant Roles (and Enforce Roles for a Token client)",
                   429: "rate limit (5 requests/s per tenant)", 400: "bad request", 404: "not found"}.get(status, "error")
            detail = data[:200].decode("utf-8", "replace") if data else ""
            raise ZtnaError(status, f"{path}: HTTP {status} {msg} {detail}{f' (request id {rid})' if rid else ''}".strip())
        return json.loads(data) if data and data.strip() else {}


# ---------------- fetching ----------------

def _logs_of(d):
    if isinstance(d, list):
        return d
    return d.get("Logs") or d.get("logs") or []


def _search_after(d, last):
    """Next page marker: SearchAfterValues of the response or of the last record, or an Elasticsearch 'sort'."""
    for src in (d if isinstance(d, dict) else {}, last if isinstance(last, dict) else {}):
        for k in ("SearchAfterValues", "search_after_values", "searchAfterValues", "search_after", "sort"):
            v = src.get(k)
            if isinstance(v, list) and v:
                return v
    return None


def search_window(cl, con, kind, start, end):
    """One time window (<= 30 days), all pages. Returns the number of new records."""
    path, ingest = KINDS[kind]
    payload = {"size": PAGE, "query": {"from_date": int(start * 1000), "to_date": int(end * 1000),
                                       "free_text": "", "match_or_fields": []}}
    new = 0
    fields = set()
    for _ in range(MAX_PAGES):
        d = cl.call("POST", path, payload)
        logs = _logs_of(d)
        now = int(time.time())
        for item in logs:
            new += ingest(con, item, now)
            if len(fields) < 400:
                ztna_db.field_names(ztna_db.unwrap(item), out=fields)
        con.commit()
        cl.progress(**{f"{kind}_seen": cl.prog.get(f"{kind}_seen", 0) + len(logs),
                       f"{kind}_new": cl.prog.get(f"{kind}_new", 0) + new,
                       "hits": d.get("Hits") if isinstance(d, dict) else None})
        if len(logs) < PAGE:
            break
        nxt = _search_after(d, logs[-1])
        if not nxt:
            # no page marker found: continue from the time of the last record (duplicates are ignored)
            last_ts = ztna_db._ts(ztna_db.unwrap(logs[-1]))
            if not last_ts or last_ts * 1000 <= payload["query"]["from_date"]:
                break
            payload["query"]["from_date"] = int(last_ts * 1000)
            payload.pop("search_after", None)
        else:
            payload["search_after"] = nxt
    if fields:
        ztna_db.set_state(con, f"fields_{kind}", json.dumps(sorted(fields)))
    return new


def collect_logs(cl, con, kind, reset_hours=None):
    now = int(time.time()) - LAG
    cursor = int(ztna_db.get_state(con, f"{kind}_to", "0") or 0)
    if reset_hours is not None:
        start = now - int(float(reset_hours) * 3600)
    elif cursor:
        start = cursor - OVERLAP
    else:
        start = now - INITIAL
    total = 0
    cl.progress(phase=kind, range_from=start, range_to=now)
    while start < now:
        end = min(start + WINDOW_MAX, now)
        cl.progress(window_from=start, window_to=end)
        total += search_window(cl, con, kind, start, end)
        ztna_db.set_state(con, f"{kind}_to", end)
        con.commit()
        cl.progress(cursor=end)
        start = end
    return total


def _pages(cl, path):
    """GET with page/size; accepts a Spring-style page ({content, last}) or a plain list."""
    out = []
    for page in range(100):
        sep = "&" if "?" in path else "?"
        d = cl.call("GET", f"{path}{sep}page={page}&size=100")
        items = d if isinstance(d, list) else d.get("content") or d.get("items") or []
        out.extend(items)
        if isinstance(d, list) or not items or d.get("last", True) or len(items) < 100:
            break
    return out


def collect_inventory(cl, con):
    cl.progress(phase="inventory")
    now = int(time.time())
    counts = {}
    for name, path, ingest, table in (("sites", "/v2/sites", ztna_db.ingest_site, "ztna_site"),
                                      ("connectors", "/v2/connectors", ztna_db.ingest_connector, "ztna_connector"),
                                      ("applications", "/v2/applications", ztna_db.ingest_app, "ztna_app")):
        items = _pages(cl, path)
        con.execute(f"DELETE FROM {table}")    # full list each time: removed objects disappear
        counts[name] = sum(ingest(con, x, now) for x in items)
        con.commit()
    try:
        v = cl.call("GET", "/v2/connectors/version")
        ztna_db.set_state(con, "connector_latest", json.dumps(v)[:500])
    except ZtnaError:
        pass
    ztna_db.set_state(con, "inventory_at", now)
    con.commit()
    return counts


def _lock(con, seconds=900):
    con.execute("BEGIN IMMEDIATE")
    until = int(ztna_db.get_state(con, "lock_until", "0") or 0)
    if until > time.time():
        con.execute("ROLLBACK")
        return False
    ztna_db.set_state(con, "lock_until", int(time.time()) + seconds)
    con.execute("COMMIT")
    return True


def _unlock(con):
    ztna_db.set_state(con, "lock_until", 0)
    con.commit()


def collect_tenant(zt, reset_hours=None, force_inventory=False):
    """One pass for one ZTNA tenant. Returns (description, ok)."""
    if not zt or not zt["cred_enc"]:
        return "ZTNA credentials missing", False
    try:
        cred = secretbox.decrypt(zt["cred_enc"], f"{zt['id']}:ztna")
    except secretbox.SecretError as e:
        return str(e), False
    con = connect_tenant(zt)
    if not _lock(con):
        con.close()
        return "collection already running", False
    cl = Client(zt["id"], zt["tenant_name"], cred, con)
    parts, ok, recs = [], True, 0
    started = int(time.time())
    cl.progress(running=1, started=started, phase="token", forensics_seen=0, forensics_new=0, audit_seen=0, audit_new=0,
                finished=None, message=None)
    try:
        cl.token(force=True)
        for kind in KINDS:
            try:
                n = collect_logs(cl, con, kind, reset_hours)
                recs += n
                parts.append(f"{kind}: {n} new of {cl.prog.get(f'{kind}_seen', 0)} received")
            except ZtnaError as e:
                ok = False
                parts.append(f"{kind}: {e}")
                if e.status == 401:
                    raise
        if force_inventory or time.time() - int(ztna_db.get_state(con, "inventory_at", "0") or 0) > INVENTORY_EVERY:
            try:
                c = collect_inventory(cl, con)
                parts.append(", ".join(f"{k}: {v}" for k, v in c.items()))
            except ZtnaError as e:
                ok = False
                parts.append(f"inventory: {e}")
        d = retention_days(zt)
        ztna_db.apply_retention(con, d, max(ztna_db.AGG_RETENTION_DAYS, d))
        ztna_db.rebuild_daily(con, d)
        con.commit()
    except ZtnaError as e:
        ok = False
        parts.append(str(e))
    except urllib.error.URLError as e:
        ok = False
        parts.append(f"network error: {e.reason}")
    finally:
        msg = "; ".join(parts)
        cl.progress(running=0, phase="done", finished=int(time.time()), message=msg[:300], ok=int(ok))
        con.execute("INSERT INTO ztna_run(kind, started_at, status, records, requests, note) VALUES (?,?,?,?,?,?)",
                    ("collect", started, "ok" if ok else "error", recs, cl.requests, msg[:500]))
        _unlock(con)
        con.close()
    return msg, ok


def test_connection(tenant_name, credential):
    """Token, sites and one forensics search over the last hour (size 1). Returns (status, message).
    The log search is part of the test because it is a POST: it shows whether the API client's role allows it."""
    tname = norm_tenant_name(tenant_name)
    if not tname:
        return 0, "Enter the ZTNA tenant name (the part before .luminatesec.com)."
    cl = Client("test", tname, credential)
    try:
        cl.token(force=True)
        sites = _pages(cl, "/v2/sites")
        now = int(time.time() * 1000)
        cl.call("POST", "/v2/logs/forensics", {"size": 1, "query": {"from_date": now - 3600_000, "to_date": now,
                                                                   "free_text": "", "match_or_fields": []}})
        return 200, f"connection successful: {'OAuth token' if cl.oauth else 'static token'} OK, sites {len(sites)}, log search allowed"
    except ZtnaError as e:
        return e.status, str(e)
    except urllib.error.URLError as e:
        return 0, f"network error: {e.reason}"


def run_one(ctl, zt, reset_hours=None, force_inventory=False):
    cfg = get_config(ctl, zt if isinstance(zt, str) else zt["id"])
    if cfg is None:
        return "ZTNA tenant does not exist"
    msg, ok = collect_tenant(cfg, reset_hours, force_inventory)
    mark(ctl, cfg["id"], msg, ok)
    log(f"[{cfg['id']}/ztna] {msg}")
    return msg


def collect_all(ctl):
    """For the worker: ZTNA tenants that are due according to their frequency."""
    for zt in all_configs(ctl).values():
        if collect_due(zt):
            try:
                run_one(ctl, zt)
            except Exception as e:  # noqa: BLE001
                log(f"[{zt['id']}/ztna] error: {e}")
                mark(ctl, zt["id"], f"error: {e}")


def main():
    ap = argparse.ArgumentParser(description="Symantec ZTNA API collector")
    ap.add_argument("--tenant", help="ZTNA tenant ID (default: all)")
    ap.add_argument("--reset", type=float, metavar="HOURS")
    ap.add_argument("--test", action="store_true")
    ap.add_argument("--fields", action="store_true", help="field names seen in the logs (no values)")
    args = ap.parse_args()
    ctl = tenants.control()
    rows = [get_config(ctl, args.tenant)] if args.tenant else list(all_configs(ctl).values())
    rows = [r for r in rows if r]
    if not rows:
        sys.exit("No ZTNA tenants.")
    for zt in rows:
        if args.fields:
            con = connect_tenant(zt)
            for kind in KINDS:
                print(f"[{zt['id']}] {kind}:", ", ".join(json.loads(ztna_db.get_state(con, f"fields_{kind}", "[]"))))
            con.close()
        elif not zt["cred_enc"]:
            print(f"[{zt['id']}] no ZTNA credentials")
        elif args.test:
            print(zt["id"], test_connection(zt["tenant_name"], secretbox.decrypt(zt["cred_enc"], f"{zt['id']}:ztna")))
        else:
            run_one(ctl, zt, args.reset, force_inventory=True)
    ctl.close()


if __name__ == "__main__":
    main()
