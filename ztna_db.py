"""SQLite database for Symantec ZTNA (Secure Access Cloud, formerly Luminate) data, per ZTNA tenant.

File: DATA_DIR/ztna/<id>/ztna.sqlite (same isolation principle as ses.sqlite).
Sources (API reference https://api.luminate.io/, as of 07.12.2026):
  * POST /v2/logs/forensics  - user access to applications and activity inside them (Access, Activity, Key Management, MFA...)
  * POST /v2/logs/audit      - operations done through the admin portal
  * GET  /v2/sites, /v2/connectors, /v2/applications - inventory
The field names of a single log record are not documented in the reference (ForensicsLogResult / AuditLogResult),
so the parser is tolerant: several candidate paths per column, and the raw JSON is kept in the raw column,
so the mapping can be fixed without fetching again.
"""
import hashlib
import json
import os
import sqlite3
import time

import esc_db
from ses_db import pick, _int, _str  # same tolerant helpers as SES

RETENTION_DAYS = 90             # default; a tenant can override it (ztna_tenant.retention_days)
AGG_RETENTION_DAYS = 400

SCHEMA = """
CREATE TABLE IF NOT EXISTS ztna_access (
    id TEXT PRIMARY KEY,
    ts INTEGER,                 -- epoch seconds
    event_type TEXT,            -- Access / Activity / Key Management / Multifactor Authentication / ...
    result TEXT,                -- Success / Failure (as returned)
    ok INTEGER,                 -- 1 success, 0 failure, NULL unknown
    entity TEXT,                -- user UPN or API client name
    app_name TEXT, app_type TEXT, app_id TEXT, internal_addr TEXT,
    client_ip TEXT, country TEXT,
    request_id TEXT,
    reason TEXT,                -- denial reason
    policy TEXT,
    http_status INTEGER, http_method TEXT, uri TEXT,
    device_os TEXT, device_type TEXT, browser TEXT,
    raw TEXT,
    received_at INTEGER
);
CREATE INDEX IF NOT EXISTS ix_ztna_access_ts ON ztna_access(ts);
CREATE INDEX IF NOT EXISTS ix_ztna_access_entity ON ztna_access(entity);
CREATE INDEX IF NOT EXISTS ix_ztna_access_app ON ztna_access(app_name);
CREATE TABLE IF NOT EXISTS ztna_audit (
    id TEXT PRIMARY KEY,
    ts INTEGER,
    event_type TEXT,            -- Create / Update / Delete / Assign Policies / Login / Key Create ...
    actor TEXT,
    resource_type TEXT, resource_name TEXT,
    result TEXT, ok INTEGER,
    client_ip TEXT,
    raw TEXT,
    received_at INTEGER
);
CREATE INDEX IF NOT EXISTS ix_ztna_audit_ts ON ztna_audit(ts);
CREATE TABLE IF NOT EXISTS ztna_site (
    id TEXT PRIMARY KEY, name TEXT, status TEXT, connectors INTEGER, raw TEXT, received_at INTEGER
);
CREATE TABLE IF NOT EXISTS ztna_connector (
    id TEXT PRIMARY KEY, name TEXT, site_id TEXT, status TEXT, update_status TEXT, version TEXT,
    registered INTEGER, raw TEXT, received_at INTEGER
);
CREATE TABLE IF NOT EXISTS ztna_app (
    id TEXT PRIMARY KEY, name TEXT, type TEXT, site_id TEXT, enabled INTEGER, raw TEXT, received_at INTEGER
);
CREATE TABLE IF NOT EXISTS ztna_run (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT, started_at INTEGER, status TEXT, records INTEGER, requests INTEGER, note TEXT
);
CREATE TABLE IF NOT EXISTS ztna_state (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS ztna_daily (      -- daily counts, no personal data; kept longer than the logs
    day TEXT, kind TEXT, ok INTEGER, cnt INTEGER,
    PRIMARY KEY (day, kind, ok)
);
"""


def connect(path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    con = sqlite3.connect(path, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(SCHEMA)
    return con


def get_state(con, k, default=None):
    r = con.execute("SELECT v FROM ztna_state WHERE k=?", (k,)).fetchone()
    return r[0] if r else default


def set_state(con, k, v):
    con.execute("INSERT INTO ztna_state(k, v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))


# ---------------- tolerant reading ----------------

def unwrap(item):
    """A log may come as an Elasticsearch hit ({_id, _source, sort}) or as a flat object."""
    if isinstance(item, dict) and isinstance(item.get("_source"), dict):
        d = dict(item["_source"])
        d.setdefault("_id", item.get("_id"))
        return d
    return item if isinstance(item, dict) else {"value": item}


def field_names(item, prefix="", out=None, depth=0):
    """Field names (paths) of one record, without values - used to confirm the mapping without personal data."""
    out = set() if out is None else out
    if isinstance(item, dict) and depth < 4:
        for k, v in item.items():
            p = f"{prefix}{k}"
            if isinstance(v, dict):
                field_names(v, p + ".", out, depth + 1)
            elif isinstance(v, list) and v and isinstance(v[0], dict):
                field_names(v[0], p + "[].", out, depth + 1)
            else:
                out.add(p)
    return out


def _id(d, *paths):
    v = _str(pick(d, *paths))
    if v:
        return v
    return "h" + hashlib.sha1(json.dumps(d, sort_keys=True, default=str).encode()).hexdigest()


def _ok(result):
    if result is None:
        return None
    if isinstance(result, bool):
        return int(result)
    s = str(result).strip().lower()
    if s in ("success", "succeeded", "allowed", "allow", "true", "ok", "1", "pass", "passed"):
        return 1
    if s in ("failure", "failed", "fail", "denied", "deny", "blocked", "block", "false", "0", "error"):
        return 0
    return None


def _ts(d):
    return esc_db.to_epoch(pick(d, "timestamp", "@timestamp", "date", "time", "event_time", "created_at", "log_time"))


def ingest_access(con, item, now=None):
    d = unwrap(item)
    result = pick(d, "result", "status", "outcome", "event_result", "is_success", "success")
    row = dict(
        id=_id(d, "_id", "id", "log_id", "event_id", "uuid"),
        ts=_ts(d),
        event_type=_str(pick(d, "event_type", "eventType", "type", "log_type", "event.type")),
        result=_str(result),
        ok=_ok(result),
        entity=_str(pick(d, "entity", "user.upn", "user.name", "user_name", "upn", "identity.name", "entity_name",
                         "user.email", "subject.name", "user")),
        app_name=_str(pick(d, "application_name", "app_name", "application.name", "app.name", "resource_name")),
        app_type=_str(pick(d, "application_type", "app_type", "application.type", "app.type")),
        app_id=_str(pick(d, "application_id", "app_id", "application.id", "app.id")),
        internal_addr=_str(pick(d, "internal_address", "application.internal_address", "app.internal_address",
                                "destination.address", "target_address")),
        client_ip=_str(pick(d, "client_ip", "source_ip", "src_ip", "client.ip", "source.ip", "ip")),
        country=_str(pick(d, "country", "geo.country", "geo.country_name", "client.geo.country", "source.geo.country",
                          "country_code", "geo.country_code")),
        request_id=_str(pick(d, "request_id", "requestId", "request.id", "lum_request_id")),
        reason=_str(pick(d, "failure_reason", "deny_reason", "reason", "result_reason", "block_reason", "message")),
        policy=_str(pick(d, "policy_name", "policy.name", "policies.name", "policy")),
        http_status=_int(pick(d, "status_code", "http_status", "response_code", "http.status_code", "http.response.status_code")),
        http_method=_str(pick(d, "http_command", "http_method", "method", "http.method", "http.request.method")),
        uri=_str(pick(d, "request_uri", "uri", "url", "http.uri", "http.request.uri")),
        device_os=_str(pick(d, "os", "device.os", "device_os", "client.os", "user_agent.os.name")),
        device_type=_str(pick(d, "device_type", "device.type", "client_type", "agent_type")),
        browser=_str(pick(d, "browser", "client.browser", "user_agent.name")),
        raw=json.dumps(d, ensure_ascii=False, default=str),
        received_at=now or int(time.time()),
    )
    cols = ", ".join(row)
    return con.execute(f"INSERT OR IGNORE INTO ztna_access({cols}) VALUES ({', '.join('?' * len(row))})",
                       tuple(row.values())).rowcount


def ingest_audit(con, item, now=None):
    d = unwrap(item)
    result = pick(d, "result", "status", "outcome", "is_success", "success")
    row = dict(
        id=_id(d, "_id", "id", "log_id", "event_id", "uuid"),
        ts=_ts(d),
        event_type=_str(pick(d, "event_type", "eventType", "action", "operation", "type")),
        actor=_str(pick(d, "entity", "user.upn", "user.name", "user_name", "actor", "actor.name", "admin", "initiator.name",
                        "user.email", "user")),
        resource_type=_str(pick(d, "resource_type", "resource.type", "object_type", "target.type")),
        resource_name=_str(pick(d, "resource_name", "resource.name", "object_name", "target.name", "name")),
        result=_str(result),
        ok=_ok(result),
        client_ip=_str(pick(d, "client_ip", "source_ip", "ip", "client.ip")),
        raw=json.dumps(d, ensure_ascii=False, default=str),
        received_at=now or int(time.time()),
    )
    cols = ", ".join(row)
    return con.execute(f"INSERT OR IGNORE INTO ztna_audit({cols}) VALUES ({', '.join('?' * len(row))})",
                       tuple(row.values())).rowcount


def ingest_site(con, s, now=None):
    sid = _str(pick(s, "id", "site_id"))
    if not sid:
        return 0
    conns = s.get("connectors") if isinstance(s.get("connectors"), list) else None
    row = dict(id=sid, name=_str(pick(s, "name")),
               status=_str(pick(s, "site_status", "status", "Status", "state")),
               connectors=len(conns) if conns is not None else _int(pick(s, "connectors_count", "number_of_connectors")),
               raw=json.dumps(s, ensure_ascii=False, default=str), received_at=now or int(time.time()))
    cols = ", ".join(row)
    con.execute(f"INSERT OR REPLACE INTO ztna_site({cols}) VALUES ({', '.join('?' * len(row))})", tuple(row.values()))
    return 1


def ingest_connector(con, c, now=None):
    cid = _str(pick(c, "id", "connector_id"))
    if not cid:
        return 0
    reg = pick(c, "registered")
    row = dict(id=cid, name=_str(pick(c, "name")), site_id=_str(pick(c, "site_id", "site.id", "bind_to_site_id")),
               status=_str(pick(c, "connector_status", "status", "state")),
               update_status=_str(pick(c, "update_status")),
               version=_str(pick(c, "version", "connector_version", "current_version")),
               registered=None if reg is None else int(bool(reg)),
               raw=json.dumps(c, ensure_ascii=False, default=str), received_at=now or int(time.time()))
    cols = ", ".join(row)
    con.execute(f"INSERT OR REPLACE INTO ztna_connector({cols}) VALUES ({', '.join('?' * len(row))})", tuple(row.values()))
    return 1


def ingest_app(con, a, now=None):
    aid = _str(pick(a, "id", "application_id"))
    if not aid:
        return 0
    en = pick(a, "is_visible", "enabled", "isEnabled")
    row = dict(id=aid, name=_str(pick(a, "name")), type=_str(pick(a, "type")),
               site_id=_str(pick(a, "site_id", "siteId", "connection_settings.site_id")),
               enabled=None if en is None else int(bool(en)),
               raw=json.dumps(a, ensure_ascii=False, default=str), received_at=now or int(time.time()))
    cols = ", ".join(row)
    con.execute(f"INSERT OR REPLACE INTO ztna_app({cols}) VALUES ({', '.join('?' * len(row))})", tuple(row.values()))
    return 1


# ---------------- aggregates and retention ----------------

def rebuild_daily(con, detail_days=RETENTION_DAYS):
    """Recomputes ztna_daily from the logs that are still kept (same rules as esc_db.rebuild_daily_agg)."""
    start, complete = esc_db.rebuild_start(con, "ztna_access", detail_days)
    if not start:
        return
    con.execute(f"DELETE FROM ztna_daily WHERE day {'>=' if complete else '>'} ?", (start,))
    for kind, table in (("access", "ztna_access"), ("audit", "ztna_audit")):
        con.execute(
            f"""INSERT INTO ztna_daily(day, kind, ok, cnt)
                SELECT date(ts, 'unixepoch'), ?, COALESCE(ok, -1), COUNT(*) FROM {table}
                WHERE ts >= strftime('%s', ?) GROUP BY 1, 3
                ON CONFLICT(day, kind, ok) DO UPDATE SET cnt = MAX(cnt, excluded.cnt)""",
            (kind, start),
        )


def apply_retention(con, detail_days=RETENTION_DAYS, agg_days=AGG_RETENTION_DAYS):
    cut = int(time.time()) - int(detail_days) * 86400
    con.execute("DELETE FROM ztna_access WHERE ts < ?", (cut,))
    con.execute("DELETE FROM ztna_audit WHERE ts < ?", (cut,))
    con.execute("DELETE FROM ztna_run WHERE started_at < ?", (cut,))
    con.execute("DELETE FROM ztna_daily WHERE day < date('now', ?)", (f"-{int(agg_days)} days",))
