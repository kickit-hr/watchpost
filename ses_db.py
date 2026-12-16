"""SQLite database for Symantec Endpoint Security (SES / ICDm) data, per tenant.

File: <tenant_dir>/ses.sqlite (separate from esc.sqlite, same isolation principle).
Field names follow the ICD schema (https://icd-schema.symantec.com): time (epoch ms), uuid, type_id,
severity_id (0-6), device_name/device_uid/device_ip, user_name, feature_name, threat, file, disposition_id.
The parser is tolerant: unknown fields never break the import, and the raw JSON is kept in the raw column
(if the real response differs, the mapping can be fixed without fetching again).
"""
import json
import os
import sqlite3
import time

import esc_db

RETENTION_DAYS = 90             # default; effective values come from retention.py
AGG_RETENTION_DAYS = 400
DET_SQL = "(threat_name IS NOT NULL OR severity_id>=4)"   # a detection, as on the overview

SCHEMA = """
CREATE TABLE IF NOT EXISTS ses_event (
    uuid TEXT PRIMARY KEY,
    ts INTEGER,                 -- epoch seconds (time)
    type_id INTEGER,
    type_name TEXT,
    category_id INTEGER,
    severity_id INTEGER,        -- 0 Unknown, 1 Info, 2 Warning, 3 Minor, 4 Major, 5 Critical, 6 Fatal
    feature_name TEXT,
    device_name TEXT, device_uid TEXT, device_ip TEXT, device_os TEXT, device_group TEXT,
    user_name TEXT,
    threat_name TEXT,
    file_name TEXT, file_path TEXT, file_sha2 TEXT,
    disposition_id INTEGER,
    message TEXT,
    raw TEXT,
    received_at INTEGER
);
CREATE INDEX IF NOT EXISTS ix_ses_event_ts ON ses_event(ts);
CREATE INDEX IF NOT EXISTS ix_ses_event_dev ON ses_event(device_name);
CREATE INDEX IF NOT EXISTS ix_ses_event_user ON ses_event(user_name);
CREATE INDEX IF NOT EXISTS ix_ses_event_sha ON ses_event(file_sha2);
CREATE TABLE IF NOT EXISTS ses_incident (
    uid TEXT PRIMARY KEY,
    ref INTEGER,                -- incident number in the console (ref_incident_uid)
    created INTEGER, modified INTEGER,
    state_id INTEGER,           -- 1 New, 2 In progress, 3 On hold, 4 Resolved, 5 Closed
    severity_id INTEGER, priority_id INTEGER,
    type TEXT, summary TEXT, conclusion TEXT, resolution TEXT,
    device_names TEXT,          -- JSON list
    raw TEXT, received_at INTEGER
);
CREATE INDEX IF NOT EXISTS ix_ses_inc_created ON ses_incident(created);
CREATE TABLE IF NOT EXISTS ses_device (
    id TEXT PRIMARY KEY,
    name TEXT, os TEXT, os_ver TEXT, ip TEXT, domain TEXT, grp TEXT,
    status TEXT,                -- device_status (SECURE / AT_RISK / ...)
    online INTEGER, last_seen INTEGER,
    agent_ver TEXT, user_name TEXT,
    raw TEXT, received_at INTEGER
);
CREATE TABLE IF NOT EXISTS ses_run (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT, started_at INTEGER, status TEXT, records INTEGER, requests INTEGER, note TEXT
);
CREATE TABLE IF NOT EXISTS ses_state (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS ses_daily (      -- daily counts, no personal data; kept longer than events
    day TEXT, severity_id INTEGER, det INTEGER, cnt INTEGER,
    PRIMARY KEY (day, severity_id, det)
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
    r = con.execute("SELECT v FROM ses_state WHERE k=?", (k,)).fetchone()
    return r[0] if r else default


def set_state(con, k, v):
    con.execute("INSERT INTO ses_state(k, v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))


# ---------------- helpers for tolerant reading ----------------

def pick(d, *paths):
    """First non-empty value among the paths ('a.b.c'); lists take their first element."""
    for p in paths:
        cur = d
        for part in p.split("."):
            if isinstance(cur, list):
                cur = cur[0] if cur else None
            if not isinstance(cur, dict):
                cur = None
                break
            cur = cur.get(part)
        if isinstance(cur, list):
            cur = cur[0] if cur else None
        if cur not in (None, "", [], {}):
            return cur
    return None


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _str(v):
    if v is None:
        return None
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False)[:500]
    return str(v)


def ts_of(v):
    return esc_db.to_epoch(v)


# ---------------- filter: low-level telemetry ----------------
# Overview and weekly reports do not need EDR telemetry (process, file, registry, network activity)
# or routine reputation checks. On a real tenant this was about 99.8% of all events.
# An event is dropped only if severity is Info/Warning (<= 2) AND there is no threat; anything with a threat or Minor+ is kept.
# Exception: type 8031 (File Detection, e.g. CUSTOM_APPLICATION_BEHAVIORS policy hits) without a threat is dropped
# at any severity. On a real tenant this was about 90% of the remaining events; 8031 with a threat is kept.
# SES_EVENT_FILTER=0 disables the filter (stores everything).
NOISE_TYPES = frozenset(range(8000, 8020)) | {5, 42}   # 8000-8019 activity/EDR telemetry, 5 FILE_REPUTATION, 42 URL_REPUTATION
NOISE_FEATURES = frozenset({"DETECTION_RESPONSE"})
NOISE_ANY_SEVERITY_TYPES = frozenset({8031})            # File Detection without a threat
FILTER_ON = os.environ.get("SES_EVENT_FILTER", "1") != "0"
_NO_THREAT_SQL = "COALESCE(threat_name, '') IN ('', '[]')"
NOISE_SQL = (f"(((type_id BETWEEN 8000 AND 8019 OR type_id IN (5, 42) OR feature_name = 'DETECTION_RESPONSE') "
             f"AND COALESCE(severity_id, 0) <= 2) OR type_id = 8031) AND {_NO_THREAT_SQL}")


def is_noise(row):
    if row.get("threat_name") not in (None, "", "[]"):
        return False
    if row.get("type_id") in NOISE_ANY_SEVERITY_TYPES:
        return True
    return ((row.get("type_id") in NOISE_TYPES or row.get("feature_name") in NOISE_FEATURES)
            and (row.get("severity_id") or 0) <= 2)


# ---------------- import ----------------

def ingest_event(con, ev, now=None):
    uid = _str(pick(ev, "uuid", "id", "event_uid"))
    if not uid:
        uid = "h" + str(abs(hash(json.dumps(ev, sort_keys=True))))
    row = dict(
        uuid=uid,
        ts=ts_of(pick(ev, "time", "device_time", "log_time")),
        type_id=_int(pick(ev, "type_id")),
        type_name=_str(pick(ev, "type", "event_type")),
        category_id=_int(pick(ev, "category_id")),
        severity_id=_int(pick(ev, "severity_id")),
        feature_name=_str(pick(ev, "feature_name")),
        device_name=_str(pick(ev, "device_name", "device.name")),
        device_uid=_str(pick(ev, "device_uid", "device.uid")),
        device_ip=_str(pick(ev, "device_ip", "device.ip")),
        device_os=_str(pick(ev, "device_os_name", "device.os.name")),
        device_group=_str(pick(ev, "device_group", "device_group_name")),
        user_name=_str(pick(ev, "user_name", "user.name", "actor.user.name", "session.user.name")),
        threat_name=_str(pick(ev, "threat.name", "threats.name", "attacks.name", "threat_name")),
        file_name=_str(pick(ev, "file.name", "actor.file.name", "cybox.files.name")),
        file_path=_str(pick(ev, "file.path", "actor.file.path", "cybox.files.path")),
        file_sha2=_str(pick(ev, "file.sha2", "file.hash.sha256", "cybox.files.sha2", "actor.file.sha2")),
        disposition_id=_int(pick(ev, "disposition_id")),
        message=_str(pick(ev, "message", "status_detail")),
        raw=json.dumps(ev, ensure_ascii=False),
        received_at=now or int(time.time()),
    )
    if FILTER_ON and is_noise(row):
        return 0
    cols = ", ".join(row)
    cur = con.execute(f"INSERT OR IGNORE INTO ses_event({cols}) VALUES ({', '.join('?' * len(row))})", tuple(row.values()))
    return cur.rowcount


def ingest_incident(con, inc, now=None):
    uid = _str(pick(inc, "incident_uid", "uid", "id"))
    if not uid:
        return 0
    devs = pick(inc, "device_names", "devices")
    if isinstance(devs, str):
        devs = [devs]
    elif isinstance(devs, dict):
        devs = [devs.get("name")]
    raw_devs = inc.get("device_names") or inc.get("devices") or []
    if isinstance(raw_devs, list):
        devs = [d.get("name") if isinstance(d, dict) else d for d in raw_devs]
    row = dict(
        uid=uid, ref=_int(pick(inc, "ref_incident_uid", "incident_id")),
        created=ts_of(pick(inc, "created", "time", "device_time")),
        modified=ts_of(pick(inc, "modified", "updated")),
        state_id=_int(pick(inc, "state_id")), severity_id=_int(pick(inc, "severity_id")),
        priority_id=_int(pick(inc, "priority_id")),
        type=_str(pick(inc, "type", "detection_type")), summary=_str(pick(inc, "summary", "name")),
        conclusion=_str(pick(inc, "conclusion")), resolution=_str(pick(inc, "resolution", "resolution_id")),
        device_names=json.dumps([d for d in (devs or []) if d]),
        raw=json.dumps(inc, ensure_ascii=False), received_at=now or int(time.time()),
    )
    cols = ", ".join(row)
    con.execute(f"INSERT OR REPLACE INTO ses_incident({cols}) VALUES ({', '.join('?' * len(row))})", tuple(row.values()))
    return 1


def ingest_device(con, d, now=None):
    did = _str(pick(d, "id", "device_uid", "uid"))
    if not did:
        return 0
    online = pick(d, "is_online", "online", "connection_status")
    if isinstance(online, str):
        online = online.lower() in ("online", "connected", "true")
    agent = None
    prods = d.get("products") if isinstance(d.get("products"), list) else []
    for p in prods:
        if isinstance(p, dict) and p.get("version"):
            agent = p.get("version")
            break
    row = dict(
        id=did, name=_str(pick(d, "name", "host", "device_name")),
        os=_str(pick(d, "os.name", "os_name", "os")), os_ver=_str(pick(d, "os.ver", "os.version", "os_ver")),
        ip=_str(pick(d, "ipv4_addresses", "ip_addresses", "ip")), domain=_str(pick(d, "domain", "os.domain")),
        grp=_str(pick(d, "parent_device_group_name", "device_group.name", "group_name")),
        status=_str(pick(d, "device_status", "status")),
        online=None if online is None else int(bool(online)),
        last_seen=ts_of(pick(d, "last_connected_time", "last_seen", "modified")),
        agent_ver=_str(agent or pick(d, "agent_version", "product_version")),
        user_name=_str(pick(d, "os.user", "user", "last_logged_in_user")),
        raw=json.dumps(d, ensure_ascii=False), received_at=now or int(time.time()),
    )
    cols = ", ".join(row)
    con.execute(f"INSERT OR REPLACE INTO ses_device({cols}) VALUES ({', '.join('?' * len(row))})", tuple(row.values()))
    return 1


def rebuild_daily(con, detail_days=RETENTION_DAYS):
    """Recomputes ses_daily from events (same rules as esc_db.rebuild_daily_agg)."""
    import esc_db
    start, complete = esc_db.rebuild_start(con, "ses_event", detail_days)
    if not start:
        return
    con.execute(f"DELETE FROM ses_daily WHERE day {'>=' if complete else '>'} ?", (start,))
    con.execute(
        f"""INSERT INTO ses_daily(day, severity_id, det, cnt)
            SELECT date(ts, 'unixepoch'), COALESCE(severity_id, 0), {DET_SQL}, COUNT(*) FROM ses_event
            WHERE ts >= strftime('%s', ?) GROUP BY 1, 2, 3
            ON CONFLICT(day, severity_id, det) DO UPDATE SET cnt = MAX(cnt, excluded.cnt)""",
        (start,),
    )


def apply_retention(con, detail_days=RETENTION_DAYS, agg_days=AGG_RETENTION_DAYS):
    cut = int(time.time()) - int(detail_days) * 86400
    con.execute("DELETE FROM ses_event WHERE ts < ?", (cut,))
    con.execute("DELETE FROM ses_incident WHERE COALESCE(modified, created) < ?", (cut,))
    con.execute("DELETE FROM ses_run WHERE started_at < ?", (cut,))
    con.execute("DELETE FROM ses_daily WHERE day < date('now', ?)", (f"-{int(agg_days)} days",))
