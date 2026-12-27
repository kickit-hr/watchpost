"""SQLite database and record parser for the Symantec Email Security.cloud Data Feeds API.

Field names follow the documented Data Feeds API output (emailInfo, incidents,
clicktimeInfo, fireglass_log). The parser is deliberately tolerant: unknown or
missing fields never break the import, and the raw JSON is always stored in raw_event.
"""
import json
import os
import sqlite3
import time

from wpenv import env

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# Data (database, cookies, logs) never goes into the code folder (personal data; SQLite and synced folders do not mix).
# Docker: WATCHPOST_DATA_DIR=/data. Windows: %LOCALAPPDATA%\watchpost (or the old %LOCALAPPDATA%\esc-analitika if it exists).


def _local_dir():
    """Windows: %LOCALAPPDATA%\\watchpost; an existing installation under the old name stays where it is."""
    base = os.environ["LOCALAPPDATA"]
    old = os.path.join(base, "esc-analitika")
    return old if os.path.isdir(old) and not os.path.isdir(os.path.join(base, "watchpost")) else os.path.join(base, "watchpost")


DATA_DIR = env("DATA_DIR") or (
    _local_dir() if os.name == "nt" and os.environ.get("LOCALAPPDATA")
    else os.path.join(BASE_DIR, "data"))
DB_PATH = env("DB_PATH", os.path.join(DATA_DIR, "esc.sqlite"))

# Defaults; the effective values come from retention.py (Settings > Data retention, per-tenant override).
DETAIL_RETENTION_DAYS = 90      # messages, incidents, clicks, raw records
AGG_RETENTION_DAYS = 400        # ~13 months of daily aggregates

SCHEMA = """
CREATE TABLE IF NOT EXISTS raw_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    x_msg_ref TEXT,
    payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS message (
    x_msg_ref TEXT PRIMARY KEY,
    message_id TEXT,
    ts INTEGER,                -- epoch seconds (mailProcessingStartTime)
    is_outbound INTEGER,
    size INTEGER,
    subject TEXT,
    env_from TEXT,
    env_to TEXT,               -- JSON list
    header_from TEXT,
    reply_to TEXT,
    sender_ip TEXT,
    sender_server TEXT,
    country TEXT,
    helo TEXT,
    spf TEXT, dkim TEXT, dkim_domain TEXT, dmarc TEXT, dmarc_policy TEXT,
    tls_used INTEGER, tls_protocol TEXT, tls_cipher TEXT,
    category TEXT,             -- Clean / Malware / Phishing/BEC / Spam / Policy / Other
    action TEXT,
    raw_id INTEGER
);
CREATE INDEX IF NOT EXISTS ix_message_ts ON message(ts);
CREATE INDEX IF NOT EXISTS ix_message_from ON message(env_from);
CREATE INDEX IF NOT EXISTS ix_message_cat ON message(category);
CREATE TABLE IF NOT EXISTS message_item (
    x_msg_ref TEXT,
    idx INTEGER,
    node_type TEXT,            -- file / link
    name_or_url TEXT,
    file_type TEXT,
    file_size INTEGER,
    md5 TEXT, sha256 TEXT,
    url_risk TEXT,
    PRIMARY KEY (x_msg_ref, idx, name_or_url)
);
CREATE TABLE IF NOT EXISTS incident (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    x_msg_ref TEXT,
    ts INTEGER,
    severity TEXT,
    security_service TEXT,
    detection_method TEXT,
    verdict TEXT,
    action TEXT,
    reason TEXT,
    malware_name TEXT,
    category TEXT,
    UNIQUE (x_msg_ref, security_service, verdict, action, malware_name)
);
CREATE INDEX IF NOT EXISTS ix_incident_ts ON incident(ts);
CREATE INDEX IF NOT EXISTS ix_incident_ref ON incident(x_msg_ref);
CREATE TABLE IF NOT EXISTS click_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    x_msg_ref TEXT,
    ts INTEGER,
    recipient TEXT,
    clicker_ip TEXT,
    url TEXT,
    risk REAL,
    UNIQUE (x_msg_ref, ts, recipient, url)
);
CREATE INDEX IF NOT EXISTS ix_click_ts ON click_event(ts);
CREATE TABLE IF NOT EXISTS isolation_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    x_msg_ref TEXT,
    ts INTEGER,
    event TEXT, url TEXT, action TEXT, action_reason TEXT, source_ip TEXT, url_risk REAL,
    UNIQUE (x_msg_ref, ts, url, event)
);
CREATE TABLE IF NOT EXISTS daily_agg (
    day TEXT, category TEXT, is_outbound INTEGER, cnt INTEGER,
    PRIMARY KEY (day, category, is_outbound)
);
CREATE TABLE IF NOT EXISTS collector_run (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feed TEXT, started_at INTEGER, status INTEGER, records INTEGER, note TEXT
);
"""

CATEGORY_ORDER = ["Malware", "Phishing/BEC", "Spam", "Policy", "Other", "Clean"]

# Category names stored by versions before 1b (Croatian). Migrated once on connect;
# rollback: the same UPDATEs with the values swapped.
_LEGACY_CATEGORY = {"Ostalo": "Other", "Čisto": "Clean"}


def _migrate_categories(con):
    if not con.execute("SELECT 1 FROM daily_agg WHERE category IN ('Ostalo','Čisto') LIMIT 1").fetchone() and \
            not con.execute("SELECT 1 FROM message WHERE category IN ('Ostalo','Čisto') LIMIT 1").fetchone() and \
            not con.execute("SELECT 1 FROM incident WHERE category='Ostalo' LIMIT 1").fetchone():
        return
    for old, new in _LEGACY_CATEGORY.items():
        con.execute("UPDATE message SET category=? WHERE category=?", (new, old))
        con.execute("UPDATE incident SET category=? WHERE category=?", (new, old))
        # daily_agg has (day, category, is_outbound) as key: merge counts if both names exist for a day
        con.execute("""INSERT INTO daily_agg(day, category, is_outbound, cnt)
                       SELECT day, ?, is_outbound, cnt FROM daily_agg WHERE category=?
                       ON CONFLICT(day, category, is_outbound) DO UPDATE SET cnt = cnt + excluded.cnt""", (new, old))
        con.execute("DELETE FROM daily_agg WHERE category=?", (old,))
    con.commit()


# UNIQUE constraints treat NULLs as different values, so a record received twice (a cursor reset, or a manual run at
# the same time as the worker) was stored twice whenever a key column was empty (e.g. malware_name of spam).
# These indexes compare NULL as ''. x_msg_ref stays as is: rows without a message reference cannot be matched safely.
_DEDUPE_KEYS = {
    "ux_incident_key": ("incident", "x_msg_ref, COALESCE(security_service,''), COALESCE(verdict,''), "
                                    "COALESCE(action,''), COALESCE(malware_name,'')"),
    "ux_click_key": ("click_event", "x_msg_ref, ts, COALESCE(recipient,''), COALESCE(url,'')"),
    "ux_isolation_key": ("isolation_event", "x_msg_ref, ts, COALESCE(url,''), COALESCE(event,'')"),
    "ux_item_key": ("message_item", "x_msg_ref, idx, COALESCE(name_or_url,'')"),
}


def _missing_dedupe_indexes(con):
    have = {r["name"] for r in con.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    return [k for k in _DEDUPE_KEYS if k not in have]


def _migrate_duplicates(con):
    """Once per database: removes duplicates stored by versions before 1.1 (keeps the first row), adds the indexes."""
    if not _missing_dedupe_indexes(con):
        return
    con.execute("BEGIN IMMEDIATE")  # web and worker may open the database at the same time
    try:
        for name in _missing_dedupe_indexes(con):
            table, key = _DEDUPE_KEYS[name]
            con.execute(f"DELETE FROM {table} WHERE x_msg_ref IS NOT NULL AND rowid NOT IN "
                        f"(SELECT MIN(rowid) FROM {table} GROUP BY {key})")
            con.execute(f"CREATE UNIQUE INDEX {name} ON {table}({key})")
        con.commit()
    except BaseException:
        con.rollback()
        raise


def connect(path=DB_PATH):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(SCHEMA)
    _migrate_categories(con)
    _migrate_duplicates(con)
    return con


def to_epoch(v):
    """Converts epoch (s or ms) or an ISO string to epoch seconds."""
    if v is None or v == "":
        return None
    if isinstance(v, (int, float)):
        return int(v / 1000) if v > 10_000_000_000 else int(v)
    s = str(v).strip()
    if s.isdigit():
        return to_epoch(int(s))
    from datetime import datetime, timezone
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def classify(security_service="", detection_method="", verdict="", malware_name=""):
    """Maps Broadcom strings to stable categories (Broadcom changes them occasionally, KB 175709)."""
    s = " ".join(x or "" for x in (security_service, detection_method, verdict, malware_name)).lower()
    if any(k in s for k in ("phish", "bec", "impersonat", "spoof", "fraud", "lookalike")):
        return "Phishing/BEC"
    if any(k in s for k in ("malware", "virus", " av", "antivirus", "atp", "cynic", "sandbox", "eicar", "trojan", "ransom")) or malware_name:
        return "Malware"
    if any(k in s for k in ("spam", "brightmail", "bulk", "newsletter", "reputation")):
        return "Spam"
    if any(k in s for k in ("policy", "dlp", "data protection", "content control", "image control", "encrypt")):
        return "Policy"
    return "Other"


_SEVERITY = {"Malware": 5, "Phishing/BEC": 4, "Spam": 3, "Policy": 2, "Other": 1, "Clean": 0}


def _g(d, *keys, default=None):
    for k in keys:
        if isinstance(d, dict) and k in d and d[k] not in (None, ""):
            return d[k]
    return default


def norm_auth(v):
    """'SPF_PASS' -> 'pass', 'DMARC_POLICY_NONE' -> 'none', 'pass' -> 'pass'."""
    if v in (None, ""):
        return None
    v = str(v).strip().lower()
    for pre in ("dmarc_policy_", "spf_", "dkim_", "dmarc_"):
        if v.startswith(pre):
            return v[len(pre):]
    return v


def _as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def ingest_record(con, feed, rec, received_at=None):
    """Imports one feed record. Returns the number of normalised rows."""
    received_at = received_at or int(time.time())
    em = rec.get("emailInfo") or {}
    ct = rec.get("clicktimeInfo") if isinstance(rec.get("clicktimeInfo"), dict) else {}
    xref = _g(em, "xMsgRef") or _g(rec, "xMsgRef") or _g(ct, "xMsgRef")
    cur = con.execute(
        "INSERT INTO raw_event(feed, received_at, x_msg_ref, payload) VALUES (?,?,?,?)",
        (feed, received_at, xref, json.dumps(rec, ensure_ascii=False)),
    )
    raw_id = cur.lastrowid
    n = 0
    ts = to_epoch(_g(em, "mailProcessingStartTime")) or to_epoch(_g(ct, "dateUrlAccess")) or received_at

    # --- incidents ---
    incidents = _as_list(rec.get("incidents")) + _as_list(rec.get("incident"))
    worst_cat, worst_action = None, None
    for inc in incidents:
        if not isinstance(inc, dict):
            continue
        fal = _as_list(inc.get("filesAndLinks"))
        malware = _g(inc, "malwareName") or next((f.get("malwareName") for f in fal if isinstance(f, dict) and f.get("malwareName")), None)
        cat = classify(inc.get("securityService"), inc.get("detectionMethod"), inc.get("verdict"), malware)
        con.execute(
            """INSERT OR IGNORE INTO incident(x_msg_ref, ts, severity, security_service, detection_method,
                   verdict, action, reason, malware_name, category) VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (xref or inc.get("xMsgRef"), ts, inc.get("severity"), inc.get("securityService"),
             inc.get("detectionMethod"), inc.get("verdict"), inc.get("action"), inc.get("reason"), malware, cat),
        )
        n += 1
        if worst_cat is None or _SEVERITY[cat] > _SEVERITY[worst_cat]:
            worst_cat, worst_action = cat, inc.get("action")

    # --- message ---
    if em and xref:
        auth = em.get("authResults") or {}
        tls = em.get("tlsInfo") or {}
        if isinstance(tls, list):
            tls = tls[0] if tls else {}
        category = worst_cat or "Clean"
        prev = con.execute("SELECT category FROM message WHERE x_msg_ref=?", (xref,)).fetchone()
        if prev and _SEVERITY.get(prev["category"], 0) > _SEVERITY[category]:
            category = prev["category"]
        con.execute(
            """INSERT INTO message(x_msg_ref, message_id, ts, is_outbound, size, subject, env_from, env_to,
                   header_from, reply_to, sender_ip, sender_server, country, helo, spf, dkim, dkim_domain,
                   dmarc, dmarc_policy, tls_used, tls_protocol, tls_cipher, category, action, raw_id)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(x_msg_ref) DO UPDATE SET category=excluded.category,
                   action=COALESCE(excluded.action, message.action), raw_id=excluded.raw_id""",
            (xref, em.get("messageId"), ts, int(bool(em.get("isOutbound"))), em.get("messageSize"),
             em.get("subject"), em.get("envFrom"), json.dumps(_as_list(em.get("envTo")), ensure_ascii=False),
             em.get("headerFrom"), em.get("headerReplyTo"), em.get("senderIp"), em.get("senderMailserver"),
             em.get("country"), em.get("HELOString"),
             norm_auth(_g(auth, "spf")), norm_auth(_g(auth, "dkim")), _g(auth, "dkim_signing_domain"),
             norm_auth(_g(auth, "dmarc")), norm_auth(_g(auth, "dmarc_policy")), tls.get("tlsUsed"), tls.get("tlsProtocol"), tls.get("tlsCipher"),
             category, worst_action, raw_id),
        )
        n += 1
        for i, it in enumerate(_as_list(em.get("filesAndLinks"))):
            if not isinstance(it, dict) or str(it.get("fileType") or "").startswith("Email/"):
                continue  # pseudo-parts of the message (SMTP Envelope, headers)
            con.execute(
                """INSERT OR IGNORE INTO message_item(x_msg_ref, idx, node_type, name_or_url, file_type,
                       file_size, md5, sha256, url_risk) VALUES (?,?,?,?,?,?,?,?,?)""",
                (xref, it.get("index", i), it.get("nodeType"), it.get("fileNameOrURL"), it.get("fileType"),
                 it.get("fileSize"), it.get("md5"), it.get("sha256"),
                 None if it.get("urlRiskScore") is None else str(it.get("urlRiskScore"))),
            )

    # --- click-time ---
    for c in _as_list(rec.get("clicktimeInfo")):
        if isinstance(c, dict):
            con.execute(
                "INSERT OR IGNORE INTO click_event(x_msg_ref, ts, recipient, clicker_ip, url, risk) VALUES (?,?,?,?,?,?)",
                (c.get("xMsgRef") or xref, to_epoch(c.get("dateUrlAccess")) or received_at,
                 (c.get("squrlRecipient") or "").strip().strip(";") or None, c.get("squrlClickerIp"), c.get("url"), c.get("risk")),
            )
            n += 1

    # --- threat isolation ---
    for f in _as_list(rec.get("fireglass_log")):
        if isinstance(f, dict):
            con.execute(
                """INSERT OR IGNORE INTO isolation_event(x_msg_ref, ts, event, url, action, action_reason,
                       source_ip, url_risk) VALUES (?,?,?,?,?,?,?,?)""",
                (f.get("xMsgRef") or xref, to_epoch(f.get("timestamp")) or received_at, f.get("event"),
                 f.get("url"), f.get("action"), f.get("action_reason"), f.get("source_ip"), f.get("url_risk")),
            )
            n += 1
    return n


def iter_records(payload):
    """A feed may return a list of records, a single object or NDJSON; yields records one by one."""
    if isinstance(payload, (bytes, bytearray)):
        payload = payload.decode("utf-8", errors="replace")
    if isinstance(payload, str):
        text = payload.strip()
        if not text:
            return
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            for line in text.splitlines():
                line = line.strip()
                if line:
                    yield from iter_records(json.loads(line))
            return
    if isinstance(payload, list):
        for r in payload:
            yield from iter_records(r)
    elif isinstance(payload, dict):
        # some wrappers: {"data": [...]} or {"records": [...]}
        for k in ("data", "records", "items"):
            if isinstance(payload.get(k), list) and not any(x in payload for x in ("emailInfo", "incidents")):
                yield from iter_records(payload[k])
                return
        yield payload


def rebuild_start(con, table, detail_days):
    """First day (UTC) whose aggregates are recomputed: within the detail retention and not before the oldest
    detail record. Returns (start_day, start_is_complete) or (None, False) without detail data."""
    first = con.execute(f"SELECT date(MIN(ts), 'unixepoch') FROM {table}").fetchone()[0]
    if not first:
        return None, False
    edge = con.execute("SELECT date('now', ?)", (f"-{max(int(detail_days), 1) - 1} days",)).fetchone()[0]
    return (edge, True) if edge > first else (first, False)


def rebuild_daily_agg(con, detail_days=DETAIL_RETENTION_DAYS):
    """Recomputes daily aggregates from messages. Days older than the detail data stay as they are; the oldest
    (possibly partial) day keeps the higher of the stored and recomputed count."""
    start, complete = rebuild_start(con, "message", detail_days)
    if not start:
        return
    con.execute(f"DELETE FROM daily_agg WHERE day {'>=' if complete else '>'} ?", (start,))
    con.execute(
        """INSERT INTO daily_agg(day, category, is_outbound, cnt)
           SELECT date(ts, 'unixepoch'), category, is_outbound, COUNT(*) FROM message
           WHERE ts >= strftime('%s', ?) GROUP BY 1, 2, 3
           ON CONFLICT(day, category, is_outbound) DO UPDATE SET cnt = MAX(cnt, excluded.cnt)""",
        (start,),
    )


def apply_retention(con, detail_days=DETAIL_RETENTION_DAYS, agg_days=AGG_RETENTION_DAYS):
    cutoff = int(time.time()) - int(detail_days) * 86400
    for table, col in (("raw_event", "received_at"), ("incident", "ts"), ("click_event", "ts"),
                       ("isolation_event", "ts")):
        con.execute(f"DELETE FROM {table} WHERE {col} < ?", (cutoff,))
    con.execute("DELETE FROM message_item WHERE x_msg_ref IN (SELECT x_msg_ref FROM message WHERE ts < ?)", (cutoff,))
    con.execute("DELETE FROM message WHERE ts < ?", (cutoff,))
    con.execute("DELETE FROM collector_run WHERE started_at < ?", (cutoff,))
    con.execute("DELETE FROM daily_agg WHERE day < date('now', ?)", (f"-{int(agg_days)} days",))
