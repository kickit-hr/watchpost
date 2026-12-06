"""Data subject requests (GDPR art. 15 and 17): find, export and delete one person's data.

A subject is an e-mail address (Email Security: sender, recipient, From, Reply-To, click-time clicks) or a
user name (Symantec Endpoint: event user, last user of a device). The search runs over all ESC and SES tenants
of one client, or of all clients. Daily aggregates hold no personal data and stay as they are.

The audit log never stores the subject in plain text, only a short SHA-256 fingerprint.
"""
import hashlib
import json
import os
import re
import time

import ses_collector
import tenants

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MAX_ROWS = 2000   # per tenant and table in an export


def fingerprint(subject):
    return "sha256:" + hashlib.sha256(subject.strip().lower().encode()).hexdigest()[:16]


def norm(subject):
    s = str(subject or "").strip().lower()
    if len(s) < 3 or len(s) > 254 or any(c.isspace() for c in s):
        return None
    return s


def _like(s):
    """Escapes a value for LIKE ... ESCAPE '!'."""
    return s.replace("!", "!!").replace("%", "!%").replace("_", "!_")


# ---------------- Email Security ----------------

def _esc_where(addr):
    """SQL condition and arguments for messages that involve the address."""
    a = _like(addr)
    return ("(lower(env_from)=? OR lower(header_from) LIKE ? ESCAPE '!' OR lower(reply_to) LIKE ? ESCAPE '!'"
            " OR lower(env_to) LIKE ? ESCAPE '!')", [addr, f"%{a}%", f"%{a}%", f'%"{a}"%'])


def _esc_refs(con, addr):
    w, a = _esc_where(addr)
    return [r[0] for r in con.execute(f"SELECT x_msg_ref FROM message WHERE {w}", a)]


def _in(refs):
    return ", ".join("?" * len(refs))


def _esc_counts(con, addr):
    refs = _esc_refs(con, addr)
    clicks = con.execute("SELECT COUNT(*) FROM click_event WHERE lower(recipient)=?", (addr,)).fetchone()[0]
    out = {"messages": len(refs), "clicks": clicks, "incidents": 0, "raw": 0}
    for i in range(0, len(refs), 500):
        part = refs[i:i + 500]
        out["incidents"] += con.execute(f"SELECT COUNT(*) FROM incident WHERE x_msg_ref IN ({_in(part)})", part).fetchone()[0]
        out["raw"] += con.execute(f"SELECT COUNT(*) FROM raw_event WHERE x_msg_ref IN ({_in(part)})", part).fetchone()[0]
    return out, refs


def _esc_export(con, addr):
    w, a = _esc_where(addr)
    msgs = [dict(r) for r in con.execute(f"SELECT * FROM message WHERE {w} ORDER BY ts LIMIT {MAX_ROWS}", a)]
    refs = [m["x_msg_ref"] for m in msgs]
    out = {"messages": msgs, "items": [], "incidents": [], "clicks": [
        dict(r) for r in con.execute(f"SELECT * FROM click_event WHERE lower(recipient)=? ORDER BY ts LIMIT {MAX_ROWS}", (addr,))]}
    for i in range(0, len(refs), 500):
        part = refs[i:i + 500]
        out["items"] += [dict(r) for r in con.execute(f"SELECT * FROM message_item WHERE x_msg_ref IN ({_in(part)})", part)]
        out["incidents"] += [dict(r) for r in con.execute(f"SELECT * FROM incident WHERE x_msg_ref IN ({_in(part)})", part)]
    return out


def _esc_delete(con, addr):
    counts, refs = _esc_counts(con, addr)
    for i in range(0, len(refs), 500):
        part = refs[i:i + 500]
        for table in ("message_item", "incident", "click_event", "isolation_event", "raw_event", "message"):
            con.execute(f"DELETE FROM {table} WHERE x_msg_ref IN ({_in(part)})", part)
    con.execute("DELETE FROM click_event WHERE lower(recipient)=?", (addr,))
    con.commit()
    return counts


# ---------------- Symantec Endpoint ----------------

def _ses_where(user):
    # exact name, DOMAIN\name or name@domain
    u = _like(user)
    return ("(lower(user_name)=? OR lower(user_name) LIKE ? ESCAPE '!' OR lower(user_name) LIKE ? ESCAPE '!')",
            [user, f"%\\{u}", f"{u}@%" if "@" not in user else u])


def _ses_counts(con, user):
    w, a = _ses_where(user)
    return {"events": con.execute(f"SELECT COUNT(*) FROM ses_event WHERE {w}", a).fetchone()[0],
            "devices": con.execute(f"SELECT COUNT(*) FROM ses_device WHERE {w}", a).fetchone()[0]}


def _ses_export(con, user):
    w, a = _ses_where(user)
    ev = [dict(r) for r in con.execute(f"SELECT * FROM ses_event WHERE {w} ORDER BY ts LIMIT {MAX_ROWS}", a)]
    for e in ev:
        e["raw"] = json.loads(e["raw"] or "{}")
    dev = [dict(r) for r in con.execute(f"SELECT id, name, os, user_name, last_seen FROM ses_device WHERE {w}", a)]
    return {"events": ev, "devices": dev}


def _ses_delete(con, user):
    counts = _ses_counts(con, user)
    w, a = _ses_where(user)
    con.execute(f"DELETE FROM ses_event WHERE {w}", a)
    # the device stays (it is an asset), only the link to the person is removed
    con.execute(f"UPDATE ses_device SET user_name=NULL WHERE {w}", a)
    con.commit()
    return counts


# ---------------- over tenants ----------------

def _targets(ctl, client_id):
    esc = [t for t in tenants.list_all(ctl) if not client_id or t["client_id"] == client_id]
    ses = [s for s in ses_collector.all_configs(ctl).values() if not client_id or s["client_id"] == client_id]
    return esc, ses


def _each(ctl, client_id, subject, esc_fn, ses_fn):
    esc, ses = _targets(ctl, client_id)
    out = []
    is_mail = bool(EMAIL_RE.match(subject))
    for t in esc:
        if not is_mail or not os.path.exists(tenants.tenant_db_path(t)):
            continue
        con = tenants.connect_tenant(t)
        try:
            out.append({"platform": "esc", "tenant": t["id"], "name": t["name"], "client_id": t["client_id"], "data": esc_fn(con, subject)})
        finally:
            con.close()
    for st in ses:
        if not os.path.exists(ses_collector.db_path(st)):
            continue
        con = ses_collector.connect_tenant(st)
        try:
            out.append({"platform": "ses", "tenant": st["id"], "name": st["name"], "client_id": st["client_id"], "data": ses_fn(con, subject)})
        finally:
            con.close()
    return out


def search(ctl, client_id, subject, actor="local"):
    s = norm(subject)
    if not s:
        return None, "Enter an e-mail address or a user name (at least 3 characters)."
    rows = _each(ctl, client_id, s, lambda c, x: _esc_counts(c, x)[0], _ses_counts)
    tenants.audit(ctl, client_id or None, "privacy search", fingerprint(s), actor)
    ctl.commit()
    return {"subject": s, "fingerprint": fingerprint(s), "tenants": rows,
            "total": sum(sum(r["data"].values()) for r in rows)}, None


def export(ctl, client_id, subject, actor="local"):
    s = norm(subject)
    if not s:
        return None, "Enter an e-mail address or a user name (at least 3 characters)."
    rows = _each(ctl, client_id, s, _esc_export, _ses_export)
    tenants.audit(ctl, client_id or None, "privacy export", fingerprint(s), actor)
    ctl.commit()
    return {"subject": s, "exported_at": int(time.time()), "generator": "Watchpost",
            "note": "Data held about the subject in Watchpost (Symantec Email Security.cloud and Endpoint Security logs). "
                    f"At most {MAX_ROWS} rows per tenant and table.",
            "tenants": rows}, None


def delete(ctl, client_id, subject, confirm, actor="local"):
    s = norm(subject)
    if not s:
        return None, "Enter an e-mail address or a user name (at least 3 characters)."
    if norm(confirm) != s:
        return None, "To delete, type the address or user name again."
    rows = _each(ctl, client_id, s, _esc_delete, _ses_delete)
    total = sum(sum(r["data"].values()) for r in rows)
    tenants.audit(ctl, client_id or None, "privacy delete", f"{fingerprint(s)}, {total} records", actor)
    ctl.commit()
    return {"subject": s, "tenants": rows, "total": total}, None

