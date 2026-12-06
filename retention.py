"""Data retention: how long detail data and daily aggregates are kept.

Global settings are stored in control.sqlite (app_setting, key "retention"):
    {"esc_detail": 90, "esc_agg": 400, "ses_detail": 90, "ses_agg": 400, "audit": 365}
Detail data (messages, incidents, clicks, raw JSON, SES events and incidents) contains personal data.
Daily aggregates hold only counts per day and category or severity, so they can be kept longer.
An ESC or SES tenant can override the detail retention (column retention_days; NULL = global).

Shortening a retention permanently deletes older data on the next pass (the Data Feed itself keeps
only 7 days), so saving a shorter value requires an explicit confirmation.
"""
import time

import esc_collector
import esc_db
import ses_db
import tenants

DEFAULTS = {"esc_detail": 90, "esc_agg": 400, "ses_detail": 90, "ses_agg": 400, "audit": 365}
LIMITS = {"esc_detail": (7, 365), "esc_agg": (90, 1100), "ses_detail": (7, 365), "ses_agg": (90, 1100), "audit": (30, 3650)}
DETAIL_LIMITS = (7, 365)
APPLY_EVERY = 3600
_last_apply = 0.0

CONFIRM_MSG = "A shorter retention permanently deletes older data. Confirm to continue."


def get(con=None):
    import mailer
    r = dict(DEFAULTS)
    try:
        saved = mailer._get("retention", con) or {}
    except Exception:  # noqa: BLE001 - without a control database defaults apply
        saved = {}
    for k, (lo, hi) in LIMITS.items():
        try:
            v = int(saved.get(k, r[k]))
        except (TypeError, ValueError):
            continue
        r[k] = min(max(v, lo), hi)
    r["esc_agg"] = max(r["esc_agg"], r["esc_detail"])
    r["ses_agg"] = max(r["ses_agg"], r["ses_detail"])
    return r


def public(con=None):
    return {"values": get(con), "defaults": DEFAULTS, "limits": LIMITS}


def save(con, data, actor="local"):
    """Saves the global retention. Returns (public, error)."""
    import mailer
    old = get(con)
    new = {}
    for k, (lo, hi) in LIMITS.items():
        try:
            v = int(data.get(k, old[k]))
        except (TypeError, ValueError):
            return None, "Retention must be a number of days."
        if not lo <= v <= hi:
            return None, f"Retention out of range: {k} {lo}-{hi} days."
        new[k] = v
    if new["esc_agg"] < new["esc_detail"] or new["ses_agg"] < new["ses_detail"]:
        return None, "Aggregates must be kept at least as long as detail data."
    if any(new[k] < old[k] for k in new) and not data.get("confirm_shrink"):
        return None, CONFIRM_MSG
    mailer._put(con, "retention", new, actor)
    tenants.audit(con, None, "retention settings", ", ".join(f"{k}={v}" for k, v in new.items()), actor)
    con.commit()
    return public(con), None


def parse_override(value, old, confirmed):
    """Validates a per-tenant override. Returns (days_or_None, error)."""
    if value in (None, ""):
        return None, None
    try:
        v = int(value)
    except (TypeError, ValueError):
        return None, "Retention must be a number of days."
    lo, hi = DETAIL_LIMITS
    if not lo <= v <= hi:
        return None, f"Retention out of range: {lo}-{hi} days."
    if old is not None and v < old and not confirmed:
        return None, CONFIRM_MSG
    return v, None


def esc_days(t, g=None):
    """(detail_days, agg_days) for an ESC tenant row."""
    g = g or get()
    d = _override(t) or g["esc_detail"]
    return d, max(g["esc_agg"], d)


def ses_days(st, g=None):
    """(detail_days, agg_days) for an SES tenant row."""
    g = g or get()
    d = _override(st) or g["ses_detail"]
    return d, max(g["ses_agg"], d)


def effective_esc(t, g=None):
    return esc_days(t, g)[0]


def effective_ses(st, g=None):
    return ses_days(st, g)[0]


def _override(row):
    try:
        return row["retention_days"] if row is not None and row["retention_days"] else None
    except (KeyError, IndexError):
        return None


def apply_all(ctl, force=False):
    """Applies retention to every ESC and SES tenant (at most once per APPLY_EVERY unless forced)."""
    global _last_apply
    if not force and time.time() - _last_apply < APPLY_EVERY:
        return
    _last_apply = time.time()
    import ses_collector
    g = get(ctl)
    ctl.execute("DELETE FROM audit WHERE ts < ?", (int(time.time()) - g["audit"] * 86400,))
    ctl.commit()
    for t in tenants.list_all(ctl):
        try:
            d, a = esc_days(t, g)
            con = tenants.connect_tenant(t)
            try:
                esc_db.apply_retention(con, d, a)
                esc_db.rebuild_daily_agg(con, d)
                con.commit()
            finally:
                con.close()
        except Exception as e:  # noqa: BLE001
            esc_collector.log(f"[{t['id']}] retention: {e}")
    for st in ses_collector.all_configs(ctl).values():
        try:
            import os
            if not os.path.exists(ses_collector.db_path(st)):
                continue
            d, a = ses_days(st, g)
            con = ses_collector.connect_tenant(st)
            try:
                ses_db.apply_retention(con, d, a)
                ses_db.rebuild_daily(con, d)
                con.commit()
            finally:
                con.close()
        except Exception as e:  # noqa: BLE001
            esc_collector.log(f"[{st['id']}/ses] retention: {e}")
