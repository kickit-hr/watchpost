"""First-run setup wizard and health alerts.

app_setting "setup": {"done": true, "at": <ts>, "by": "...", "auto": bool}
An installation that already has tenants is marked done automatically (upgrade from an older version).
"""
import concurrent.futures
import email.utils
import os
import shutil
import tempfile
import time
import urllib.error
import urllib.request

import esc_db
import mailer
import tenants

HOSTS = [  # (label, url) – any HTTP answer, even 401/404, proves the connection
    ("Email Security.cloud Data Feeds", "https://datafeeds.emailsecurity.symantec.com/"),
    ("Symantec Endpoint (US)", "https://api.sep.securitycloud.symantec.com/"),
    ("Symantec Endpoint (EU)", "https://api.sep.eu.securitycloud.symantec.com/"),
    ("Microsoft Entra ID (sign-in)", "https://login.microsoftonline.com/"),
    ("Microsoft Graph", "https://graph.microsoft.com/"),
]
CERT_WARN_DAYS = 30
STALE_HOURS = 6


def _get(con):
    return mailer._get("setup", con) or {}


def _count(con, sql):
    try:
        return con.execute(sql).fetchone()[0]
    except Exception:  # noqa: BLE001 - table may not exist yet
        return 0


def status(con):
    s = _get(con)
    n_esc = _count(con, "SELECT COUNT(*) FROM tenant")
    n_ses = _count(con, "SELECT COUNT(*) FROM ses_tenant")
    n_ztna = _count(con, "SELECT COUNT(*) FROM ztna_tenant")
    if not s.get("done") and (n_esc or n_ses or n_ztna):
        s = {"done": True, "at": int(time.time()), "by": "upgrade", "auto": True}
        mailer._put(con, "setup", s, "system")
        con.commit()
    import branding
    b = branding.get(con)
    m = mailer.status(con) if hasattr(mailer, "status") else {}
    steps = {
        "environment": {"done": bool(s.get("env_ok"))},
        "organization": {"done": bool(b["org_name"]), "name": b["org_name"],
                         "logo": bool(branding.logo_file(b, default=False))},
        "mail": {"done": bool(m.get("configured")), "provider": m.get("provider", "none"),
                 "enabled": bool(m.get("enabled")), "skipped": bool(s.get("mail_skipped"))},
        "tenants": {"done": bool(n_esc or n_ses or n_ztna), "esc": n_esc, "ses": n_ses, "ztna": n_ztna,
                    "clients": _count(con, "SELECT COUNT(*) FROM client")},
        "reports": {"done": bool(_count(con, "SELECT COUNT(*) FROM report_job")),
                    "jobs": _count(con, "SELECT COUNT(*) FROM report_job")},
    }
    return {"done": bool(s.get("done")), "auto": bool(s.get("auto")), "steps": steps}


def mark(con, key, value, actor="local"):
    s = _get(con)
    s[key] = value
    if key == "done" and value:
        s["at"], s["by"] = int(time.time()), actor
    mailer._put(con, "setup", s, actor)
    tenants.audit(con, "", "setup", f"{key}={value}", actor)
    con.commit()
    return status(con)


# ---------------- environment checks ----------------

def _check_write(path):
    try:
        os.makedirs(path, exist_ok=True)
        fd, p = tempfile.mkstemp(dir=path, prefix=".write-test-")
        os.close(fd)
        os.remove(p)
        return True, path
    except OSError as e:
        return False, f"{path}: {e.strerror or e}"


def _opener():
    import esc_collector
    proxy = esc_collector.global_settings().get("proxy")
    if proxy:
        p = proxy if "://" in proxy else "http://" + proxy
        return urllib.request.build_opener(urllib.request.ProxyHandler({"http": p, "https": p})), proxy
    return urllib.request.build_opener(), None


def _probe(opener, url):
    t0 = time.time()
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "Watchpost setup check"})
    try:
        with opener.open(req, timeout=8) as r:
            code, date = r.status, r.headers.get("Date")
    except urllib.error.HTTPError as e:
        code, date = e.code, e.headers.get("Date") if e.headers else None
    except Exception as e:  # noqa: BLE001
        reason = getattr(e, "reason", e)
        return {"ok": False, "detail": str(reason)[:160]}
    return {"ok": True, "detail": f"HTTP {code}, {int((time.time() - t0) * 1000)} ms", "date": date}


def check(con):
    """Runs all checks. Each: {id, label, level: ok|warn|bad, detail}."""
    import secretbox
    import report
    out = []

    def add(i, label, level, detail, hint=""):
        out.append({"id": i, "label": label, "level": level, "detail": detail, "hint": hint})

    ok, d = _check_write(esc_db.DATA_DIR)
    add("data", "Data folder writable", "ok" if ok else "bad", d, "" if ok else "Check the owner of the folder (PUID/PGID).")
    ok, d = _check_write(report.REPORT_DIR)
    add("reports", "Report folder writable", "ok" if ok else "bad", d, "" if ok else "Check the owner of the folder (PUID/PGID).")

    src = secretbox.key_source()
    try:
        secretbox.decrypt(secretbox.encrypt("check", "setup"), "setup")
        in_data = os.path.dirname(os.path.abspath(src)) == os.path.abspath(esc_db.DATA_DIR)
        container = os.path.exists("/.dockerenv")
        add("key", "Master key", "warn" if in_data and container else "ok", src,
            "Kept in the data folder: mount ./secrets:/secrets or back the key up separately." if in_data and container
            else "Back it up separately from the data: without it, stored passwords must be entered again.")
    except Exception as e:  # noqa: BLE001
        add("key", "Master key", "bad", str(e))

    try:
        free = shutil.disk_usage(esc_db.DATA_DIR).free
        add("disk", "Free disk space", "ok" if free > 2 * 1024 ** 3 else "warn" if free > 512 * 1024 ** 2 else "bad",
            f"{free / 1024 ** 3:.1f} GB")
    except OSError as e:
        add("disk", "Free disk space", "warn", str(e))

    browser = report.find_edge()
    add("browser", "Browser for PDF reports", "ok" if browser else "bad", browser or "-",
        "" if browser else "Chromium or Edge not found: reports are HTML only (set WATCHPOST_BROWSER).")

    opener, proxy = _opener()
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(HOSTS)) as ex:
        res = list(ex.map(lambda h: _probe(opener, h[1]), HOSTS))
    skew = None
    for (label, url), r in zip(HOSTS, res):
        host = url.split("/")[2]
        add("net:" + host, label, "ok" if r["ok"] else "warn",
            f"{host} – {r['detail']}" + (f" (proxy {proxy})" if proxy else ""),
            "" if r["ok"] else "Needed only for this platform. Allow outbound HTTPS (443) or set WATCHPOST_PROXY.")
        if r.get("date") and skew is None:
            try:
                skew = time.time() - email.utils.parsedate_to_datetime(r["date"]).timestamp()
            except (TypeError, ValueError):
                pass
    tz = os.environ.get("TZ") or (time.tzname[0] if time.tzname else "")
    local = time.strftime("%d.%m.%Y %H:%M", time.localtime())
    if skew is None:
        add("clock", "Clock and time zone", "warn", f"{local} {tz}", "Could not compare with an internet server.")
    else:
        add("clock", "Clock and time zone", "ok" if abs(skew) < 120 else "bad", f"{local} {tz}, {skew:+.0f} s",
            "Report schedules use this time zone (TZ)." if abs(skew) < 120 else "Fix the server clock (NTP): API sign-in fails with a wrong clock.")

    bad = any(c["level"] == "bad" for c in out)
    s = _get(con)
    s["env_ok"] = not bad
    s["env_checked_at"] = int(time.time())
    mailer._put(con, "setup", s, "system")
    con.commit()
    return {"checks": out, "ok": not bad}


def pdf_test():
    """Creates a one-page PDF with the browser. Returns (ok, detail)."""
    import report
    tmp = tempfile.mkdtemp(prefix="wp-pdf-")
    try:
        html = os.path.join(tmp, "test.html")
        with open(html, "w", encoding="utf-8") as fh:
            fh.write("<!doctype html><meta charset=utf-8><h1>Watchpost PDF test</h1><p>Čćžšđ ÄÖÜ ß</p>")
        pdf = report.html_to_pdf(html, os.path.join(tmp, "test.pdf"))
        if pdf and os.path.getsize(pdf) > 500:
            return True, f"PDF created ({os.path.getsize(pdf) // 1024} KB)"
        return False, report.PDF_ERROR or "PDF was not created"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------- alerts for the home page ----------------

def alerts(con, client_id=None):
    """[{level, text, args, view}] – texts are English keys, translated in the console."""
    out, now = [], time.time()
    try:
        c = mailer.cert_public(con)
    except Exception:  # noqa: BLE001
        c = None
    m = mailer.status(con) if hasattr(mailer, "status") else {}
    if c and m.get("provider") == "m365" and c.get("not_after"):
        days = int((c["not_after"] - now) // 86400)
        if days < 0:
            out.append({"level": "bad", "text": "The Microsoft 365 mail certificate has expired.", "args": {}, "view": "mail"})
        elif days < CERT_WARN_DAYS:
            out.append({"level": "warn", "text": "The Microsoft 365 mail certificate expires in {n} days.",
                        "args": {"n": days}, "view": "mail"})
    q = "SELECT id, name, client_id, esc_user, last_collect_at, last_collect_status FROM tenant"
    for t in con.execute(q).fetchall():
        if client_id and t["client_id"] != client_id or not t["esc_user"]:
            continue
        st = (t["last_collect_status"] or "").lower()
        if any(w in st for w in ("error", "greška", "401", "403", "network", "failed")):
            out.append({"level": "bad", "text": "Email Security collection failed for {t}: {s}",
                        "args": {"t": t["name"], "s": t["last_collect_status"][:120]}, "view": "tenants"})
        elif t["last_collect_at"] and now - t["last_collect_at"] > STALE_HOURS * 3600:
            out.append({"level": "warn", "text": "No Email Security collection for {t} in the last {h} hours.",
                        "args": {"t": t["name"], "h": STALE_HOURS}, "view": "tenants"})
    try:
        rows = con.execute("SELECT id, name, client_id, cred_enc, last_collect_at, last_collect_status, last_ok_at "
                           "FROM ses_tenant").fetchall()
    except Exception:  # noqa: BLE001
        rows = []
    for t in rows:
        if client_id and t["client_id"] != client_id or not t["cred_enc"] or not t["last_collect_at"]:
            continue
        if not t["last_ok_at"] or now - t["last_ok_at"] > STALE_HOURS * 3600:
            out.append({"level": "bad", "text": "Symantec Endpoint collection failed for {t}: {s}",
                        "args": {"t": t["name"], "s": (t["last_collect_status"] or "-")[:120]}, "view": "ses-settings"})
    for j in con.execute("SELECT name, client_id, tenant_id, last_status FROM report_job WHERE enabled=1").fetchall():
        st = j["last_status"] or ""
        if client_id and (j["client_id"] or "") != client_id and not _tenant_of(con, j["tenant_id"], client_id):
            continue
        if "sending failed" in st or st.startswith("error") or "PDF not created" in st or "sending not configured" in st:
            out.append({"level": "warn", "text": "Report schedule {t}: {s}", "args": {"t": j["name"], "s": st[:160]},
                        "view": "report"})
    return out


def _tenant_of(con, tenant_id, client_id):
    if not tenant_id:
        return False
    r = con.execute("SELECT client_id FROM tenant WHERE id=?", (tenant_id,)).fetchone()
    return bool(r and r["client_id"] == client_id)
