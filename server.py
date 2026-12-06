"""Lokalni web server za analizu Email Security.cloud događaja.

    python server.py            # http://127.0.0.1:8765
Lokalno sluša samo na 127.0.0.1 (bez prijave). U Dockeru WATCHPOST_HOST=0.0.0.0, a pristup se ograničava
mrežno (prijava u sučelju dolazi u sljedećoj verziji).
"""
import json
import os
import re
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import esc_collector
import i18n
import report
import ses_report
import scheduler
import esc_db
from wpenv import env
import secretbox
import ses_api
import tenants

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
HOST, PORT = env("HOST", "127.0.0.1"), int(env("PORT", "8765"))
ALLOWED_HOSTS = {h.strip().lower() for h in env("ALLOWED_HOSTS", "").split(",") if h.strip()}
RUNNING = {}  # tenant_id -> True dok traje ručno pokrenuto prikupljanje


def domain_of(addr):
    return (addr or "").rsplit("@", 1)[-1].lower().strip(">") if addr and "@" in addr else ""


def levenshtein(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def own_domains(con, tenant=None):
    if tenant is not None:
        d = json.loads(tenant["own_domains"] or "[]")
        if d:
            return d
    rows = con.execute("SELECT env_from FROM message WHERE is_outbound=1 ORDER BY ts DESC LIMIT 2000").fetchall()
    c = Counter(domain_of(r["env_from"]) for r in rows if r["env_from"])
    return [d for d, _ in c.most_common(3)]


class Api:
    def __init__(self, con, q, tenant=None):
        self.con, self.q, self.tenant = con, q, tenant
        days = float(q.get("days", ["30"])[0] or 30)
        self.since = int(time.time() - days * 86400)
        self.direction = q.get("dir", ["all"])[0]
        dom = (q.get("dom", [""])[0] or "").strip().lower()
        # domena se ugrađuje u SQL, zato je dopušten samo uzak skup znakova
        self.dom = dom if re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", dom or "") else ""

    def p(self, name, default=None):
        v = self.q.get(name, [default])[0]
        return v if v not in ("", None) else default

    def dom_sql(self, alias="m"):
        """Poruke domene: odlazne s te domene ili dolazne prema njoj."""
        if not self.dom:
            return ""
        d = self.dom
        return (f" AND (({alias}.is_outbound=1 AND lower({alias}.env_from) LIKE '%@{d}')"
                f" OR ({alias}.is_outbound=0 AND lower({alias}.env_to) LIKE '%@{d}\"%'))")

    def dir_sql(self, alias="m"):
        if self.direction == "in":
            return f" AND {alias}.is_outbound=0" + self.dom_sql(alias)
        if self.direction == "out":
            return f" AND {alias}.is_outbound=1" + self.dom_sql(alias)
        return self.dom_sql(alias)

    def click_dom(self, alias="c"):
        return f" AND lower({alias}.recipient) LIKE '%@{self.dom}'" if self.dom else ""

    def rows(self, sql, args=()):
        return [dict(r) for r in self.con.execute(sql, args).fetchall()]

    # ---------- endpointi ----------
    def summary(self):
        d = self.dir_sql()
        cats = self.rows(f"SELECT category, COUNT(*) n FROM message m WHERE ts>=?{d} GROUP BY category", (self.since,))
        total = sum(r["n"] for r in cats)
        dirs = self.rows(f"SELECT is_outbound, COUNT(*) n FROM message m WHERE ts>=?{self.dom_sql()} GROUP BY is_outbound", (self.since,))
        clicks = self.con.execute(f"SELECT COUNT(*) FROM click_event c WHERE ts>=?{self.click_dom()}", (self.since,)).fetchone()[0]
        affected = self.con.execute(
            f"SELECT COUNT(DISTINCT env_to) FROM message m WHERE ts>=? AND category NOT IN ('Čisto','Spam'){d}",
            (self.since,)).fetchone()[0]
        last_run = self.rows("SELECT * FROM collector_run ORDER BY id DESC LIMIT 1")
        newest = self.con.execute("SELECT MAX(ts) FROM message").fetchone()[0]
        return {"total": total, "categories": {r["category"]: r["n"] for r in cats},
                "inbound": next((r["n"] for r in dirs if r["is_outbound"] == 0), 0),
                "outbound": next((r["n"] for r in dirs if r["is_outbound"] == 1), 0),
                "clicks": clicks, "affected_recipients": affected,
                "last_run": last_run[0] if last_run else None, "newest_message": newest,
                "own_domains": own_domains(self.con, self.tenant)}

    def timeseries(self):
        d = self.dir_sql()
        rows = self.rows(f"""SELECT date(ts,'unixepoch','localtime') day, category, COUNT(*) n FROM message m
                             WHERE ts>=?{d} GROUP BY 1,2 ORDER BY 1""", (self.since,))
        return {"rows": rows, "categories": esc_db.CATEGORY_ORDER}

    def quarantine(self):
        """Poruke koje je ESC stavio u karantenu (iz Data Feeda: akcija 'Quarantined' ili avQuarantinePenId).
        kind: admin (malware, phishing, pravila ili PEN ID; zadano), spam, all. Stanje u karanteni
        (pušteno/obrisano) feed ne sadrži."""
        pen = "NULLIF(NULLIF(CAST(json_extract(r.payload, '$.emailInfo.avQuarantinePenId') AS TEXT), ''), '0')"
        q_inc = "EXISTS (SELECT 1 FROM incident i WHERE i.x_msg_ref=m.x_msg_ref AND lower(i.action) LIKE '%quarantin%')"
        where = [f"m.ts>=?", f"(lower(COALESCE(m.action,'')) LIKE '%quarantin%' OR {q_inc} OR {pen} IS NOT NULL)"]
        args = [self.since]
        kind = self.p("kind", "admin")
        admin = f"({pen} IS NOT NULL OR m.category IN ('Malware','Phishing/BEC','Policy'))"
        if kind == "admin":
            where.append(admin)
        elif kind == "spam":
            where.append(f"NOT {admin}")
        q = self.p("q")
        if q:
            where.append("(m.env_from LIKE ? OR m.env_to LIKE ? OR m.subject LIKE ?)")
            args += [f"%{q}%"] * 3
        sql_where = " AND ".join(where) + self.dir_sql()
        base = f"FROM message m LEFT JOIN raw_event r ON r.id=m.raw_id WHERE {sql_where}"
        total = self.con.execute(f"SELECT COUNT(*) {base}", args).fetchone()[0]
        cats = self.rows(f"SELECT m.category k, COUNT(*) n {base} GROUP BY m.category ORDER BY n DESC", args)
        if self.p("summary"):
            return {"total": total, "categories": cats, "rows": [], "recipients": []}
        rows = self.rows(f"""SELECT m.x_msg_ref, m.ts, m.is_outbound, m.env_from, m.env_to, m.subject, m.category, m.action,
                   {pen} pen_id,
                   (SELECT COALESCE(i.security_service,'') || CASE WHEN i.verdict IS NOT NULL THEN ' / ' || i.verdict ELSE '' END
                      || CASE WHEN i.malware_name IS NOT NULL THEN ' (' || i.malware_name || ')' ELSE '' END
                    FROM incident i WHERE i.x_msg_ref=m.x_msg_ref ORDER BY lower(i.action) LIKE '%quarantin%' DESC LIMIT 1) reason
                 {base} ORDER BY m.ts DESC LIMIT 500""", args)
        recips = Counter()
        for r in self.con.execute(f"SELECT m.env_to {base}", args):
            for x in json.loads(r[0] or "[]"):
                recips[x.lower()] += 1
        return {"total": total, "categories": cats, "rows": rows,
                "recipients": [{"k": k, "n": n} for k, n in recips.most_common(15)]}

    def messages(self):
        where, args = ["m.ts>=?"], [self.since]
        for field, col in (("sender", "m.env_from"), ("recipient", "m.env_to"), ("subject", "m.subject"),
                           ("ip", "m.sender_ip"), ("msgid", "m.message_id")):
            v = self.p(field)
            if v:
                where.append(f"{col} LIKE ?")
                args.append(f"%{v}%")
        q = self.p("q")
        if q:
            where.append("""(m.env_from LIKE ? OR m.env_to LIKE ? OR m.subject LIKE ? OR m.sender_ip LIKE ?
                          OR m.message_id LIKE ? OR m.x_msg_ref IN (SELECT x_msg_ref FROM message_item
                          WHERE name_or_url LIKE ? OR sha256 LIKE ? OR md5 LIKE ?))""")
            args += [f"%{q}%"] * 8
        cat = self.p("category")
        if cat:
            where.append("m.category=?")
            args.append(cat)
        domain = self.p("domain")
        if domain:
            where.append("m.env_from LIKE ?")
            args.append(f"%@{domain}")
        sql_where = " AND ".join(where) + self.dir_sql()
        limit = min(int(self.p("limit", 200)), 1000)
        offset = int(self.p("offset", 0))
        total = self.con.execute(f"SELECT COUNT(*) FROM message m WHERE {sql_where}", args).fetchone()[0]
        rows = self.rows(f"""SELECT m.x_msg_ref, m.ts, m.is_outbound, m.env_from, m.env_to, m.subject,
                                m.sender_ip, m.country, m.category, m.action, m.spf, m.dkim, m.dmarc
                             FROM message m WHERE {sql_where} ORDER BY m.ts DESC LIMIT ? OFFSET ?""",
                         args + [limit, offset])
        return {"total": total, "rows": rows}

    def message(self):
        ref = self.p("ref")
        m = self.con.execute("SELECT * FROM message WHERE x_msg_ref=?", (ref,)).fetchone()
        if not m:
            return {"error": "Poruka nije pronađena"}
        m = dict(m)
        raw = self.con.execute("SELECT payload FROM raw_event WHERE id=?", (m.get("raw_id"),)).fetchone()
        return {"message": m,
                "incidents": self.rows("SELECT * FROM incident WHERE x_msg_ref=? ORDER BY ts", (ref,)),
                "items": self.rows("SELECT * FROM message_item WHERE x_msg_ref=? ORDER BY idx", (ref,)),
                "clicks": self.rows("SELECT * FROM click_event WHERE x_msg_ref=? ORDER BY ts", (ref,)),
                "raw": json.loads(raw["payload"]) if raw else None}

    def incidents(self):
        where, args = ["i.ts>=?"], [self.since]
        cat = self.p("category")
        if cat:
            where.append("i.category=?")
            args.append(cat)
        sev = self.p("severity")
        if sev:
            where.append("i.severity=?")
            args.append(sev)
        rows = self.rows(f"""SELECT i.*, m.env_from, m.env_to, m.subject FROM incident i
                             LEFT JOIN message m ON m.x_msg_ref=i.x_msg_ref
                             WHERE {' AND '.join(where)}{self.dir_sql()} ORDER BY i.ts DESC LIMIT 500""", args)
        by_service = self.rows(f"""SELECT security_service k, COUNT(*) n FROM incident i
                                   LEFT JOIN message m ON m.x_msg_ref=i.x_msg_ref
                                   WHERE {' AND '.join(where)}{self.dir_sql()} GROUP BY 1 ORDER BY 2 DESC""", args)
        malware = self.rows(f"""SELECT i.malware_name k, COUNT(*) n FROM incident i LEFT JOIN message m ON m.x_msg_ref=i.x_msg_ref
                                WHERE i.ts>=? AND i.malware_name IS NOT NULL{self.dir_sql()} GROUP BY 1 ORDER BY 2 DESC LIMIT 10""",
                            (self.since,))
        return {"rows": rows, "by_service": by_service, "malware": malware}

    def top(self):
        threat = "m.category NOT IN ('Čisto') AND m.is_outbound=0" + self.dom_sql()
        recips = Counter()
        for r in self.con.execute(f"SELECT env_to FROM message m WHERE ts>=? AND {threat} AND category!='Spam'",
                                  (self.since,)):
            for a in json.loads(r["env_to"] or "[]"):
                if self.dom and not a.lower().endswith("@" + self.dom):
                    continue
                recips[a.lower()] += 1
        senders = Counter()
        for r in self.con.execute(f"SELECT env_from FROM message m WHERE ts>=? AND {threat}", (self.since,)):
            senders[domain_of(r["env_from"])] += 1
        return {
            "recipients": [{"k": k, "n": n} for k, n in recips.most_common(10)],
            "sender_domains": [{"k": k, "n": n} for k, n in senders.most_common(10)],
            "ips": self.rows(f"""SELECT sender_ip k, country c, COUNT(*) n FROM message m WHERE ts>=? AND {threat}
                                 GROUP BY 1 ORDER BY 3 DESC LIMIT 10""", (self.since,)),
            "countries": self.rows(f"""SELECT COALESCE(country,'?') k, COUNT(*) n FROM message m WHERE ts>=? AND {threat}
                                       GROUP BY 1 ORDER BY 2 DESC LIMIT 10""", (self.since,)),
        }

    def clicks(self):
        rows = self.rows("""SELECT c.*, m.subject, m.env_from, m.category FROM click_event c
                            LEFT JOIN message m ON m.x_msg_ref=c.x_msg_ref WHERE c.ts>=?""" + self.click_dom() + """ ORDER BY c.ts DESC LIMIT 500""",
                         (self.since,))
        users = self.rows(f"""SELECT recipient k, COUNT(*) n, MAX(risk) risk FROM click_event c WHERE ts>=?{self.click_dom()}
                             GROUP BY 1 ORDER BY 2 DESC LIMIT 10""", (self.since,))
        return {"rows": rows, "users": users}

    def auth(self):
        rows = self.rows(f"""SELECT env_from, spf, dkim, dmarc, category FROM message m
                            WHERE ts>=? AND is_outbound=0{self.dom_sql()}""", (self.since,))
        own = own_domains(self.con, self.tenant)
        agg = {}
        for r in rows:
            dmn = domain_of(r["env_from"])
            a = agg.setdefault(dmn, {"domain": dmn, "total": 0, "spf_fail": 0, "dkim_fail": 0, "dmarc_fail": 0,
                                     "threats": 0, "lookalike": None})
            a["total"] += 1
            a["spf_fail"] += (r["spf"] or "").lower() in ("fail", "softfail")
            a["dkim_fail"] += (r["dkim"] or "").lower() == "fail"
            a["dmarc_fail"] += (r["dmarc"] or "").lower() == "fail"
            a["threats"] += r["category"] not in ("Čisto",)
        for a in agg.values():
            for o in own:
                base_o, base_a = o.split(".")[0], a["domain"].split(".")[0]
                contains = len(base_o) > 4 and base_o in a["domain"] and a["dmarc_fail"] > 0
                if a["domain"] != o and (levenshtein(a["domain"], o) <= 2 or contains
                                         or levenshtein(base_a, base_o) <= 1):
                    a["lookalike"] = o
        out = [a for a in agg.values() if a["spf_fail"] or a["dkim_fail"] or a["dmarc_fail"] or a["lookalike"]]
        out.sort(key=lambda a: (a["lookalike"] is None, -(a["dmarc_fail"] + a["spf_fail"])))
        totals = {k: sum(a[k] for a in agg.values()) for k in ("total", "spf_fail", "dkim_fail", "dmarc_fail")}
        return {"rows": out[:100], "totals": totals, "own_domains": own}

    def domains(self):
        """Domene iz logova (zadnjih 90 dana): dolazno = domene primatelja, odlazno = domene pošiljatelja."""
        since = int(time.time() - 90 * 86400)
        inbound, outbound = Counter(), Counter()
        for r in self.con.execute("SELECT is_outbound, env_from, env_to FROM message WHERE ts>=?", (since,)):
            if r["is_outbound"]:
                d = domain_of(r["env_from"])
                if d:
                    outbound[d] += 1
            else:
                for a in set(domain_of(x) for x in json.loads(r["env_to"] or "[]")):
                    if a:
                        inbound[a] += 1
        own = own_domains(self.con, self.tenant)
        return {"inbound": [{"k": k, "n": n} for k, n in inbound.most_common(50)],
                "outbound": [{"k": k, "n": n} for k, n in outbound.most_common(50)], "own_domains": own}

    def status(self):
        return {"runs": self.rows("SELECT * FROM collector_run ORDER BY id DESC LIMIT 50"),
                "counts": {t: self.con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                           for t in ("message", "incident", "click_event", "isolation_event", "raw_event")},
                "db_path": tenants.tenant_db_path(self.tenant) if self.tenant is not None else esc_db.DB_PATH}


ROUTES = {"/api/summary": "summary", "/api/timeseries": "timeseries", "/api/messages": "messages",
          "/api/message": "message", "/api/incidents": "incidents", "/api/top": "top", "/api/clicks": "clicks",
          "/api/auth": "auth", "/api/status": "status",
          "/api/domains": "domains", "/api/quarantine": "quarantine"}
MIME = {".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png",
        ".pdf": "application/pdf"}


def report_params(q):
    """Parametri izvještaja iz URL-a: kind/days ili from/to (DD.MM.GGGG), in/out domene (zarezom)."""
    from datetime import datetime, timedelta

    def one(k, d=None):
        v = (q.get(k) or [""])[0]
        return v if v != "" else d
    if one("from"):
        start = datetime.strptime(one("from"), "%d.%m.%Y")
        end = datetime.strptime(one("to"), "%d.%m.%Y") + timedelta(days=1) if one("to") else datetime.now()
        rng = int(start.timestamp()), int(end.timestamp())
    else:
        rng = report.period_range(one("kind", "days"), int(one("days", 7)))

    def doms(k):
        if k not in q:
            return None
        return [x.strip().lower() for x in (q.get(k) or [""])[0].split(",") if x.strip()]
    return rng, doms("in"), doms("out")


def _run_collect(tid, reset_hours=None):
    try:
        ctl = tenants.control()
        t = tenants.get(ctl, tid)
        res = esc_collector.collect_tenant(t, None, reset_hours)
        esc_collector.log(f"[{tid}] ručno iz konzole: {res}")
        tenants.mark(ctl, tid, "collect", res)
        ctl.close()
    except Exception as e:  # noqa: BLE001
        esc_collector.log(f"[{tid}] greška pri prikupljanju: {e}")
    finally:
        RUNNING.pop(tid, None)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def lang(self):
        """Jezik sučelja: zaglavlje X-ESC-Lang ili ?lang= (zadano en)."""
        v = self.headers.get("X-ESC-Lang") or (parse_qs(urlparse(self.path).query).get("lang") or [""])[0]
        return i18n.norm(v)

    def send_json(self, data, code=200):
        data = i18n.apply(data, self.lang())
        self.send(code, json.dumps(data, ensure_ascii=False, default=str).encode(), "application/json; charset=utf-8")

    def send_text(self, code, msg):
        self.send(code, i18n.text(msg, self.lang()).encode("utf-8"), "text/plain; charset=utf-8")

    def host_ok(self):
        """Zaštita od DNS rebindinga: prihvaća samo localhost ili hostove iz WATCHPOST_ALLOWED_HOSTS."""
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
        return host in ("127.0.0.1", "localhost", "::1") or host in ALLOWED_HOSTS

    def actor(self):
        # Iza reverse proxyja s Entra ID prijavom (oauth2-proxy) stiže ime prijavljenog korisnika.
        return self.headers.get("X-Forwarded-Email") or self.headers.get("X-Auth-Request-Email") or "lokalno"

    def tenant_from(self, q, ctl):
        tid = (q.get("t") or [""])[0]
        t = tenants.get(ctl, tid) if tid else None
        if t is None:
            rows = tenants.list_all(ctl)
            t = rows[0] if rows else None
        return t

    def do_GET(self):
        if not self.host_ok():
            self.send(403, b"Forbidden", "text/plain")
            return
        url = urlparse(self.path)
        q = parse_qs(url.query)
        if url.path == "/api/tenants":
            ctl = tenants.control()
            try:
                rows = [dict(tenants.public(t), running=t["id"] in RUNNING) for t in tenants.list_all(ctl)]
                self.send_json({"tenants": rows, "key_source": secretbox.key_source(),
                                "crypto_ok": secretbox.AESGCM is not None})
            finally:
                ctl.close()
            return
        if url.path == "/api/mail":
            import mailer
            ctl = tenants.control()
            try:
                self.send_json(mailer.public(ctl))
            finally:
                ctl.close()
            return
        if url.path == "/api/mail/cert.cer":
            import mailer
            pem = mailer.cert_pem()
            if not pem:
                self.send_text(404, "Nema certifikata.")
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/x-x509-ca-cert")
            self.send_header("Content-Disposition", 'attachment; filename="esc-report-mailer.cer"')
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(pem)))
            self.end_headers()
            self.wfile.write(pem)
            return
        if url.path == "/api/jobs":
            ctl = tenants.control()
            try:
                t = self.tenant_from(q, ctl)
                jobs = []
                cid = (q.get("c") or [""])[0] or (t["client_id"] if t else "")
                if t and (q.get("c") or [""])[0] and t["client_id"] != cid:
                    t = None  # ESC tenant drugog klijenta (klijent ima samo SES)
                for j in tenants.list_jobs(ctl, t["id"] if t else "", cid):
                    d = tenants.job_public(j)
                    d["last_files"] = [os.path.relpath(f, report.REPORT_DIR).replace(os.sep, "/")
                                       for f in d["last_files"] if os.path.exists(f)]
                    jobs.append(d)
                import mailer
                self.send_json({"jobs": jobs, "mail": mailer.status(),
                                "weekdays": tenants.WEEKDAYS if self.lang() == "hr" else tenants.WEEKDAYS_EN})
            finally:
                ctl.close()
            return
        if ses_api.handle_get(self, url.path, q, self.tenant_from):  # Symantec Endpoint (SES)
            return
        if url.path.startswith("/reports/"):
            self.serve_report_file(url.path)
            return
        if url.path in ("/report", "/report.pdf") and (q.get("rk") or [""])[0] == "ses":
            self.ses_report(url.path, q)
            return
        if url.path in ROUTES or url.path in ("/report", "/report.pdf"):
            ctl = tenants.control()
            t = self.tenant_from(q, ctl)
            ctl.close()
            if url.path in ("/report", "/report.pdf"):
                if t is None:
                    self.send_text(404, "Nema klijenata.")
                    return
                try:
                    (start, end), ind, outd = report_params(q)
                except ValueError:
                    self.send_text(400, "Neispravan datum (DD.MM.GGGG).")
                    return
                pdf = url.path == "/report.pdf"
                _, body, html_path, pdf_path = report.generate(t, start, end, pdf=pdf, in_domains=ind, out_domains=outd,
                                                              lang=self.lang())
                if pdf:
                    if not pdf_path:
                        self.send_text(500, "PDF nije napravljen: " + (report.PDF_ERROR or "nepoznat razlog"))
                        return
                    with open(pdf_path, "rb") as fh:
                        data = fh.read()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/pdf")
                    self.send_header("Content-Disposition", f'inline; filename="{os.path.basename(pdf_path)}"')
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                self.send(200, body.encode("utf-8"), "text/html; charset=utf-8")
                return
            con = tenants.connect_tenant(t) if t is not None else esc_db.connect()
            try:
                self.send_json(getattr(Api(con, q, t), ROUTES[url.path])())
            except Exception as e:  # noqa: BLE001
                self.send_json({"error": str(e)}, 500)
            finally:
                con.close()
            return
        path = "index.html" if url.path in ("/", "") else url.path.lstrip("/")
        full = os.path.normpath(os.path.join(STATIC_DIR, path))
        if not full.startswith(STATIC_DIR) or not os.path.isfile(full):
            self.send(404, b"Not found", "text/plain")
            return
        with open(full, "rb") as fh:
            self.send(200, fh.read(), MIME.get(os.path.splitext(full)[1], "application/octet-stream"))

    def ses_report(self, path, q):
        """Symantec Endpoint izvještaj za klijenta (?c=...), pregled HTML ili PDF."""
        ctl = tenants.control()
        try:
            c = tenants.get_client(ctl, (q.get("c") or [""])[0])
            if c is None:
                self.send_text(404, "Klijent ne postoji.")
                return
            try:
                (start, end), _, _ = report_params(q)
            except ValueError:
                self.send_text(400, "Neispravan datum (DD.MM.GGGG).")
                return
            pdf = path == "/report.pdf"
            lang = (q.get("lang") or [""])[0] or self.lang()
            _, body, _, pdf_path = ses_report.generate(ctl, c, start, end, pdf=pdf, lang=lang)
        finally:
            ctl.close()
        if not pdf:
            self.send(200, body.encode("utf-8"), "text/html; charset=utf-8")
            return
        if not pdf_path:
            self.send_text(500, "PDF nije napravljen: " + (report.PDF_ERROR or "nepoznat razlog"))
            return
        with open(pdf_path, "rb") as fh:
            data = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", "application/pdf")
        self.send_header("Content-Disposition", f'inline; filename="{os.path.basename(pdf_path)}"')
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def serve_report_file(self, path):
        base = os.path.realpath(report.REPORT_DIR)
        full = os.path.realpath(os.path.join(base, path[len("/reports/"):].replace("/", os.sep)))
        if not full.startswith(base + os.sep) or not os.path.isfile(full):
            self.send(404, b"Not found", "text/plain")
            return
        with open(full, "rb") as fh:
            self.send(200, fh.read(), MIME.get(os.path.splitext(full)[1], "application/octet-stream"))

    def do_POST(self):
        # Zahtjevi koji mijenjaju podatke moraju imati vlastito zaglavlje i JSON: preglednik ih s
        # tuđe stranice ne može poslati bez CORS preflighta, a on se ovdje ne odobrava (zaštita od CSRF-a).
        if (not self.host_ok() or self.headers.get("X-ESC-Request") != "1"
                or not (self.headers.get("Content-Type") or "").startswith("application/json")):
            self.send(403, b"Forbidden", "text/plain")
            return
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 64 * 1024)
            data = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self.send_json({"error": "Neispravan JSON."}, 400)
            return
        url = urlparse(self.path)
        ctl = tenants.control()
        try:
            if ses_api.handle_post(self, url.path, data, ctl):  # Symantec Endpoint (SES)
                return
            if url.path == "/api/tenants/save":
                try:
                    t, err = tenants.save(ctl, data, self.actor())
                except secretbox.SecretError as e:
                    t, err = None, str(e)
                if err:
                    self.send_json({"error": err}, 400)
                else:
                    self.send_json({"ok": True, "tenant": tenants.public(t)})
                return
            if url.path.startswith("/api/mail/"):
                import mailer
                try:
                    if url.path == "/api/mail/save":
                        pub, err = mailer.save(ctl, data, self.actor())
                        self.send_json({"error": err}, 400) if err else self.send_json({"ok": True, "mail": pub})
                    elif url.path == "/api/mail/cert":
                        if mailer.cert_public(ctl) and not data.get("replace"):
                            self.send_json({"error": "Za novi certifikat potvrdite zamjenu."}, 400)
                        else:
                            cert = mailer.generate_cert(ctl, self.actor(), data.get("days") or 730)
                            self.send_json({"ok": True, "cert": cert})
                    elif url.path == "/api/mail/test":
                        to = (data.get("to") or "").strip()
                        if to:
                            mailer.test_mail(to)
                            msg = f"Probna poruka je poslana na {to}."
                        else:
                            msg = mailer.test_connection()
                        tenants.audit(ctl, None, "test slanja", msg[:200], self.actor())
                        ctl.commit()
                        self.send_json({"ok": True, "message": msg})
                    else:
                        self.send_json({"error": "Nepoznata akcija."}, 404)
                except (mailer.MailError, secretbox.SecretError) as e:
                    self.send_json({"ok": False, "message": str(e)})
                return
            if url.path == "/api/jobs/save":
                j, err = tenants.save_job(ctl, data, self.actor())
                self.send_json({"error": err}, 400) if err else self.send_json({"ok": True, "job": tenants.job_public(j)})
                return
            if url.path in ("/api/jobs/delete", "/api/jobs/run", "/api/jobs/send"):
                j = tenants.get_job(ctl, int(data.get("id") or 0))
                if not j:
                    self.send_json({"error": "Raspored ne postoji."}, 404)
                    return
                if url.path.endswith("delete"):
                    tenants.delete_job(ctl, j["id"], self.actor())
                    self.send_json({"ok": True})
                    return
                send = url.path.endswith("send")
                if send and not json.loads(j["recipients"] or "[]"):
                    self.send_json({"error": "Raspored nema primatelja."}, 400)
                    return
                status, files = scheduler.run_job(ctl, j, manual=True, send_mail=send)
                tenants.audit(ctl, j["tenant_id"] or j["client_id"], "ručno slanje" if send else "ručni izvještaj", status[:200], self.actor())
                ctl.execute("UPDATE report_job SET last_run_at=?, last_status=?, last_files=? WHERE id=?",
                            (int(time.time()), status, json.dumps(files), j["id"]))
                ctl.commit()
                rel = [os.path.relpath(f, report.REPORT_DIR).replace(os.sep, "/") for f in files]
                self.send_json({"ok": True, "status": status, "files": rel})
                return
            tid = str(data.get("id") or "")
            t = tenants.get(ctl, tid)
            if url.path == "/api/tenants/test":
                user = (data.get("esc_user") or (t["esc_user"] if t else "") or "").strip()
                try:
                    pw = data.get("esc_password") or (tenants.password(t) if t else None)
                except secretbox.SecretError as e:
                    self.send_json({"ok": False, "status": 0, "message": str(e)})
                    return
                if not user or not pw:
                    self.send_json({"ok": False, "status": 0, "message": "Upišite korisnika i lozinku."})
                    return
                status, msg = esc_collector.test_connection(user, pw)
                tenants.audit(ctl, tid or None, "test veze", f"HTTP {status}", self.actor())
                ctl.commit()
                self.send_json({"ok": status == 200, "status": status, "message": msg})
                return
            if t is None:
                self.send_json({"error": "Klijent ne postoji."}, 404)
                return
            if url.path == "/api/tenants/delete":
                if data.get("confirm") != tid:
                    self.send_json({"error": "Za brisanje upišite oznaku klijenta."}, 400)
                    return
                if tid in RUNNING:
                    self.send_json({"error": "Prikupljanje je u tijeku, pokušajte za minutu."}, 409)
                    return
                tenants.delete(ctl, tid, report.REPORT_DIR, self.actor())
                self.send_json({"ok": True})
                return
            if url.path == "/api/tenants/collect":
                if tid in RUNNING:
                    self.send_json({"ok": True, "message": "Prikupljanje već traje."})
                    return
                RUNNING[tid] = True
                reset = data.get("reset_hours")
                reset = min(float(reset), 168) if reset not in (None, "") else None
                tenants.audit(ctl, tid, "ručno prikupljanje", f"reset {reset}" if reset else "", self.actor())
                ctl.commit()
                threading.Thread(target=_run_collect, args=(tid, reset), daemon=True).start()
                self.send_json({"ok": True, "message": "Prikupljanje je pokrenuto."})
                return
            self.send_json({"error": "Nepoznata akcija."}, 404)
        finally:
            ctl.close()


class Server(ThreadingHTTPServer):
    # Na Windowsima SO_REUSEADDR dopušta da dva procesa slušaju isti port, pa bi
    # stari (zaboravljeni) server i dalje odgovarao. Zato ga isključujemo.
    allow_reuse_address = os.name != "nt"


def main():
    tenants.control().close()
    try:
        srv = Server((HOST, PORT), Handler)
    except OSError:
        print(f"Port {PORT} je zauzet: sučelje je vjerojatno već pokrenuto u drugom prozoru.")
        print("Zatvorite taj prozor (ili Ctrl+C u njemu) i pokrenite ponovno.")
        input("Enter za izlaz...")
        return
    if env("SCHEDULER", "1") != "0":
        scheduler.start_background()
        print("Zakazani izvještaji: uključeni (dok je ovaj prozor otvoren).")
    print(f"Sučelje: http://{HOST}:{PORT}  (Ctrl+C za izlaz)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
