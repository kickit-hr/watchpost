"""Watchpost web server (console and JSON API).

    python server.py            # http://127.0.0.1:8765
Locally it listens on 127.0.0.1 only (no login). In Docker WATCHPOST_HOST=0.0.0.0 and access is restricted
at network level (login in the UI comes in the next version).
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
REFUSED_HOSTS = set()  # Host headers already reported in the log (one line per host)
RUNNING = {}  # tenant_id -> True while a manually started collection is running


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
        # the domain is embedded in SQL, so only a narrow character set is allowed
        self.dom = dom if re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", dom or "") else ""
        import retention
        self.detail_days = retention.effective_esc(tenant) if tenant is not None else esc_db.DETAIL_RETENTION_DAYS
        # longer than the detail data: totals and the timeline come from daily aggregates (no domain filter there)
        self.agg = days > self.detail_days and not self.dom

    def p(self, name, default=None):
        v = self.q.get(name, [default])[0]
        return v if v not in ("", None) else default

    def cat_sql(self, col, where, args):
        """Category filter: ?category=Malware or a comma separated list (Malware,Spam,...); empty = all."""
        cats = []
        for v in self.q.get("category", []):
            cats += [c.strip() for c in v.split(",") if c.strip()]
        cats = list(dict.fromkeys(cats))[:20]
        if cats:
            where.append(f"{col} IN ({','.join('?' * len(cats))})")
            args.extend(cats)

    NONE = "~none~"   # filter value for "no verdict / action / policy"

    def facet_sql(self, where, args, cols):
        """verdict / action / policy filters: values separated by |, NONE = empty. True when one is set."""
        used = False
        for k in ("verdict", "action", "policy"):
            v = self.p(k)
            if v is None:
                continue
            vals = list(dict.fromkeys(v.split("|")))[:50]
            named = [x for x in vals if x and x != self.NONE]
            parts = []
            if named:
                parts.append(f"{cols[k]} IN ({','.join('?' * len(named))})")
                args.extend(named)
            if self.NONE in vals:
                parts.append(f"COALESCE({cols[k]},'')=''")
            if parts:
                where.append("(" + " OR ".join(parts) + ")")
                used = True
        return used

    INC_FACETS = {"verdict": "i.verdict", "action": "i.action", "policy": "i.security_service"}
    MSG_FACETS = {"verdict": "i.verdict", "action": "COALESCE(m.action, i.action)", "policy": "i.security_service"}

    def dom_sql(self, alias="m"):
        """Messages of a domain: outbound from it or inbound to it."""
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

    def page(self, default=500):
        """limit/offset of a list page (the console asks for 25, 50 or 100 rows)."""
        try:
            limit = max(1, min(int(self.p("limit", default)), 1000))
            offset = max(0, int(self.p("offset", 0)))
        except ValueError:
            limit, offset = default, 0
        return limit, offset

    # One incident per message for the message lists (a quarantine incident first), so every list
    # shows the same columns: time, sender, recipient, subject, category, verdict, action, policy.
    MSG_INC = ("LEFT JOIN incident i ON i.id=(SELECT i2.id FROM incident i2 WHERE i2.x_msg_ref=m.x_msg_ref "
               "ORDER BY lower(COALESCE(i2.action,'')) LIKE '%quarantin%' DESC, i2.id LIMIT 1)")
    MSG_COLS = ("m.x_msg_ref, m.ts, m.is_outbound, m.env_from, m.env_to, m.subject, m.category, "
                "COALESCE(m.action, i.action) action, i.verdict, i.malware_name, i.security_service, i.reason, i.severity, "
                "m.sender_ip, m.country")

    # ---------- endpoints ----------
    def agg_dir(self):
        return {"in": " AND is_outbound=0", "out": " AND is_outbound=1"}.get(self.direction, "")

    def summary(self):
        d = self.dir_sql()
        if self.agg:
            day = "date(?, 'unixepoch')"
            cats = self.rows(f"SELECT category, SUM(cnt) n FROM daily_agg WHERE day>={day}{self.agg_dir()} GROUP BY category",
                             (self.since,))
            dirs = self.rows(f"SELECT is_outbound, SUM(cnt) n FROM daily_agg WHERE day>={day} GROUP BY is_outbound", (self.since,))
        else:
            cats = self.rows(f"SELECT category, COUNT(*) n FROM message m WHERE ts>=?{d} GROUP BY category", (self.since,))
            dirs = self.rows(f"SELECT is_outbound, COUNT(*) n FROM message m WHERE ts>=?{self.dom_sql()} GROUP BY is_outbound",
                             (self.since,))
        total = sum(r["n"] for r in cats)
        clicks = self.con.execute(f"SELECT COUNT(*) FROM click_event c WHERE ts>=?{self.click_dom()}", (self.since,)).fetchone()[0]
        affected = self.con.execute(
            f"SELECT COUNT(DISTINCT env_to) FROM message m WHERE ts>=? AND category NOT IN ('Clean','Spam'){d}",
            (self.since,)).fetchone()[0]
        last_run = self.rows("SELECT * FROM collector_run ORDER BY id DESC LIMIT 1")
        newest = self.con.execute("SELECT MAX(ts) FROM message").fetchone()[0]
        return {"total": total, "categories": {r["category"]: r["n"] for r in cats},
                "inbound": next((r["n"] for r in dirs if r["is_outbound"] == 0), 0),
                "outbound": next((r["n"] for r in dirs if r["is_outbound"] == 1), 0),
                "clicks": clicks, "affected_recipients": affected,
                "last_run": last_run[0] if last_run else None, "newest_message": newest,
                "own_domains": own_domains(self.con, self.tenant),
                "agg": self.agg, "detail_days": self.detail_days}

    def timeseries(self):
        d = self.dir_sql()
        if self.agg:
            rows = self.rows(f"""SELECT day, category, SUM(cnt) n FROM daily_agg
                                 WHERE day>=date(?, 'unixepoch'){self.agg_dir()} GROUP BY 1,2 ORDER BY 1""", (self.since,))
        else:
            rows = self.rows(f"""SELECT date(ts,'unixepoch','localtime') day, category, COUNT(*) n FROM message m
                                 WHERE ts>=?{d} GROUP BY 1,2 ORDER BY 1""", (self.since,))
        return {"rows": rows, "categories": esc_db.CATEGORY_ORDER, "agg": self.agg, "detail_days": self.detail_days}

    def quarantine(self):
        """Messages quarantined by ESC (from the Data Feed: action 'Quarantined' or avQuarantinePenId).
        kind: admin (malware, phishing, policy or PEN ID; default), spam, all. The quarantine state
        (released/deleted) is not in the feed."""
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
        self.cat_sql("m.category", where, args)
        joined = self.facet_sql(where, args, self.MSG_FACETS)
        sql_where = " AND ".join(where) + self.dir_sql()
        base = f"FROM message m LEFT JOIN raw_event r ON r.id=m.raw_id {self.MSG_INC if joined else ''} WHERE {sql_where}"
        total = self.con.execute(f"SELECT COUNT(*) {base}", args).fetchone()[0]
        cats = self.rows(f"SELECT m.category k, COUNT(*) n {base} GROUP BY m.category ORDER BY n DESC", args)
        if self.p("summary"):
            return {"total": total, "categories": cats, "rows": [], "recipients": []}
        limit, offset = self.page()
        rows = self.rows(f"""SELECT {self.MSG_COLS}, {pen} pen_id
                 FROM message m LEFT JOIN raw_event r ON r.id=m.raw_id {self.MSG_INC} WHERE {sql_where}
                 ORDER BY m.ts DESC LIMIT ? OFFSET ?""", args + [limit, offset])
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
        self.cat_sql("m.category", where, args)
        joined = self.facet_sql(where, args, self.MSG_FACETS)
        domain = self.p("domain")
        if domain:
            where.append("m.env_from LIKE ?")
            args.append(f"%@{domain}")
        sql_where = " AND ".join(where) + self.dir_sql()
        limit, offset = self.page(200)
        total = self.con.execute(f"SELECT COUNT(*) FROM message m {self.MSG_INC if joined else ''} WHERE {sql_where}", args).fetchone()[0]
        rows = self.rows(f"""SELECT {self.MSG_COLS}, m.spf, m.dkim, m.dmarc
                             FROM message m {self.MSG_INC} WHERE {sql_where} ORDER BY m.ts DESC LIMIT ? OFFSET ?""",
                         args + [limit, offset])
        return {"total": total, "rows": rows}

    def message(self):
        ref = self.p("ref")
        m = self.con.execute("SELECT * FROM message WHERE x_msg_ref=?", (ref,)).fetchone()
        if not m:
            return {"error": "Message not found"}
        m = dict(m)
        raw = self.con.execute("SELECT payload FROM raw_event WHERE id=?", (m.get("raw_id"),)).fetchone()
        return {"message": m,
                "incidents": self.rows("SELECT * FROM incident WHERE x_msg_ref=? ORDER BY ts", (ref,)),
                "items": self.rows("SELECT * FROM message_item WHERE x_msg_ref=? ORDER BY idx", (ref,)),
                "clicks": self.rows("SELECT * FROM click_event WHERE x_msg_ref=? ORDER BY ts", (ref,)),
                "raw": json.loads(raw["payload"]) if raw else None}

    def incidents(self):
        where, args = ["i.ts>=?"], [self.since]
        self.cat_sql("i.category", where, args)
        sev = self.p("severity")
        if sev:
            where.append("i.severity=?")
            args.append(sev)
        self.facet_sql(where, args, self.INC_FACETS)
        limit, offset = self.page()
        frm = f"FROM incident i LEFT JOIN message m ON m.x_msg_ref=i.x_msg_ref WHERE {' AND '.join(where)}{self.dir_sql()}"
        total = self.con.execute(f"SELECT COUNT(*) {frm}", args).fetchone()[0]
        rows = self.rows(f"""SELECT i.*, m.is_outbound, m.env_from, m.env_to, m.subject, m.sender_ip, m.country {frm}
                             ORDER BY i.ts DESC LIMIT ? OFFSET ?""", args + [limit, offset])
        by_service = self.rows(f"""SELECT security_service k, COUNT(*) n FROM incident i
                                   LEFT JOIN message m ON m.x_msg_ref=i.x_msg_ref
                                   WHERE {' AND '.join(where)}{self.dir_sql()} GROUP BY 1 ORDER BY 2 DESC""", args)
        malware = self.rows(f"""SELECT i.malware_name k, COUNT(*) n FROM incident i LEFT JOIN message m ON m.x_msg_ref=i.x_msg_ref
                                WHERE i.ts>=? AND i.malware_name IS NOT NULL{self.dir_sql()} GROUP BY 1 ORDER BY 2 DESC LIMIT 10""",
                            (self.since,))
        return {"rows": rows, "total": total, "by_service": by_service, "malware": malware}

    def top(self):
        threat = "m.category NOT IN ('Clean') AND m.is_outbound=0" + self.dom_sql()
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
        limit, offset = self.page()
        total = self.con.execute(f"SELECT COUNT(*) FROM click_event c WHERE c.ts>=?{self.click_dom()}", (self.since,)).fetchone()[0]
        rows = self.rows("""SELECT c.*, m.subject, m.env_from, m.category FROM click_event c
                            LEFT JOIN message m ON m.x_msg_ref=c.x_msg_ref WHERE c.ts>=?""" + self.click_dom() + """ ORDER BY c.ts DESC LIMIT ? OFFSET ?""",
                         (self.since, limit, offset))
        users = self.rows(f"""SELECT recipient k, COUNT(*) n, MAX(risk) risk FROM click_event c WHERE ts>=?{self.click_dom()}
                             GROUP BY 1 ORDER BY 2 DESC LIMIT 10""", (self.since,))
        return {"rows": rows, "total": total, "users": users}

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
            a["threats"] += r["category"] not in ("Clean",)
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
        return {"rows": out[:1000], "totals": totals, "own_domains": own}

    def facets(self):
        """Values for the verdict / action / policy filters of the message lists (selected period)."""
        one = lambda sql: [r[0] for r in self.con.execute(sql, (self.since,)) if r[0]]
        actions = set(one("SELECT DISTINCT action FROM incident WHERE ts>=?")) | set(one("SELECT DISTINCT action FROM message WHERE ts>=?"))
        return {"verdict": sorted(one("SELECT DISTINCT verdict FROM incident WHERE ts>=?"), key=str.lower),
                "action": sorted(actions, key=str.lower),
                "policy": sorted(one("SELECT DISTINCT security_service FROM incident WHERE ts>=?"), key=str.lower),
                "none": self.NONE}

    def domains(self):
        """Domains from the logs (last 90 days): inbound = recipient domains, outbound = sender domains."""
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
          "/api/domains": "domains", "/api/quarantine": "quarantine", "/api/facets": "facets"}
MIME = {".html": "text/html; charset=utf-8", ".js": "application/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png",
        ".pdf": "application/pdf"}


def report_params(q):
    """Report parameters from the URL: kind/days or from/to (DD.MM.YYYY), in/out domains (comma-separated)."""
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
        esc_collector.log(f"[{tid}] manual run from console: {res}")
        tenants.mark(ctl, tid, "collect", res)
        ctl.close()
    except Exception as e:  # noqa: BLE001
        esc_collector.log(f"[{tid}] collection error: {e}")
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
        """UI language: X-ESC-Lang header or ?lang= (default en)."""
        v = self.headers.get("X-ESC-Lang") or (parse_qs(urlparse(self.path).query).get("lang") or [""])[0]
        return i18n.norm(v)

    def send_json(self, data, code=200):
        data = i18n.apply(data, self.lang())
        self.send(code, json.dumps(data, ensure_ascii=False, default=str).encode(), "application/json; charset=utf-8")

    def audit_read(self, t, action, detail=""):
        """Audit of reads of personal data (who opened which record). The record id, not its content, is stored."""
        try:
            ctl = tenants.control()
            try:
                tenants.audit(ctl, t["id"] if t is not None else None, action, str(detail)[:120], self.actor())
                ctl.commit()
            finally:
                ctl.close()
        except Exception:  # noqa: BLE001 - auditing must not break reading
            pass

    def send_text(self, code, msg):
        self.send(code, i18n.text(msg, self.lang()).encode("utf-8"), "text/plain; charset=utf-8")

    def host_ok(self):
        """DNS rebinding protection: accepts only localhost or hosts from WATCHPOST_ALLOWED_HOSTS."""
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
        return host in ("127.0.0.1", "localhost", "::1") or host in ALLOWED_HOSTS

    def refuse_host(self):
        """Explains a refused Host header instead of a bare 403, in the response and once per host in the log."""
        raw = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
        host = re.sub(r"[^a-z0-9.\-:]", "?", raw)[:100] or "(none)"
        allowed = ", ".join(sorted(ALLOWED_HOSTS)) or "(empty)"
        if host not in REFUSED_HOSTS and len(REFUSED_HOSTS) < 100:
            REFUSED_HOSTS.add(host)
            print(f"Watchpost: refused request for host '{host}'. Allowed: localhost, {allowed}. "
                  f"Add it to WATCHPOST_PUBLIC_HOST in .env and run: docker compose up -d", flush=True)
        body = (f"Forbidden: the host name '{host}' is not allowed.\n\n"
                f"Watchpost only answers to the host names or IP addresses listed in WATCHPOST_PUBLIC_HOST\n"
                f"(protection against DNS rebinding). Currently allowed: localhost, {allowed}.\n\n"
                f"Fix: on the Docker host, add '{host}' to WATCHPOST_PUBLIC_HOST in .env\n"
                f"(comma-separated if several), then run:  docker compose up -d\n")
        self.send(403, body.encode("utf-8"), "text/plain; charset=utf-8")

    def actor(self):
        # Behind a reverse proxy with Entra ID login (oauth2-proxy) the signed-in user's name arrives here.
        return self.headers.get("X-Forwarded-Email") or self.headers.get("X-Auth-Request-Email") or "local"

    def tenant_from(self, q, ctl):
        tid = (q.get("t") or [""])[0]
        t = tenants.get(ctl, tid) if tid else None
        if t is None:
            rows = tenants.list_all(ctl)
            t = rows[0] if rows else None
        return t

    def do_GET(self):
        if not self.host_ok():
            self.refuse_host()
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
        if url.path in ("/api/privacy/search", "/api/privacy/export", "/api/audit"):
            import privacy
            ctl = tenants.control()
            try:
                one = lambda k: (q.get(k) or [""])[0]  # noqa: E731
                cid = "" if one("c") in ("", "*") else one("c")
                if url.path == "/api/audit":
                    lim = min(max(int(one("limit") or 200), 1), 1000)
                    rows = ctl.execute("SELECT ts, actor, tenant_id, action, detail FROM audit ORDER BY id DESC LIMIT ?", (lim,))
                    self.send_json({"rows": [dict(r) for r in rows]})
                    return
                if url.path == "/api/privacy/search":
                    res, err = privacy.search(ctl, cid, one("q"), self.actor())
                    self.send_json({"error": err}, 400) if err else self.send_json(res)
                    return
                res, err = privacy.export(ctl, cid, one("q"), self.actor())
                if err:
                    self.send_text(400, err)
                    return
                body = json.dumps(res, ensure_ascii=False, indent=2, default=str).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="watchpost-export-{res["exported_at"]}.json"')
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            finally:
                ctl.close()
            return
        if url.path == "/tools/Setup-WatchpostMailer.ps1":
            path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools", "Setup-WatchpostMailer.ps1")
            if not os.path.isfile(path):
                self.send(404, b"Not found", "text/plain")
                return
            with open(path, "rb") as fh:
                body = fh.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="Setup-WatchpostMailer.ps1"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if url.path in ("/api/setup", "/api/alerts"):
            import firstrun
            ctl = tenants.control()
            try:
                if url.path == "/api/setup":
                    self.send_json(firstrun.status(ctl))
                else:
                    cid = (parse_qs(url.query).get("c") or [""])[0] or None
                    self.send_json({"alerts": firstrun.alerts(ctl, cid)})
            finally:
                ctl.close()
            return
        if url.path == "/api/branding":
            import branding
            ctl = tenants.control()
            try:
                self.send_json(branding.public(ctl))
            finally:
                ctl.close()
            return
        if url.path == "/branding/logo":
            import branding
            ctl = tenants.control()
            try:
                data, mime = branding.logo_bytes(ctl)
            finally:
                ctl.close()
            if not data:
                self.send(404, b"Not found", "text/plain")
                return
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(data)
            return
        if url.path == "/api/retention":
            import retention
            ctl = tenants.control()
            try:
                self.send_json(retention.public(ctl))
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
                self.send_text(404, "No certificate.")
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/x-x509-ca-cert")
            self.send_header("Content-Disposition", 'attachment; filename="watchpost-mailer.cer"')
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
                    t = None  # ESC tenant of another client (the client has SES only)
                for j in tenants.list_jobs(ctl, t["id"] if t else "", cid):
                    d = tenants.job_public(j)
                    d["last_files"] = [os.path.relpath(f, report.REPORT_DIR).replace(os.sep, "/")
                                       for f in d["last_files"] if os.path.exists(f)]
                    jobs.append(d)
                import mailer
                self.send_json({"jobs": jobs, "mail": mailer.status(),
                                "weekdays": tenants.WEEKDAYS_HR if self.lang() == "hr" else tenants.WEEKDAYS})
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
                    self.send_text(404, "No clients.")
                    return
                try:
                    (start, end), ind, outd = report_params(q)
                except ValueError:
                    self.send_text(400, "Invalid date (DD.MM.YYYY).")
                    return
                pdf = url.path == "/report.pdf"
                _, body, html_path, pdf_path = report.generate(t, start, end, pdf=pdf, in_domains=ind, out_domains=outd,
                                                              lang=self.lang(), pseudo=(q.get("pseudo") or [""])[0] == "1")
                if pdf:
                    if not pdf_path:
                        self.send_text(500, "PDF not created: " + (report.PDF_ERROR or "unknown reason"))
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
                if url.path == "/api/message":
                    self.audit_read(t, "view message", (q.get("ref") or [""])[0])
                elif url.path == "/api/messages" and (q.get("q") or [""])[0]:
                    self.audit_read(t, "message search", "text query")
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
        """Symantec Endpoint report for a client (?c=...), HTML preview or PDF."""
        ctl = tenants.control()
        try:
            c = tenants.get_client(ctl, (q.get("c") or [""])[0])
            if c is None:
                self.send_text(404, "Client does not exist.")
                return
            try:
                (start, end), _, _ = report_params(q)
            except ValueError:
                self.send_text(400, "Invalid date (DD.MM.YYYY).")
                return
            pdf = path == "/report.pdf"
            lang = (q.get("lang") or [""])[0] or self.lang()
            _, body, _, pdf_path = ses_report.generate(ctl, c, start, end, pdf=pdf, lang=lang,
                                                       pseudo=(q.get("pseudo") or [""])[0] == "1")
        finally:
            ctl.close()
        if not pdf:
            self.send(200, body.encode("utf-8"), "text/html; charset=utf-8")
            return
        if not pdf_path:
            self.send_text(500, "PDF not created: " + (report.PDF_ERROR or "unknown reason"))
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
        # Requests that change data must carry a custom header and JSON: a browser cannot send them from
        # another site without a CORS preflight, which is never approved here (CSRF protection).
        if not self.host_ok():
            self.refuse_host()
            return
        if (self.headers.get("X-ESC-Request") != "1"
                or not (self.headers.get("Content-Type") or "").startswith("application/json")):
            self.send(403, b"Forbidden", "text/plain")
            return
        try:
            limit = 400 * 1024 if self.path.startswith("/api/branding/logo") else 64 * 1024  # base64 logo up to 200 KB
            length = int(self.headers.get("Content-Length") or 0)
            if length > limit:
                self.send_json({"error": "Request too large."}, 413)
                return
            data = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self.send_json({"error": "Invalid JSON."}, 400)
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
                import retention
                if err:
                    self.send_json({"error": err, "confirm": err == retention.CONFIRM_MSG}, 400)
                else:
                    if data.get("confirm_shrink"):
                        retention.apply_all(ctl, force=True)
                    self.send_json({"ok": True, "tenant": tenants.public(t)})
                return
            if url.path == "/api/privacy/delete":
                import privacy
                cid = "" if data.get("c") in (None, "", "*") else str(data.get("c"))
                res, err = privacy.delete(ctl, cid, data.get("q"), data.get("confirm"), self.actor())
                self.send_json({"error": err}, 400) if err else self.send_json(dict(res, ok=True))
                return
            if url.path.startswith("/api/setup/"):
                import firstrun
                if url.path == "/api/setup/check":
                    self.send_json(firstrun.check(ctl))
                elif url.path == "/api/setup/pdf-test":
                    ok, detail = firstrun.pdf_test()
                    self.send_json({"ok": ok, "detail": detail})
                elif url.path == "/api/setup/mark" and data.get("key") in ("done", "mail_skipped"):
                    self.send_json({"ok": True, "setup": firstrun.mark(ctl, data["key"], bool(data.get("value")), self.actor())})
                else:
                    self.send(404, b"Not found", "text/plain")
                return
            if url.path.startswith("/api/branding/"):
                import branding
                if url.path == "/api/branding/save":
                    pub, err = branding.save(ctl, data, self.actor())
                elif url.path == "/api/branding/logo":
                    pub, err = branding.save_logo(ctl, data, self.actor())
                elif url.path == "/api/branding/logo/delete":
                    pub, err = branding.delete_logo(ctl, self.actor()), None
                else:
                    self.send(404, b"Not found", "text/plain")
                    return
                self.send_json({"error": err}, 400) if err else self.send_json({"ok": True, "branding": pub})
                return
            if url.path == "/api/retention/save":
                import retention
                pub, err = retention.save(ctl, data, self.actor())
                if err:
                    self.send_json({"error": err, "confirm": err == retention.CONFIRM_MSG}, 400)
                    return
                retention.apply_all(ctl, force=True)
                self.send_json({"ok": True, "retention": pub})
                return
            if url.path.startswith("/api/mail/"):
                import mailer
                try:
                    if url.path == "/api/mail/save":
                        pub, err = mailer.save(ctl, data, self.actor())
                        self.send_json({"error": err}, 400) if err else self.send_json({"ok": True, "mail": pub})
                    elif url.path == "/api/mail/cert":
                        if mailer.cert_public(ctl) and not data.get("replace"):
                            self.send_json({"error": "Confirm the replacement to create a new certificate."}, 400)
                        else:
                            cert = mailer.generate_cert(ctl, self.actor(), data.get("days") or 730)
                            self.send_json({"ok": True, "cert": cert})
                    elif url.path == "/api/mail/test":
                        to = (data.get("to") or "").strip()
                        if to:
                            mailer.test_mail(to)
                            msg = f"Test message sent to {to}."
                        else:
                            msg = mailer.test_connection()
                        tenants.audit(ctl, None, "mail test", msg[:200], self.actor())
                        ctl.commit()
                        self.send_json({"ok": True, "message": msg})
                    else:
                        self.send_json({"error": "Unknown action."}, 404)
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
                    self.send_json({"error": "Schedule does not exist."}, 404)
                    return
                if url.path.endswith("delete"):
                    tenants.delete_job(ctl, j["id"], self.actor())
                    self.send_json({"ok": True})
                    return
                send = url.path.endswith("send")
                if send and not json.loads(j["recipients"] or "[]"):
                    self.send_json({"error": "The schedule has no recipients."}, 400)
                    return
                status, files = scheduler.run_job(ctl, j, manual=True, send_mail=send)
                tenants.audit(ctl, j["tenant_id"] or j["client_id"], "manual send" if send else "manual report", status[:200], self.actor())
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
                    self.send_json({"ok": False, "status": 0, "message": "Enter the user name and password."})
                    return
                status, msg = esc_collector.test_connection(user, pw)
                tenants.audit(ctl, tid or None, "connection test", f"HTTP {status}", self.actor())
                ctl.commit()
                self.send_json({"ok": status == 200, "status": status, "message": msg})
                return
            if t is None:
                self.send_json({"error": "Client does not exist."}, 404)
                return
            if url.path == "/api/tenants/delete":
                if data.get("confirm") != tid:
                    self.send_json({"error": "To delete, type the client ID."}, 400)
                    return
                if tid in RUNNING:
                    self.send_json({"error": "Collection is in progress, try again in a minute."}, 409)
                    return
                tenants.delete(ctl, tid, report.REPORT_DIR, self.actor())
                self.send_json({"ok": True})
                return
            if url.path == "/api/tenants/collect":
                if tid in RUNNING:
                    self.send_json({"ok": True, "message": "Collection is already running."})
                    return
                RUNNING[tid] = True
                reset = data.get("reset_hours")
                reset = min(float(reset), 168) if reset not in (None, "") else None
                tenants.audit(ctl, tid, "manual collection", f"reset {reset}" if reset else "", self.actor())
                ctl.commit()
                threading.Thread(target=_run_collect, args=(tid, reset), daemon=True).start()
                self.send_json({"ok": True, "message": "Collection started."})
                return
            self.send_json({"error": "Unknown action."}, 404)
        finally:
            ctl.close()


class Server(ThreadingHTTPServer):
    # On Windows SO_REUSEADDR lets two processes listen on the same port, so an old
    # (forgotten) server would keep answering. That is why it is disabled.
    allow_reuse_address = os.name != "nt"


def main():
    tenants.control().close()
    try:
        srv = Server((HOST, PORT), Handler)
    except OSError:
        print(f"Port {PORT} is in use: the console is probably already running in another window.")
        print("Close that window (or press Ctrl+C in it) and start again.")
        input("Press Enter to exit...")
        return
    if env("SCHEDULER", "1") != "0":
        scheduler.start_background()
        print("Scheduled reports: on (while this window is open).")
    print(f"Console: http://{HOST}:{PORT}  (Ctrl+C to exit)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
