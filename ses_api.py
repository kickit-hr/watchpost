"""HTTP API for Symantec Endpoint (SES) and the shared All platforms page.

server.py forwards all /api/ses/* paths here (handle_get / handle_post).
"""
import json
import os
import re
import threading
import time

import esc_collector
import secretbox
import ses_collector
import ses_db
import tenants

RUNNING = {}
SEV_NAMES = {0: "Unknown", 1: "Info", 2: "Warning", 3: "Minor", 4: "Major", 5: "Critical", 6: "Fatal"}
STATE_NAMES = {1: "New", 2: "In progress", 3: "On hold", 4: "Resolved", 5: "Closed"}
OPEN_STATES = (1, 2, 3)


def _vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4])


class SesApi:
    def __init__(self, con, q, t):
        self.con, self.q, self.t = con, q, t
        days = float(self.p("days", "30"))
        self.since = int(time.time() - days * 86400)
        import retention
        self.detail_days = retention.effective_ses(t) if t is not None else ses_db.RETENTION_DAYS
        self.agg = days > self.detail_days   # longer than the event data: counts from ses_daily

    def p(self, k, d=None):
        v = (self.q.get(k) or [""])[0]
        return v if v != "" else d

    def rows(self, sql, args=()):
        return [dict(r) for r in self.con.execute(sql, args).fetchall()]

    def one(self, sql, args=()):
        return self.con.execute(sql, args).fetchone()[0]

    def page(self, default=500):
        """limit/offset of a list page (the console asks for 25, 50 or 100 rows)."""
        try:
            return max(1, min(int(self.p("limit", default)), 1000)), max(0, int(self.p("offset", 0)))
        except ValueError:
            return default, 0

    # ---------- overview ----------
    def summary(self):
        s = self.since
        if self.agg:
            sev = {r["severity_id"]: r["n"] for r in self.rows(
                "SELECT severity_id, SUM(cnt) n FROM ses_daily WHERE day>=date(?, 'unixepoch') GROUP BY 1", (s,))}
            detections = self.one("SELECT COALESCE(SUM(cnt), 0) FROM ses_daily WHERE day>=date(?, 'unixepoch') AND det=1", (s,))
        else:
            sev = {r["severity_id"]: r["n"] for r in self.rows(
                "SELECT COALESCE(severity_id,0) severity_id, COUNT(*) n FROM ses_event WHERE ts>=? GROUP BY 1", (s,))}
            detections = self.one(f"SELECT COUNT(*) FROM ses_event WHERE ts>=? AND {ses_db.DET_SQL}", (s,))
        devs = self.rows("SELECT agent_ver, online, status FROM ses_device")
        newest = max((_vtuple(d["agent_ver"]) for d in devs if d["agent_ver"]), default=())
        outdated = sum(1 for d in devs if d["agent_ver"] and newest and _vtuple(d["agent_ver"])[:3] < newest[:3])
        inc_open = self.one(f"SELECT COUNT(*) FROM ses_incident WHERE state_id IN {OPEN_STATES}")
        inc_new = self.one("SELECT COUNT(*) FROM ses_incident WHERE created>=?", (s,))
        last = self.rows("SELECT * FROM ses_run ORDER BY id DESC LIMIT 1")
        return {"events": sum(sev.values()), "severity": sev, "detections": detections,
                "devices": len(devs), "online": sum(1 for d in devs if d["online"] == 1),
                "offline": sum(1 for d in devs if d["online"] == 0),
                "at_risk": sum(1 for d in devs if d["status"] and d["status"].upper() not in ("SECURE", "OK")),
                "outdated": outdated, "newest_agent": ".".join(map(str, newest)) if newest else None,
                "incidents_open": inc_open, "incidents_new": inc_new,
                "devices_at": int(ses_db.get_state(self.con, "devices_at", "0") or 0) or None,
                "events_to": int(ses_db.get_state(self.con, "events_to", "0") or 0) or None,
                "newest_event": self.one("SELECT MAX(ts) FROM ses_event"),
                "last_run": last[0] if last else None,
                "quota_es": ses_collector.used(self.con, "es"), "budget_es": ses_collector.budget("es"),
                "agg": self.agg, "detail_days": self.detail_days}

    def timeseries(self):
        level = """CASE WHEN severity_id>=5 THEN 'critical' WHEN severity_id=4 THEN 'major'
                        WHEN severity_id=3 THEN 'minor' ELSE 'info' END"""
        if self.agg:
            rows = self.rows(f"""SELECT day, {level} sev, SUM(cnt) n FROM ses_daily
                                 WHERE day>=date(?, 'unixepoch') GROUP BY 1,2 ORDER BY 1""", (self.since,))
        else:
            rows = self.rows(f"""SELECT date(ts,'unixepoch','localtime') day, {level} sev, COUNT(*) n
                                 FROM ses_event WHERE ts>=? GROUP BY 1,2 ORDER BY 1""", (self.since,))
        return {"rows": rows, "levels": ["critical", "major", "minor", "info"], "agg": self.agg, "detail_days": self.detail_days}

    def top(self):
        s = self.since
        q = lambda col, extra="": self.rows(  # noqa: E731
            f"SELECT {col} k, COUNT(*) n FROM ses_event WHERE ts>=? AND {col} IS NOT NULL {extra} GROUP BY 1 ORDER BY 2 DESC LIMIT 10", (s,))
        return {"devices": q("device_name", "AND severity_id>=3"), "users": q("user_name", "AND severity_id>=3"),
                "threats": q("threat_name"),
                "types": self.rows("""SELECT type_id, COALESCE(MAX(type_name), MAX(feature_name)) name, COUNT(*) n FROM ses_event
                                      WHERE ts>=? GROUP BY 1 ORDER BY 3 DESC LIMIT 10""", (s,)),
                "features": q("feature_name")}

    # ---------- events ----------
    def events(self):
        where, args = ["ts>=?"], [self.since]
        sev = self.p("sev")
        if sev:
            where.append("severity_id>=?")
            args.append(int(sev))
        for k, col in (("type", "type_id"),):
            if self.p(k):
                where.append(f"{col}=?")
                args.append(int(self.p(k)))
        for k, col in (("device", "device_name"), ("user", "user_name"), ("feature", "feature_name")):
            if self.p(k):
                where.append(f"{col} LIKE ?")
                args.append(f"%{self.p(k)}%")
        text = self.p("q")
        if text:
            where.append("(device_name LIKE ? OR user_name LIKE ? OR threat_name LIKE ? OR file_name LIKE ? "
                         "OR file_path LIKE ? OR file_sha2=? OR message LIKE ? OR type_name LIKE ?)")
            like = f"%{text}%"
            args += [like, like, like, like, like, text.lower(), like, like]
        w = " AND ".join(where)
        rows = self.rows(f"""SELECT uuid, ts, type_id, type_name, severity_id, feature_name, device_name, user_name,
                                    threat_name, file_name, file_path, disposition_id, message
                             FROM ses_event WHERE {w} ORDER BY ts DESC LIMIT ? OFFSET ?""", args + list(self.page()))
        return {"rows": rows, "total": self.one(f"SELECT COUNT(*) FROM ses_event WHERE {w}", args)}

    def event(self):
        r = self.con.execute("SELECT * FROM ses_event WHERE uuid=?", (self.p("uuid", ""),)).fetchone()
        if not r:
            return {"error": "Event not found"}
        d = dict(r)
        d["raw"] = json.loads(d["raw"] or "{}")
        return d

    # ---------- incidents ----------
    def incidents(self):
        st = self.p("state", "open")
        where, args = ["1=1"], []
        if st == "open":
            where.append(f"state_id IN {OPEN_STATES}")
        elif st != "all":
            where.append("created>=?")
            args.append(self.since)
        rows = self.rows(f"""SELECT uid, ref, created, modified, state_id, severity_id, priority_id, type, summary,
                                    conclusion, resolution, device_names FROM ses_incident
                             WHERE {' AND '.join(where)} ORDER BY COALESCE(modified, created) DESC LIMIT ? OFFSET ?""", args + list(self.page()))
        for r in rows:
            r["device_names"] = json.loads(r["device_names"] or "[]")
        cfg = getattr(self, "cfg", None)
        total = self.one(f"SELECT COUNT(*) FROM ses_incident WHERE {' AND '.join(where)}", args)
        return {"rows": rows, "total": total, "incidents_status": cfg["incidents_status"] if cfg else None}

    def incident(self):
        r = self.con.execute("SELECT * FROM ses_incident WHERE uid=?", (self.p("uid", ""),)).fetchone()
        if not r:
            return {"error": "Incident not found"}
        d = dict(r)
        d["raw"] = json.loads(d["raw"] or "{}")
        return d

    # ---------- devices ----------
    def devices(self):
        rows = self.rows("""SELECT id, name, os, os_ver, ip, domain, grp, status, online, last_seen, agent_ver, user_name
                            FROM ses_device ORDER BY name""")
        newest = max((_vtuple(r["agent_ver"]) for r in rows if r["agent_ver"]), default=())
        det = {r["k"]: r["n"] for r in self.rows(
            "SELECT device_name k, COUNT(*) n FROM ses_event WHERE ts>=? AND severity_id>=3 GROUP BY 1", (self.since,))}
        f = self.p("f", "all")
        out = []
        for r in rows:
            r["outdated"] = bool(r["agent_ver"] and newest and _vtuple(r["agent_ver"])[:3] < newest[:3])
            r["events"] = det.get(r["name"], 0)
            if (f == "offline" and r["online"] != 0) or (f == "outdated" and not r["outdated"]) \
                    or (f == "risk" and not (r["status"] and r["status"].upper() not in ("SECURE", "OK"))):
                continue
            out.append(r)
        return {"rows": out, "newest_agent": ".".join(map(str, newest)) if newest else None}

    def status(self):
        return {"runs": self.rows("SELECT * FROM ses_run ORDER BY id DESC LIMIT 30"),
                "counts": {k: self.one(f"SELECT COUNT(*) FROM {k}") for k in ("ses_event", "ses_incident", "ses_device")}}


ROUTES = {"/api/ses/summary": "summary", "/api/ses/timeseries": "timeseries", "/api/ses/top": "top",
          "/api/ses/events": "events", "/api/ses/event": "event", "/api/ses/incidents": "incidents",
          "/api/ses/incident": "incident", "/api/ses/devices": "devices", "/api/ses/status": "status"}
EMPTY = {"rows": [], "events": 0, "devices": 0, "total": 0, "severity": {}, "config": {"configured": False}, "no_tenant": True}


def client_of(ctl, q, allowed=None):
    """Client from ?c=, otherwise from the ESC tenant ?t=, otherwise the first (allowed) client.
    allowed: client IDs the user may see (None = all); an explicit client outside it is returned as is (the caller refuses)."""
    cid = (q.get("c") or [""])[0]
    if cid and tenants.get_client(ctl, cid):
        return cid
    tid = (q.get("t") or [""])[0]
    t = tenants.get(ctl, tid) if tid else None
    if t is not None:
        return t["client_id"]
    rows = [c for c in tenants.list_clients(ctl) if allowed is None or c["id"] in allowed]
    return rows[0]["id"] if rows else None


def ses_tenant_from(ctl, q, allowed=None):
    sid = (q.get("s") or [""])[0]
    st = ses_collector.get_config(ctl, sid) if sid else None
    if st is None:
        cid = client_of(ctl, q, allowed)
        rows = ses_collector.list_for_client(ctl, cid) if cid else []
        st = rows[0] if rows else None
    return st


def clients_payload(ctl, allowed=None):
    sts = ses_collector.all_configs(ctl).values()
    out = []
    for c in tenants.list_clients(ctl):
        if allowed is not None and c["id"] not in allowed:
            continue
        esc = [{"id": t["id"], "name": t["name"]} for t in ctl.execute(
            "SELECT id, name FROM tenant WHERE client_id=? ORDER BY name", (c["id"],))]
        ses = [{"id": s["id"], "name": s["name"], "configured": bool(s["cred_enc"])} for s in sts if s["client_id"] == c["id"]]
        out.append({"id": c["id"], "name": c["name"], "description": c["description"] or "", "esc": esc, "ses": ses,
                    "created_at": c["created_at"], "updated_at": c["updated_at"]})
    return out


def _audit_read(h, st, action, detail):
    try:
        ctl = tenants.control()
        try:
            tenants.audit(ctl, st["id"], action, str(detail)[:120], h.actor())
            ctl.commit()
        finally:
            ctl.close()
    except Exception:  # noqa: BLE001 - auditing must not break reading
        pass


def handle_get(h, path, q, tenant_from):
    """Returns True if the path was handled. h = server.Handler."""
    if path == "/api/clients":
        h.need_user()
        h._pseudo = False
        ctl = tenants.control()
        try:
            h.send_json({"clients": clients_payload(ctl, h.allowed())})
        finally:
            ctl.close()
        return True
    if not path.startswith("/api/ses/"):
        return False
    ctl = tenants.control()
    try:
        allowed = h.allowed()
        if path == "/api/ses/config":
            h.need_user()
            h._pseudo = False
            cfgs = {k: v for k, v in ses_collector.all_configs(ctl).items() if allowed is None or v["client_id"] in allowed}
            h.send_json({"configs": {k: dict(ses_collector.public(v), running=k in RUNNING) for k, v in cfgs.items()},
                         "regions": list(ses_collector.REGIONS), "collect_choices": ses_collector.COLLECT_CHOICES})
            return True
        if path in ("/api/ses/tenants", "/api/ses/clients"):
            h.need_user()
            h._pseudo = False
            h.send_json({"tenants": [x for x in ses_tenants(ctl) if allowed is None or x["client_id"] in allowed],
                         "clients": [{"id": c["id"], "name": c["name"]} for c in tenants.list_clients(ctl)
                                     if allowed is None or c["id"] in allowed],
                         "budget_es": ses_collector.budget("es"), "regions": list(ses_collector.REGIONS), "now": int(time.time())})
            return True
        if path not in ROUTES:
            h.need_user()
            h.send_json({"error": "Unknown action."}, 404)
            return True
        st = ses_tenant_from(ctl, q, allowed)
        explicit = (q.get("c") or [""])[0] or (q.get("s") or [""])[0]
    finally:
        ctl.close()
    if st is None:
        cid = client_of_safe(q)
        if explicit and cid:
            h.need(cid)   # a client without SES tenants: allowed?
        else:
            h.need_user()
        h.send_json(EMPTY)
        return True
    h.need(st["client_id"])
    if h._pseudo and path == "/api/ses/events" and any((q.get(k) or [""])[0] for k in ("q", "user")):
        h._pseudo = False
        h.send_json({"error": "Search by text is not available with pseudonymised access."}, 403)
        return True
    con = ses_collector.connect_tenant(st)
    try:
        api = SesApi(con, q, st)
        api.cfg = st
        if path in ("/api/ses/event", "/api/ses/incident"):
            _audit_read(h, st, "view SES " + path.rsplit("/", 1)[1], (q.get("uuid") or q.get("uid") or [""])[0])
        data = getattr(api, ROUTES[path])()
        if isinstance(data, dict) and path == "/api/ses/summary":
            data["config"] = ses_collector.public(st)
            data["running"] = st["id"] in RUNNING
        h.send_json(data)
    except Exception as e:  # noqa: BLE001
        h.send_json({"error": str(e)}, 500)
    finally:
        con.close()
    return True


def client_of_safe(q):
    ctl = tenants.control()
    try:
        return client_of(ctl, q, set())
    finally:
        ctl.close()


def tenant_state(st):
    """Counters and collection progress from the tenant's ses.sqlite (does not create the database if missing)."""
    path = ses_collector.db_path(st)
    if not os.path.exists(path):
        return {"events": 0, "incidents": 0, "devices": 0, "progress": None}
    con = ses_db.connect(path)
    try:
        one = lambda sql, a=(): con.execute(sql, a).fetchone()[0]  # noqa: E731
        prog = json.loads(ses_db.get_state(con, "progress", "null") or "null")
        if prog and prog.get("running") and time.time() - (prog.get("updated") or 0) > 300:
            prog["running"], prog["stale"] = 0, 1   # the process was interrupted (container restart)
        return {"events": one("SELECT COUNT(*) FROM ses_event"),
                "events_24h": one("SELECT COUNT(*) FROM ses_event WHERE received_at>=?", (int(time.time()) - 86400,)),
                "incidents": one("SELECT COUNT(*) FROM ses_incident"), "devices": one("SELECT COUNT(*) FROM ses_device"),
                "newest_event": one("SELECT MAX(ts) FROM ses_event"),
                "events_to": int(ses_db.get_state(con, "events_to", "0") or 0) or None,
                "quota_es": ses_collector.used(con, "es"), "progress": prog}
    finally:
        con.close()


def ses_tenants(ctl):
    names = {c["id"]: c["name"] for c in tenants.list_clients(ctl)}
    out = []
    for st in ses_collector.all_configs(ctl).values():
        d = {"id": st["id"], "name": st["name"], "client_id": st["client_id"], "client_name": names.get(st["client_id"], st["client_id"]),
             "config": ses_collector.public(st), "running": st["id"] in RUNNING}
        d.update(tenant_state(st))
        if d["progress"] and d["progress"].get("running"):
            d["running"] = True
        out.append(d)
    out.sort(key=lambda d: (d["client_name"].lower(), d["name"].lower()))
    return out


def _run(sid, reset_hours, activate=False):
    try:
        ctl = tenants.control()
        msg = ses_collector.run_one(ctl, sid, reset_hours, force_devices=True)
        esc_collector.log(f"[{sid}/ses] manual run from console: {msg}")
        if activate:   # guided setup, see server._run_collect
            ctl.execute("UPDATE ses_tenant SET enabled=1 WHERE id=?", (sid,))
            ctl.commit()
        ctl.close()
    except Exception as e:  # noqa: BLE001
        esc_collector.log(f"[{sid}/ses] error: {e}")
    finally:
        RUNNING.pop(sid, None)


def handle_post(h, path, data, ctl):
    if path in ("/api/clients/save", "/api/clients/delete"):
        cid = str(data.get("id") or "").strip().lower()
        if tenants.get_client(ctl, cid) is not None and not (path.endswith("save") and data.get("is_new")):
            h.need(cid, "full")
        else:
            h.need_admin()   # new client
        if path.endswith("save"):
            c, err = tenants.save_client(ctl, data, h.actor())
            h.send_json({"error": err}, 400) if err else h.send_json({"ok": True, "client": dict(c)})
        else:
            if data.get("confirm") != data.get("id"):
                h.send_json({"error": "To delete, type the client ID."}, 400)
                return True
            err = tenants.delete_client(ctl, str(data.get("id") or ""), h.actor())
            h.send_json({"error": err}, 400) if err else h.send_json({"ok": True})
        return True
    if not path.startswith("/api/ses/"):
        return False
    sid = str(data.get("id") or "").strip().lower()
    st = ses_collector.get_config(ctl, sid) if sid else None
    target = str(data.get("client_id") or "").strip().lower()
    if st is not None:
        h.need(st["client_id"], "full")
        if path == "/api/ses/save" and target and target != st["client_id"]:
            h.need(target, "full")   # moved to another client
    elif path == "/api/ses/save" and target:
        h.need(target, "full")
    else:
        h.need_any_full()
    if path == "/api/ses/test":
        cred = ses_collector.norm_credentials(data.get("credentials"))
        region = str(data.get("region") or "eu")
        if not cred and st is not None:
            try:
                cred = secretbox.decrypt(st["cred_enc"], f"{sid}:ses") if st["cred_enc"] else ""
            except secretbox.SecretError as e:
                h.send_json({"ok": False, "status": 0, "message": str(e)})
                return True
        if not cred:
            h.send_json({"ok": False, "status": 0, "message": "Enter the OAuth Credentials."})
            return True
        status, msg = ses_collector.test_connection(region, cred)
        tenants.audit(ctl, sid or None, "SES connection test", f"HTTP {status}", h.actor())
        ctl.commit()
        h.send_json({"ok": status == 200, "status": status, "message": msg})
        return True
    if path == "/api/ses/save":
        try:
            c, err = ses_collector.save_config(ctl, sid, data, h.actor())
        except secretbox.SecretError as e:
            c, err = None, str(e)
        import retention
        if err:
            h.send_json({"error": err, "confirm": err == retention.CONFIRM_MSG}, 400)
            return True
        if data.get("confirm_shrink"):
            retention.apply_all(ctl, force=True)
        h.send_json({"ok": True, "config": ses_collector.public(c)})
        return True
    if st is None:
        h.send_json({"error": "SES tenant does not exist."}, 404)
        return True
    if path == "/api/ses/delete":
        if data.get("confirm") != sid:
            h.send_json({"error": "To delete, type the tenant ID."}, 400)
            return True
        if sid in RUNNING:
            h.send_json({"error": "Collection is in progress, try again in a minute."}, 409)
            return True
        ses_collector.delete_config(ctl, sid, h.actor())
        h.send_json({"ok": True})
        return True
    if path == "/api/ses/collect":
        if sid in RUNNING:
            h.send_json({"ok": True, "message": "Collection is already running."})
            return True
        RUNNING[sid] = True
        reset = data.get("reset_hours")
        reset = min(float(reset), 720) if reset not in (None, "") else None
        tenants.audit(ctl, sid, "SES manual collection", f"reset {reset}" if reset else "", h.actor())
        ctl.commit()
        threading.Thread(target=_run, args=(sid, reset, bool(data.get("activate"))), daemon=True).start()
        h.send_json({"ok": True, "message": "Collection started."})
        return True
    h.send_json({"error": "Unknown action."}, 404)
    return True
