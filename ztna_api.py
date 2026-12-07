"""HTTP API for Symantec ZTNA: tenant settings, connection test, manual collection and collection state.
Called from server.py (handle_get / handle_post), same pattern as ses_api.py."""
import json
import os
import threading
import time

import esc_collector
import secretbox
import tenants
import ztna_collector
import ztna_db

RUNNING = {}


def tenant_state(zt):
    """Counters and collection progress from the tenant's ztna.sqlite (does not create the database if missing)."""
    path = ztna_collector.db_path(zt)
    if not os.path.exists(path):
        return {"access": 0, "audit": 0, "sites": 0, "connectors": 0, "apps": 0, "progress": None, "fields": {}}
    con = ztna_db.connect(path)
    try:
        one = lambda sql, a=(): con.execute(sql, a).fetchone()[0]  # noqa: E731
        prog = json.loads(ztna_db.get_state(con, "progress", "null") or "null")
        if prog and prog.get("running") and time.time() - (prog.get("updated") or 0) > 300:
            prog["running"], prog["stale"] = 0, 1
        day = int(time.time()) - 86400
        return {"access": one("SELECT COUNT(*) FROM ztna_access"), "audit": one("SELECT COUNT(*) FROM ztna_audit"),
                "access_24h": one("SELECT COUNT(*) FROM ztna_access WHERE ts>=?", (day,)),
                "denied_24h": one("SELECT COUNT(*) FROM ztna_access WHERE ts>=? AND ok=0", (day,)),
                "sites": one("SELECT COUNT(*) FROM ztna_site"), "connectors": one("SELECT COUNT(*) FROM ztna_connector"),
                "apps": one("SELECT COUNT(*) FROM ztna_app"),
                "logs_to": int(ztna_db.get_state(con, "forensics_to", "0") or 0) or None,
                "fields": {k: json.loads(ztna_db.get_state(con, f"fields_{k}", "[]")) for k in ztna_collector.KINDS},
                "progress": prog}
    finally:
        con.close()


def ztna_tenants(ctl):
    names = {c["id"]: c["name"] for c in tenants.list_clients(ctl)}
    out = []
    for zt in ztna_collector.all_configs(ctl).values():
        d = {"id": zt["id"], "name": zt["name"], "client_id": zt["client_id"], "client_name": names.get(zt["client_id"], zt["client_id"]),
             "config": ztna_collector.public(zt), "running": zt["id"] in RUNNING}
        d.update(tenant_state(zt))
        if d["progress"] and d["progress"].get("running"):
            d["running"] = True
        out.append(d)
    out.sort(key=lambda d: (d["client_name"].lower(), d["name"].lower()))
    return out


def handle_get(h, path, q):
    if not path.startswith("/api/ztna/"):
        return False
    ctl = tenants.control()
    try:
        if path == "/api/ztna/tenants":
            h.send_json({"tenants": ztna_tenants(ctl), "now": int(time.time()),
                         "default_retention": ztna_db.RETENTION_DAYS})
        else:
            h.send_json({"error": "Unknown action."}, 404)
    finally:
        ctl.close()
    return True


def _run(zid, reset_hours):
    try:
        ctl = tenants.control()
        msg = ztna_collector.run_one(ctl, zid, reset_hours, force_inventory=True)
        esc_collector.log(f"[{zid}/ztna] manual run from console: {msg}")
        ctl.close()
    except Exception as e:  # noqa: BLE001
        esc_collector.log(f"[{zid}/ztna] error: {e}")
    finally:
        RUNNING.pop(zid, None)


def handle_post(h, path, data, ctl):
    if not path.startswith("/api/ztna/"):
        return False
    zid = str(data.get("id") or "").strip().lower()
    zt = ztna_collector.get_config(ctl, zid) if zid else None
    if path == "/api/ztna/test":
        cred = ztna_collector.norm_credential(data.get("credentials"))
        tname = data.get("tenant_name") or (zt["tenant_name"] if zt is not None else "")
        if not cred and zt is not None and zt["cred_enc"]:
            try:
                cred = secretbox.decrypt(zt["cred_enc"], f"{zid}:ztna")
            except secretbox.SecretError as e:
                h.send_json({"ok": False, "status": 0, "message": str(e)})
                return True
        if not cred:
            h.send_json({"ok": False, "status": 0, "message": "Enter the API token or Client ID:Client Secret."})
            return True
        status, msg = ztna_collector.test_connection(tname, cred)
        tenants.audit(ctl, zid or None, "ZTNA connection test", f"HTTP {status}", h.actor())
        ctl.commit()
        h.send_json({"ok": status == 200, "status": status, "message": msg})
        return True
    if path == "/api/ztna/save":
        try:
            c, err = ztna_collector.save_config(ctl, zid, data, h.actor())
        except secretbox.SecretError as e:
            c, err = None, str(e)
        if err:
            h.send_json({"error": err}, 400)
        else:
            h.send_json({"ok": True, "config": ztna_collector.public(c)})
        return True
    if zt is None:
        h.send_json({"error": "ZTNA tenant does not exist."}, 404)
        return True
    if path == "/api/ztna/delete":
        if data.get("confirm") != zid:
            h.send_json({"error": "To delete, type the tenant ID."}, 400)
        elif zid in RUNNING:
            h.send_json({"error": "Collection is in progress, try again in a minute."}, 409)
        else:
            ztna_collector.delete_config(ctl, zid, h.actor())
            h.send_json({"ok": True})
        return True
    if path == "/api/ztna/collect":
        if zid in RUNNING:
            h.send_json({"ok": True, "message": "Collection is already running."})
            return True
        RUNNING[zid] = True
        reset = data.get("reset_hours")
        reset = min(float(reset), 720) if reset not in (None, "") else None
        tenants.audit(ctl, zid, "ZTNA manual collection", f"reset {reset}" if reset else "", h.actor())
        ctl.commit()
        threading.Thread(target=_run, args=(zid, reset), daemon=True).start()
        h.send_json({"ok": True, "message": "Collection started."})
        return True
    h.send_json({"error": "Unknown action."}, 404)
    return True
