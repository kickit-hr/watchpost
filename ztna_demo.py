"""Demo data for Symantec ZTNA, so the console can be explored before connecting the API.

    python ztna_demo.py --tenant acme           # adds demo access and audit logs, sites, connectors, applications
    python ztna_demo.py --tenant acme --clear   # deletes demo records only (id starts with 'demo-')
User names match the Email Security demo data (demo_data.py). The record shape is a guess until the real
API response is confirmed (ForensicsLogResult / AuditLogResult); it goes through the same parser as real logs.
"""
import argparse
import random
import sys
import time

import demo_data
import ztna_collector
import ztna_db
import tenants

APPS = [("Intranet", "HTTP", "10.10.1.20:443"), ("ERP", "HTTP", "10.10.1.30:8443"), ("File server", "RDP", "10.10.1.40:3389"),
        ("Jump host", "SSH", "10.10.1.50:22"), ("SQL", "TCP", "10.10.1.60:1433"), ("Portainer", "HTTP", "10.10.1.70:9443")]
REASONS = ["No matching policy", "Device posture check failed", "MFA failed", "User is blocked", "Application is disabled"]
AUDIT = [("Update", "Policy", "Office access"), ("Create", "Application", "Grafana"), ("Assign Policies", "Application", "ERP"),
         ("Login", "Tenant", "admin"), ("Key Create", "SSH key", "jump-host"), ("Link Site", "Site", "Office"), ("Delete", "Application", "Old CRM")]


def access_record(i, ts, rnd=random):
    """One demo forensics record (also used by the local API mock in tests)."""
    user = rnd.choice(demo_data.USERS)
    app, typ, addr = rnd.choice(APPS)
    ok = rnd.random() > .08
    country = "HR" if rnd.random() > .04 else rnd.choice(["DE", "AT", "NL", "RU", "US"])
    r = {"id": f"demo-a{i}", "timestamp": ts * 1000, "event_type": rnd.choice(["Access", "Activity", "Activity", "Activity"]),
         "result": "Success" if ok else "Failure", "entity": f"{user}@{demo_data.DOMAIN}", "application_name": app,
         "application_type": typ, "internal_address": addr, "client_ip": f"203.0.113.{rnd.randint(2, 250)}", "country": country,
         "request_id": "%032x" % rnd.getrandbits(128), "os": rnd.choice(["Windows 11", "macOS 15", "iOS 18", "Android 15"]),
         "browser": rnd.choice(["Edge", "Chrome", "Safari"])}
    if typ == "HTTP":
        r.update(status_code=200 if ok else 403, http_command=rnd.choice(["GET", "GET", "POST"]), request_uri=rnd.choice(["/", "/api/items", "/login"]))
    if not ok:
        r.update(failure_reason=rnd.choice(REASONS), policy_name="Office access")
    if rnd.random() < .03:
        r.update(event_type="Multifactor Authentication", result=rnd.choice(["Success", "Failure"]))
    return r


def audit_record(i, ts, rnd=random):
    ev, rtype, rname = rnd.choice(AUDIT)
    return {"id": f"demo-u{i}", "timestamp": ts * 1000, "event_type": ev, "entity": f"admin@{demo_data.DOMAIN}",
            "resource_type": rtype, "resource_name": rname, "result": "Success", "client_ip": "198.51.100.7"}


def inventory(now):
    sites = [{"id": "demo-s1", "name": "Office", "site_status": "ConnectorsUp", "connectors": ["demo-c1", "demo-c2"]},
             {"id": "demo-s2", "name": "Datacenter", "site_status": "ConnectorsDown", "connectors": ["demo-c3"]}]
    conns = [{"id": "demo-c1", "name": "office-con-1", "site_id": "demo-s1", "connector_status": "StatusReady", "update_status": "UpToDate", "registered": True, "version": "2.5.12"},
             {"id": "demo-c2", "name": "office-con-2", "site_id": "demo-s1", "connector_status": "StatusReady", "update_status": "UpdateAvailable", "registered": True, "version": "2.5.10"},
             {"id": "demo-c3", "name": "dc-con-1", "site_id": "demo-s2", "connector_status": "StatusFailed", "update_status": "UpToDate", "registered": True, "version": "2.5.12"}]
    apps = [{"id": f"demo-app{i}", "name": n, "type": t, "site_id": "demo-s1" if i < 4 else "demo-s2", "is_visible": True}
            for i, (n, t, _) in enumerate(APPS)]
    return sites, conns, apps


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tenant", default="demo", help="ZTNA tenant ID (if it does not exist, it is created for the client with the same ID)")
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--per-day", type=int, default=150)
    ap.add_argument("--clear", action="store_true")
    a = ap.parse_args()
    ctl = tenants.control()
    zt = ztna_collector.get_config(ctl, a.tenant)
    if not zt:
        if not tenants.get_client(ctl, a.tenant):
            sys.exit(f"Neither ZTNA tenant nor client '{a.tenant}' exists.")
        zt, err = ztna_collector.save_config(ctl, a.tenant, {"client_id": a.tenant, "name": f"{a.tenant} (demo)",
                                                             "tenant_name": "demo", "enabled": False})
        if err:
            sys.exit(err)
    con = ztna_collector.connect_tenant(zt)
    if a.clear:
        for tb in ("ztna_access", "ztna_audit", "ztna_site", "ztna_connector", "ztna_app"):
            con.execute(f"DELETE FROM {tb} WHERE id LIKE 'demo-%'")
        con.execute("DELETE FROM ztna_daily")
        ztna_db.rebuild_daily(con)
        con.commit()
        print("ZTNA demo data deleted.")
        return
    random.seed(11)
    now = int(time.time())
    n = 0
    for day in range(a.days, -1, -1):
        for _ in range(int(a.per_day * random.uniform(.6, 1.2) * (.3 if (now - day * 86400) // 86400 % 7 in (2, 3) else 1))):
            ts = now - day * 86400 - random.randint(0, 86400)
            if ts > now:
                continue
            ztna_db.ingest_access(con, access_record(n, ts), now)
            n += 1
    for i in range(40):
        ztna_db.ingest_audit(con, audit_record(i, now - random.randint(0, a.days * 86400)), now)
    sites, conns, apps = inventory(now)
    for s in sites:
        ztna_db.ingest_site(con, s, now)
    for c in conns:
        ztna_db.ingest_connector(con, c, now)
    for x in apps:
        ztna_db.ingest_app(con, x, now)
    ztna_db.set_state(con, "inventory_at", now)
    ztna_db.rebuild_daily(con)
    con.commit()
    print(f"ZTNA demo: {n} access logs, 40 audit logs, {len(sites)} sites, {len(conns)} connectors, {len(apps)} applications for {a.tenant}.")


if __name__ == "__main__":
    main()
