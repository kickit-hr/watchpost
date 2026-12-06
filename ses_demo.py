"""Demo data for Symantec Endpoint (SES), so the console can be explored before connecting the API.

    python ses_demo.py --tenant acme           # adds demo events, incidents and devices
    python ses_demo.py --tenant acme --clear   # deletes demo records only (uuid/id starts with 'demo-')
User names match the Email Security demo data (demo_data.py).
"""
import argparse
import random
import sys
import time

import demo_data
import ses_collector
import ses_db
import tenants

THREATS = ["Trojan.Gen.2", "WS.Malware.1", "Heur.AdvML.B", "W97M.Downloader", "PUA.Gen.2", "Ransom.Gen"]
TYPES = [(8031, "MALWARE_PROTECTION"), (8027, "DETECTION_RESPONSE"), (8028, "MALWARE_PROTECTION"), (8001, "DETECTION_RESPONSE"),
         (8040, "FIREWALL"), (8020, "MALWARE_PROTECTION"), (3, "AGENT")]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tenant", default="demo", help="SES tenant ID (if it does not exist, it is created for the client with the same ID)")
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--per-day", type=int, default=120)
    ap.add_argument("--clear", action="store_true")
    a = ap.parse_args()
    ctl = tenants.control()
    t = ses_collector.get_config(ctl, a.tenant)
    if not t:
        if not tenants.get_client(ctl, a.tenant):
            sys.exit(f"Neither SES tenant nor client '{a.tenant}' exists.")
        t, err = ses_collector.save_config(ctl, a.tenant, {"client_id": a.tenant, "name": f"{a.tenant} (demo)", "enabled": False})
        if err:
            sys.exit(err)
    con = ses_collector.connect_tenant(t)
    if a.clear:
        for tb, col in (("ses_event", "uuid"), ("ses_incident", "uid"), ("ses_device", "id")):
            con.execute(f"DELETE FROM {tb} WHERE {col} LIKE 'demo-%'")
        con.execute("DELETE FROM ses_daily")
        ses_db.rebuild_daily(con)
        con.commit()
        print("SES demo data deleted.")
        return
    random.seed(7)
    now = int(time.time())
    devs = []
    for i, u in enumerate(demo_data.USERS + ["srv"] * 3):
        name = f"SRV-FS0{i % 3 + 1}" if u == "srv" else f"PC-{u.split('.')[0][:3].upper()}-{i:02d}"
        d = {"id": f"demo-d{i}", "name": name, "os": {"name": "Windows Server 2022" if u == "srv" else "Windows 11", "ver": "23H2"},
             "device_status": "AT_RISK" if random.random() < .12 else "SECURE", "is_online": random.random() > .12,
             "products": [{"name": "SES", "version": random.choice(["14.3.10148.8000"] * 4 + ["14.3.9816.7000"])}],
             "parent_device_group_name": "Servers" if u == "srv" else "Workstations", "last_connected_time": (now - random.randint(0, 3 * 86400)) * 1000,
             "ipv4_addresses": [f"10.10.0.{10 + i}"], "_user": None if u == "srv" else u}
        devs.append(d)
        ses_db.ingest_device(con, d, now)
    n = 0
    for day in range(a.days, -1, -1):
        for _ in range(int(a.per_day * random.uniform(.7, 1.2))):
            ts = now - day * 86400 - random.randint(0, 86400)
            if ts > now:
                continue
            d = random.choice(devs)
            tid, feat = random.choice(TYPES)
            sev = random.choices([1, 2, 3, 4, 5], [40, 25, 18, 10, 7])[0]
            ev = {"uuid": f"demo-e{n}", "time": ts * 1000, "type_id": tid, "severity_id": sev, "feature_name": feat,
                  "device_name": d["name"], "device_uid": d["id"], "device_ip": d["ipv4_addresses"][0],
                  "device_os_name": d["os"]["name"], "user_name": f"PRIMJER\\{d['_user'] or 'svc-backup'}", "message": "demo"}
            if sev >= 4 or tid == 8031:
                ev["threat"] = {"name": random.choice(THREATS)}
                ev["file"] = {"name": "racun.docm", "path": f"C:\\Users\\{d['_user'] or 'svc'}\\Downloads\\racun.docm",
                              "sha2": "%064x" % random.getrandbits(256)}
                ev["disposition_id"] = 2
            ses_db.ingest_event(con, ev, now)
            n += 1
    for i in range(12):
        c = now - random.randint(0, 25 * 86400)
        ses_db.ingest_incident(con, {"incident_uid": f"demo-i{i}", "ref_incident_uid": 300 + i, "created": c * 1000,
                                     "modified": min(now, c + random.randint(0, 3 * 86400)) * 1000, "state_id": random.choice([1, 1, 2, 4, 4, 5]),
                                     "severity_id": random.choice([3, 4, 5]), "priority_id": random.choice([1, 2, 3]),
                                     "type": "INCIDENT_CREATION", "summary": random.choice(["Suspicious PowerShell execution", "Malware detected and blocked",
                                                                                            "Credential access attempt", "Ransomware behaviour"]),
                                     "device_names": [random.choice(devs)["name"]]}, now)
    ses_db.set_state(con, "devices_at", now)
    ses_db.rebuild_daily(con)
    con.commit()
    print(f"SES demo: {n} events, {len(devs)} devices, 12 incidents for client {a.tenant}.")


if __name__ == "__main__":
    main()
