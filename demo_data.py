"""Generira izmišljene (anonimizirane) zapise u obliku Data Feeds API-ja za razvoj i demo.

    python demo_data.py            # 60 dana prometa u data/esc.sqlite
    python demo_data.py --clear    # obriše demo podatke (feed='demo')
"""
import argparse
import hashlib
import random
import time

import esc_db
import tenants

DOMAIN = "primjer.hr"
USERS = ["ana.horvat", "ivan.kovac", "marija.babic", "luka.maric", "petra.juric", "tomislav.novak",
         "racunovodstvo", "info", "nabava", "prodaja", "direktor", "podrska"]
PARTNERS = ["dobavljac-a.hr", "banka-primjer.hr", "partner-b.com", "hosting-c.eu", "kupac-d.hr",
            "newsletter-e.com", "logistika-f.hr", "softver-g.com"]
BAD_DOMAINS = ["primjer-hr.com", "prirnjer.hr", "secure-docs-share.top", "invoice-portal.xyz",
               "m365-verify.click", "dhl-tracking-info.top", "bulkmail-offers.biz"]
COUNTRIES = ["HR", "HR", "HR", "DE", "AT", "US", "NL", "IE", "RU", "CN", "BR", "NG"]
SUBJECTS_OK = ["Ponuda za Q1", "RE: Sastanak u utorak", "Račun br. {n}", "Izvod za {m}. mjesec",
               "Potvrda narudžbe {n}", "Zapisnik sa sastanka", "Dostava robe", "Tjedni izvještaj"]
SUBJECTS_SPAM = ["Ekskluzivna ponuda samo danas", "You won a gift card", "Best prices on supplements",
                 "Webinar: grow your sales 300%"]
SUBJECTS_PHISH = ["Hitno: plaćanje dobavljaču", "Your mailbox is almost full", "Password expires today",
                  "Shared document: Faktura_{n}.pdf", "DHL: paket čeka preuzimanje"]
MALWARE = [("Trojan.Gen.MBT", "Faktura_{n}.zip", "zip"), ("W97M.Downloader", "Narudzba_{n}.docm", "docm"),
           ("Trojan.Emotet", "Racun_{n}.xlsm", "xlsm"), ("Test/Eicar", "eicar.com", "com"),
           ("Infostealer.Agent", "Ponuda_{n}.html", "html")]


def ip(country):
    if country == "HR":
        return f"93.{random.randint(136, 143)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
    return f"{random.randint(23, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def make_record(ts, i):
    r = random.random()
    outbound = random.random() < 0.25
    user = f"{random.choice(USERS)}@{DOMAIN}"
    n = random.randint(1000, 9999)
    files_links, incidents, click = [], [], None
    country = "HR"
    auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass", "dmarc_policy": "none"}

    if outbound:
        sender, rcpt = user, f"kontakt@{random.choice(PARTNERS)}"
        subject = random.choice(SUBJECTS_OK).format(n=n, m=random.randint(1, 12))
        country = "HR"
    elif r < 0.62:  # čisto
        sender = f"{random.choice(['info', 'office', 'prodaja', 'noreply'])}@{random.choice(PARTNERS)}"
        rcpt = user
        subject = random.choice(SUBJECTS_OK).format(n=n, m=random.randint(1, 12))
        country = random.choice(["HR", "HR", "DE", "AT", "IE", "US"])
        if random.random() < 0.3:
            files_links.append({"nodeType": "file", "fileNameOrURL": f"Dokument_{n}.pdf", "fileType": "pdf",
                                "fileSize": random.randint(30_000, 900_000), "index": 1})
        if random.random() < 0.4:
            files_links.append({"nodeType": "link", "fileNameOrURL": f"https://www.{random.choice(PARTNERS)}/info",
                                "urlRiskScore": random.randint(1, 3), "index": 2})
    elif r < 0.86:  # spam
        bad = random.choice(BAD_DOMAINS[-1:] + PARTNERS[5:6] + ["promo-mail.net", "deals-today.info"])
        sender, rcpt = f"offers@{bad}", user
        subject = random.choice(SUBJECTS_SPAM)
        country = random.choice(COUNTRIES)
        auth = {"spf": random.choice(["pass", "softfail", "none"]), "dkim": random.choice(["pass", "none"]),
                "dmarc": random.choice(["pass", "none", "fail"]), "dmarc_policy": "none"}
        incidents.append({"severity": "LOW", "securityService": "Anti-Spam",
                          "detectionMethod": random.choice(["Brightmail", "Signaturing System", "Bulk Mail"]),
                          "verdict": "Filtered by Brightmail", "action": random.choice(["Tagged", "Quarantined"]),
                          "reason": "Spam"})
    elif r < 0.95:  # phishing / BEC
        bad = random.choice(BAD_DOMAINS[:6])
        local = random.choice(["direktor", "it-podrska", "noreply", "billing", "security"])
        sender, rcpt = f"{local}@{bad}", user
        subject = random.choice(SUBJECTS_PHISH).format(n=n)
        country = random.choice(COUNTRIES[3:])
        auth = {"spf": random.choice(["fail", "softfail", "none"]), "dkim": random.choice(["fail", "none"]),
                "dmarc": "fail", "dmarc_policy": random.choice(["reject", "quarantine", "none"])}
        url = f"https://{bad}/login?id={n}"
        files_links.append({"nodeType": "link", "fileNameOrURL": url, "urlRiskScore": random.randint(7, 10),
                            "urlCategories": ["Phishing"], "index": 1})
        is_bec = "plaćanje" in subject or local == "direktor"
        incidents.append({"severity": "HIGH" if is_bec else "MEDIUM",
                          "securityService": "Anti-Spam" if is_bec else "Click-time URL Protection",
                          "detectionMethod": "Brightmail BEC" if is_bec else "URL Reputation",
                          "verdict": "Filtered by Brightmail" if is_bec else "Phishing URL",
                          "action": random.choice(["Quarantined", "Blocked", "Delivered with URL rewrite"]),
                          "reason": "Impersonation" if is_bec else "Malicious URL"})
        if not is_bec and random.random() < 0.35:
            click = {"squrlRecipient": user, "squrlClickerIp": ip("HR"), "url": url,
                     "dateUrlAccess": (ts + random.randint(60, 7200)) * 1000, "risk": random.randint(7, 10)}
    elif r < 0.985:  # malware
        mname, fname, ftype = random.choice(MALWARE)
        fname = fname.format(n=n)
        sender, rcpt = f"{random.choice(['accounts', 'invoice', 'office'])}@{random.choice(BAD_DOMAINS[2:6])}", user
        subject = f"Račun {n}" if random.random() < 0.5 else f"Invoice {n}"
        country = random.choice(COUNTRIES[3:])
        auth = {"spf": random.choice(["fail", "none", "pass"]), "dkim": "none", "dmarc": "fail", "dmarc_policy": "none"}
        sha = hashlib.sha256(fname.encode()).hexdigest()
        md5 = hashlib.md5(fname.encode()).hexdigest()
        files_links.append({"nodeType": "file", "fileNameOrURL": fname, "fileType": ftype,
                            "fileSize": random.randint(20_000, 400_000), "md5": md5, "sha256": sha, "index": 1})
        incidents.append({"severity": "HIGH", "securityService": random.choice(["Anti-Malware", "Advanced Threat Protection"]),
                          "detectionMethod": random.choice(["Skeptic", "Cynic Sandbox", "Signature"]),
                          "verdict": "Malware", "action": "Quarantined", "reason": "Malware detected",
                          "filesAndLinks": [{"nodeType": "file", "fileNameOrURL": fname, "md5": md5, "sha256": sha,
                                             "malwareName": mname, "malwareCategory": "Trojan"}]})
    else:  # policy
        sender, rcpt = f"partner@{random.choice(PARTNERS)}", user
        subject = f"Podaci za plaće {n}"
        incidents.append({"severity": "LOW", "securityService": "Data Protection", "detectionMethod": "Content Control",
                          "verdict": "Policy match", "action": random.choice(["Blocked", "Redirected"]),
                          "reason": "Pravilo: OIB/IBAN u privitku"})

    xref = f"demo-{ts}-{i}"
    rec = {"emailInfo": {
        "xMsgRef": xref, "messageId": f"<{hashlib.md5(xref.encode()).hexdigest()[:16]}@mail.example>",
        "isOutbound": int(outbound), "messageSize": random.randint(4_000, 2_500_000),
        "mailProcessingStartTime": ts * 1000, "subject": subject, "envFrom": sender, "envTo": [rcpt],
        "headerFrom": sender, "senderIp": ip(country), "senderMailserver": f"mx.{sender.split('@')[1]}",
        "country": country, "HELOString": f"mx.{sender.split('@')[1]}", "authResults": auth,
        "tlsInfo": {"tlsUsed": int(random.random() < 0.9), "tlsProtocol": "TLSv1.3",
                    "tlsCipher": "TLS_AES_256_GCM_SHA384"},
        "filesAndLinks": files_links}, "incidents": incidents}
    if click:
        click["xMsgRef"] = xref
        rec["clicktimeInfo"] = click
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, default=60)
    ap.add_argument("--per-day", type=int, default=350)
    ap.add_argument("--clear", action="store_true")
    ap.add_argument("--tenant", default="demo", help="oznaka ESC tenanta (ako ne postoji, stvara se neaktivan demo tenant)")
    args = ap.parse_args()
    ctl = tenants.control()
    t = tenants.get(ctl, args.tenant)
    if not t:
        t, err = tenants.save(ctl, {"id": args.tenant, "name": "Demo d.o.o.", "own_domains": "primjer.hr", "active": 0})
        if err:
            raise SystemExit(err)
    ctl.close()
    con = tenants.connect_tenant(t)
    if args.clear:
        # zapisi iz Broadcomovog testnog feeda ('test') također su izmišljeni
        test_refs = "SELECT x_msg_ref FROM raw_event WHERE feed='test' AND x_msg_ref IS NOT NULL"
        for t in ("incident", "click_event", "isolation_event", "message_item", "message"):
            con.execute(f"DELETE FROM {t} WHERE x_msg_ref IN ({test_refs})")
        con.execute("DELETE FROM raw_event WHERE feed='test'")
        con.execute("DELETE FROM incident WHERE x_msg_ref LIKE 'demo-%'")
        con.execute("DELETE FROM click_event WHERE x_msg_ref LIKE 'demo-%'")
        con.execute("DELETE FROM message_item WHERE x_msg_ref LIKE 'demo-%'")
        con.execute("DELETE FROM message WHERE x_msg_ref LIKE 'demo-%'")
        con.execute("DELETE FROM raw_event WHERE feed='demo'")
        con.execute("DELETE FROM daily_agg")
        esc_db.rebuild_daily_agg(con)
        con.commit()
        print("Demo i testni podaci obrisani (stvarni podaci iz feeda ostaju).")
        return
    random.seed(42)
    now = int(time.time())
    i = 0
    for d in range(args.days, -1, -1):
        day_start = now - d * 86400
        weekday = time.gmtime(day_start).tm_wday
        count = int(args.per_day * (0.35 if weekday >= 5 else 1.0) * random.uniform(0.8, 1.2))
        if d in (12, 13):  # izmišljeni phishing val
            count = int(count * 1.6)
        for _ in range(count):
            ts = day_start - random.randint(0, 86399)
            if ts > now:
                continue
            esc_db.ingest_record(con, "demo", make_record(ts, i), ts)
            i += 1
    esc_db.rebuild_daily_agg(con)
    con.commit()
    print(f"Generirano {i} demo poruka za tenant '{t['id']}' ({tenants.tenant_db_path(t)})")


if __name__ == "__main__":
    main()
