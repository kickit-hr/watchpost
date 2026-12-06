"""Weekly report for Symantec Endpoint Security (SES), per client (all of the client's SES tenants together).

    python ses_report.py --client acme                 # last 7 full days -> reports\\acme\\
    python ses_report.py --client acme --pdf --lang hr
    python ses_report.py --client acme --from 23.11.2026 --to 29.11.2026

Shares layout and helpers with report.py (ESC report): same template (branding.py), table-based HTML for Outlook, A4 PDF.
Figures come from the local ses.sqlite databases (ses_db) and the ses_device table (device state at generation time).
NOTE: the disposition_id mapping (blocked/allowed) per the ICD schema is not yet confirmed on real data.
"""
import argparse
import json
import os
import re
import time
from collections import Counter, defaultdict
from datetime import datetime

import branding
import report
import ses_collector
import tenants
from report import C, FONT, _e, _kpis, _section, _table, fmt_d, fmt_dt, fmt_n, fmt_pct, fmt_short_dt, norm_lang

SEV = {1: "Info", 2: "Warning", 3: "Minor", 4: "Major", 5: "Critical", 6: "Fatal"}
SEV_COLOR = {6: "#7A271A", 5: "#B42318", 4: C["orange"], 3: "#B08800", 2: C["accent"], 1: C["muted"]}
STOPPED = (2, 3, 4, 5, 6)   # ICD disposition: Blocked, Quarantined, Isolated, Deleted, Dropped
ALLOWED = (1,)
OPEN_STATES = (1, 2, 3)
OFFLINE_DAYS = 7

T = {
    "en": {
        "title": "Endpoint Security report", "headline": "Endpoint protection", "client": "Client",
        "tenants": "Tenants", "source": "Source", "devices_word": "devices",
        "v_ok": "No action needed: all detections were stopped and there are no open high-severity incidents.",
        "v_att": "Needs attention",
        "summary": "In the period {period}, {devices} protected devices reported {events} events. {det} were threat detections "
                   "on {det_dev} devices; {stopped} ({stopped_pct}) were blocked, quarantined or removed by the agent.",
        "summary_inc": " {new} new incidents were opened, {open} incidents are currently open.",
        "s1": "1. Summary", "s2": "2. Threat detections", "s3": "3. Incidents", "s4": "4. Most affected devices and users",
        "s5": "5. Device health", "s6": "6. Recommended actions",
        "k_dev": "Protected devices", "k_det": "Detections", "k_stop": "Stopped", "k_allowed": "Not stopped",
        "k_inc": "Open incidents", "k_risk": "Devices at risk",
        "sub_online": "{n} online", "sub_new": "{n} new", "h_file": "File",
        "by_day": "Detections per day", "by_sev": "Events by severity", "top_threats": "Most common threats",
        "h_sev": "Severity", "h_events": "Events", "h_share": "Share", "h_threat": "Threat", "h_det": "Detections",
        "h_dev": "Devices", "h_device": "Device", "h_user": "User", "h_maxsev": "Highest", "h_time": "Time",
        "h_last": "Last detection",
        "h_ref": "No.", "h_summary": "Summary", "h_state": "State", "h_created": "Created", "h_devices": "Devices",
        "h_os": "OS", "h_agent": "Agent", "h_seen": "Last seen", "h_status": "Status", "h_issue": "Issue",
        "inc_none": "No incidents were opened in this period and none are open.",
        "inc_note": "Table: incidents created in the period and all incidents still open.",
        "allowed_t": "Detections that were not stopped",
        "allowed_note": "The agent detected these threats but reported them as allowed or did not report the action. Check them in the console.",
        "top_devs": "Devices with most detections (severity Minor or higher)", "top_users": "Users with most detections",
        "health_intro": "{total} devices: {online} online, {offline} offline, {risk} at risk, {outdated} with an older agent (newest {newest}).",
        "health_none": "All devices are online, secure and running the newest agent.",
        "os_t": "Operating systems",
        "i_risk": "At risk", "i_offline": "Offline {d} d", "i_outdated": "Older agent",
        "a_allowed": "Review {n} detections that were not stopped (section 2).",
        "a_inc": "Resolve {n} open incidents of severity Major or higher (section 3).",
        "a_risk": "Remediate {n} devices with status at risk (section 5).",
        "a_offline": "Check {n} devices that have not connected for more than {d} days (decommissioned or agent not working?).",
        "a_outdated": "Upgrade the agent on {n} devices to {v}.",
        "a_repeat": "Device {dev} had {n} detections; consider a full scan and user awareness.",
        "a_none": "No actions recommended.",
        "states": {1: "New", 2: "In progress", 3: "On hold", 4: "Resolved", 5: "Closed"},
        "online": "online", "offline": "offline",
        "footer": "This report was generated automatically on {when} from Symantec Endpoint Security (ICDm) API data. "
                  "Device health reflects the state at generation time.",
        "file": "SES_report", "empty": "No data in this period.",
    },
    "hr": {
        "title": "Endpoint Security izvještaj", "headline": "Zaštita računala i poslužitelja", "client": "Klijent",
        "tenants": "Tenanti", "source": "Izvor", "devices_word": "uređaja",
        "v_ok": "Nije potrebna intervencija: sve detekcije su zaustavljene i nema otvorenih incidenata visoke ozbiljnosti.",
        "v_att": "Potrebna pažnja",
        "summary": "U razdoblju {period} {devices} zaštićenih uređaja poslalo je {events} događaja. Od toga je {det} detekcija prijetnji "
                   "na {det_dev} uređaja; agent je blokirao, stavio u karantenu ili uklonio {stopped} ({stopped_pct}).",
        "summary_inc": " Otvoreno je {new} novih incidenata, a trenutno je otvoreno {open}.",
        "s1": "1. Sažetak", "s2": "2. Detekcije prijetnji", "s3": "3. Incidenti", "s4": "4. Najpogođeniji uređaji i korisnici",
        "s5": "5. Stanje uređaja", "s6": "6. Preporučene radnje",
        "k_dev": "Zaštićeni uređaji", "k_det": "Detekcije", "k_stop": "Zaustavljeno", "k_allowed": "Nije zaustavljeno",
        "k_inc": "Otvoreni incidenti", "k_risk": "Uređaji u riziku",
        "sub_online": "online: {n}", "sub_new": "novih: {n}", "h_file": "Datoteka",
        "by_day": "Detekcije po danima", "by_sev": "Događaji po ozbiljnosti", "top_threats": "Najčešće prijetnje",
        "h_sev": "Ozbiljnost", "h_events": "Događaja", "h_share": "Udio", "h_threat": "Prijetnja", "h_det": "Detekcija",
        "h_dev": "Uređaja", "h_device": "Uređaj", "h_user": "Korisnik", "h_maxsev": "Najviša", "h_time": "Vrijeme",
        "h_last": "Zadnja detekcija",
        "h_ref": "Br.", "h_summary": "Opis", "h_state": "Stanje", "h_created": "Otvoren", "h_devices": "Uređaji",
        "h_os": "OS", "h_agent": "Agent", "h_seen": "Zadnji kontakt", "h_status": "Status", "h_issue": "Problem",
        "inc_none": "U razdoblju nije otvoren nijedan incident i nema otvorenih incidenata.",
        "inc_note": "Tablica: incidenti otvoreni u razdoblju i svi koji su još otvoreni.",
        "allowed_t": "Detekcije koje nisu zaustavljene",
        "allowed_note": "Agent je prepoznao prijetnju, ali ju je propustio ili nije javio radnju. Provjeriti u konzoli.",
        "top_devs": "Uređaji s najviše detekcija (ozbiljnost Minor i više)", "top_users": "Korisnici s najviše detekcija",
        "health_intro": "{total} uređaja: {online} online, {offline} offline, {risk} u riziku, {outdated} sa starijim agentom (najnoviji {newest}).",
        "health_none": "Svi uređaji su online, sigurni i imaju najnoviji agent.",
        "os_t": "Operacijski sustavi",
        "i_risk": "U riziku", "i_offline": "Offline {d} d", "i_outdated": "Stariji agent",
        "a_allowed": "Pregledati {n} detekcija koje nisu zaustavljene (poglavlje 2).",
        "a_inc": "Riješiti {n} otvorenih incidenata ozbiljnosti Major ili više (poglavlje 3).",
        "a_risk": "Sanirati {n} uređaja sa statusom u riziku (poglavlje 5).",
        "a_offline": "Provjeriti {n} uređaja koji se nisu javili više od {d} dana (otpisani ili agent ne radi?).",
        "a_outdated": "Nadograditi agent na {n} uređaja na {v}.",
        "a_repeat": "Uređaj {dev} ima {n} detekcija; preporuka je puno skeniranje i edukacija korisnika.",
        "a_none": "Nema preporučenih radnji.",
        "states": {1: "Novi", 2: "U obradi", 3: "Na čekanju", 4: "Riješen", 5: "Zatvoren"},
        "online": "online", "offline": "offline",
        "footer": "Izvještaj je generiran automatski {when} iz podataka Symantec Endpoint Security (ICDm) API-ja. "
                  "Stanje uređaja odgovara trenutku generiranja.",
        "file": "SES_izvjestaj", "empty": "Nema podataka u razdoblju.",
    },
}


def tr(key, **kw):
    s = T[report._lang()][key]
    return s.format(**kw) if kw else s


def _v(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4])


# ---------------- data ----------------

def build(ctl, client_id, start, end, ses_ids=None, now=None):
    """Sums all of the client's SES tenants (or only ses_ids). Returns a dict for render_html."""
    now = now or int(time.time())
    sts = [s for s in ses_collector.list_for_client(ctl, client_id) if not ses_ids or s["id"] in ses_ids]
    d = {"start": start, "end": end, "generated": now, "tenants": [s["name"] or s["id"] for s in sts],
         "events": 0, "sev": Counter(), "det": 0, "stopped": 0, "allowed": 0, "det_devices": set(),
         "per_day": Counter(), "threats": Counter(), "threat_devs": defaultdict(set),
         "devs": Counter(), "dev_user": {}, "dev_max": {}, "dev_last": {}, "users": Counter(),
         "allowed_rows": [], "incidents": [], "inc_new": 0, "inc_open": 0, "inc_open_high": 0, "devices": []}
    for st in sts:
        if not os.path.exists(ses_collector.db_path(st)):
            continue
        con = ses_collector.connect_tenant(st)
        try:
            for r in con.execute("""SELECT ts, severity_id, device_name, user_name, threat_name, file_name, file_path, disposition_id
                                    FROM ses_event WHERE ts>=? AND ts<?""", (start, end)):
                d["events"] += 1
                sev = r["severity_id"] or 0
                d["sev"][sev] += 1
                is_det = bool(r["threat_name"]) or sev >= 4
                if is_det:
                    d["det"] += 1
                    d["det_devices"].add(r["device_name"])
                    d["per_day"][datetime.fromtimestamp(r["ts"]).date()] += 1
                    if r["threat_name"]:
                        d["threats"][r["threat_name"]] += 1
                        d["threat_devs"][r["threat_name"]].add(r["device_name"])
                    if r["disposition_id"] in STOPPED:
                        d["stopped"] += 1
                    elif r["threat_name"]:
                        d["allowed"] += 1
                        d["allowed_rows"].append(dict(r))
                if sev >= 3 and r["device_name"]:
                    dn = r["device_name"]
                    d["devs"][dn] += 1
                    d["dev_max"][dn] = max(d["dev_max"].get(dn, 0), sev)
                    d["dev_last"][dn] = max(d["dev_last"].get(dn, 0), r["ts"] or 0)
                    if r["user_name"]:
                        d["dev_user"][dn] = r["user_name"]
                        d["users"][r["user_name"]] += 1
            for r in con.execute(f"""SELECT * FROM ses_incident WHERE (created>=? AND created<?) OR state_id IN {OPEN_STATES}
                                     ORDER BY created DESC""", (start, end)):
                r = dict(r)
                r["device_names"] = json.loads(r["device_names"] or "[]")
                d["incidents"].append(r)
                if start <= (r["created"] or 0) < end:
                    d["inc_new"] += 1
                if r["state_id"] in OPEN_STATES:
                    d["inc_open"] += 1
                    if (r["severity_id"] or 0) >= 4:
                        d["inc_open_high"] += 1
            d["devices"] += [dict(r) for r in con.execute(
                "SELECT name, os, os_ver, status, online, last_seen, agent_ver, user_name FROM ses_device")]
        finally:
            con.close()
    devs = d["devices"]
    newest = max((_v(x["agent_ver"]) for x in devs if x["agent_ver"]), default=())
    issues = []
    for x in devs:
        risk = bool(x["status"] and x["status"].upper() not in ("SECURE", "OK"))
        off_days = (now - x["last_seen"]) // 86400 if x["last_seen"] else None
        stale = x["online"] == 0 and off_days is not None and off_days >= OFFLINE_DAYS
        old = bool(x["agent_ver"] and newest and _v(x["agent_ver"])[:3] < newest[:3])
        x.update(risk=risk, stale=stale, off_days=off_days, old=old)
        if risk or stale or old:
            issues.append(x)
    issues.sort(key=lambda x: (not x["risk"], not x["stale"], x["name"] or ""))
    d.update(newest=".".join(map(str, newest)) if newest else "-", issues=issues,
             online=sum(1 for x in devs if x["online"] == 1), offline=sum(1 for x in devs if x["online"] == 0),
             at_risk=sum(1 for x in devs if x["risk"]), stale=sum(1 for x in devs if x["stale"]),
             outdated=sum(1 for x in devs if x["old"]),
             os=Counter((x["os"] or "?") for x in devs).most_common(6))
    d["allowed_rows"].sort(key=lambda r: -(r["ts"] or 0))
    return d


# ---------------- HTML ----------------

def _p(text, size=14, color=None, pad="10px 0 4px", weight=""):
    return (f'<tr><td style="padding:{pad};font:{weight} {size}px/1.5 {FONT};color:{color or C["ink"]}">{_e(text)}</td></tr>')


def _h(text):
    return f'<tr><td style="padding:14px 0 0;font:600 14px {FONT};color:{C["dark"]}">{_e(text)}</td></tr>'


def _bars(items, total, color_of):
    """items: [(label, n, colour_key)] -> horizontal bars (Outlook-safe tables)."""
    out = []
    mx = max((n for _, n, _ in items), default=0) or 1
    for lbl, n, k in items:
        w = max(1, round(n / mx * 100)) if n else 0
        out.append(
            f'<tr><td width="22%" style="padding:3px 0;font:13px {FONT};color:{C["ink"]};white-space:nowrap">{_e(lbl)}</td>'
            f'<td style="padding:3px 8px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>'
            + (f'<td width="{w}%" style="background:{color_of(k)};height:12px;font-size:0;line-height:0">&nbsp;</td>' if n else '')
            + f'<td style="background:{C["light"]};height:12px;font-size:0;line-height:0">&nbsp;</td></tr></table></td>'
            f'<td width="18%" align="right" style="font:13px {FONT};color:{C["ink"]}">{fmt_n(n)}'
            + (f' ({fmt_pct(n, total)})' if total else '') + '</td></tr>')
    return f'<tr><td style="padding-top:8px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0">{"".join(out)}</table></td></tr>'


def _verdict(actions):
    if not actions:
        bg, bd, txt = "#EAF4EC", C["green"], tr("v_ok")
        body = f'<div style="font:600 14px {FONT};color:{C["green"]}">{_e(txt)}</div>'
    else:
        bg, bd = "#FDF1EA", C["orange"]
        body = (f'<div style="font:600 14px {FONT};color:{C["dark"]}">{_e(tr("v_att"))}</div>'
                + "".join(f'<div style="font:13px/1.5 {FONT};color:{C["ink"]}">• {_e(a)}</div>' for a in actions[:3]))
    return (f'<tr><td style="padding:12px 0 2px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0">'
            f'<tr><td style="background:{bg};border-left:4px solid {bd};padding:10px 14px">{body}</td></tr></table></td></tr>')


def actions_of(d):
    a = []
    if d["allowed"]:
        a.append(tr("a_allowed", n=fmt_n(d["allowed"])))
    if d["inc_open_high"]:
        a.append(tr("a_inc", n=fmt_n(d["inc_open_high"])))
    if d["at_risk"]:
        a.append(tr("a_risk", n=fmt_n(d["at_risk"])))
    if d["stale"]:
        a.append(tr("a_offline", n=fmt_n(d["stale"]), d=OFFLINE_DAYS))
    if d["outdated"]:
        a.append(tr("a_outdated", n=fmt_n(d["outdated"]), v=d["newest"]))
    if d["devs"]:
        dev, n = d["devs"].most_common(1)[0]
        if n >= 10:
            a.append(tr("a_repeat", dev=dev, n=fmt_n(n)))
    return a


def render_html(d, client_name, logo_src=None, lang="en"):
    report.set_lang(lang)
    L = norm_lang(lang)
    st = T[L]["states"]
    period = f'{fmt_d(d["start"])} – {fmt_d(d["end"] - 1)}'
    logo = report.report_logo(logo_src)
    actions = actions_of(d)
    summary = tr("summary", period=period, devices=fmt_n(len(d["devices"])), events=fmt_n(d["events"]), det=fmt_n(d["det"]),
                 det_dev=fmt_n(len(d["det_devices"])), stopped=fmt_n(d["stopped"]), stopped_pct=fmt_pct(d["stopped"], d["det"]))
    summary += tr("summary_inc", new=fmt_n(d["inc_new"]), open=fmt_n(d["inc_open"]))
    days = []
    cur = datetime.fromtimestamp(d["start"]).date()
    last = datetime.fromtimestamp(d["end"] - 1).date()
    while cur <= last:
        days.append(cur)
        cur = cur.fromordinal(cur.toordinal() + 1)
    day_lbl = (lambda x: x.strftime("%d.%m.")) if L == "hr" else (lambda x: f"{x.day} {report.MONTHS_EN[x.month - 1]}")
    parts = [
        _section(tr("s1")),
        _verdict(actions),
        _p(summary),
        _kpis([(tr("k_dev"), fmt_n(len(d["devices"])), tr("sub_online", n=fmt_n(d["online"])), C["primary"]),
               (tr("k_det"), fmt_n(d["det"]), "", C["accent"]),
               (tr("k_stop"), fmt_n(d["stopped"]), fmt_pct(d["stopped"], d["det"]), C["green"]),
               (tr("k_allowed"), fmt_n(d["allowed"]), fmt_pct(d["allowed"], d["det"]), "#B42318" if d["allowed"] else C["green"]),
               (tr("k_inc"), fmt_n(d["inc_open"]), tr("sub_new", n=fmt_n(d["inc_new"])), C["orange"])]),
        _section(tr("s2")),
        _h(tr("by_day")),
        _bars([(day_lbl(x), d["per_day"].get(x, 0), "day") for x in days], 0, lambda k: C["accent"]),
        _h(tr("by_sev")),
        _table([tr("h_sev"), tr("h_events"), tr("h_share")],
               [(SEV[s], fmt_n(d["sev"].get(s, 0)), fmt_pct(d["sev"].get(s, 0), d["events"])) for s in (6, 5, 4, 3, 2, 1)
                if d["sev"].get(s) or s <= 5]),
        _h(tr("top_threats")),
        _table([tr("h_threat"), tr("h_det"), tr("h_dev")],
               [(n, fmt_n(c), fmt_n(len(d["threat_devs"][n]))) for n, c in d["threats"].most_common(10)]),
    ]
    if d["allowed_rows"]:
        parts += [_h(tr("allowed_t")),
                  _table([tr("h_time"), tr("h_device"), tr("h_user"), tr("h_threat"), tr("h_file")],
                         [(fmt_short_dt(r["ts"]), r["device_name"], report._short(report.p_user(r["user_name"]), 28), r["threat_name"],
                           report._short(r["file_name"] or report.p_path(r["file_path"]), 36)) for r in d["allowed_rows"][:15]],
                         align_left=5, small=True, nowrap=(0,)),
                  _p(tr("allowed_note"), 12, C["muted"], "6px 0 0")]
    parts.append(_section(tr("s3")))
    if d["incidents"]:
        parts += [_table([tr("h_ref"), tr("h_created"), tr("h_summary"), tr("h_sev"), tr("h_state"), tr("h_devices")],
                         [(r["ref"] or "-", fmt_short_dt(r["created"]) if r["created"] else "-", report._short(r["summary"], 48),
                           SEV.get(r["severity_id"], "-"), st.get(r["state_id"], "-"), report._short(", ".join(r["device_names"]), 30))
                          for r in d["incidents"][:20]], align_left=6, small=True, nowrap=(1,)),
                  _p(tr("inc_note"), 12, C["muted"], "6px 0 0")]
    else:
        parts.append(_p(tr("inc_none")))
    parts += [
        _section(tr("s4")),
        _h(tr("top_devs")),
        _table([tr("h_device"), tr("h_user"), tr("h_det"), tr("h_maxsev"), tr("h_last")],
               [(dn, report._short(report.p_user(d["dev_user"].get(dn, "-")), 30), fmt_n(n), SEV.get(d["dev_max"][dn], "-"), fmt_short_dt(d["dev_last"][dn]))
                for dn, n in d["devs"].most_common(10)], align_left=2),
        _h(tr("top_users")),
        _table([tr("h_user"), tr("h_det")], [(report.p_user(u), fmt_n(n)) for u, n in d["users"].most_common(10)]),
    ]
    parts += [_section(tr("s5")),
              _p(tr("health_intro", total=fmt_n(len(d["devices"])), online=fmt_n(d["online"]), offline=fmt_n(d["offline"]),
                    risk=fmt_n(d["at_risk"]), outdated=fmt_n(d["outdated"]), newest=d["newest"]))]
    if d["issues"]:
        def issue(x):
            p = []
            if x["risk"]:
                p.append(tr("i_risk"))
            if x["stale"]:
                p.append(tr("i_offline", d=x["off_days"]))
            if x["old"]:
                p.append(tr("i_outdated"))
            return ", ".join(p)
        parts.append(_table([tr("h_device"), tr("h_os"), tr("h_agent"), tr("h_seen"), tr("h_issue")],
                            [(x["name"], x["os"] or "-", x["agent_ver"] or "-", fmt_short_dt(x["last_seen"]) if x["last_seen"] else "-", issue(x))
                             for x in d["issues"][:25]], align_left=5, small=True, nowrap=(3,)))
    else:
        parts.append(_p(tr("health_none")))
    parts += [_h(tr("os_t")), _table([tr("h_os"), tr("h_dev")], [(o, fmt_n(n)) for o, n in d["os"]])]
    parts.append(_section(tr("s6")))
    if actions:
        parts.append("".join(_p(f"{i}. {a}", 13, pad="6px 0 0") for i, a in enumerate(actions, 1)))
    else:
        parts.append(_p(tr("a_none")))
    return f"""<!doctype html>
<html lang="{L}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>{tr("title")} {period}</title>
<style>@page {{ size: A4; margin: 14mm 12mm; }} @media print {{ body, .outer {{ background:#fff !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }} .outer > tbody > tr > td {{ padding:0 !important; }} .sheet {{ width:100% !important; max-width:none !important; }} }}</style>
</head>
<body style="margin:0;padding:0;background:#F4F6F9">
<table class="outer" role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#F4F6F9"><tr><td align="center" style="padding:16px 8px">
<table class="sheet" role="presentation" width="680" cellpadding="0" cellspacing="0" style="max-width:680px;width:100%;background:#fff">
<tr><td style="background:#fff;padding:18px 24px 14px;border-bottom:4px solid {C["primary"]}">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>
    <td>{logo}</td>
    <td align="right" style="font:13px {FONT};color:{C["dark"]}">{tr("title")}<br><b>{period}</b></td>
  </tr></table></td></tr>
<tr><td style="padding:20px 24px 4px">
  <div style="font:600 22px {FONT};color:{C["dark"]}">{tr("headline")}</div>
  <div style="font:13px {FONT};color:{C["muted"]};padding-top:4px">{tr("client")}: {_e(client_name)} · {tr("tenants")}: {_e(", ".join(d["tenants"]) or "-")} · {tr("source")}: Symantec Endpoint Security</div>
</td></tr>
<tr><td style="padding:0 24px 8px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0">{"".join(parts)}</table></td></tr>
<tr><td style="padding:16px 24px;border-top:1px solid {C["light"]};font:11.5px {FONT};color:{C["muted"]}">
  {_e(tr("footer", when=fmt_dt(d["generated"])))}<br>{_e(report.tr("pseudo_note")) + "<br>" if report.pseudo_on() else ""}{_e(branding.footer())}
</td></tr>
</table></td></tr></table>
</body></html>"""


def generate(ctl, client, start, end, pdf=False, logo_src=None, ses_ids=None, html_file=True, lang="en", pseudo=False):
    """client = row from the client table. Returns (data, html, html_path_or_None, pdf_path_or_None)."""
    lang = norm_lang(lang)
    d = build(ctl, client["id"], start, end, ses_ids)
    report.set_pseudo(pseudo)
    try:
        body = render_html(d, client["name"], logo_src if logo_src is not None else report.logo_data_uri(report.load_cfg()), lang)
    finally:
        report.set_pseudo(False)
    out_dir = os.path.join(report.REPORT_DIR, client["id"])
    os.makedirs(out_dir, exist_ok=True)
    name = f"{T[lang]['file']}_{client['id']}_{datetime.fromtimestamp(start):%Y%m%d}-{datetime.fromtimestamp(end - 1):%Y%m%d}"
    html_path = os.path.join(out_dir, name + ".html")
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(body)
    pdf_path = report.html_to_pdf(html_path, os.path.join(out_dir, name + ".pdf")) if pdf else None
    if not html_file:
        os.remove(html_path)
        html_path = None
    return d, body, html_path, pdf_path


def subject_for(client_name, d, lang="en"):
    report.set_lang(lang)
    return f'{tr("title")} – {client_name} – {fmt_d(d["start"])} – {fmt_d(d["end"] - 1)}'


def main():
    ap = argparse.ArgumentParser(description="Symantec Endpoint Security report")
    ap.add_argument("--client", required=True, help="client ID")
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--from", dest="date_from", help="start, DD.MM.YYYY")
    ap.add_argument("--to", dest="date_to", help="end (inclusive), DD.MM.YYYY")
    ap.add_argument("--pdf", action="store_true")
    ap.add_argument("--lang", choices=report.LANGS, default="en")
    args = ap.parse_args()
    start, end = report.period_from_args(args)
    ctl = tenants.control()
    c = tenants.get_client(ctl, args.client)
    if not c:
        raise SystemExit(f"Client '{args.client}' does not exist.")
    d, _, html_path, pdf_path = generate(ctl, c, start, end, args.pdf, lang=args.lang)
    print(f"Report {fmt_d(start)} – {fmt_d(end - 1)}: {fmt_n(d['det'])} detections, {fmt_n(len(d['devices']))} devices")
    print(f"HTML: {html_path}")
    if pdf_path:
        print(f"PDF:  {pdf_path}")


if __name__ == "__main__":
    main()
