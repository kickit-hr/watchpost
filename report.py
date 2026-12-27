"""Generates the Email Security.cloud security report (HTML for the email body, PDF as attachment).

    python report.py --tenant acme         # last 7 days -> reports\\acme\\
    python report.py --tenant acme --days 30
    python report.py --from 01.11.2026 --to 30.11.2026
    python report.py --pdf                   # also PDF (Microsoft Edge/Chromium headless, A4)

Figures come from the local database (esc_db). Language: --lang en (default) or hr; date arguments are always DD.MM.YYYY.
"""
import argparse
import base64
import html
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from collections import Counter
from datetime import datetime, timedelta

import branding
import esc_db
import tenants
from wpenv import env

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORT_DIR = env("REPORT_DIR") or os.path.join(BASE_DIR, "reports")

# Neutral Watchpost palette; "primary" is replaced per organisation from branding.py.
C = {"primary": "#1E293B", "dark": "#0F172A", "accent": "#475569", "orange": "#D97706", "green": "#196B24",
     "light": "#E8E8E8", "ink": "#1F2933", "muted": "#5F6B7A"}
FONT = "'Arial Narrow','Liberation Sans Narrow',Arial,Helvetica,sans-serif"
CAT_COLOR = {"Malware": "#B42318", "Phishing/BEC": C["orange"], "Spam": "#B08800", "Policy": "#6941C6",
             "Other": C["muted"], "Clean": C["green"]}
BLOCK_WORDS = ("block", "quarantin", "reject", "delete", "drop", "isolat", "redirect", "bounce")


def load_cfg():
    path = os.path.join(BASE_DIR, "config.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    return {}


# ---------------- language (en default, hr) ----------------
LANGS = ("en", "hr")
_ctx = threading.local()
MONTHS_EN = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def norm_lang(v):
    return v if v in LANGS else "en"


def _lang():
    return getattr(_ctx, "lang", "en")


def set_lang(lang):
    _ctx.lang = norm_lang(lang)


# ---------------- pseudonymisation (GDPR art. 25 and 32) ----------------
# Per schedule: addresses and user names are masked, subjects hidden, user folders in file paths masked.
# Domains, counts, threat names and device names stay, so the report keeps its value for the client.

def set_pseudo(on):
    _ctx.pseudo = bool(on)


def pseudo_on():
    return getattr(_ctx, "pseudo", False)


def _mask(v):
    return (v[:1] + "***") if v else v


def p_addr(v):
    """a.smith@example.com -> a***@example.com"""
    if not pseudo_on() or not v:
        return v
    v = str(v)
    if "@" in v:
        local, dom = v.rsplit("@", 1)
        return f"{_mask(local)}@{dom}"
    return _mask(v)


def p_addrs(values):
    return [p_addr(x) for x in values]


def p_user(v):
    """DOMAIN\\john -> DOMAIN\\j***; john@example.com -> j***@example.com; john -> j***"""
    if not pseudo_on() or not v or v == "-":
        return v
    v = str(v)
    if "\\" in v:
        dom, name = v.rsplit("\\", 1)
        return f"{dom}\\{_mask(name)}"
    return p_addr(v)


def p_subject(v):
    return tr("hidden") if pseudo_on() and v else v


def p_path(v):
    """Masks the user folder in Windows, macOS and Linux paths."""
    if not pseudo_on() or not v:
        return v
    return re.sub(r"(?i)([\\/](?:users|home|documents and settings)[\\/])[^\\/]+", r"\1***", str(v))


T = {
    "en": {
        "summary": "In the period {period}, {total} messages were processed. {detected} ({detected_pct}) were detected as spam, "
                   "malware, phishing or policy violations, of which {blocked} were blocked or quarantined.",
        "summary2": " {malware} messages with malware and {phish} phishing or BEC attempts were stopped.",
        "s1": "1. Traffic overview", "s2": "2. Threats and spam", "s3": "4. Top senders and recipients",
        "s4": "5. Inbound mail authentication",
        "k_total": "Total messages", "k_in": "Inbound", "k_out": "Outbound", "k_clean": "Clean", "k_blocked": "Blocked",
        "h_type": "Type", "h_msgs": "Messages", "h_share": "Share", "h_name": "Name", "h_sender": "Sender",
        "h_recip": "Recipient", "h_check": "Check", "h_failed": "Failed", "h_share_in": "Share of inbound",
        "r_spam": "Spam", "r_malware": "Malware (viruses, malicious attachments)",
        "r_phish": "Phishing / impersonation (BEC)", "r_policy": "Content policies / DLP",
        "r_clicks": "Clicks on protected links (Click-time)", "high_risk": "{n} high risk",
        "top_malware": "Most common malware", "t_ext": "External senders (by message count)",
        "t_spam": "Spam senders (filtered)", "t_recips": "Recipients (by inbound message count)",
        "t_attacked": "Most attacked recipients (malware, phishing, policy)",
        "d_in": "inbound: ", "d_out": "outbound: ", "title": "Email Security report",
        "headline": "Email security and traffic", "client": "Client", "domains": "Domains", "source": "Source",
        "empty": "No data in this period.",
        "footer": "This report was generated automatically on {when} from Symantec Email Security.cloud Data Feeds API data. "
                  "Messages rejected during the SMTP conversation are not included in the feed.",
        "file": "ESC_report",
        "s_q": "3. Admin quarantine", "h_time": "Time", "h_subject": "Subject", "h_reason": "Reason", "h_age": "In quarantine",
        "q_intro": "In this period {n} messages were placed in admin quarantine (malware, phishing, policy).",
        "q_more": " The table shows the {shown} most recent.",
        "q_note": "“In quarantine” is the time since the message was quarantined until this report was generated. "
                  "The Data Feed does not report whether a message has since been released or deleted.",
        "q_none": "No messages were placed in admin quarantine in this period.",
        "d": "d", "h": "h", "min": "min",
        "hidden": "(hidden)", "pseudo_note": "Addresses, user names and subjects are pseudonymised in this report.",
    },
    "hr": {
        "summary": "U razdoblju {period} obrađeno je {total} poruka. Detektirano je {detected} ({detected_pct}) poruka sa spamom, "
                   "malwareom, phishingom ili kršenjem pravila, od čega je {blocked} blokirano ili stavljeno u karantenu.",
        "summary2": " Zaustavljeno je {malware} poruka s malwareom i {phish} pokušaja phishinga ili BEC prijevare.",
        "s1": "1. Pregled prometa", "s2": "2. Prijetnje i spam", "s3": "4. Top pošiljatelji i primatelji",
        "s4": "5. Autentikacija dolazne pošte",
        "k_total": "Ukupno poruka", "k_in": "Dolazno", "k_out": "Odlazno", "k_clean": "Čisto", "k_blocked": "Blokirano",
        "h_type": "Vrsta", "h_msgs": "Poruka", "h_share": "Udio", "h_name": "Naziv", "h_sender": "Pošiljatelj",
        "h_recip": "Primatelj", "h_check": "Provjera", "h_failed": "Neuspjelo", "h_share_in": "Udio dolaznih",
        "r_spam": "Spam", "r_malware": "Malware (virusi, zlonamjerni privici)",
        "r_phish": "Phishing / lažno predstavljanje (BEC)", "r_policy": "Pravila sadržaja / DLP",
        "r_clicks": "Klikovi na zaštićene linkove (Click-time)", "high_risk": "{n} visokog rizika",
        "top_malware": "Najčešći malware", "t_ext": "Vanjski pošiljatelji (po broju poruka)",
        "t_spam": "Pošiljatelji spama (filtrirano)", "t_recips": "Primatelji (po broju dolaznih poruka)",
        "t_attacked": "Najnapadaniji primatelji (malware, phishing, pravila)",
        "d_in": "dolazno: ", "d_out": "odlazno: ", "title": "Email Security izvještaj",
        "headline": "Sigurnost i promet e-pošte", "client": "Klijent", "domains": "Domene", "source": "Izvor",
        "empty": "Nema podataka u razdoblju.",
        "footer": "Izvještaj je generiran automatski {when} iz podataka Symantec Email Security.cloud Data Feeds API-ja. "
                  "Poruke odbijene tijekom SMTP razgovora nisu uključene u feed.",
        "file": "ESC_izvjestaj",
        "s_q": "3. Admin karantena", "h_time": "Vrijeme", "h_subject": "Predmet", "h_reason": "Razlog", "h_age": "U karanteni",
        "q_intro": "U razdoblju je u admin karantenu stavljeno {n} poruka (malware, phishing, pravila).",
        "q_more": " Tablica prikazuje {shown} najnovijih.",
        "q_note": "„U karanteni” je vrijeme od stavljanja poruke u karantenu do generiranja ovog izvještaja. "
                  "Data Feed ne javlja je li poruka u međuvremenu puštena ili obrisana.",
        "q_none": "U razdoblju nijedna poruka nije stavljena u admin karantenu.",
        "d": "d", "h": "h", "min": "min",
        "hidden": "(skriveno)", "pseudo_note": "Adrese, korisnička imena i predmeti poruka u ovom su izvještaju pseudonimizirani.",
    },
}
CAT_LABEL = {"en": {}, "hr": {"Other": "Ostalo", "Clean": "Čisto"}}


def tr(key, lang=None, **kw):
    s = T[norm_lang(lang or _lang())][key]
    return s.format(**kw) if kw else s


def cat_label(cat, lang=None):
    return CAT_LABEL[norm_lang(lang or _lang())].get(cat, cat)


def fmt_n(n):
    s = f"{int(n or 0):,}"
    return s.replace(",", ".") if _lang() == "hr" else s


def fmt_pct(part, total):
    v = part / total * 100 if total else 0
    return f"{v:.1f} %".replace(".", ",") if _lang() == "hr" else f"{v:.1f}%"


def fmt_d(ts):
    dt = datetime.fromtimestamp(ts)
    if _lang() == "hr":
        return dt.strftime("%d.%m.%Y")
    return f"{dt.day} {MONTHS_EN[dt.month - 1]} {dt.year}"


def fmt_short_dt(ts):
    dt = datetime.fromtimestamp(ts)
    return dt.strftime("%d.%m. %H:%M") if _lang() == "hr" else f"{dt.day} {MONTHS_EN[dt.month - 1]} {dt:%H:%M}"


def fmt_age(sec):
    sec = max(0, int(sec))
    d, h, m = sec // 86400, sec % 86400 // 3600, sec % 3600 // 60
    if d:
        return f"{d} {tr('d')} {h} {tr('h')}"
    if h:
        return f"{h} {tr('h')} {m} {tr('min')}"
    return f"{m} {tr('min')}"


def _short(v, n=60):
    v = str(v or "")
    return v if len(v) <= n else v[:n - 1] + "…"


def fmt_dt(ts):
    dt = datetime.fromtimestamp(ts)
    if _lang() == "hr":
        return dt.strftime("%d.%m.%Y. u %H:%M")
    return f"{fmt_d(ts)} at {dt:%H:%M}"


def domain_of(addr):
    return addr.rsplit("@", 1)[-1].lower().strip(">") if addr and "@" in addr else ""


def own_rcpts(env_to, own):
    """Recipients of an inbound message that belong to the tenant. One message can also be addressed to people in
    other organisations; those are left out. Without any known own recipient (own domain not entered) all stay."""
    addrs = [a.lower() for a in json.loads(env_to or "[]") if a]
    mine = [a for a in addrs if any(domain_of(a) == d or domain_of(a).endswith("." + d) for d in own)]
    return mine or addrs


def is_blocked(action):
    a = (action or "").lower()
    return any(w in a for w in BLOCK_WORDS)


def _dom_set(v):
    return None if v is None else {x.lower() for x in v}


def build(con, start, end, own_domains, in_domains=None, out_domains=None):
    """in_domains: inbound mail to these domains (recipients); out_domains: outbound mail from these domains
    (sender). None = all, empty list = that direction is left out."""
    rows = con.execute("""SELECT x_msg_ref, is_outbound, env_from, env_to, category, action, spf, dkim, dmarc
                          FROM message WHERE ts >= ? AND ts < ?""", (start, end)).fetchall()
    ind, outd = _dom_set(in_domains), _dom_set(out_domains)
    if ind is not None or outd is not None:
        def keep(r):
            if r["is_outbound"]:
                return outd is None or domain_of(r["env_from"]) in outd
            return ind is None or any(domain_of(a) in ind for a in json.loads(r["env_to"] or "[]"))
        rows = [r for r in rows if keep(r)]
    refs = {r["x_msg_ref"] for r in rows}
    total = len(rows)
    inbound = [r for r in rows if not r["is_outbound"]]
    cats = Counter(r["category"] for r in rows)
    detected = [r for r in rows if r["category"] != "Clean"]
    blocked = sum(1 for r in detected if is_blocked(r["action"]))

    ext_senders, spam_senders, threat_senders, recips, attacked = Counter(), Counter(), Counter(), Counter(), Counter()
    for r in inbound:
        sender = (r["env_from"] or "").lower()
        if domain_of(sender) not in own_domains:
            ext_senders[sender] += 1
        if r["category"] == "Spam":
            spam_senders[sender] += 1
        if r["category"] in ("Malware", "Phishing/BEC"):
            threat_senders[domain_of(sender)] += 1
        for a in own_rcpts(r["env_to"], own_domains):
            recips[a] += 1
            if r["category"] in ("Malware", "Phishing/BEC", "Policy"):
                attacked[a] += 1

    auth = {k: sum(1 for r in inbound if (r[k] or "").lower() in ("fail", "softfail", "permerror")) for k in ("spf", "dkim", "dmarc")}
    click_rows = con.execute("SELECT recipient, risk FROM click_event WHERE ts >= ? AND ts < ?", (start, end)).fetchall()
    if ind is not None:
        click_rows = [c for c in click_rows if domain_of(c["recipient"]) in ind]
    clicks = (len(click_rows), sum(1 for c in click_rows if (c["risk"] or 0) >= 7))
    mal = Counter(m["malware_name"] for m in con.execute(
        """SELECT x_msg_ref, malware_name FROM incident WHERE ts >= ? AND ts < ? AND malware_name IS NOT NULL""",
        (start, end)) if m["x_msg_ref"] in refs)
    malware = [{"malware_name": k, "n": n} for k, n in mal.most_common(5)]
    quarantine = admin_quarantine(con, start, end, refs)
    return {
        "start": start, "end": end, "own_domains": own_domains,
        "in_domains": sorted(ind) if ind is not None else None, "out_domains": sorted(outd) if outd is not None else None, "total": total, "inbound": len(inbound),
        "outbound": total - len(inbound), "clean": cats.get("Clean", 0), "detected": len(detected), "blocked": blocked,
        "cats": cats, "clicks": clicks[0] or 0, "clicks_high": clicks[1] or 0, "auth": auth,
        "top_ext": ext_senders.most_common(5), "top_spam": spam_senders.most_common(5),
        "top_threat_domains": threat_senders.most_common(5), "top_recips": recips.most_common(5),
        "top_attacked": attacked.most_common(5), "malware": [(m["malware_name"], m["n"]) for m in malware],
        "quarantine": quarantine, "generated": int(time.time()),
    }


QUARANTINE_LIMIT = 50


def admin_quarantine(con, start, end, refs=None):
    """Messages in admin quarantine (malware, phishing, policy or AV Quarantine PEN ID) in the period, newest first.
    The Data Feed does not report release/deletion, so age = time from quarantine until the report is generated."""
    pen = "NULLIF(NULLIF(CAST(json_extract(r.payload, '$.emailInfo.avQuarantinePenId') AS TEXT), ''), '0')"
    rows = con.execute(f"""
        SELECT m.x_msg_ref, m.ts, m.env_from, m.env_to, m.subject, m.category, m.action, {pen} pen_id,
               (SELECT COALESCE(i.verdict, i.security_service, '') || CASE WHEN i.malware_name IS NOT NULL THEN ' (' || i.malware_name || ')' ELSE '' END
                  FROM incident i WHERE i.x_msg_ref=m.x_msg_ref ORDER BY lower(i.action) LIKE '%quarantin%' DESC LIMIT 1) reason
        FROM message m LEFT JOIN raw_event r ON r.id=m.raw_id
        WHERE m.ts >= ? AND m.ts < ?
          AND (lower(COALESCE(m.action,'')) LIKE '%quarantin%'
               OR EXISTS (SELECT 1 FROM incident i WHERE i.x_msg_ref=m.x_msg_ref AND lower(i.action) LIKE '%quarantin%')
               OR {pen} IS NOT NULL)
          AND ({pen} IS NOT NULL OR m.category IN ('Malware','Phishing/BEC','Policy'))
        ORDER BY m.ts DESC""", (start, end)).fetchall()
    if refs is not None:
        rows = [x for x in rows if x["x_msg_ref"] in refs]
    return {"total": len(rows), "by_cat": Counter(x["category"] for x in rows),
            "rows": [dict(x) for x in rows[:QUARANTINE_LIMIT]]}


# ---------------- HTML (tables, inline styles: works in Outlook) ----------------

def _e(s):
    return html.escape(str(s if s is not None else ""))


def _section(title):
    return (f'<tr><td style="padding:22px 0 8px;font:600 17px {FONT};color:{C["primary"]};'
            f'border-bottom:2px solid {C["primary"]}">{_e(title)}</td></tr>')


def _kpis(items):
    cells = "".join(
        f'<td width="{100 // len(items)}%" style="padding:6px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
        f'style="border:1px solid {C["light"]};border-top:4px solid {col}"><tr><td style="padding:10px 12px">'
        f'<div style="font:600 22px {FONT};color:{C["dark"]}">{_e(v)}</div>'
        f'<div style="font:12px {FONT};color:{C["muted"]}">{_e(lbl)}</div>'
        f'<div style="font:12px {FONT};color:{C["dark"]};min-height:15px">{_e(sub)}</div></td></tr></table></td>'
        for lbl, v, sub, col in items)
    return f'<tr><td><table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>{cells}</tr></table></td></tr>'


def _table(headers, rows, empty=None, align_left=1, small=False, nowrap=()):
    empty = empty or tr("empty")
    al = lambda i: "left" if i < align_left else "right"
    th = "".join(f'<th align="{al(i)}" style="padding:6px {6 if small else 8}px;background:{C["accent"]};color:#fff;'
                 f'font:600 12px {FONT};{"white-space:nowrap;" if i in nowrap else ""}">{_e(h)}</th>' for i, h in enumerate(headers))
    if not rows:
        body = f'<tr><td colspan="{len(headers)}" style="padding:8px;font:13px {FONT};color:{C["muted"]}">{_e(empty)}</td></tr>'
    else:
        body = "".join(
            "<tr>" + "".join(f'<td align="{al(i)}" style="padding:{5 if small else 6}px {6 if small else 8}px;border-bottom:1px solid {C["light"]};'
                             f'font:{11.5 if small else 13}px {FONT};{"white-space:nowrap;" if i in nowrap else ""}color:{C["ink"]};{"background:#F6F8FA;" if n % 2 else ""}">{_e(c)}</td>'
                             for i, c in enumerate(r)) + "</tr>"
            for n, r in enumerate(rows))
    return (f'<tr><td style="padding-top:8px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
            f'style="border-collapse:collapse">{"<tr>" + th + "</tr>"}{body}</table></td></tr>')


def _bar_rows(d):
    total = d["total"] or 1
    out = []
    for cat in esc_db.CATEGORY_ORDER:
        n = d["cats"].get(cat, 0)
        w = max(1, round(n / total * 100)) if n else 0
        out.append(
            f'<tr><td width="28%" style="padding:4px 0;font:13px {FONT};color:{C["ink"]}">{_e(cat_label(cat))}</td>'
            f'<td style="padding:4px 8px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>'
            + (f'<td width="{w}%" style="background:{CAT_COLOR[cat]};height:12px;font-size:0;line-height:0">&nbsp;</td>' if n else '')
            + f'<td style="background:{C["light"]};height:12px;font-size:0;line-height:0">&nbsp;</td></tr></table></td>'
            f'<td width="22%" align="right" style="font:13px {FONT};color:{C["ink"]}">{fmt_n(n)} ({fmt_pct(n, d["total"])})</td></tr>')
    return f'<tr><td style="padding-top:8px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0">{"".join(out)}</table></td></tr>'


def report_logo(logo_src):
    """Report header: the organisation's logo or its name (default "Watchpost")."""
    b = branding.get()
    C["primary"] = b["primary"]
    name = branding.display_name(b)
    if logo_src:
        return f'<img src="{_e(logo_src)}" alt="{_e(name)}" height="40" style="display:block;border:0;height:40px;width:auto">'
    return f'<span style="font:700 22px {FONT};color:{C["primary"]};letter-spacing:.5px">{_e(name)}</span>'


def render_html(d, client_name="", logo_src=None, lang="en"):
    set_lang(lang)
    L = norm_lang(lang)
    period = f'{fmt_d(d["start"])} – {fmt_d(d["end"] - 1)}'
    cats = d["cats"]
    logo = report_logo(logo_src)
    summary = tr("summary", period=period, total=fmt_n(d["total"]), detected=fmt_n(d["detected"]),
                 detected_pct=fmt_pct(d["detected"], d["total"]), blocked=fmt_n(d["blocked"]))
    if cats.get("Malware") or cats.get("Phishing/BEC"):
        summary += tr("summary2", malware=fmt_n(cats.get("Malware", 0)), phish=fmt_n(cats.get("Phishing/BEC", 0)))
    parts = [
        _section(tr("s1")),
        f'<tr><td style="padding:10px 0 4px;font:14px/1.5 {FONT};color:{C["ink"]}">{_e(summary)}</td></tr>',
        _kpis([(tr("k_total"), fmt_n(d["total"]), "", C["primary"]),
               (tr("k_in"), fmt_n(d["inbound"]), fmt_pct(d["inbound"], d["total"]), C["accent"]),
               (tr("k_out"), fmt_n(d["outbound"]), fmt_pct(d["outbound"], d["total"]), C["accent"]),
               (tr("k_clean"), fmt_n(d["clean"]), fmt_pct(d["clean"], d["total"]), C["green"]),
               (tr("k_blocked"), fmt_n(d["blocked"]), fmt_pct(d["blocked"], d["total"]), C["orange"])]),
        _section(tr("s2")),
        _bar_rows(d),
        _table([tr("h_type"), tr("h_msgs"), tr("h_share")], [
            (tr("r_spam"), fmt_n(cats.get("Spam", 0)), fmt_pct(cats.get("Spam", 0), d["total"])),
            (tr("r_malware"), fmt_n(cats.get("Malware", 0)), fmt_pct(cats.get("Malware", 0), d["total"])),
            (tr("r_phish"), fmt_n(cats.get("Phishing/BEC", 0)), fmt_pct(cats.get("Phishing/BEC", 0), d["total"])),
            (tr("r_policy"), fmt_n(cats.get("Policy", 0)), fmt_pct(cats.get("Policy", 0), d["total"])),
            (tr("r_clicks"), fmt_n(d["clicks"]), tr("high_risk", n=fmt_n(d["clicks_high"]))),
        ]),
    ]
    if d["malware"]:
        parts += [f'<tr><td style="padding:14px 0 0;font:600 14px {FONT};color:{C["dark"]}">{_e(tr("top_malware"))}</td></tr>',
                  _table([tr("h_name"), tr("h_msgs")], [(m, fmt_n(n)) for m, n in d["malware"]])]
    q = d.get("quarantine") or {"total": 0, "rows": [], "by_cat": {}}
    parts.append(_section(tr("s_q")))
    if q["total"]:
        intro = tr("q_intro", n=fmt_n(q["total"])) + (tr("q_more", shown=fmt_n(len(q["rows"]))) if q["total"] > len(q["rows"]) else "")
        parts += [
            f'<tr><td style="padding:10px 0 4px;font:14px/1.5 {FONT};color:{C["ink"]}">{_e(intro)}</td></tr>',
            _table([tr("h_time"), tr("h_sender"), tr("h_recip"), tr("h_subject"), tr("h_reason"), tr("h_age")],
                   [(fmt_short_dt(x["ts"]), _short(p_addr(x["env_from"]), 40),
                     _short(", ".join(p_addrs(json.loads(x["env_to"] or "[]"))), 40), _short(p_subject(x["subject"]), 50),
                     _short(x["reason"] or x["action"] or cat_label(x["category"]), 40), fmt_age(d["generated"] - x["ts"]))
                    for x in q["rows"]], align_left=5, small=True, nowrap=(0, 5)),
            f'<tr><td style="padding:6px 0 0;font:12px/1.45 {FONT};color:{C["muted"]}">{_e(tr("q_note"))}</td></tr>',
        ]
    else:
        parts.append(f'<tr><td style="padding:10px 0 4px;font:14px/1.5 {FONT};color:{C["ink"]}">{_e(tr("q_none"))}</td></tr>')
    parts += [
        _section(tr("s3")),
        f'<tr><td style="padding:12px 0 0;font:600 14px {FONT};color:{C["dark"]}">{_e(tr("t_ext"))}</td></tr>',
        _table([tr("h_sender"), tr("h_msgs")], [(p_addr(s), fmt_n(n)) for s, n in d["top_ext"]]),
        f'<tr><td style="padding:14px 0 0;font:600 14px {FONT};color:{C["dark"]}">{_e(tr("t_spam"))}</td></tr>',
        _table([tr("h_sender"), tr("h_msgs")], [(p_addr(s), fmt_n(n)) for s, n in d["top_spam"]]),
        f'<tr><td style="padding:14px 0 0;font:600 14px {FONT};color:{C["dark"]}">{_e(tr("t_recips"))}</td></tr>',
        _table([tr("h_recip"), tr("h_msgs")], [(p_addr(s), fmt_n(n)) for s, n in d["top_recips"]]),
        f'<tr><td style="padding:14px 0 0;font:600 14px {FONT};color:{C["dark"]}">{_e(tr("t_attacked"))}</td></tr>',
        _table([tr("h_recip"), tr("h_msgs")], [(p_addr(s), fmt_n(n)) for s, n in d["top_attacked"]]),
        _section(tr("s4")),
        _table([tr("h_check"), tr("h_failed"), tr("h_share_in")], [
            ("SPF", fmt_n(d["auth"]["spf"]), fmt_pct(d["auth"]["spf"], d["inbound"])),
            ("DKIM", fmt_n(d["auth"]["dkim"]), fmt_pct(d["auth"]["dkim"], d["inbound"])),
            ("DMARC", fmt_n(d["auth"]["dmarc"]), fmt_pct(d["auth"]["dmarc"], d["inbound"])),
        ]),
    ]
    if d.get("in_domains") is not None or d.get("out_domains") is not None:
        parts_d = []
        if d.get("in_domains") is not None:
            parts_d.append(tr("d_in") + (", ".join(d["in_domains"]) or "-"))
        if d.get("out_domains") is not None:
            parts_d.append(tr("d_out") + (", ".join(d["out_domains"]) or "-"))
        domains = "; ".join(parts_d)
    else:
        domains = ", ".join(d["own_domains"]) or "-"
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
  <div style="font:13px {FONT};color:{C["muted"]};padding-top:4px">{tr("client")}: {_e(client_name)} · {tr("domains")}: {_e(domains)} · {tr("source")}: Symantec Email Security.cloud</div>
</td></tr>
<tr><td style="padding:0 24px 8px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0">{"".join(parts)}</table></td></tr>
<tr><td style="padding:16px 24px;border-top:1px solid {C["light"]};font:11.5px {FONT};color:{C["muted"]}">
  {_e(tr("footer", when=fmt_dt(d["generated"])))}<br>{_e(tr("pseudo_note")) + "<br>" if pseudo_on() else ""}{_e(branding.footer())}
</td></tr>
</table></td></tr></table>
</body></html>"""


def period_from_args(args):
    if args.date_from:
        start = datetime.strptime(args.date_from, "%d.%m.%Y")
        end = datetime.strptime(args.date_to, "%d.%m.%Y") + timedelta(days=1) if args.date_to else datetime.now()
    else:
        today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        end = today
        start = today - timedelta(days=args.days)
    return int(start.timestamp()), int(end.timestamp())


def find_edge():
    for p in (env("BROWSER"),os.path.expandvars(r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"),
              os.path.expandvars(r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"),
              shutil.which("msedge"), shutil.which("chromium"), shutil.which("google-chrome")):
        if p and os.path.exists(p):
            return p
    return None


PDF_ERROR = ""  # reason for the last failed PDF (for schedule status and log)


def html_to_pdf(html_path, pdf_path):
    """HTML -> PDF via Edge/Chromium headless. Returns the path or None (reason in PDF_ERROR)."""
    global PDF_ERROR
    PDF_ERROR = ""
    browser = find_edge()
    if not browser:
        PDF_ERROR = "no Edge/Chromium"
        print("PDF skipped: Microsoft Edge/Chromium not found.")
        return None
    # Own temporary profile: in the container the user has no writable HOME, so Chromium would fail
    # ("Failed to create headless user data directory").
    profile = tempfile.mkdtemp(prefix="watchpost-chromium-")
    child_env = dict(os.environ, HOME=profile, XDG_CONFIG_HOME=profile, XDG_CACHE_HOME=profile)
    args = [browser, "--headless", "--disable-gpu", "--no-pdf-header-footer", "--no-first-run",
            "--disable-crash-reporter", f"--user-data-dir={profile}"]
    if env("CHROMIUM_NO_SANDBOX") == "1":  # inside a Docker container
        args += ["--no-sandbox", "--disable-dev-shm-usage"]
    try:
        r = subprocess.run(args + [f"--print-to-pdf={pdf_path}", "file:///" + html_path.replace("\\", "/").lstrip("/")],
                           check=False, timeout=120, capture_output=True, env=child_env)
        if not os.path.exists(pdf_path):
            err = (r.stderr or b"").decode(errors="replace").strip().splitlines()
            PDF_ERROR = f"Chromium exit code {r.returncode}: {err[-1][:200] if err else '-'}"
    except (OSError, subprocess.TimeoutExpired) as e:
        PDF_ERROR = f"Chromium: {e}"
    finally:
        shutil.rmtree(profile, ignore_errors=True)
    return pdf_path if os.path.exists(pdf_path) else None


def logo_data_uri(cfg):
    return branding.logo_data_uri(cfg)


def generate(t, start, end, pdf=False, logo_src=None, in_domains=None, out_domains=None, html_file=True, lang="en",
             pseudo=False):
    """t = tenant row from tenants. Returns (data, html, html_path_or_None, pdf_path_or_None)."""
    cfg = load_cfg()
    con = tenants.connect_tenant(t)
    own = json.loads(t["own_domains"] or "[]")
    d = build(con, start, end, own, in_domains, out_domains)
    con.close()
    lang = norm_lang(lang)
    set_pseudo(pseudo)
    try:
        body = render_html(d, t["name"], logo_src if logo_src is not None else logo_data_uri(cfg), lang)
    finally:
        set_pseudo(False)
    out_dir = os.path.join(REPORT_DIR, t["id"])
    os.makedirs(out_dir, exist_ok=True)
    name = f"{tr('file', lang)}_{t['id']}_{datetime.fromtimestamp(start):%Y%m%d}-{datetime.fromtimestamp(end - 1):%Y%m%d}"
    html_path = os.path.join(out_dir, name + ".html")
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(body)
    pdf_path = html_to_pdf(html_path, os.path.join(out_dir, name + ".pdf")) if pdf else None
    if not html_file:
        os.remove(html_path)
        html_path = None
    return d, body, html_path, pdf_path


def period_range(kind, days=7, now=None):
    """kind: days (last N full days), prev_week (previous Mon-Sun), prev_month (previous calendar month)."""
    today = (now or datetime.now()).replace(hour=0, minute=0, second=0, microsecond=0)
    if kind == "prev_week":
        end = today - timedelta(days=today.weekday())
        start = end - timedelta(days=7)
    elif kind == "prev_month":
        end = today.replace(day=1)
        start = (end - timedelta(days=1)).replace(day=1)
    else:
        end = today
        start = today - timedelta(days=max(1, int(days)))
    return int(start.timestamp()), int(end.timestamp())


def main():
    ap = argparse.ArgumentParser(description="Email Security.cloud report")
    ap.add_argument("--tenant", required=True, help="tenant ID")
    ap.add_argument("--days", type=int, default=7, help="last N full days (default 7)")
    ap.add_argument("--from", dest="date_from", help="start, DD.MM.YYYY")
    ap.add_argument("--to", dest="date_to", help="end (inclusive), DD.MM.YYYY")
    ap.add_argument("--pdf", action="store_true", help="also create a PDF (Edge/Chromium headless)")
    ap.add_argument("--lang", choices=LANGS, default="en", help="report language (default en)")
    args = ap.parse_args()
    start, end = period_from_args(args)
    t = tenants.get(tenants.control(), args.tenant)
    if not t:
        raise SystemExit(f"Tenant '{args.tenant}' does not exist.")
    d, _, html_path, pdf_path = generate(t, start, end, args.pdf, lang=args.lang)
    print(f"Report {fmt_d(start)} – {fmt_d(end - 1)}: {fmt_n(d['total'])} messages")
    print(f"HTML: {html_path}")
    if pdf_path:
        print(f"PDF:  {pdf_path}")


if __name__ == "__main__":
    main()
