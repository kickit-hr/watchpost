"""Izvršavanje zakazanih izvještaja (tablica report_job u kontrolnoj bazi).

Lokalno ga pokreće server.py u pozadinskoj niti (dok je sučelje upaljeno).
U Dockeru isti kod vrti zaseban servis 'worker':  python scheduler.py --loop
(uz to dohvaća podatke prema učestalosti zadanoj po klijentu; WATCHPOST_COLLECT_EVERY=0 to isključuje).
Slanje e-mailom (mailer.py: SMTP ili M365) radi samo kad je u Postavke > Slanje maila uključeno automatsko slanje.
"""
import argparse
import json
import os
import threading
import time

import esc_collector
import mailer
import report
import ses_collector
import ses_report
import tenants
from wpenv import env

CHECK_EVERY = 60  # s


def run_job(ctl, job, manual=False, send_mail=None):
    """Generira izvještaj za jedan raspored. send_mail: None = prema mail.enabled, True = pošalji (ručno),
    False = ne šalji. Vraća (status, [datoteke])."""
    if (job["kind"] if "kind" in job.keys() else "esc") == "ses":
        return run_ses_job(ctl, job, send_mail)
    t = tenants.get(ctl, job["tenant_id"])
    if t is None:
        return "klijent ne postoji", []
    if not manual and t["esc_user"] and t["esc_password_enc"]:
        # svježi podaci prije izvještaja
        res = esc_collector.collect_tenant(t)
        tenants.mark(ctl, t["id"], "collect", res)
    start, end = report.period_range(job["period_kind"], job["period_days"])
    ind = json.loads(job["in_domains"]) if job["in_domains"] else None
    outd = json.loads(job["out_domains"]) if job["out_domains"] else None
    fmt = job["fmt"]
    lang = report.norm_lang(job["lang"] if "lang" in job.keys() else "en")
    d, body, html_path, pdf_path = report.generate(t, start, end, pdf=fmt in ("pdf", "both"),
                                                in_domains=ind, out_domains=outd, html_file=fmt in ("html", "both"), lang=lang)
    files = [p for p in (html_path, pdf_path) if p]
    status = f"{d['total']} poruka, {len(files)} datoteka"
    return _finish(job, status, files, fmt, pdf_path, body, mailer.subject_for(t["name"], d, lang), send_mail)


def run_ses_job(ctl, job, send_mail=None):
    """Symantec Endpoint izvještaj po klijentu (svi njegovi SES tenanti). Podaci su svježi jer SES kolektor radi stalno."""
    c = tenants.get_client(ctl, job["client_id"] or "")
    if c is None:
        return "klijent ne postoji", []
    start, end = report.period_range(job["period_kind"], job["period_days"])
    fmt, lang = job["fmt"], report.norm_lang(job["lang"] or "en")
    d, body, html_path, pdf_path = ses_report.generate(ctl, c, start, end, pdf=fmt in ("pdf", "both"),
                                                       html_file=fmt in ("html", "both"), lang=lang)
    files = [p for p in (html_path, pdf_path) if p]
    status = f"{d['det']} detekcija, {len(d['devices'])} uređaja, {len(files)} datoteka"
    return _finish(job, status, files, fmt, pdf_path, body, ses_report.subject_for(c["name"], d, lang), send_mail)


def _finish(job, status, files, fmt, pdf_path, body, subject, send_mail):
    if fmt in ("pdf", "both") and not pdf_path:
        status += f" (PDF nije napravljen: {report.PDF_ERROR or 'nepoznat razlog'})"
    recipients = json.loads(job["recipients"] or "[]")
    if recipients and send_mail is not False:
        st = mailer.status()
        if not st["configured"]:
            status += "; slanje nije podešeno (Postavke > Slanje maila)"
        elif not st["enabled"] and not send_mail:
            status += "; automatsko slanje isključeno (Postavke > Slanje maila)"
        else:
            try:
                mailer.send(recipients, subject, body, [pdf_path] if pdf_path else [])
                status += f"; poslano: {', '.join(recipients)}"
            except mailer.MailError as e:
                status += f"; slanje nije uspjelo: {e}"
    return status, files


def run_due(ctl, now=None):
    now = now or time.time()
    for job in ctl.execute("SELECT * FROM report_job WHERE enabled=1 AND next_run_at IS NOT NULL AND next_run_at<=?",
                           (int(now),)).fetchall():
        try:
            status, files = run_job(ctl, job)
        except Exception as e:  # noqa: BLE001
            status, files = f"greška: {e}", []
        esc_collector.log(f"[{job['tenant_id'] or job['client_id']}] raspored '{job['name']}': {status}")
        ctl.execute("UPDATE report_job SET last_run_at=?, last_status=?, last_files=?, next_run_at=? WHERE id=?",
                    (int(now), status[:300], json.dumps(files), tenants.next_run(job, now), job["id"]))
        tenants.mark(ctl, job["tenant_id"], "report", status)
        ctl.commit()


def collect_all(ctl):
    """Dohvaća za klijente kojima je došlo vrijeme (učestalost po klijentu, kartica Klijenti)."""
    for t in tenants.list_all(ctl, only_active=True):
        if not tenants.collect_due(t) or not t["esc_user"] or not t["esc_password_enc"]:
            continue
        try:
            res = esc_collector.collect_tenant(t)
        except Exception as e:  # noqa: BLE001
            res = f"greška: {e}"
        esc_collector.log(f"[{t['id']}] {res}")
        tenants.mark(ctl, t["id"], "collect", res)


def loop(stop=None, collect_every=0):
    """collect_every > 0: uključeno automatsko dohvaćanje (Docker worker); interval je po klijentu."""
    while not (stop and stop.is_set()):
        try:
            ctl = tenants.control()
            if collect_every:
                collect_all(ctl)
                ses_collector.collect_all(ctl)  # Symantec Endpoint: učestalost po klijentu (SES postavke)
            run_due(ctl)
            ctl.close()
        except Exception as e:  # noqa: BLE001
            esc_collector.log(f"scheduler: {e}")
        if stop:
            stop.wait(CHECK_EVERY)
        else:
            time.sleep(CHECK_EVERY)


def start_background():
    th = threading.Thread(target=loop, args=(threading.Event(),), daemon=True, name="scheduler")
    th.start()
    return th


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Zakazani izvještaji")
    ap.add_argument("--loop", action="store_true", help="vrti se stalno (Docker worker)")
    args = ap.parse_args()
    if args.loop:
        loop(collect_every=int(env("COLLECT_EVERY", "300")))
    else:
        c = tenants.control()
        run_due(c)
        c.close()
