"""Runs scheduled reports (table report_job in the control database).

Locally, server.py runs it in a background thread while the console is up.
In Docker the same code runs as a separate 'worker' service:  python scheduler.py --loop
(it also collects data at the frequency set per tenant; WATCHPOST_COLLECT_EVERY=0 disables that).
E-mail delivery (mailer.py: SMTP or M365) happens only when automatic sending is enabled in Settings > Outgoing mail.
"""
import argparse
import json
import os
import threading
import time

import esc_collector
import mailer
import report
import retention
import ses_collector
import ztna_collector
import ses_report
import tenants
from wpenv import env

CHECK_EVERY = 60  # s


def run_job(ctl, job, manual=False, send_mail=None):
    """Generates the report for one schedule. send_mail: None = per mail.enabled, True = send (manual),
    False = do not send. Returns (status, [files])."""
    if (job["kind"] if "kind" in job.keys() else "esc") == "ses":
        return run_ses_job(ctl, job, send_mail)
    t = tenants.get(ctl, job["tenant_id"])
    if t is None:
        return "client does not exist", []
    if not manual and t["esc_user"] and t["esc_password_enc"]:
        # fresh data before the report
        res = esc_collector.collect_tenant(t)
        tenants.mark(ctl, t["id"], "collect", res)
    start, end = report.period_range(job["period_kind"], job["period_days"])
    ind = json.loads(job["in_domains"]) if job["in_domains"] else None
    outd = json.loads(job["out_domains"]) if job["out_domains"] else None
    fmt = job["fmt"]
    lang = report.norm_lang(job["lang"] if "lang" in job.keys() else "en")
    d, body, html_path, pdf_path = report.generate(t, start, end, pdf=fmt in ("pdf", "both"),
                                                in_domains=ind, out_domains=outd, html_file=fmt in ("html", "both"), lang=lang,
                                                pseudo=bool(job["pseudonymize"]))
    files = [p for p in (html_path, pdf_path) if p]
    status = f"{d['total']} messages, {len(files)} files"
    return _finish(job, status, files, fmt, pdf_path, body, mailer.subject_for(t["name"], d, lang), send_mail)


def run_ses_job(ctl, job, send_mail=None):
    """Symantec Endpoint report per client (all its SES tenants). Data is fresh because the SES collector runs continuously."""
    c = tenants.get_client(ctl, job["client_id"] or "")
    if c is None:
        return "client does not exist", []
    start, end = report.period_range(job["period_kind"], job["period_days"])
    fmt, lang = job["fmt"], report.norm_lang(job["lang"] or "en")
    d, body, html_path, pdf_path = ses_report.generate(ctl, c, start, end, pdf=fmt in ("pdf", "both"),
                                                       html_file=fmt in ("html", "both"), lang=lang,
                                                       pseudo=bool(job["pseudonymize"]))
    files = [p for p in (html_path, pdf_path) if p]
    status = f"{d['det']} detections, {len(d['devices'])} devices, {len(files)} files"
    return _finish(job, status, files, fmt, pdf_path, body, ses_report.subject_for(c["name"], d, lang), send_mail)


def _finish(job, status, files, fmt, pdf_path, body, subject, send_mail):
    if fmt in ("pdf", "both") and not pdf_path:
        status += f" (PDF not created: {report.PDF_ERROR or 'unknown reason'})"
    recipients = json.loads(job["recipients"] or "[]")
    if recipients and send_mail is not False:
        st = mailer.status()
        if not st["configured"]:
            status += "; sending not configured (Settings > Outgoing mail)"
        elif not st["enabled"] and not send_mail:
            status += "; automatic sending disabled (Settings > Outgoing mail)"
        else:
            try:
                mailer.send(recipients, subject, body, [pdf_path] if pdf_path else [])
                status += f"; sent: {', '.join(recipients)}"
            except mailer.MailError as e:
                status += f"; sending failed: {e}"
    return status, files


def run_due(ctl, now=None):
    now = now or time.time()
    for job in ctl.execute("SELECT * FROM report_job WHERE enabled=1 AND next_run_at IS NOT NULL AND next_run_at<=?",
                           (int(now),)).fetchall():
        try:
            status, files = run_job(ctl, job)
        except Exception as e:  # noqa: BLE001
            status, files = f"error: {e}", []
        esc_collector.log(f"[{job['tenant_id'] or job['client_id']}] schedule '{job['name']}': {status}")
        ctl.execute("UPDATE report_job SET last_run_at=?, last_status=?, last_files=?, next_run_at=? WHERE id=?",
                    (int(now), status[:300], json.dumps(files), tenants.next_run(job, now), job["id"]))
        tenants.mark(ctl, job["tenant_id"], "report", status)
        ctl.commit()


def collect_all(ctl):
    """Collects for tenants that are due (frequency per tenant)."""
    for t in tenants.list_all(ctl, only_active=True):
        if not tenants.collect_due(t) or not t["esc_user"] or not t["esc_password_enc"]:
            continue
        try:
            res = esc_collector.collect_tenant(t)
        except Exception as e:  # noqa: BLE001
            res = f"error: {e}"
        esc_collector.log(f"[{t['id']}] {res}")
        tenants.mark(ctl, t["id"], "collect", res)


def loop(stop=None, collect_every=0):
    """collect_every > 0: automatic collection enabled (Docker worker); the interval is per tenant."""
    while not (stop and stop.is_set()):
        try:
            ctl = tenants.control()
            if collect_every:
                collect_all(ctl)
                ses_collector.collect_all(ctl)  # Symantec Endpoint: frequency per tenant (SES settings)
                ztna_collector.collect_all(ctl)  # Symantec ZTNA: frequency per tenant (ZTNA settings)
            run_due(ctl)
            retention.apply_all(ctl)   # at most hourly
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
    ap = argparse.ArgumentParser(description="Scheduled reports")
    ap.add_argument("--loop", action="store_true", help="run continuously (Docker worker)")
    args = ap.parse_args()
    if args.loop:
        loop(collect_every=int(env("COLLECT_EVERY", "300")))
    else:
        c = tenants.control()
        run_due(c)
        c.close()
