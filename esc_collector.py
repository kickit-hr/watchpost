"""Collector for the Symantec Email Security.cloud Data Feeds API.

Usage:
    python esc_collector.py                     # one pass over all active tenants
    python esc_collector.py --tenant acme     # one tenant only
    python esc_collector.py --tenant acme --reset 24   # cursor to the last 24 h
    python esc_collector.py --tenant acme --file sample.json --feed all   # import a JSON file
Tenants, users and (encrypted) passwords are managed in the console (Settings).

API behaviour (Broadcom KB 407834, 407295, 385911):
  * first call without reset -> HTTP 416; reset: GET /<feed>?reset=YYYY-MM-DDThh:mm:ssZ -> 200 without data
  * after that the server tracks the position via persistent cookies that must be stored SEPARATELY per feed
  * 204 = no new data (not an error); too frequent resets prevent cookies from being issued
  * recommended interval: 5 min (< 20,000 users), 1 min (>= 20,000)
"""
import argparse
import base64
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

import esc_db
from wpenv import env
import secretbox
import tenants

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(esc_db.DATA_DIR, "collector.log")
MAX_PAGES_PER_RUN = 500   # up to 500 x 1000 records per pass (longer collection intervals)


def log(msg):
    try:
        sys.stdout.reconfigure(errors="replace")
    except (AttributeError, ValueError):
        pass
    line = f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  {msg}"
    if sys.stdout:
        print(line)
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    with open(LOG_PATH, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def global_settings():
    """Shared settings (proxy, base_url) from config.json, if present. Passwords are no longer stored there."""
    path = os.path.join(BASE_DIR, "config.json")
    cfg = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
    return {"base_url": env("BASE_URL") or cfg.get("base_url") or "https://datafeeds.emailsecurity.symantec.com",
            "initial_reset_hours": cfg.get("initial_reset_hours", 24),
            "keep_raw_files": cfg.get("keep_raw_files", False),
            "proxy": env("PROXY") or cfg.get("proxy") or None}


def tenant_config(t):
    cfg = global_settings()
    every_h = (t["collect_every"] or 0) / 60
    # if the cursor is lost (416), the reset must cover at least the whole interval; the Data Feed keeps at most 7 days
    cfg["initial_reset_hours"] = min(168, max(cfg["initial_reset_hours"], every_h * 1.5))
    cfg.update(user=t["esc_user"], password=tenants.password(t), feeds=json.loads(t["feeds"] or '["all"]'),
               state_dir=os.path.join(tenants.tenant_dir(t), "state"), raw_dir=os.path.join(tenants.tenant_dir(t), "raw"),
               tenant=t["id"])
    return cfg


class FeedClient:
    def __init__(self, cfg, feed):
        self.cfg, self.feed = cfg, feed
        os.makedirs(cfg["state_dir"], exist_ok=True)
        self.cookie_path = os.path.join(cfg["state_dir"], f"cookies_{feed}.txt")
        self.jar = http.cookiejar.LWPCookieJar(self.cookie_path)
        if os.path.exists(self.cookie_path):
            self.jar.load(ignore_discard=True, ignore_expires=True)
        handlers = [urllib.request.HTTPCookieProcessor(self.jar)]
        if cfg.get("proxy"):
            p = cfg["proxy"] if "://" in cfg["proxy"] else "http://" + cfg["proxy"]
            handlers.append(urllib.request.ProxyHandler({"https": p, "http": p}))
        self.opener = urllib.request.build_opener(*handlers)
        token = base64.b64encode(f"{cfg['user']}:{cfg['password']}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}", "Accept": "application/json",
                        "User-Agent": "watchpost/0.1"}

    @property
    def has_cursor(self):
        return len(self.jar) > 0

    def _get(self, url):
        req = urllib.request.Request(url, headers=self.headers)
        try:
            with self.opener.open(req, timeout=120) as resp:
                body = resp.read()
                status = resp.status
        except urllib.error.HTTPError as e:
            body, status = e.read(), e.code
        self.jar.save(ignore_discard=True, ignore_expires=True)
        return status, body

    def reset(self, hours):
        start = datetime.now(timezone.utc) - timedelta(hours=hours)
        self.jar.clear()
        url = f"{self.cfg['base_url']}/{self.feed}?reset={start.strftime('%Y-%m-%dT%H:%M:%SZ')}"
        status, body = self._get(url)
        log(f"[{self.cfg.get('tenant', '')}/{self.feed}] reset to {start:%Y-%m-%d %H:%M} UTC -> HTTP {status}")
        return status

    def fetch(self):
        return self._get(f"{self.cfg['base_url']}/{self.feed}")


def ingest_payload(con, feed, body, keep_raw=False, raw_dir=None):
    if keep_raw and raw_dir:
        os.makedirs(raw_dir, exist_ok=True)
        with open(os.path.join(raw_dir, f"{feed}_{int(time.time() * 1000)}.json"), "wb") as fh:
            fh.write(body)
    n_rec = 0
    now = int(time.time())
    for rec in esc_db.iter_records(body):
        esc_db.ingest_record(con, feed, rec, now)
        n_rec += 1
    return n_rec


def run_feed(con, cfg, feed, reset_hours=None):
    """Returns (last_http_status, record_count)."""
    client = FeedClient(cfg, feed)
    if feed != "test" and (reset_hours is not None or not client.has_cursor):
        status = client.reset(reset_hours if reset_hours is not None else cfg["initial_reset_hours"])
        if status >= 400:
            note = {401: "invalid user/password or no View Statistics permission", 403: "no permission or licence (ETDR?)"}.get(status, "")
            log(f"[{cfg.get('tenant', '')}/{feed}] reset failed: HTTP {status} {note}")
            con.execute("INSERT INTO collector_run(feed, started_at, status, records, note) VALUES (?,?,?,?,?)",
                        (feed, int(time.time()), status, 0, f"reset {note}"))
            return status, 0
    total = 0
    status = None
    # Per the Data Feeds API Guide (10/10/2025): 206 = more data (up to 1000 per response), repeat
    # until 200 arrives; 204 = nothing new; 416 = no cursor; 429 = rate limit; 401 = credentials/permissions.
    for _ in range(MAX_PAGES_PER_RUN):
        status, body = client.fetch()
        if status in (200, 206) and body.strip():
            total += ingest_payload(con, feed, body, cfg.get("keep_raw_files"), cfg.get("raw_dir"))
            con.commit()
            if status == 200:
                break
        elif status in (200, 204, 206):
            break
        elif status == 416:
            log(f"[{cfg.get('tenant', '')}/{feed}] HTTP 416: cursor not set, resetting on the next run")
            client.jar.clear()
            client.jar.save(ignore_discard=True, ignore_expires=True)
            break
        elif status == 429:
            log(f"[{cfg.get('tenant', '')}/{feed}] HTTP 429: rate limit, continuing on the next run")
            break
        elif status == 401:
            log(f"[{cfg.get('tenant', '')}/{feed}] HTTP 401: invalid credentials or the user has no View Statistics permission")
            break
        else:
            log(f"[{cfg.get('tenant', '')}/{feed}] HTTP {status}: {body[:300]!r}")
            break
    log(f"[{cfg.get('tenant', '')}/{feed}] done, last HTTP {status}, records imported: {total}")
    con.execute("INSERT INTO collector_run(feed, started_at, status, records, note) VALUES (?,?,?,?,?)",
                (feed, int(time.time()), status, total, ""))
    return status, total


def collect_tenant(t, feed=None, reset_hours=None):
    """One pass for one tenant. Returns a short result description (for the console and log)."""
    if not t["esc_user"] or not t["esc_password_enc"]:
        return "ESC user or password missing"
    try:
        cfg = tenant_config(t)
    except secretbox.SecretError as e:
        return str(e)
    con = tenants.connect_tenant(t)
    results = []
    try:
        for f in ([feed] if feed else cfg["feeds"]):
            try:
                status, n = run_feed(con, cfg, f, reset_hours)
                results.append(f"{f}: HTTP {status}, {n} records")
            except urllib.error.URLError as e:
                log(f"[{t['id']}/{f}] network error: {e.reason}")
                results.append(f"{f}: network error")
        import retention
        detail, agg = retention.esc_days(t)
        esc_db.apply_retention(con, detail, agg)
        esc_db.rebuild_daily_agg(con, detail)
        con.commit()
    finally:
        con.close()
    return "; ".join(results)


def test_connection(user, password, base_url=None):
    """Credential check on the 'test' feed (no cursor, does not touch the state of other feeds)."""
    cfg = global_settings()
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    handlers = []
    if cfg.get("proxy"):
        p = cfg["proxy"] if "://" in cfg["proxy"] else "http://" + cfg["proxy"]
        handlers.append(urllib.request.ProxyHandler({"https": p, "http": p}))
    req = urllib.request.Request(f"{base_url or cfg['base_url']}/test",
                                 headers={"Authorization": f"Basic {token}", "User-Agent": "watchpost/0.1"})
    try:
        with urllib.request.build_opener(*handlers).open(req, timeout=60) as resp:
            return resp.status, "connection successful"
    except urllib.error.HTTPError as e:
        return e.code, {401: "invalid user/password or no View Statistics permission",
                        403: "no permission or licence"}.get(e.code, "error")
    except urllib.error.URLError as e:
        return 0, f"network error: {e.reason}"


def main():
    ap = argparse.ArgumentParser(description="Email Security.cloud Data Feeds API collector")
    ap.add_argument("--tenant", help="tenant ID (default: all active)")
    ap.add_argument("--reset", type=float, metavar="HOURS", help="set the cursor to the last N hours")
    ap.add_argument("--feed", help="only this feed (e.g. all, clicktime, test)")
    ap.add_argument("--file", help="import a JSON file instead of calling the API (with --tenant)")
    args = ap.parse_args()

    ctl = tenants.control()
    if args.tenant:
        t = tenants.get(ctl, args.tenant)
        if not t:
            sys.exit(f"Tenant '{args.tenant}' does not exist.")
        selected = [t]
    else:
        selected = tenants.list_all(ctl, only_active=True)
    if not selected:
        sys.exit("No tenants. Add them in the console (Settings).")
    if args.file:
        if len(selected) != 1:
            sys.exit("--file requires --tenant.")
        con = tenants.connect_tenant(selected[0])
        with open(args.file, "rb") as fh:
            n = ingest_payload(con, args.feed or "file", fh.read())
        esc_db.rebuild_daily_agg(con)
        con.commit()
        con.close()
        log(f"[{selected[0]['id']}] imported from file {args.file}: {n} records")
        return
    for t in selected:
        res = collect_tenant(t, args.feed, args.reset)
        log(f"[{t['id']}] {res}")
        tenants.mark(ctl, t["id"], "collect", res)
    ctl.close()


if __name__ == "__main__":
    main()
