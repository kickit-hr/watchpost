"""Removes low-level SES events (EDR telemetry, routine reputation lookups) from existing databases.

Same rule as the collector filter (ses_db.NOISE_SQL): Info/Warning telemetry without a threat, and
type 8031 (File Detection) without a threat at any severity, are deleted.

    python ses_prune.py                    # dry run: counts per type/feature/severity and how much would be deleted
    python ses_prune.py --apply            # deletes (in batches) and runs VACUUM
    python ses_prune.py --apply --no-vacuum
    python ses_prune.py --tenant acme      # one SES tenant only

Before --apply, back up the data directory and stop the worker (VACUUM locks the database).
"""
import argparse
import os

import ses_collector
import ses_db
import tenants

BATCH = 50000


def report(con):
    total = con.execute("SELECT COUNT(*) FROM ses_event").fetchone()[0]
    noise = con.execute(f"SELECT COUNT(*) FROM ses_event WHERE {ses_db.NOISE_SQL}").fetchone()[0]
    print(f"  total: {total:,}   to delete: {noise:,} ({noise / total * 100 if total else 0:.1f} %)   kept: {total - noise:,}")
    print("  type_id  feature                   severity    count      deleted")
    for r in con.execute(f"""SELECT type_id, COALESCE(feature_name,'-') f, COALESCE(severity_id,0) s, COUNT(*) n,
                                    SUM(CASE WHEN {ses_db.NOISE_SQL} THEN 1 ELSE 0 END) d
                             FROM ses_event GROUP BY 1,2,3 ORDER BY 4 DESC"""):
        print(f"  {str(r[0]):<8} {r[1][:25]:<25} {r[2]:<11} {r[3]:<10,} {r[4]:,}")
    return noise


def prune(con, vacuum=True):
    gone = 0
    while True:
        n = con.execute(f"DELETE FROM ses_event WHERE rowid IN (SELECT rowid FROM ses_event WHERE {ses_db.NOISE_SQL} LIMIT {BATCH})").rowcount
        con.commit()
        gone += n
        print(f"  deleted {gone:,}", flush=True)
        if n < BATCH:
            break
    if vacuum:
        print("  VACUUM ...", flush=True)
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        con.execute("VACUUM")
    return gone


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tenant")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--no-vacuum", action="store_true")
    a = ap.parse_args()
    ctl = tenants.control()
    sts = [st for sid, st in ses_collector.all_configs(ctl).items() if not a.tenant or sid == a.tenant]
    ctl.close()
    for st in sts:
        path = ses_collector.db_path(st)
        if not os.path.exists(path):
            continue
        size = os.path.getsize(path) / 1e6
        print(f"[{st['id']}] {path} ({size:,.0f} MB)")
        con = ses_db.connect(path)
        try:
            if report(con) and a.apply:
                prune(con, not a.no_vacuum)
                print(f"  new size: {os.path.getsize(path) / 1e6:,.0f} MB")
        finally:
            con.close()
    if not a.apply:
        print("\nDry run, nothing deleted. To delete: --apply")


if __name__ == "__main__":
    main()
