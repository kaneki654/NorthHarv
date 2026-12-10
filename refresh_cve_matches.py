#!/usr/bin/env python3
"""Re-correlate stored banners with local advisories; never scan a remote asset.

Defaults to a read-only preview. --apply saves each changed association in
cve_match_audit in the same transaction as the host update.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
from functools import lru_cache
import json
import os
from pathlib import Path
import sqlite3
import uuid

os.environ.setdefault("NORTHHARV_NO_SIG_REFRESH", "1")
from engine import core


def refresh_matches(conn, matcher, apply=False):
    conn.row_factory = sqlite3.Row
    run_id = str(uuid.uuid4())
    observed_at = datetime.now(timezone.utc).isoformat()
    counts = dict(conn.execute("SELECT ip, COUNT(*) FROM hosts GROUP BY ip"))
    updates, audit = [], []
    years = Counter()
    summary = dict(hosts_checked=0, changed=0, added=0, removed=0,
                   old_associations=0, new_associations=0, applied=apply)

    @lru_cache(maxsize=8192)
    def match(product, version, cpe, service_name):
        try:
            identities = json.loads(cpe or "[]")
        except (ValueError, TypeError):
            identities = []
        if not isinstance(identities, list):
            identities = []
        service = core.Service("", 0, product=product or "", version=version or "",
                               service_name=service_name or "",
                               cpe=[v for v in identities if isinstance(v, str)])
        return matcher.match(service)

    # Avoid reading response bodies or any personal data into the audit.
    rows = conn.execute("""SELECT ip, port, product, version, cpe, service_name,
        cves, kev, cvss_max, epss_max, risk_score, tls_json, first_seen
        FROM hosts""")
    for row in rows:
        d = dict(row)
        ids, kev, cvss, epss = match(d['product'], d['version'], d['cpe'], d['service_name'])
        old_ids = set(filter(None, (d['cves'] or '').split(',')))
        summary['hosts_checked'] += 1
        summary['old_associations'] += len(old_ids)
        summary['new_associations'] += len(ids)
        summary['added'] += len(set(ids) - old_ids)
        summary['removed'] += len(old_ids - set(ids))
        years.update(c.split('-')[1] for c in ids)
        old = {k: d[k] for k in ('cves', 'kev', 'cvss_max', 'epss_max', 'risk_score')}
        new = dict(cves=','.join(ids), kev=','.join(kev), cvss_max=cvss, epss_max=epss)
        if all((old[k] or ('' if isinstance(v, str) else 0)) == v
               for k, v in new.items()):
            continue
        new['risk_score'] = core.compute_risk_score({**d, **new}, counts[d['ip']])
        updates.append((*new.values(), d['ip'], d['port']))
        audit.append((run_id, observed_at, d['ip'], d['port'],
                      json.dumps(old), json.dumps(new)))

    summary['changed'] = len(updates)
    summary['candidate_associations_by_year'] = dict(sorted(years.items(), reverse=True))
    if apply and updates:
        # Roll back the audit and host updates together on any failure.
        with conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS cve_match_audit (
                run_id TEXT, changed_at TEXT, ip TEXT, port INTEGER,
                previous_json TEXT, replacement_json TEXT)""")
            conn.executemany("INSERT INTO cve_match_audit VALUES (?,?,?,?,?,?)", audit)
            conn.executemany("""UPDATE hosts SET cves=?, kev=?, cvss_max=?,
                epss_max=?, risk_score=? WHERE ip=? AND port=?""", updates)
        summary['audit_run_id'] = run_id
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', default=core.DB_PATH)
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    path = Path(args.db).resolve(strict=True)
    core.DB_PATH = str(path)
    matcher = core.CveDB()
    if not matcher.rows:
        raise SystemExit('No local CVE data; refusing to replace existing associations.')
    mode = 'rw' if args.apply else 'ro'
    with sqlite3.connect(f'{path.as_uri()}?mode={mode}', uri=True, timeout=60) as conn:
        if args.apply:
            conn.execute('BEGIN IMMEDIATE')
        print(json.dumps(refresh_matches(conn, matcher, args.apply), indent=2))


if __name__ == '__main__':
    main()
