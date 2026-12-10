import json
import asyncio
import os
import re
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

os.environ.setdefault("NORTHHARV_NO_SIG_REFRESH", "1")
from engine import core


@pytest.fixture
def matcher(tmp_path, monkeypatch):
    path = tmp_path / "cve.db"
    monkeypatch.setattr(core, "DB_PATH", str(path))
    conn = sqlite3.connect(path)
    conn.execute("""CREATE TABLE cve (
        cve_id TEXT, vendor TEXT, product TEXT,
        version_start_incl TEXT, version_start_excl TEXT,
        version_end_incl TEXT, version_end_excl TEXT,
        cvss REAL, description TEXT)""")
    # Verified advisory identities; fixtures never probe a remote host.
    conn.executemany("INSERT INTO cve VALUES (?,?,?,?,?,?,?,?,?)", [
        ("CVE-2026-93546", "apache", "http_server", None, None,
         None, "2.4.69", 8.8, "Apache fixture"),
        ("CVE-2026-21962", "oracle", "http_server", "12.2.1.4.0", None,
         "12.2.1.4.0", None, 10.0, "Oracle fixture"),
        ("CVE-2020-0000", "apache", "http_server", None, None,
         None, None, 10.0, "Legacy row whose exact CPE version was lost"),
    ])
    conn.commit()
    conn.close()
    return core.CveDB()


def test_same_product_name_different_vendor_does_not_cross_match(matcher):
    service = core.Service("192.0.2.1", 443, product="Apache", version="2.4.68",
                           cpe=["cpe:2.3:a:apache:http_server:2.4.68:*:*:*:*:*:*:*"])
    ids, _, cvss, _ = matcher.match(service)
    assert ids == ["CVE-2026-93546"]
    assert cvss == 8.8


def test_oracle_exact_affected_version(matcher):
    service = core.Service("192.0.2.1", 443, version="12.2.1.4.0",
                           cpe=["cpe:2.3:a:oracle:http_server:12.2.1.4.0:*:*:*:*:*:*:*"])
    assert matcher.match(service)[0] == ["CVE-2026-21962"]
    service.version = "14.0"
    assert matcher.match(service)[0] == []


@pytest.mark.parametrize("version", ["", "*", "-", "2.4.69", "2.4.70"])
def test_unknown_or_fixed_apache_version_not_reported(matcher, version):
    service = core.Service("192.0.2.1", 443, product="Apache", version=version)
    assert matcher.match(service)[0] == []


def test_generic_appliance_httpd_is_not_automatically_apache(matcher):
    assert core.fingerprint("HTTP/1.0 200 OK\r\nServer: httpd/2.0\r\n\r\n", 443)["cpe"] == []
    legacy = core.Service("192.0.2.1", 443, product="httpd", version="2.0",
                          cpe=["cpe:2.3:a:apache:http_server:2.0:*:*:*:*:*:*:*"])
    assert matcher.match(legacy)[0] == []


def test_version_comparison_does_not_guess_vendor_suffix_order():
    assert core._vrange("2.4.9", "2.4.9.0", None, "2.4.9.0", None)
    assert core._vrange("1.1.1f", "1.1.1f", None, "1.1.1f", None)
    assert not core._vrange("1.1.1g", "1.1.1d", None, "1.1.1f", None)


def test_feed_parser_preserves_exact_versions_and_ignores_environment_cpes(tmp_path):
    path = tmp_path / "feed.json"
    record = {"id": "CVE-2026-21962", "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:oracle:http_server:12.2.1.4.0:*:*:*:*:*:*:*"},
        {"vulnerable": False, "criteria": "cpe:2.3:o:vendor:environment:*:*:*:*:*:*:*:*"},
    ]}]}]}
    path.write_text(json.dumps({"cve_items": [record]}))
    rows = core._parse_nvd_year(str(path))
    assert len(rows) == 1
    assert rows[0][1:7] == ("oracle", "http_server", "12.2.1.4.0", None, "12.2.1.4.0", None)
    record["vulnStatus"] = "Rejected"
    path.write_text(json.dumps({"cve_items": [record]}))
    assert core._parse_nvd_year(str(path)) == []


def test_refresh_previews_then_audits_and_replaces_incorrect_matches(matcher):
    from refresh_cve_matches import refresh_matches

    core.init_db()
    conn = sqlite3.connect(core.DB_PATH)
    conn.execute("""INSERT INTO hosts (ip, port, ip_int, product, version, cpe,
        cves, kev, cvss_max, epss_max, risk_score) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        ('192.0.2.1', 443, 0, 'Apache', '2.4.68', '[]',
         'CVE-2026-21962', '', 10.0, 0.0, 900))
    conn.commit()
    preview = refresh_matches(conn, matcher)
    assert preview['added'] == 1 and preview['removed'] == 1
    assert conn.execute('SELECT cves FROM hosts').fetchone()[0] == 'CVE-2026-21962'
    assert not conn.execute("SELECT name FROM sqlite_master WHERE name='cve_match_audit'").fetchall()
    result = refresh_matches(conn, matcher, apply=True)
    assert result['changed'] == 1
    assert conn.execute('SELECT cves, cvss_max FROM hosts').fetchone()[:] == ('CVE-2026-93546', 8.8)
    previous = json.loads(conn.execute('SELECT previous_json FROM cve_match_audit').fetchone()[0])
    assert previous['cves'] == 'CVE-2026-21962'
    assert refresh_matches(conn, matcher, apply=True)['changed'] == 0
    conn.close()


def test_refresh_rolls_back_audit_and_matches_together(matcher):
    from refresh_cve_matches import refresh_matches

    core.init_db()
    conn = sqlite3.connect(core.DB_PATH)
    conn.execute("""INSERT INTO hosts (ip, port, ip_int, product, version, cpe,
        cves, kev, cvss_max, epss_max, risk_score) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        ('192.0.2.1', 443, 0, 'Apache', '2.4.68', '[]', 'CVE-2026-21962', '', 10, 0, 900))
    conn.commit()
    conn.execute("CREATE TRIGGER block_refresh BEFORE UPDATE ON hosts BEGIN SELECT RAISE(ABORT, 'test failure'); END")
    with pytest.raises(sqlite3.IntegrityError):
        refresh_matches(conn, matcher, apply=True)
    assert conn.execute('SELECT cves FROM hosts').fetchone()[0] == 'CVE-2026-21962'
    assert conn.execute('SELECT COUNT(*) FROM cve_match_audit').fetchone()[0] == 0
    conn.close()


def test_host_api_returns_individual_scores_instead_of_repeating_host_maximum(matcher):
    from northharv import web

    core.init_db()
    web._ensure_annotations_table()
    conn = sqlite3.connect(core.DB_PATH)
    conn.execute('CREATE TABLE epss (cve_id TEXT PRIMARY KEY, score REAL)')
    conn.execute('INSERT INTO epss VALUES (?,?)', ('CVE-2026-93546', 0.02))
    conn.execute("""INSERT INTO hosts (ip, port, ip_int, cves, cvss_max, epss_max)
        VALUES (?,?,?,?,?,?)""",
        ('192.0.2.1', 443, 0, 'CVE-2026-93546,CVE-2026-21962', 10.0, 0.95))
    conn.commit()
    conn.close()
    result = asyncio.run(web.api_host('192.0.2.1'))[0]['cve_details']
    assert result['CVE-2026-93546']['cvss'] == 8.8
    assert result['CVE-2026-93546']['epss'] == 0.02
    assert result['CVE-2026-21962']['cvss'] == 10.0
    assert result['CVE-2026-21962']['epss'] is None


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is needed for template behavior checks")
def test_discover_shows_all_ids_with_sources_instead_of_oldest_two():
    template = (Path(__file__).parents[1] / "ui/templates/discover.html").read_text()
    script = re.search(r"<script>(.*?)</script>", template, re.S)[1]
    definitions = script[:script.index("async function fetchHosts(")]
    assertions = r'''
        const assert = require('node:assert/strict');
        const ids = Array.from({length:73}, (_,i)=>`CVE-2022-${1000+i}`);
        ids.push('CVE-2026-93546', 'CVE-2026-21962', 'CVE-2026-10000', 'CVE-2026-9999');
        const rendered = cveBadges(ids.join(','));
        assert.equal((rendered.match(/class="badge badge-info text-xs d-cve-source"/g)||[]).length, ids.length);
        assert(rendered.indexOf('CVE-2026-10000') < rendered.indexOf('CVE-2026-9999'));
        assert(rendered.indexOf('CVE-2026-93546') < rendered.indexOf('CVE-2022-1000'));
        assert(rendered.includes('https://nvd.nist.gov/vuln/detail/CVE-2026-93546'));
        assert(rendered.includes('applicability unverified'));
        const card = buildCard({ip:'192.0.2.1',port:443,service_name:'https',cves:ids.join(','),product:'Apache',version:'2.4.68'});
        assert(card.startsWith('<article'));
        assert(card.includes('/host/192.0.2.1'));
        assert(!card.includes('CRIT '));
        assert(cveBadges('bad"<script>').includes('Invalid stored CVE identifier'));
        assert(!cveBadges('bad"<script>').includes('<script>'));
    '''
    result = subprocess.run(["node"], input=definitions + assertions, text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
