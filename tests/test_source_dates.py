"""Kanıt tarihi: Heimdal'ın bulduğu an değil, kaynağın iddiayı yayımladığı an."""
from unittest import mock

import pytest

from core import db


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    return db.connect()


def _date(conn, source, cve="CVE-2026-0001"):
    return conn.execute("SELECT source_date FROM evidence WHERE cve_id = ? AND source = ?", (cve, source)).fetchone()[0]


def test_future_source_date_is_clamped(conn):
    db.add_evidence(conn, "CVE-2026-0001", "x", "active", "u", source_date="2999-01-01")
    assert _date(conn, "x") == db.now()[:10]


RSS = b"""<rss version="2.0"><channel>
<item><title>Attackers exploit CVE-2026-0001 in the wild</title><link>https://news.example/a</link>
<guid>a</guid><pubDate>Tue, 01 Dec 2026 10:00:00 GMT</pubDate>
<description>CVE-2026-0001 is being actively exploited in the wild.</description></item>
</channel></rss>"""


def test_feed_evidence_uses_publication_date(conn):
    from collectors.feeds import HackerNewsCollector
    col = HackerNewsCollector()
    db.set_source_state(conn, col.name, "ok")          # ilk çalıştırma değil: tarih yine de yayın tarihi olmalı
    with mock.patch.object(col, "fetch", return_value=mock.Mock(content=RSS)):
        assert col.run(conn)["status"] == "ok"
    assert _date(conn, "thehackernews") == "2026-12-01"


def test_msrc_dates():
    from collectors.msrc import exploited_date, latest_revision, published_date
    v = {"RevisionHistory": [
        {"Date": "2026-12-14T08:00:00", "Description": {"Value": "Updated FAQ."}},
        {"Date": "2026-12-10T08:00:00", "Description": {"Value": "Information published."}}]}
    assert exploited_date(v) is None and published_date(v) == "2026-12-10" and latest_revision(v) == "2026-12-14"
    v["RevisionHistory"].append({"Date": "2026-12-18T08:00:00",
                                 "Description": {"Value": "Updated the Exploitability Index: Exploitation Detected."}})
    assert exploited_date(v) == "2026-12-18"


def test_android_published_date():
    from collectors.android import published_date
    url = "https://source.android.com/docs/security/bulletin/2026/2026-03-01"
    assert published_date("<p>Published March 2, 2026 | Updated December 17, 2026</p>", url) == "2026-03-02"
    assert published_date("<p>no header</p>", url) == "2026-03-01"


def test_rescanned_bulletin_claim_date(conn):
    """İlk çalıştırma ve kayıtlı not: bülten tarihi; sonraki turda yeni beliren not: Heimdal'ın gördüğü gün."""
    from collectors.android import AndroidCollector
    col = AndroidCollector()
    col._conn = conn
    assert col.claim_date("CVE-2026-0001", "u", "2026-03-02") == "2026-03-02"     # ilk çalıştırma
    db.set_source_state(conn, col.name, "ok")
    assert col.claim_date("CVE-2026-0001", "u", "2026-03-02") is None             # yeni not: görüldüğü gün
    db.add_evidence(conn, "CVE-2026-0001", col.name, "active", "u")               # tarihi boş eski kayıt
    assert col.claim_date("CVE-2026-0001", "u", "2026-03-02") == "2026-03-02"     # boş tarih doldurulur
    db.add_evidence(conn, "CVE-2026-0001", col.name, "active", "u", source_date="2026-03-02")
    assert _date(conn, col.name) == "2026-03-02"


def _record(ssvc_value, ts="2026-11-05T12:00:00Z", cna_at="2026-11-01T00:00:00Z"):
    return {"cveMetadata": {"state": "PUBLISHED", "cveId": "CVE-2026-0001"},
            "containers": {"cna": {"descriptions": [{"lang": "en", "value": "x"}],
                                   "providerMetadata": {"shortName": "juniper", "dateUpdated": cna_at},
                                   "exploits": [{"value": "Malicious exploitation has been reported to the SIRT."}]},
                           "adp": [{"metrics": [{"other": {"type": "ssvc", "content": {
                               "timestamp": ts, "options": [{"Exploitation": ssvc_value}]}}}]}]}}


def test_cvelist_ssvc_and_cna_dates(conn):
    from collectors.cvelist import parse_record, store_parsed
    store_parsed(conn, parse_record(_record("poc")))
    assert _date(conn, "cisa_ssvc") == "2026-11-05" and _date(conn, "cna_exploits") == "2026-11-01"
    # SSVC poc -> active: yükselmenin tarihi yeni kararın zamanı
    store_parsed(conn, parse_record(_record("active", ts="2026-12-02T09:00:00Z")), fresh=True)
    row = conn.execute("SELECT kind, source_date FROM evidence WHERE source = 'cisa_ssvc'").fetchone()
    assert tuple(row) == ("active", "2026-12-02")
    # Düşüş (active -> poc): tarih korunur
    store_parsed(conn, parse_record(_record("poc", ts="2026-12-10T09:00:00Z")), fresh=True)
    row = conn.execute("SELECT kind, source_date FROM evidence WHERE source = 'cisa_ssvc'").fetchone()
    assert tuple(row) == ("poc", "2026-12-02")


def test_cvelist_fills_missing_date(conn):
    from collectors.cvelist import parse_record, store_parsed
    db.add_evidence(conn, "CVE-2026-0001", "cisa_ssvc", "poc", "https://www.cve.org/CVERecord?id=CVE-2026-0001",
                    "SSVC Exploitation: poc")
    assert _date(conn, "cisa_ssvc") is None
    store_parsed(conn, parse_record(_record("poc")))
    assert _date(conn, "cisa_ssvc") == "2026-11-05"


# ---------------- İlk kamuya açıklama ve exploit hızı ----------------

def test_disclosed_at_uses_earliest_vendor_bulletin(conn):
    from core.exploitability import refresh_speed
    db.ensure_vuln(conn, "CVE-2026-0001")
    conn.execute("UPDATE vulns SET published = '2026-06-27T00:00:00.000Z' WHERE cve_id = 'CVE-2026-0001'")
    db.add_evidence(conn, "CVE-2026-0001", "chrome", "active", "u", source_date="2026-03-01")   # bülten
    db.add_evidence(conn, "CVE-2026-0001", "cisa_kev", "active", "k", source_date="2026-03-06")  # açıklama değil
    db.add_context(conn, "CVE-2026-0001", "zeroday_itw", "patched", "2026-02-28", "p", "2026-02-28")
    refresh_speed(conn)
    r = conn.execute("SELECT disclosed_at, first_active_at FROM vulns WHERE cve_id = 'CVE-2026-0001'").fetchone()
    assert tuple(r) == ("2026-02-28", "2026-03-01")
    db.ensure_vuln(conn, "CVE-2026-0002")             # bülten yok: CVE kaydının yayını
    conn.execute("UPDATE vulns SET published = '2026-05-05T10:00:00.000Z' WHERE cve_id = 'CVE-2026-0002'")
    refresh_speed(conn)
    assert conn.execute("SELECT disclosed_at FROM vulns WHERE cve_id = 'CVE-2026-0002'").fetchone()[0] == "2026-05-05"


def test_speed_filter_uses_disclosure(conn):
    from core.exploitability import refresh_speed
    from api import filters
    db.ensure_vuln(conn, "CVE-2026-0001")
    conn.execute("UPDATE vulns SET published = '2026-06-27T00:00:00.000Z', e_level = 3 WHERE cve_id = 'CVE-2026-0001'")
    db.add_evidence(conn, "CVE-2026-0001", "chrome", "active", "u", source_date="2026-03-01")
    refresh_speed(conn)
    d = conn.execute(f"SELECT {filters.DAYS_TO_ACTIVE} FROM vulns v").fetchone()[0]
    assert d == 0          # bülten günü sömürü: 0 gün (CVE kaydına göre -118 gün "0-day" görünürdü)


def test_zeroday_itw_records_patch_date(conn, monkeypatch):
    from collectors import zeroday_itw
    csv = ("CVE,Vendor,Product,Date Discovered,Date Patched\n"
           "CVE-2026-0001,Google,Chrome,???,2026-03-01\n")
    monkeypatch.setattr(zeroday_itw, "sheet_gids", lambda html: ["1"])
    monkeypatch.setattr(zeroday_itw.http, "get", lambda url, **kw: mock.Mock(text=csv))
    col = zeroday_itw.ZeroDayItwCollector()
    col.min_records = 0
    assert col.run(conn)["status"] in ("ok", "warn")
    assert conn.execute("SELECT value, source_date FROM context WHERE kind = 'patched'").fetchone()[:] == (
        "2026-03-01", "2026-03-01")
    assert conn.execute("SELECT disclosed_at FROM vulns WHERE cve_id = 'CVE-2026-0001'").fetchone()[0] == "2026-03-01"


def test_maintenance_refreshes_speed(conn):
    from datetime import datetime, timezone
    from core import maintenance
    db.add_evidence(conn, "CVE-2026-0001", "exploitdb", "poc", "u", source_date="2026-03-01")
    conn.execute("UPDATE vulns SET first_poc_at = '1999-01-01'")          # bayat değer
    maintenance.run_if_due(conn, datetime(2026, 12, 20, tzinfo=timezone.utc))
    assert conn.execute("SELECT first_poc_at FROM vulns").fetchone()[0] == "2026-03-01"


def test_kev_removal_clears_kev_fields(conn):
    from collectors.kev import KevCollector
    db.ensure_vuln(conn, "CVE-2026-0009")             # CISA'nın katalogdan çıkardığı (kanıtı silinmiş) kayıt
    conn.execute("UPDATE vulns SET kev_date = '2026-01-01', kev_due = '2026-01-22', ransomware = 1"
                 " WHERE cve_id = 'CVE-2026-0009'")
    db.add_evidence(conn, "CVE-2026-0010", "cisa_kev", "active", "k")      # hâlâ katalogda
    conn.execute("UPDATE vulns SET kev_date = '2026-02-01' WHERE cve_id = 'CVE-2026-0010'")
    KevCollector().after_sync(conn, [])
    rows = dict((r[0], tuple(r[1:])) for r in conn.execute("SELECT cve_id, kev_date, kev_due, ransomware FROM vulns"))
    assert rows["CVE-2026-0009"] == (None, None, 0) and rows["CVE-2026-0010"][0] == "2026-02-01"


def test_detail_returns_evidence_source_date(conn):
    from fastapi.testclient import TestClient
    import api.app as appmod
    db.add_evidence(conn, "CVE-2026-0001", "cisa_kev", "active", "k", source_date="2026-03-01")
    conn.commit()
    ev = TestClient(appmod.app).get("/api/vulns/CVE-2026-0001").json()["evidence"]
    assert ev[0]["source_date"] == "2026-03-01" and ev[0]["first_seen"]


def test_list_excludes_rejected_by_status(conn):
    from fastapi.testclient import TestClient
    import api.app as appmod
    for cve, status in (("CVE-2026-0001", "rejected"), ("CVE-2026-0002", "ok")):
        db.add_evidence(conn, cve, "cisa_kev", "active", "k")
        conn.execute("UPDATE vulns SET e_level = 3, title = 'Gerçek başlık', record_status = ? WHERE cve_id = ?",
                     (status, cve))
    conn.commit()
    items = TestClient(appmod.app).get("/api/vulns?levels=3").json()["items"]
    assert [i["cve_id"] for i in items] == ["CVE-2026-0002"]
