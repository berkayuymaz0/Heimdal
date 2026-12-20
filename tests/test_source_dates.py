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
