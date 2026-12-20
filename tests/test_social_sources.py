"""Sosyal kaynaklar: Intruder cvemon (X dahil gündem) ve Hacker News (Algolia)."""
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest

from core import db

RSS = b"""<?xml version="1.0"?><rss xmlns:intruder="https://cvemon.intruder.io/rss" version="2.0"><channel>
<item><title><![CDATA[CVE-2026-143945]]></title><link>https://cvemon.intruder.io/cves/CVE-2026-143945</link>
  <intruder:rank>1</intruder:rank><intruder:hypeScore>9</intruder:hypeScore>
  <intruder:cveUrl>https://cvemon.intruder.io/cves/CVE-2026-143945</intruder:cveUrl></item>
<item><title><![CDATA[CVE-2025-55182]]></title><intruder:rank>2</intruder:rank><intruder:hypeScore>6</intruder:hypeScore></item>
<item><title>not a cve</title><intruder:rank>3</intruder:rank><intruder:hypeScore>5</intruder:hypeScore></item>
<item><title>CVE-2026-1</title><intruder:rank>x</intruder:rank><intruder:hypeScore>5</intruder:hypeScore></item>
</channel></rss>"""


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    return db.connect()


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def test_cvemon_parse():
    from collectors.cvemon import parse
    assert parse(RSS) == [
        {"cve": "CVE-2026-143945", "hype": 9, "rank": 1, "url": "https://cvemon.intruder.io/cves/CVE-2026-143945"},
        {"cve": "CVE-2025-55182", "hype": 6, "rank": 2, "url": None}]


def test_cvemon_run_list_and_trending_filter(conn):
    from fastapi.testclient import TestClient
    import api.app as appmod
    from collectors.cvemon import CvemonCollector
    old = _iso(datetime.now(timezone.utc) - timedelta(days=3))
    db.ensure_vuln(conn, "CVE-2024-0001")
    conn.execute("UPDATE vulns SET hype = 50, hype_rank = 1, hype_at = ? WHERE cve_id = 'CVE-2024-0001'", (old,))
    conn.commit()
    col = CvemonCollector()
    with mock.patch.object(col, "fetch", return_value=mock.Mock(content=RSS)):
        r = col.run(conn)
    assert r["status"] == "ok"
    rows = dict((r[0], tuple(r[1:])) for r in conn.execute("SELECT cve_id, hype, hype_rank FROM vulns"))
    assert rows["CVE-2026-143945"] == (9, 1) and rows["CVE-2025-55182"] == (6, 2)
    assert rows["CVE-2024-0001"] == (None, None)                         # 48 saatten eski puan silinir
    assert conn.execute("SELECT message FROM source_state WHERE source = 'cvemon'").fetchone()[0] == "gündemde 2 CVE"
    items = TestClient(appmod.app).get("/api/vulns?levels=3,2,1,0&trending=1").json()["items"]
    assert {i["cve_id"]: i["hype"] for i in items} == {"CVE-2026-143945": 9, "CVE-2025-55182": 6}


def test_cvemon_empty_feed_is_error(conn):
    from collectors.cvemon import CvemonCollector
    col = CvemonCollector()
    with mock.patch.object(col, "fetch", return_value=mock.Mock(content=b"<rss><channel></channel></rss>")):
        assert col.run(conn)["status"] == "error"


# --- Hacker News ---

def hit(oid, text, ts="2026-12-20T09:27:59.000Z", **kw):
    """author yoksa objectID yazar yerine geçer."""
    return {"objectID": oid, "created_at": ts, "comment_text": text, **kw}


def test_hn_mentions():
    from collectors.ycombinator import mentions
    assert mentions(hit("1", "See cve-2026-114461 and CVE-2026-114461&#x2F;x")) == {"CVE-2026-114461"}
    assert mentions({"title": "CVE-2025-1 and CVE-2025-12345", "url": "https://x/CVE-2024-99999"}) == {
        "CVE-2025-12345", "CVE-2024-99999"}


def _pages(*pages):
    return [mock.Mock(json=mock.Mock(return_value={"hits": p, "nbPages": len(pages)})) for p in pages]


def test_hn_collector_writes_sightings_and_trend(conn, monkeypatch):
    from collectors import ycombinator
    from collectors.ycombinator import YcombinatorCollector
    calls = []
    monkeypatch.setattr(ycombinator.http, "get", lambda url, **kw: calls.append(kw["params"]) or responses.pop(0))
    responses = _pages([hit("10", "CVE-2026-0001 is bad"), hit("11", "no id here")], [hit("12", "also CVE-2026-0001")])
    first = YcombinatorCollector().run(conn)
    assert first["status"] == "ok" and [c["page"] for c in calls] == [0, 1]
    assert calls[0]["typoTolerance"] == "false" and calls[0]["numericFilters"].startswith("created_at_i>")
    rows = conn.execute("SELECT uuid, cve_id, type, source, ts FROM sightings ORDER BY uuid").fetchall()
    assert [tuple(r) for r in rows] == [
        ("hn:10:CVE-2026-0001", "CVE-2026-0001", "seen", "https://news.ycombinator.com/item?id=10", "2026-12-20T09:27:59Z"),
        ("hn:12:CVE-2026-0001", "CVE-2026-0001", "seen", "https://news.ycombinator.com/item?id=12", "2026-12-20T09:27:59Z")]
    assert {r[0] for r in conn.execute("SELECT author FROM sightings")} == {"news.ycombinator.com/10",
                                                                         "news.ycombinator.com/12"}
    msg = conn.execute("SELECT message FROM source_state WHERE source = 'ycombinator'").fetchone()[0]
    assert msg == "+2 bahsetme (3 yazı/yorum tarandı)"
    # İlk çalıştırma gündem hesabını tetiklemez; sonraki çalıştırma yeni bahsetmede tetikler, tekrar eden hit eklenmez
    with mock.patch("core.trend.compute") as tc:
        responses = _pages([hit("12", "also CVE-2026-0001"), hit("13", "CVE-2026-0002")])
        YcombinatorCollector().run(conn)
    tc.assert_called_once_with(conn, emit_events=True)
    assert conn.execute("SELECT COUNT(*) FROM sightings").fetchone()[0] == 3


def test_hn_first_run_does_not_compute_trend(conn, monkeypatch):
    from collectors import ycombinator
    from collectors.ycombinator import YcombinatorCollector
    monkeypatch.setattr(ycombinator.http, "get", lambda url, **kw: _pages([hit("1", "CVE-2026-0001")])[0])
    with mock.patch("core.trend.compute") as tc:
        YcombinatorCollector().run(conn)
    tc.assert_not_called()
