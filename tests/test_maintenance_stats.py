"""Veritabanı bakımı, disk uyarısı ve "KEV'den önce yakalama" istatistiği."""
from collections import namedtuple
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest

from core import db, maintenance
from core.exploitability import recompute

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
Usage = namedtuple("Usage", "total used free")


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    return db.connect()


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def test_maintenance_daily_prunes_stale_keys_once(conn):
    conn.execute("INSERT INTO feed_items VALUES ('patchstatus', 'CVE-OLD', ?)", (_iso(NOW - timedelta(days=90)),))
    conn.execute("INSERT INTO feed_items VALUES ('patchstatus', 'CVE-NEW', ?)", (_iso(NOW - timedelta(days=3)),))
    conn.execute("INSERT INTO feed_items VALUES ('fortinet', 'old-guid', ?)", (_iso(NOW - timedelta(days=400)),))
    conn.commit()
    markers = {r[0] for r in conn.execute("SELECT item_key FROM feed_items WHERE source = 'heimdal'")}
    done = maintenance.run_if_due(conn, NOW)
    assert done["pruned"] == 1
    left = {(r[0], r[1]) for r in conn.execute("SELECT source, item_key FROM feed_items"
                                                 " WHERE source IN ('patchstatus', 'fortinet')")}
    assert left == {("patchstatus", "CVE-NEW"), ("fortinet", "old-guid")}           # RSS anahtarlarına dokunulmaz
    assert markers <= {r[0] for r in conn.execute("SELECT item_key FROM feed_items WHERE source = 'heimdal'")}
    assert maintenance.run_if_due(conn, NOW + timedelta(hours=5)) is None             # günde bir
    assert maintenance.run_if_due(conn, NOW + timedelta(days=1, minutes=1)) is not None


def test_vacuum_only_when_fragmented_and_space(conn, monkeypatch):
    conn.execute("CREATE TABLE junk(x)")
    conn.executemany("INSERT INTO junk VALUES (?)", [("x" * 2000,)] * 2000)
    conn.commit()
    conn.execute("DROP TABLE junk")
    conn.commit()
    assert maintenance.free_ratio(conn) > maintenance.VACUUM_FREE_RATIO
    with mock.patch("shutil.disk_usage", return_value=Usage(10**12, 0, 10)):          # yer yok
        assert "vacuum" not in maintenance.run_if_due(conn, NOW)
    assert maintenance.free_ratio(conn) > maintenance.VACUUM_FREE_RATIO
    # Bir hafta dolmadan yeniden denenmez; sonra yer varsa yapılır
    assert "vacuum" not in maintenance.run_if_due(conn, NOW + timedelta(days=2))
    done = maintenance.run_if_due(conn, NOW + timedelta(days=8))
    assert done["vacuum"] is True and maintenance.free_ratio(conn) < 0.01


def test_disk_warning_in_health(conn, monkeypatch):
    from api.routes import system
    scanner = mock.Mock(issues=lambda detail=True: [], backup_error=None, maintenance_error=None, running_seconds=lambda: 0, settling=lambda: False,
                        status=lambda: {"running": False, "last_finished": None, "consecutive_failures": 0, "last_error": None})
    with mock.patch("shutil.disk_usage", return_value=Usage(10 * 10**9, 0, 300 * 10**6)):
        body = system.health_state(scanner)
    assert body["ok"] and body["disk"]["low"] and any("Diskte az yer" in w for w in body["warnings"])
    with mock.patch("shutil.disk_usage", return_value=Usage(10 * 10**9, 0, 5 * 10**9)):
        body = system.health_state(scanner)
    assert not body["disk"]["low"] and not any("Diskte" in w for w in body["warnings"])


def test_kev_lead(conn):
    from api.routes.stats import kev_lead

    def kev(cve, kev_date, *others):
        db.add_evidence(conn, cve, "cisa_kev", "active", "k", "KEV", source_date=kev_date)
        conn.execute("UPDATE vulns SET kev_date = ? WHERE cve_id = ?", (kev_date, cve))
        for src, d, conf in others:
            db.add_evidence(conn, cve, src, "active", f"u-{src}", "x", conf, source_date=d)
    kev("CVE-2026-1", "2026-12-10", ("shadowserver", "2026-12-01", "high"))          # 9 gün önce
    kev("CVE-2026-2", "2026-12-10", ("cisa_ssvc", "2026-11-01", "high"),               # CISA'nın kendisi sayılmaz
        ("thehackernews", "2026-11-01", "low"))                                         # düşük güven sayılmaz
    db.add_evidence(conn, "CVE-2026-2", "circl", "active", "u-cisa", "KEV kataloğu: CISA (CIRCL)", "high",
                    source_date="2026-11-02")                                            # CIRCL'deki CISA kopyası
    kev("CVE-2026-6", "2026-12-10", ("euvd", "2026-12-05", "high"))                    # ENISA KEV'den önce: sayılır
    kev("CVE-2026-3", "2026-12-15", ("vulncheck_kev", "2026-12-16", "high"))           # KEV'den sonra
    kev("CVE-2026-4", "2026-12-18", ("zeroday_itw", "2026-12-15", "high"), ("circl", "2026-12-17", "high"))
    kev("CVE-2020-5", "2020-01-01", ("circl", "2019-01-01", "high"))                   # dönem dışı
    recompute(conn, {f"CVE-2026-{i}" for i in range(1, 7)}, emit_events=False)
    r = kev_lead(conn, "2026-11-20")
    assert (r["total"], r["earlier"], r["median_days"]) == (5, 3, 5)                  # 9, 5 ve 3 günün medyanı
    assert sorted((x["source"], x["n"]) for x in r["by_source"]) == [("euvd", 1), ("shadowserver", 1), ("zeroday_itw", 1)]
    assert [(i["cve_id"], i["source"], i["days"]) for i in r["items"]] == [
        ("CVE-2026-4", "zeroday_itw", 3), ("CVE-2026-1", "shadowserver", 9), ("CVE-2026-6", "euvd", 5)]


def test_stats_series_has_kev_lead(conn):
    from fastapi.testclient import TestClient
    import api.app as appmod
    d = TestClient(appmod.app).get("/api/stats/series?days=30").json()
    assert d["kev_lead"] == {"total": 0, "earlier": 0, "median_days": None, "by_source": [], "items": []}


def test_cancelled_rise_is_not_counted(conn):
    pytest.importorskip("httpx2")
    from fastapi.testclient import TestClient
    from api.app import app, scanner
    scanner.generation += 1
    now = db.now()
    for cve, notified in (("CVE-2026-2000", 1), ("CVE-2026-2001", 2)):
        db.ensure_vuln(conn, cve)
        conn.execute("UPDATE vulns SET e_level = 3 WHERE cve_id = ?", (cve,))
        conn.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind, notified) VALUES (?, 0, 3, ?, 'level', ?)",
                     (cve, now, notified))
    conn.commit()
    c = TestClient(app)
    assert c.get("/api/stats").json()["events_24h"]["3"] == 1
    assert [d["3"] for d in c.get("/api/stats/series?days=30").json()["daily"]] == [1]


def test_card_counts_match_list(conn):
    """Sayaç kartları, tıklanınca açılan listeyle aynı kayıtları sayar (CVE kaydı olmayanlar ve geri çekilenler hariç)."""
    pytest.importorskip("httpx2")
    from fastapi.testclient import TestClient
    from api.app import app, scanner
    scanner.generation += 1   # önceki testlerin önbelleğe alınmış yanıtı gelmesin
    now = db.now()
    for i, status in enumerate(["ok", "missing", "rejected", None]):
        conn.execute("INSERT INTO vulns (cve_id, title, e_level, record_status, ransomware, published, trending_at, first_seen)"
                     " VALUES (?, 'x', 3, ?, 1, ?, ?, ?)", (f"CVE-2026-100{i}", status, now, now, now))
    conn.commit()
    c = TestClient(app)
    s = c.get("/api/stats").json()
    listed = c.get("/api/vulns?levels=3").json()["total"]
    assert listed == 2
    assert s["levels"]["3"] == s["total"] == s["ransomware"] == s["trending_48h"] == s["published_exploitable_24h"] == listed
