"""Güvenilirlik: HTTP yeniden deneme, biçim kontrolleri, bayat kaynak, yedek doğrulama, titreşim ve düşüş izi."""
import gzip
from datetime import datetime, timedelta, timezone

import pytest

from core import backup, db, http
from core.exploitability import recompute


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    return db.connect()


# ---------------- 1. HTTP yeniden deneme ----------------

def test_retry_policy():
    r = http._session.get_adapter("https://example.org").max_retries
    assert r.total == 3 and 503 in r.status_forcelist and 429 not in r.status_forcelist
    assert not r.respect_retry_after_header and "POST" not in r.allowed_methods


# ---------------- 2. Biçim kontrolleri ----------------

def test_empty_feed_is_error(conn):
    from collectors.feeds import FeedCollector

    class Empty(FeedCollector):
        name, label, feed_url = "empty_feed", "Boş", "https://x/feed"

        def fetch(self, url, **kw):
            return type("R", (), {"content": b"<rss><channel></channel></rss>"})()
    r = Empty().run(conn)
    assert r["status"] == "error" and "öğe yok" in r["error"]


def test_min_records_warns_and_skips_deletion(conn):
    from collectors.base import Collector

    class Full(Collector):
        name, label, min_records = "full_list", "Tam liste", 3
        rows = [f"CVE-2026-000{i}" for i in range(1, 5)]

        def collect(self):
            for c in self.rows:
                yield {"cve": c, "kind": "active", "url": f"https://x/{c}"}
    c = Full()
    assert c.run(conn)["status"] == "ok"
    c.rows = c.rows[:1]                        # liste yarım geldi
    r = c.run(conn)
    assert r["status"] == "warn"
    assert conn.execute("SELECT COUNT(*) FROM evidence WHERE source='full_list'").fetchone()[0] == 4


# ---------------- 3. Bayat kaynak ----------------

def test_stale_hours():
    from api.app import stale_hours
    now = datetime(2026, 12, 18, 12, tzinfo=timezone.utc)
    ago = lambda h: (now - timedelta(hours=h)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert stale_hours({"status": "ok", "last_ok": ago(2)}, 5, now) is None          # en az 3 saat
    assert stale_hours({"status": "error", "last_ok": ago(4)}, 5, now) == pytest.approx(4)
    assert stale_hours({"status": "ok", "last_ok": ago(30)}, 720, now) is None       # 12 sa periyot -> 36 sa
    assert stale_hours({"status": "ok", "last_ok": ago(40)}, 720, now) == pytest.approx(40)
    assert stale_hours({"status": "disabled", "last_ok": ago(99)}, 60, now) is None
    assert stale_hours({"status": "error", "last_ok": None}, 60, now) is None


# ---------------- 4. Yedek doğrulama ----------------

def test_backup_verified_and_old_kept_on_failure(conn, tmp_path, monkeypatch):
    monkeypatch.setattr(backup, "backup_dir", lambda: tmp_path / "b")
    ok = backup.make_backup(datetime(2026, 12, 17, tzinfo=timezone.utc))
    assert gzip.open(ok).read(16).startswith(b"SQLite format 3")
    monkeypatch.setattr(backup, "verify", lambda c: "*** in database main *** page 3 corrupt")
    monkeypatch.setattr(backup, "KEEP", 1)
    with pytest.raises(RuntimeError, match="doğrulanamadı"):
        backup.make_backup(datetime(2026, 12, 18, tzinfo=timezone.utc))
    assert [p.name for p in backup.list_backups()] == [ok.name]     # bozuk yeni yedek eskisini sildirmedi
    assert not list((tmp_path / "b").glob(".tmp-*"))


# ---------------- 5-6. Titreşim koruması ve düşüş izi ----------------

def _events(conn):
    return [tuple(r) for r in conn.execute("SELECT kind, old_level, new_level, notified FROM events ORDER BY id")]


def test_flap_drop_restore(conn, monkeypatch):
    from core import exploitability
    cve, t = "CVE-2026-0042", [datetime(2026, 12, 1, tzinfo=timezone.utc)]
    monkeypatch.setattr(exploitability, "now", lambda: t[0].strftime("%Y-%m-%dT%H:%M:%SZ"))
    db.ensure_vuln(conn, cve)
    db.add_evidence(conn, cve, "cisa_kev", "active", "u1")
    recompute(conn, {cve}, source="cisa_kev")                                   # E0 -> E3: bildirilir
    assert _events(conn) == [("level", 0, 3, 0)]
    conn.execute("UPDATE events SET notified = 1")                              # tur sonunda gönderildi
    conn.execute("DELETE FROM evidence WHERE cve_id=?", (cve,))
    t[0] += timedelta(days=1)
    recompute(conn, {cve}, source="cisa_kev")                                   # E3 -> E0: iz, bildirim yok
    db.add_evidence(conn, cve, "cisa_kev", "active", "u1")
    t[0] += timedelta(days=1)
    recompute(conn, {cve}, source="cisa_kev")                                   # 14 gün içinde geri: bildirim yok
    assert _events(conn) == [("level", 0, 3, 1), ("drop", 3, 0, 1), ("restore", 0, 3, 1)]
    # 15 gün sonra yeniden yükselme normal olay
    conn.execute("DELETE FROM evidence WHERE cve_id=?", (cve,))
    t[0] += timedelta(days=1)
    recompute(conn, {cve})
    db.add_evidence(conn, cve, "cisa_kev", "active", "u1")
    t[0] += timedelta(days=15)
    assert recompute(conn, {cve}) == 1 and _events(conn)[-1] == ("level", 0, 3, 0)


def test_lower_level_rise_after_higher_still_suppressed(conn, monkeypatch):
    """E3'e çıkmış bir CVE düşüp E1'e çıkarsa da (E1 <= E3) tekrar bildirilmez."""
    cve = "CVE-2026-0043"
    db.ensure_vuln(conn, cve)
    db.add_evidence(conn, cve, "cisa_kev", "active", "u1")
    recompute(conn, {cve})
    conn.execute("UPDATE events SET notified = 1")                              # tur sonunda gönderildi
    conn.execute("DELETE FROM evidence WHERE cve_id=?", (cve,))
    recompute(conn, {cve})
    db.add_evidence(conn, cve, "poc_github", "poc", "u2")
    assert recompute(conn, {cve}) == 0 and _events(conn)[-1][0] == "restore"


# ---------------- Bildirim tazeliği ----------------

def test_old_cve_fresh_news_is_notified(conn):
    """2015 tarihli CVE bugün KEV'e eklendi: yeni gelişme, bildirilir."""
    from core import db as _db
    cve = "CVE-2015-8103"
    _db.add_evidence(conn, cve, "metasploit", "weaponized", "https://msf/x")
    recompute(conn, {cve}, emit_events=False)
    _db.add_evidence(conn, cve, "cisa_kev", "active", "https://kev/x", source_date=_db.now())
    assert recompute(conn, {cve}, source="cisa_kev") == 1
    assert _events(conn) == [("level", 2, 3, 0)]


def test_late_old_evidence_not_notified(conn):
    """2024 tarihli sömürü bildirimi bugün (geç) bulundu: seviye yükselir, bildirim gitmez (CVE-2024-9264)."""
    from core import db as _db
    cve = "CVE-2024-9264"
    _db.add_evidence(conn, cve, "metasploit", "weaponized", "https://msf/x")
    recompute(conn, {cve}, emit_events=False)
    _db.add_evidence(conn, cve, "circl", "active", "https://x/y", source_date="2024-10-17")
    assert recompute(conn, {cve}, source="circl") == 0
    assert _events(conn) == [("late", 2, 3, 1)]
    assert conn.execute("SELECT e_level, last_change FROM vulns WHERE cve_id=?", (cve,)).fetchone()[:] == (3, None)


def test_undated_new_evidence_is_fresh(conn):
    """Tarih vermeyen kaynak (Metasploit): Heimdal'ın ilk gördüğü an esas alınır, yeni modül bildirilir."""
    from core import db as _db
    cve = "CVE-2026-0050"
    _db.add_evidence(conn, cve, "metasploit", "weaponized", "https://msf/y")
    assert recompute(conn, {cve}, source="metasploit") == 1
