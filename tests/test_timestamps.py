"""Olay ve bildirim zaman damgaları: sahte yükselme olayı üretilmemesi, bildirimin olay zamanını taşıması."""
import sqlite3
from datetime import datetime, timezone

import pytest

import collectors.cvelist as cl
from core import db, notifier


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    return db.connect()


def _rec(cve, ssvc="poc", updated="2025-03-25T04:31:04.535Z"):
    return {"cveMetadata": {"state": "PUBLISHED", "cveId": cve, "datePublished": "2025-03-25T04:31:04.535Z",
                            "dateUpdated": updated},
            "containers": {"cna": {"descriptions": [{"lang": "en", "value": "x"}]},
                           "adp": [{"metrics": [{"other": {"type": "ssvc", "content": {"options": [
                               {"Exploitation": ssvc}, {"Automatable": "no"}]}}}]}]}}


def _run_cvelist(conn, monkeypatch, delta, records):
    col = cl.CveListCollector()
    monkeypatch.setattr(col, "_delta_cves", lambda conn: set(delta))
    monkeypatch.setattr(cl, "_fetch", lambda cve: (cve, records[cve], None))
    return col.run(conn)


def test_cvelist_backlog_ssvc_is_silent_delta_emits(conn, monkeypatch):
    db.set_source_state(conn, "cvelist", "ok")                      # ilk çalıştırma değil
    for c in ("CVE-2025-0001", "CVE-2025-0002"):
        db.ensure_vuln(conn, c)
    conn.commit()
    recs = {"CVE-2025-0001": _rec("CVE-2025-0001"), "CVE-2025-0002": _rec("CVE-2025-0002", updated=db.now())}
    r = _run_cvelist(conn, monkeypatch, delta={"CVE-2025-0002"}, records=recs)
    # İkisinin de seviyesi E1 oldu ...
    assert dict(conn.execute("SELECT cve_id, e_level FROM vulns").fetchall()) == {"CVE-2025-0001": 1, "CVE-2025-0002": 1}
    # ... ama olay yalnızca şimdi değişen (delta) kayıt için, kaynağıyla birlikte
    ev = conn.execute("SELECT cve_id, source FROM events").fetchall()
    assert [tuple(e) for e in ev] == [("CVE-2025-0002", "cvelist")] and r["events"] == 1
    lc = dict(conn.execute("SELECT cve_id, last_change FROM vulns").fetchall())
    assert lc["CVE-2025-0001"] is None and lc["CVE-2025-0002"]
    # Exploit hızı: birikmiş kaydın SSVC tarihi bilinmiyor, delta kaydınki bugün
    sd = dict(conn.execute("SELECT cve_id, source_date FROM evidence").fetchall())
    assert sd["CVE-2025-0001"] is None and sd["CVE-2025-0002"] == db.now()[:10]


def test_migration_drops_backlog_events(tmp_path):
    path = tmp_path / "old.db"
    c = db.connect(path)
    for cve, updated in [("CVE-2025-0001", "2025-03-25T04:31:04.535Z"),   # eski kayıt: sahte olay
                         ("CVE-2025-0002", "2026-12-17T18:00:00.000Z"),   # kayıt o gün değişti: gerçek
                         ("CVE-2025-0003", "2025-03-25T04:31:04.535Z")]:  # aynı anda PoC deposu da geldi: gerçek
        db.ensure_vuln(c, cve)
        c.execute("UPDATE vulns SET updated = ?, last_change = '2026-12-17T19:18:43Z' WHERE cve_id = ?", (updated, cve))
        c.execute("INSERT INTO evidence(cve_id, source, kind, url, confidence, first_seen) VALUES (?, 'cisa_ssvc', 'poc', 'u', 'high', '2026-12-17T19:10:00Z')", (cve,))
        c.execute("INSERT INTO events(cve_id, old_level, new_level, at) VALUES (?, 0, 1, '2026-12-17T19:18:43Z')", (cve,))
    c.execute("INSERT INTO evidence(cve_id, source, kind, url, confidence, first_seen) VALUES ('CVE-2025-0003', 'poc_github', 'poc', 'g', 'high', '2026-12-17T19:15:00Z')")
    c.commit()
    c.close()
    # Eski şemayı taklit et: events.source yok
    raw = sqlite3.connect(path)
    raw.execute("ALTER TABLE events DROP COLUMN source")
    raw.commit()
    raw.close()
    db._initialized.discard(str(path.resolve()))
    c = db.connect(path)
    assert [r[0] for r in c.execute("SELECT cve_id FROM events ORDER BY cve_id")] == ["CVE-2025-0002", "CVE-2025-0003"]
    assert c.execute("SELECT last_change FROM vulns WHERE cve_id='CVE-2025-0001'").fetchone()[0] is None


def test_push_carries_event_time_and_skips_stale(conn, monkeypatch):
    now = datetime(2026, 12, 17, 22, 0, tzinfo=timezone.utc)
    for cve, at in [("CVE-2026-0001", "2026-12-17T21:30:00Z"), ("CVE-2026-0002", "2026-12-15T10:00:00Z")]:
        db.ensure_vuln(conn, cve)
        conn.execute("INSERT INTO events(cve_id, old_level, new_level, at) VALUES (?, 1, 3, ?)", (cve, at))
    conn.execute("INSERT INTO push_subscriptions(endpoint, p256dh, auth, min_level, created)"
                 " VALUES ('https://fcm.googleapis.com/fcm/send/1', 'k', 'a', 1, 'x')")
    sent = []
    monkeypatch.setattr(notifier, "_vapid", lambda: None)
    monkeypatch.setattr(notifier, "_push", lambda s, p: (sent.append(p), (True, None))[1])
    r = notifier.dispatch(conn, now=now)
    assert r["events"] == 1 and r["stale"] == 1 and r["sent"] == 1
    assert [p["tag"] for p in sent] == ["CVE-2026-0001"]
    assert sent[0]["timestamp"] == int(datetime(2026, 12, 17, 21, 30, tzinfo=timezone.utc).timestamp() * 1000)
    assert conn.execute("SELECT COUNT(*) FROM events WHERE notified = 0").fetchone()[0] == 0   # eski olay da kapandı


def test_event_timestamps_are_utc_iso(conn):
    from core.exploitability import recompute
    db.ensure_vuln(conn, "CVE-2026-0001")
    db.add_evidence(conn, "CVE-2026-0001", "x", "active", "u")
    recompute(conn, ["CVE-2026-0001"], source="x")
    at, = conn.execute("SELECT at FROM events").fetchone()
    t = datetime.strptime(at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    assert abs((datetime.now(timezone.utc) - t).total_seconds()) < 5
    assert conn.execute("SELECT last_change FROM vulns").fetchone()[0] == at
