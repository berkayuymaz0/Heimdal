"""Kesinti ve yanlış veri korumaları: tarama motoru, snapshot koruması, kısmi hatalar, push gönderimi, şema."""
import json
import sqlite3
import threading
import time

import pytest

import collectors.base as base
from collectors.circl import CirclCollector, prune_seen
from collectors.euvd import EuvdCollector
from core import db, notifier, scanner as scanner_mod
from core.scanner import Scanner


@pytest.fixture
def tmpdb(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(notifier, "dispatch", lambda conn: {"status": "ok"})
    return tmp_path / "t.db"


class Snap(base.Collector):
    name = "snap"
    label = "Snap"
    interval_minutes = 60

    def __init__(self, n):
        self.records = [{"cve": f"CVE-2024-{i:04d}", "kind": "weaponized", "url": f"u{i}"} for i in range(n)]

    def collect(self):
        return self.records


# ---------------- tarama motoru ----------------

def test_loop_survives_exceptions(tmpdb, monkeypatch):
    s = Scanner([], interval=300)
    calls = []

    def boom(**kw):
        calls.append(1)
        if len(calls) == 1:
            raise sqlite3.OperationalError("database is locked")
        s._stop.set()
        return []
    monkeypatch.setattr(s, "scan", boom)
    monkeypatch.setattr(s._wake, "wait", lambda t: None)       # beklemeden sonraki tura geç
    s.loop()
    assert len(calls) == 2                                     # ilk hatada iş parçacığı ölmedi
    assert s.consecutive_failures == 0 and "database is locked" in s.last_error


def test_backoff_and_health_after_repeated_failures(tmpdb, monkeypatch):
    s = Scanner([], interval=300)
    waits = []

    def fail(**kw):
        if len(waits) >= 4:
            s._stop.set()
        raise RuntimeError("ağ yok")
    monkeypatch.setattr(s, "scan", fail)
    monkeypatch.setattr(s._wake, "wait", lambda t: waits.append(t))
    s.loop()
    # 5, 10, 20, en fazla 30 dk; tur başından sayıldığı için birkaç ms eksik
    assert waits[:4] == pytest.approx([300, 600, 1200, 1800], abs=1)
    ok, problems = s.health()
    assert not ok and "art arda" in problems[0]


def test_all_sources_failing_counts_as_failure(tmpdb, monkeypatch):
    s = Scanner([], interval=300)
    monkeypatch.setattr(s, "scan", lambda **kw: (s._stop.set(), [{"source": "a", "status": "error", "error": "x"}])[1])
    monkeypatch.setattr(s._wake, "wait", lambda t: None)
    s.loop()
    assert s.consecutive_failures == 1


def test_health_reports_stalled_scan_and_dead_thread(tmpdb, monkeypatch):
    s = Scanner([], interval=300)
    s.running, s.last_started = True, time.time() - scanner_mod.STALL_SECONDS - 10
    ok, problems = s.health()
    assert not ok and "sürüyor" in problems[0]
    s.running = False
    s.thread = threading.Thread(target=lambda: None)
    s.thread.start()
    s.thread.join()
    ok, problems = s.health()
    assert not ok and "durmuş" in problems[0]


def test_watchdog_exits_on_long_scan(tmpdb):
    s = Scanner([], interval=300)
    s.running, s.last_started = True, time.time() - scanner_mod.WATCHDOG_SECONDS - 10
    exits = []
    s._watchdog(exit_fn=exits.append, check_every=0.01)
    assert exits == [1]


# ---------------- snapshot koruması ----------------

def test_snapshot_guard_skips_mass_deletion(tmpdb):
    conn = db.connect()
    c = Snap(400)
    c.run(conn)
    c.records = c.records[:100]                                 # 300/400 kayıt kayboldu: liste bozuk
    r = c.run(conn)
    assert r["status"] == "warn"
    assert conn.execute("SELECT COUNT(*) FROM evidence WHERE source='snap'").fetchone()[0] == 400
    st = conn.execute("SELECT status, message, last_ok FROM source_state WHERE source='snap'").fetchone()
    assert st["status"] == "warn" and "silme atlandı" in st["message"] and st["last_ok"]


def test_snapshot_small_deletion_still_applies(tmpdb):
    conn = db.connect()
    c = Snap(400)
    c.run(conn)
    c.records = c.records[:390]
    assert c.run(conn)["status"] == "ok"
    assert conn.execute("SELECT COUNT(*) FROM evidence WHERE source='snap'").fetchone()[0] == 390


@pytest.mark.parametrize("gone,existing,allowed", [(50, 60, True), (51, 60, False), (200, 1000, True),
                                                   (201, 1000, False), (0, 0, True)])
def test_deletion_allowed(gone, existing, allowed):
    assert base.deletion_allowed(gone, existing) is allowed


# ---------------- EUVD tamlık ----------------

def test_euvd_incomplete_pagination_raises(monkeypatch):
    pages = {0: {"total": 250, "items": [{"id": f"EUVD-{i}", "aliases": f"CVE-2024-{i:04d}"} for i in range(100)]},
             1: {"total": 250, "items": []}}

    class R:
        def __init__(self, d): self.d = d
        def json(self): return self.d
    monkeypatch.setattr("collectors.euvd.http.get", lambda url: R(pages[int(url.rsplit("=", 1)[1])]))
    with pytest.raises(RuntimeError, match="100/250"):
        list(EuvdCollector().collect())


# ---------------- CIRCL kısmi hata ----------------

def test_circl_partial_failure_still_recomputes(tmpdb, monkeypatch):
    conn = db.connect()
    db.set_source_state(conn, "circl", "ok")                   # bootstrap değil
    conn.commit()
    col = CirclCollector()

    def pages(typ, date_from):
        if typ == "exploited":
            yield [{"uuid": "u1", "vulnerability": "CVE-2024-1111", "type": "exploited",
                    "source": "cisa-kev", "creation_timestamp": "2026-12-01T00:00:00Z"}]
            return
        raise RuntimeError("CIRCL 502")
    monkeypatch.setattr(col, "_pages", pages)
    monkeypatch.setattr("collectors.circl.classify_sighting",
                        lambda s: {"kind": "active", "url": "https://kev", "detail": "kev", "confidence": "high"})
    monkeypatch.setattr("collectors.circl.TYPES", ["exploited", "seen"])
    r = col.run(conn)
    assert r["status"] == "error"
    # Kaydedilen ilk türün kanıtı seviyeyi yükseltti (hata yüzünden atlanmadı)
    assert conn.execute("SELECT e_level FROM vulns WHERE cve_id='CVE-2024-1111'").fetchone()[0] == 3


def test_prune_seen_keeps_recent_and_evidence_types(tmpdb):
    from datetime import datetime, timezone
    conn = db.connect()
    rows = [("a", "seen", "2026-01-01T00:00:00Z"), ("b", "seen", "2026-12-01T00:00:00Z"),
            ("c", "exploited", "2025-01-01T00:00:00Z")]
    conn.executemany("INSERT INTO sightings(uuid, cve_id, type, source, ts) VALUES (?, 'CVE-1', ?, 'x', ?)", rows)
    assert prune_seen(conn, datetime(2026, 12, 17, tzinfo=timezone.utc)) == 1
    assert {r[0] for r in conn.execute("SELECT uuid FROM sightings")} == {"b", "c"}


# ---------------- push ----------------

def _events_and_subs(conn, n_subs=3):
    db.ensure_vuln(conn, "CVE-2024-0001")
    conn.execute("INSERT INTO events(cve_id, old_level, new_level, at) VALUES ('CVE-2024-0001', 1, 3, 'x')")
    for i in range(n_subs):
        conn.execute("INSERT INTO push_subscriptions(endpoint, p256dh, auth, min_level, created)"
                     " VALUES (?, 'k', 'a', 1, 'x')", (f"https://fcm.googleapis.com/p/{i}",))
    conn.commit()


def test_dispatch_marks_before_sending(tmp_path, monkeypatch):
    conn = db.connect(tmp_path / "t.db")
    _events_and_subs(conn, 1)
    monkeypatch.setattr(notifier, "_vapid", lambda: None)

    def crash(s, p):
        raise SystemExit("süreç gönderim sırasında öldü")
    monkeypatch.setattr(notifier, "_push", crash)
    with pytest.raises(SystemExit):
        notifier.dispatch(conn)
    # Olay zaten işaretlenmişti: yeniden başlatmada aynı bildirim tekrar gitmez
    assert db.connect(tmp_path / "t.db").execute("SELECT notified FROM events").fetchone()[0] == 1


def test_dispatch_parallel_and_prunes_failing(tmp_path, monkeypatch):
    conn = db.connect(tmp_path / "t.db")
    _events_and_subs(conn, 3)
    conn.execute("UPDATE push_subscriptions SET fail_count = 4 WHERE endpoint = 'https://fcm.googleapis.com/p/0'")
    conn.commit()
    monkeypatch.setattr(notifier, "_vapid", lambda: None)
    active, peak, lock = [0], [0], threading.Lock()

    def push(s, p):
        with lock:
            active[0] += 1
            peak[0] = max(peak[0], active[0])
        time.sleep(0.05)
        with lock:
            active[0] -= 1
        return {"https://fcm.googleapis.com/p/0": (False, 500), "https://fcm.googleapis.com/p/1": (False, 410)}.get(s["endpoint"], (True, None))
    monkeypatch.setattr(notifier, "_push", push)
    r = notifier.dispatch(conn)
    assert r["sent"] == 1 and peak[0] > 1                       # paralel gönderildi
    left = {x[0] for x in conn.execute("SELECT endpoint FROM push_subscriptions")}
    assert left == {"https://fcm.googleapis.com/p/2"}                              # 5. hata ve 410 silindi


# ---------------- şema / kilit ----------------

def test_schema_runs_once_per_process(tmp_path, monkeypatch):
    p = tmp_path / "t.db"
    db.connect(p).close()
    calls = []
    monkeypatch.setattr(db, "_migrate", lambda conn: calls.append(1))
    for _ in range(3):
        db.connect(p).close()
    assert calls == []


def test_read_connection_not_blocked_by_writer(tmp_path):
    p = tmp_path / "t.db"
    w = db.connect(p)
    w.execute("BEGIN IMMEDIATE")
    w.execute("INSERT INTO vulns(cve_id, first_seen) VALUES ('CVE-1', 'x')")
    t = time.time()
    r = db.connect(p)
    assert r.execute("SELECT COUNT(*) FROM vulns").fetchone()[0] == 0
    assert time.time() - t < 1
    w.rollback()


def test_last_change_backfill_matches_events(tmp_path):
    p = tmp_path / "old.db"
    old = sqlite3.connect(p)
    old.executescript(
        "CREATE TABLE vulns (cve_id TEXT PRIMARY KEY, title TEXT, description TEXT, enriched_at TEXT,"
        " e_level INTEGER NOT NULL DEFAULT 0, e_changed_at TEXT, published TEXT, kev_date TEXT, vendor TEXT,"
        " first_seen TEXT NOT NULL);"
        "CREATE TABLE events (id INTEGER PRIMARY KEY, cve_id TEXT, old_level INT, new_level INT, at TEXT,"
        " notified INT DEFAULT 0, kind TEXT NOT NULL DEFAULT 'level');"
        "INSERT INTO vulns(cve_id, e_level, first_seen, enriched_at) VALUES ('CVE-A', 3, 'x', 'y'), ('CVE-B', 1, 'x', NULL);"
        "INSERT INTO events(cve_id, old_level, new_level, at) VALUES ('CVE-A', 0, 1, '2026-01-01'), ('CVE-A', 1, 3, '2026-02-01');"
        "INSERT INTO events(cve_id, old_level, new_level, at, kind) VALUES ('CVE-A', 3, 3, '2026-03-01', 'trend');")
    old.commit()
    old.close()
    conn = db.connect(p)
    got = dict(conn.execute("SELECT cve_id, last_change FROM vulns").fetchall())
    assert got == {"CVE-A": "2026-02-01", "CVE-B": None}
    st = dict(conn.execute("SELECT cve_id, record_status FROM vulns").fetchall())
    assert st == {"CVE-A": "missing", "CVE-B": None}            # zenginleştirilmiş ama bilgisi yok -> missing


def test_recompute_sets_last_change(tmp_path):
    from core.exploitability import recompute
    conn = db.connect(tmp_path / "t.db")
    db.add_evidence(conn, "CVE-2024-1", "cisa_kev", "active", "u")
    recompute(conn, {"CVE-2024-1"})
    v = conn.execute("SELECT e_level, last_change FROM vulns").fetchone()
    ev = conn.execute("SELECT at FROM events").fetchone()
    assert v["e_level"] == 3 and v["last_change"] == ev["at"]


# ---------------- kaydı olmayan CVE'ler ----------------

def test_cvelist_marks_missing_and_rechecks(tmpdb, monkeypatch):
    import collectors.cvelist as cl
    conn = db.connect()
    db.ensure_vuln(conn, "CVE-2024-9999")
    conn.commit()
    col = cl.CveListCollector()
    monkeypatch.setattr(col, "_delta_cves", lambda conn: set())
    fetched = []
    monkeypatch.setattr(cl, "_fetch", lambda cve: (fetched.append(cve), (cve, None, "404"))[1])
    col.run(conn)
    assert conn.execute("SELECT record_status FROM vulns").fetchone()[0] == "missing"
    col.run(conn)                                               # 7 gün dolmadı: tekrar denenmez
    assert fetched == ["CVE-2024-9999"]
    conn.execute("UPDATE vulns SET enriched_at = '2020-01-01T00:00:00Z'")
    col.run(conn)                                               # süre doldu: yeniden denenir
    assert fetched == ["CVE-2024-9999", "CVE-2024-9999"]


# ---------------- sağlık uç noktası ----------------

def test_health_endpoint(tmpdb, monkeypatch):
    pytest.importorskip("httpx2")
    import importlib
    monkeypatch.setenv("HEIMDAL_SCANNER", "0")
    monkeypatch.setenv("HEIMDAL_PUBLIC", "0")
    from fastapi.testclient import TestClient
    import api.app as appmod
    appmod = importlib.reload(appmod)
    c = TestClient(appmod.app)
    r = c.get("/api/health")
    assert r.status_code == 200 and r.json()["ok"] is True
    monkeypatch.setenv("HEIMDAL_SCANNER", "1")
    appmod.scanner.consecutive_failures, appmod.scanner.last_error = 3, "ağ yok"
    r = c.get("/api/health")
    assert r.status_code == 503 and "art arda" in r.json()["problems"][0]
    conn = db.connect()
    db.set_source_state(conn, "kev", "ok")
    conn.commit()
    s = c.get("/api/scan").json()
    assert s["from_db"] is True and s["last_finished"]          # yeniden başlatma sonrası boş değil


def _other_writer_ok(path) -> bool:
    """Başka bir bağlantı şu anda yazma kilidi alabiliyor mu (beklemeden)?"""
    import sqlite3
    other = sqlite3.connect(path, timeout=0)
    try:
        other.execute("BEGIN IMMEDIATE")
        other.rollback()
        return True
    except sqlite3.OperationalError:
        return False
    finally:
        other.close()


def test_circl_commits_between_pages(tmpdb, monkeypatch):
    """Sonraki sayfa ağdan beklenirken yazma kilidi tutulmaz."""
    conn = db.connect()
    db.set_source_state(conn, "circl", "ok")
    conn.commit()
    col = CirclCollector()
    seen = []

    def pages(typ, date_from):
        if typ != "exploited":
            return
        yield [{"uuid": "p1", "vulnerability": "CVE-2024-2222", "type": "exploited", "source": "x",
                "creation_timestamp": "2026-12-01T00:00:00Z"}]
        seen.append(_other_writer_ok(db.DB_PATH))           # ikinci sayfa "isteniyor"
        yield []
    monkeypatch.setattr(col, "_pages", pages)
    monkeypatch.setattr("collectors.circl.classify_sighting",
                        lambda s: {"kind": "poc", "url": "https://p", "detail": "p", "confidence": "high"})
    col.run(conn)
    assert seen == [True]


def test_poctrust_commits_per_repo_and_recomputes_on_error(tmpdb, monkeypatch):
    from collectors.poctrust import PocTrustCollector
    from core import poctrust
    conn = db.connect()
    for cve, url in (("CVE-2024-3333", "https://github.com/a/one"), ("CVE-2024-4444", "https://github.com/b/two")):
        db.add_evidence(conn, cve, "poc_github", "poc", url, "PoC", confidence="low")
    conn.commit()
    col = PocTrustCollector()
    monkeypatch.setattr(col, "queue", lambda c, limit: [("https://github.com/a/one", "CVE-2024-3333"),
                                                        ("https://github.com/b/two", "CVE-2024-4444")])
    free = []

    def analyze(root, cve):
        if root.endswith("two"):
            free.append(_other_writer_ok(db.DB_PATH))       # ikinci depo için GitHub "bekleniyor"
        return {"verdict": poctrust.GUVENILIR, "score": 9, "reasons": []}
    monkeypatch.setattr(col, "analyze_repo", analyze)
    import collectors.poctrust as pt
    real = pt.apply_verdict

    def apply(c, url, verdict):                             # ikinci depoda tur dışı bir hata
        if url.endswith("two"):
            raise RuntimeError("disk dolu")
        return real(c, url, verdict)
    monkeypatch.setattr(pt, "apply_verdict", apply)
    monkeypatch.setattr("collectors.poctrust.http.get", lambda *a, **k: None)
    r = col.run(conn)
    assert free == [True] and r["status"] == "error"
    assert conn.execute("SELECT COUNT(*) FROM poc_repos WHERE url LIKE '%one'").fetchone()[0] == 1
    assert conn.execute("SELECT e_level FROM vulns WHERE cve_id='CVE-2024-3333'").fetchone()[0] == 1, r


def test_circl_oversized_page_is_split(monkeypatch):
    """1000'lik sayfa boyut sınırını aşarsa aynı aralık 100'lük parçalarla, eksiksiz ve tekrarsız okunur."""
    from core import http
    rows = [{"uuid": str(i), "content": "x"} for i in range(2350)]
    calls = []

    def fake_get(url, params, timeout):
        page, size = params["page"], params["per_page"]
        calls.append((page, size))
        if size == 1000 and page == 2:
            raise http.ResponseTooLarge("büyük")
        body = {"data": rows[(page - 1) * size:page * size], "metadata": {"count": len(rows)}}
        return type("R", (), {"json": lambda self: body})()

    monkeypatch.setattr("collectors.circl.http.get", fake_get)
    pages = list(CirclCollector()._pages("seen", "2026-11-27"))
    assert [s["uuid"] for p in pages for s in p] == [r["uuid"] for r in rows]
    assert calls == [(1, 1000), (2, 1000)] + [(p, 100) for p in range(11, 21)] + [(3, 1000)]


def test_deeply_nested_cve_record_is_only_unreadable(monkeypatch):
    """Binlerce iç içe köşeli ayraç json'da ValueError değil RecursionError verir: turu değil yalnızca o kaydı durdurur."""
    from collectors import cvelist
    body = "[" * 200_000
    monkeypatch.setattr(cvelist, "http_get", lambda *a, **k: type("R", (), {"json": lambda self: json.loads(body)})())
    with pytest.raises(RecursionError):
        json.loads(body)
    assert cvelist._fetch("CVE-2026-0001") == ("CVE-2026-0001", None, cvelist.UNDECODABLE)
