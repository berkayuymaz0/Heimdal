"""Veri bütünlüğü: yarım yazılan turun geri alınması, kanıtıyla uyuşmayan seviyelerin onarımı ve tek işlemde göç."""
import sqlite3

import pytest

from collectors import cvelist, vulnrichment
from collectors.circl import CirclCollector
from collectors.base import Collector
from core import db, exploitability, maintenance, notifier, trend
from core.scanner import Scanner

CVE = "CVE-2026-1000"


class Boom(Collector):
    name, label, snapshot, fail = "boom", "Boom", False, True

    def collect(self):
        return [{"cve": CVE, "kind": "active", "url": "u"}]

    def after_sync(self, conn, records):
        if self.fail:
            raise RuntimeError("yazma hatası")
        return set()


class Fine(Collector):
    name, label, snapshot = "fine", "Fine", False

    def collect(self):
        return [{"cve": "CVE-2026-1001", "kind": "poc", "url": "u"}]


class OwnRun(Collector):
    """run()'ı ezen kaynak: yazdıktan sonra hata fırlatır."""
    name, label = "own", "Own"

    def run(self, conn):
        db.add_evidence(conn, CVE, self.name, "active", "u")
        raise RuntimeError("yazma hatası")


@pytest.fixture
def dbx(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(notifier, "dispatch", lambda conn: {"status": "ok"})
    c = db.connect()
    for n in ("boom", "fine", "own"):
        db.set_source_state(c, n, "ok")
    c.commit()
    yield c
    c.close()


def state(conn, source):
    return conn.execute("SELECT status, message FROM source_state WHERE source=?", (source,)).fetchone()


def level(conn, cve=CVE):
    return conn.execute("SELECT e_level FROM vulns WHERE cve_id=?", (cve,)).fetchone()[0]


def test_store_failure_rolls_back_and_recovers(dbx):
    boom = Boom()
    results = Scanner([boom, Fine()]).scan(force=True)
    assert [r["status"] for r in results[:2]] == ["error", "ok"]
    assert dbx.execute("SELECT COUNT(*) FROM evidence WHERE source='boom'").fetchone()[0] == 0
    assert tuple(state(dbx, "boom")) == ("error", "yazma hatası")
    boom.fail = False
    Scanner([boom, Fine()]).scan(force=True)
    assert level(dbx) == 3
    assert dbx.execute("SELECT COUNT(*) FROM events WHERE cve_id=? AND kind='level'", (CVE,)).fetchone()[0] == 1


def test_own_run_failure_rolls_back_in_scanner(dbx):
    Scanner([OwnRun(), Fine()]).scan(force=True)
    assert dbx.execute("SELECT COUNT(*) FROM evidence WHERE source='own'").fetchone()[0] == 0
    assert tuple(state(dbx, "own")) == ("error", "yazma hatası")
    assert state(dbx, "fine")["status"] == "ok"


def test_repair_levels_is_silent(dbx):
    db.add_evidence(dbx, CVE, "cisa_ssvc", "poc", "u")
    assert exploitability.repair_levels(dbx) == [CVE]
    assert level(dbx) == 1
    assert dbx.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
    assert exploitability.repair_levels(dbx) == []


def test_repair_levels_lowers_and_ignores_low_confidence(dbx):
    db.add_evidence(dbx, CVE, "rapid7", "active", "u", confidence="low")
    dbx.execute("UPDATE vulns SET e_level = 3 WHERE cve_id = ?", (CVE,))
    assert exploitability.repair_levels(dbx) == [CVE]
    assert level(dbx) == 0
    assert dbx.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0


def test_maintenance_repairs_level_mismatch(dbx):
    db.add_evidence(dbx, CVE, "cisa_kev", "active", "u")
    dbx.commit()
    assert maintenance.run_if_due(dbx)["repaired_levels"] == 1
    assert level(dbx) == 3


def _run_one_turn(monkeypatch):
    s = Scanner([], interval=300)
    scans = []
    monkeypatch.setattr(s, "scan", lambda **kw: (scans.append(1), s._stop.set(), [])[2])
    monkeypatch.setattr(s, "_maybe_backup", lambda: None)
    monkeypatch.setattr(s, "_maybe_maintain", lambda: None)
    monkeypatch.setattr(s._wake, "wait", lambda t: None)
    s.loop()
    return scans


def test_loop_repairs_levels_before_first_scan(dbx, monkeypatch):
    db.add_evidence(dbx, CVE, "cisa_kev", "active", "u")
    dbx.commit()
    _run_one_turn(monkeypatch)
    assert level(dbx) == 3


def test_loop_scans_even_if_startup_repair_fails(dbx, monkeypatch):
    db.add_evidence(dbx, CVE, "cisa_kev", "active", "u")
    dbx.commit()

    def broken(conn):
        conn.execute("UPDATE vulns SET e_level = 2")
        raise RuntimeError("onarım hatası")
    monkeypatch.setattr(exploitability, "repair_levels", broken)
    assert _run_one_turn(monkeypatch) == [1]
    assert level(dbx) == 0


def _rec(cve, ssvc="active", at="2026-12-01T00:00:00Z"):
    return {"cveMetadata": {"state": "PUBLISHED", "cveId": cve, "datePublished": "2026-12-01T00:00:00Z"},
            "containers": {"cna": {"descriptions": [{"lang": "en", "value": "x"}]},
                           "adp": [{"metrics": [{"other": {"type": "ssvc", "content": {
                               "timestamp": at, "options": [{"Exploitation": ssvc}]}}}]}]}}


def _mismatch(c):
    return c.execute("SELECT COUNT(*) FROM vulns v WHERE e_level != 3 AND EXISTS (SELECT 1 FROM evidence e"
                     " WHERE e.cve_id=v.cve_id AND e.kind='active' AND e.confidence='high')").fetchone()[0]


def retries(conn):
    return [r[0] for r in conn.execute("SELECT item_key FROM feed_items WHERE source='cvelist'"
                                       " AND item_key LIKE 'retry:%' ORDER BY item_key")]


def level_events(conn):
    return [r[0] for r in conn.execute("SELECT cve_id FROM events WHERE kind='level' ORDER BY cve_id")]


def _cvelist(dbx, monkeypatch, delta, fetch):
    monkeypatch.setattr(cvelist.CveListCollector, "_delta_cves", lambda self, conn: set(delta))
    monkeypatch.setattr(cvelist, "_fetch", fetch)
    return cvelist.CveListCollector().run(dbx)


def _ok(cve):
    return cve, _rec(cve, at=db.now()), None


def test_cvelist_interrupted_run_keeps_levels_consistent(dbx, monkeypatch):
    for i in range(700): db.ensure_vuln(dbx, f"CVE-2020-{10000+i}")
    db.set_source_state(dbx, "cvelist", "ok"); dbx.commit()
    monkeypatch.setattr(cvelist.CveListCollector, "_delta_cves", lambda self, conn: set())
    n = iter(range(10_000))
    def fetch(cve): return cve, _rec(cve), None
    real = cvelist.store_parsed
    def store(conn, p, fresh=False):
        if next(n) == 620: raise KeyboardInterrupt
        real(conn, p, fresh)
    monkeypatch.setattr(cvelist, "_fetch", fetch); monkeypatch.setattr(cvelist, "store_parsed", store)
    with pytest.raises(KeyboardInterrupt): cvelist.CveListCollector().run(dbx)
    dbx.rollback()
    assert dbx.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] > 0
    assert _mismatch(dbx) == 0


def test_cvelist_failed_delta_is_retried_after_cursor_advances(dbx, monkeypatch):
    db.set_source_state(dbx, "cvelist", "ok"); dbx.commit()
    deltas = iter([{CVE}, set()])
    monkeypatch.setattr(cvelist.CveListCollector, "_delta_cves", lambda self, conn: next(deltas))
    monkeypatch.setattr(cvelist, "_fetch", lambda c: (c, None, "429"))
    cvelist.CveListCollector().run(dbx)
    monkeypatch.setattr(cvelist, "_fetch", lambda c: (c, _rec(c, at=db.now()), None))
    cvelist.CveListCollector().run(dbx)
    assert dbx.execute("SELECT e_level FROM vulns WHERE cve_id=?", (CVE,)).fetchone()[0] == 3
    assert dbx.execute("SELECT COUNT(*) FROM feed_items WHERE item_key LIKE 'retry:%'").fetchone()[0] == 0
    assert level_events(dbx) == [CVE]                  # yeniden denenen CVE delta sayılır


def test_cvelist_retry_is_dropped_on_404(dbx, monkeypatch):
    db.set_source_state(dbx, "cvelist", "ok"); dbx.commit()
    _cvelist(dbx, monkeypatch, {CVE}, lambda c: (c, None, "zaman aşımı"))
    assert retries(dbx) == [f"retry:{CVE}"]
    _cvelist(dbx, monkeypatch, set(), lambda c: (c, None, "404"))
    assert retries(dbx) == []


def test_cvelist_failed_backlog_is_not_queued_for_retry(dbx, monkeypatch):
    """Birikimden okunamayan kayıt zaten kuyrukta kalır; delta sayılıp eski karar için olay üretmemeli."""
    db.ensure_vuln(dbx, CVE)
    db.set_source_state(dbx, "cvelist", "ok"); dbx.commit()
    _cvelist(dbx, monkeypatch, set(), lambda c: (c, None, "429"))
    assert retries(dbx) == []
    _cvelist(dbx, monkeypatch, set(), _ok)
    assert level(dbx) == 3 and level_events(dbx) == []


def test_cvelist_malformed_record_does_not_block_run(dbx, monkeypatch):
    bad, good = "CVE-2026-1001", "CVE-2026-1002"
    db.set_source_state(dbx, "cvelist", "ok"); dbx.commit()

    def fetch(cve):
        rec = _rec(cve)
        if cve == bad:
            del rec["containers"]["cna"]["descriptions"][0]["value"]
        return cve, rec, None
    r = _cvelist(dbx, monkeypatch, {bad, good}, fetch)
    assert (r["status"], r["failed"]) == ("ok", 1)
    assert level(dbx, good) == 3
    assert retries(dbx) == [f"retry:{bad}"]


def test_cvelist_record_failing_midway_leaves_nothing_behind(dbx, monkeypatch):
    """Yazarken hata veren kaydın yarım satırları (başlık, affected) kalıcılaşmaz."""
    bad, good = "CVE-2026-1001", "CVE-2026-1002"
    db.set_source_state(dbx, "cvelist", "ok"); dbx.commit()

    def fetch(cve):
        rec = _rec(cve)
        if cve == bad:
            rec["containers"]["cna"]["affected"] = [{"vendor": {"ad": "sözlük"}, "product": "p"}]
        return cve, rec, None
    r = _cvelist(dbx, monkeypatch, {bad, good}, fetch)
    assert r["failed"] == 1 and level(dbx, good) == 3
    assert dbx.execute("SELECT COUNT(*) FROM vulns WHERE cve_id=?", (bad,)).fetchone()[0] == 0
    assert retries(dbx) == [f"retry:{bad}"]


@pytest.mark.parametrize("failing, status", [(20, "ok"), (21, "warn")])
def test_cvelist_many_failures_warn(dbx, monkeypatch, failing, status):
    db.set_source_state(dbx, "cvelist", "ok"); dbx.commit()
    delta = {f"CVE-2026-{2000 + i}" for i in range(100)}
    broken = set(sorted(delta)[:failing])
    r = _cvelist(dbx, monkeypatch, delta, lambda c: (c, None, "429") if c in broken else _ok(c))
    assert r["status"] == status
    assert state(dbx, "cvelist")["status"] == status


def test_cvelist_first_run_emits_nothing(dbx, monkeypatch):
    r = _cvelist(dbx, monkeypatch, {CVE}, _ok)
    assert level(dbx) == 3 and r["events"] == 0
    assert dbx.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0


class _KillAfterCommit:
    """n. commit kalıcı olduktan hemen sonra süreç ölür."""

    def __init__(self, conn, n):
        self.conn, self.left = conn, n

    def commit(self):
        self.conn.commit()
        self.left -= 1
        if not self.left:
            raise KeyboardInterrupt

    def __getattr__(self, name):
        return getattr(self.conn, name)


@pytest.mark.parametrize("commits", [1, 2, 3, 4])
def test_cvelist_kill_after_any_commit_loses_no_delta(dbx, monkeypatch, commits):
    cves = [f"CVE-2026-{10000 + i}" for i in range(1200)]          # 3 parça + imleç
    broken = set(cves[::100])
    db.set_source_state(dbx, "cvelist", "ok"); dbx.commit()
    entries = [{"fetchTime": "2999-01-01T00:00:00.000Z", "new": [{"cveId": c} for c in cves]}]
    monkeypatch.setattr(cvelist, "http_get", lambda url, **kw: type("R", (), {"json": lambda self: entries})())
    monkeypatch.setattr(cvelist, "_fetch", lambda c: (c, None, "429") if c in broken else _ok(c))
    with pytest.raises(KeyboardInterrupt):
        cvelist.CveListCollector().run(_KillAfterCommit(dbx, commits))
    dbx.rollback()
    assert _mismatch(dbx) == 0
    if dbx.execute("SELECT 1 FROM feed_items WHERE item_key LIKE 'delta:%'").fetchone():
        known = {r[0] for r in dbx.execute("SELECT cve_id FROM vulns")} | {k[6:] for k in retries(dbx)}
        assert set(cves) <= known
    monkeypatch.setattr(cvelist, "_fetch", _ok)
    cvelist.CveListCollector().run(dbx)
    assert level_events(dbx) == cves                               # hepsi E3 ve tam bir kez bildirilir
    assert retries(dbx) == []


def _sighting(uuid, cve, ts="2026-12-20T00:00:00Z", source="x"):
    return {"uuid": uuid, "vulnerability": cve, "type": "exploited", "source": source, "creation_timestamp": ts}


def _kev(uuid, cve):
    return _sighting(uuid, cve, ts=db.now(),
                     source="https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/" + uuid) | {
                         "vulnerability_lookup_origin": "405284c2-e461-4670-8979-7fd2c9755a60"}


def test_circl_kill_between_pages_keeps_levels(dbx, monkeypatch):
    db.set_source_state(dbx, "circl", "ok"); dbx.commit()
    col = CirclCollector()

    def pages(typ, date_from):
        yield [_kev("k1", CVE), _sighting("s1", "CVE-2026-1001", ts=db.now(), source="The Shadowserver (honeypot)")]
        raise KeyboardInterrupt
    monkeypatch.setattr(col, "_pages", pages)
    with pytest.raises(KeyboardInterrupt):
        col.run(dbx)
    dbx.rollback()
    assert level(dbx) == 3 and level(dbx, "CVE-2026-1001") == 3
    assert level_events(dbx) == [CVE, "CVE-2026-1001"]
    assert dbx.execute("SELECT first_active_at FROM vulns WHERE cve_id=?", (CVE,)).fetchone()[0]


def test_circl_shadowserver_date_is_earliest_across_pages(dbx, monkeypatch):
    col = CirclCollector()

    def pages(typ, date_from):
        if typ != "exploited":
            return
        for uuid, ts in (("s2", "2026-12-20T00:00:00Z"), ("s1", "2026-01-05T00:00:00Z")):   # yeniden eskiye
            yield [_sighting(uuid, CVE, ts=ts, source="The Shadowserver (honeypot)")]
    monkeypatch.setattr(col, "_pages", pages)
    col.run(dbx)
    assert dbx.execute("SELECT source_date FROM evidence WHERE source='shadowserver'").fetchone()[0] == "2026-01-05"
    assert dbx.execute("SELECT first_active_at FROM vulns").fetchone()[0] == "2026-01-05"


def _archive(dbx, monkeypatch, end):
    db.set_source_state(dbx, "vulnrichment", "ok"); dbx.commit()

    def records(stream):
        for i in range(5):
            yield cvelist.parse_record(_rec(f"CVE-2020-{1000 + i}", at=db.now()))
        raise end
    response = type("R", (), {"raw": None, "close": lambda self: None})()
    monkeypatch.setattr(vulnrichment.http, "get", lambda *a, **k: response)
    monkeypatch.setattr(vulnrichment, "records", records)
    col = vulnrichment.VulnrichmentCollector()
    col.commit_every = 2
    return col


def test_vulnrichment_kill_keeps_levels_consistent(dbx, monkeypatch):
    col = _archive(dbx, monkeypatch, KeyboardInterrupt)
    with pytest.raises(KeyboardInterrupt):
        col.run(dbx)
    dbx.rollback()
    assert dbx.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 4
    assert _mismatch(dbx) == 0 and len(level_events(dbx)) == 4


def test_vulnrichment_error_computes_levels_of_written_records(dbx, monkeypatch):
    r = _archive(dbx, monkeypatch, RuntimeError("akış koptu")).run(dbx)
    assert r["status"] == "error"
    assert dbx.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 5
    assert _mismatch(dbx) == 0 and len(level_events(dbx)) == 5


def _old_file(tmp_path):
    """sightings.author kolonu henüz olmayan, bir bahsetmesi bulunan eski veritabanı."""
    p = tmp_path / "old.db"
    db.connect(p).close()
    db._initialized.clear()
    raw = sqlite3.connect(p)
    raw.execute("DROP INDEX IF EXISTS ix_sightings_author")
    raw.execute("ALTER TABLE sightings DROP COLUMN author")
    raw.execute("INSERT INTO vulns(cve_id, first_seen, updated) VALUES (?, 'x', 'x')", (CVE,))
    raw.execute("INSERT INTO sightings(uuid, cve_id, type, source, ts) VALUES ('u', ?, 'seen',"
                " 'https://infosec.exchange/@a/1', '2026-12-01T00:00:00Z')", (CVE,))
    raw.commit()
    raw.close()
    return p


def _columns(p, table):
    raw = sqlite3.connect(p)
    try:
        return {r[1] for r in raw.execute(f"PRAGMA table_info({table})")}
    finally:
        raw.close()


def test_interrupted_migration_resumes(tmp_path, monkeypatch):
    p = _old_file(tmp_path)
    used, real = [], db._migrate
    with monkeypatch.context() as m:
        m.setattr(trend, "author_of", lambda s: 1 / 0)
        m.setattr(db, "_migrate", lambda conn: (used.append(conn), real(conn)))
        with pytest.raises(ZeroDivisionError):
            db.connect(p)
    assert "author" not in _columns(p, "sightings")                # ALTER da geri alınır
    assert str(p.resolve()) not in db._initialized
    with pytest.raises(sqlite3.ProgrammingError):                  # bağlantı kapatılmış
        used[0].execute("SELECT 1")
    c = db.connect(p)
    assert c.execute("SELECT COUNT(*) FROM sightings WHERE author IS NULL").fetchone()[0] == 0
    assert c.execute("SELECT 1 FROM sqlite_master WHERE name='ix_sightings_author'").fetchone()
    c.close()


def test_migration_is_one_transaction(tmp_path):
    """Kolon denetimi yazma kilidi alındıktan sonra yapılır; veri doldurma yardımcıları ara commit yapmaz."""
    p = _old_file(tmp_path)
    raw = sqlite3.connect(p)
    for table, col in (("vulns", "e3_groups"), ("vulns", "disclosed_at"), ("evidence", "source_date"),
                       ("events", "source")):
        raw.execute(f"ALTER TABLE {table} DROP COLUMN {col}")
    raw.execute("DELETE FROM feed_items")                          # tek seferlik onarımlar yeniden çalışsın
    raw.commit()
    raw.row_factory = sqlite3.Row
    seen = []
    raw.set_trace_callback(seen.append)
    db._migrate(raw)
    raw.close()
    control = [s for s in seen if s.split()[0].upper() in ("BEGIN", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE")]
    assert control == ["BEGIN IMMEDIATE", "COMMIT"]
    assert (seen[0], seen[-1]) == ("BEGIN IMMEDIATE", "COMMIT")


def test_second_connect_changes_nothing(tmp_path):
    p = _old_file(tmp_path)
    db.connect(p).close()
    db._initialized.clear()

    def snapshot():
        raw = sqlite3.connect(p)
        try:
            return list(raw.iterdump())
        finally:
            raw.close()
    before = snapshot()
    c = db.connect(p)
    assert not c.in_transaction and c.total_changes == 0
    c.close()
    assert snapshot() == before
