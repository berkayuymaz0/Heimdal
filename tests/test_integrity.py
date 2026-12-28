"""Veri bütünlüğü: yarım yazılan turun geri alınması ve kanıtıyla uyuşmayan seviyelerin onarımı."""
import pytest

from collectors.base import Collector
from core import db, exploitability, maintenance, notifier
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
