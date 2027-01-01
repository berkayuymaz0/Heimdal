"""İstatistik yanıtının arka planda hazırlanması (api/prepared.py)."""
import importlib
import re
import threading
from pathlib import Path

import pytest

from api import prepared
from api.prepared import PERIODS, PreparedSeries

WEB = Path(__file__).resolve().parent.parent / "web"


@pytest.fixture
def clock(monkeypatch):
    now = {"t": 1000.0, "day": "2027-01-01"}
    monkeypatch.setattr(prepared.time, "monotonic", lambda: now["t"])
    monkeypatch.setattr(prepared, "_today", lambda: now["day"])
    return now


def _series(calls, gen):
    def build(periods):
        calls.append(gen["n"])
        return {d: f"{d}:{gen['n']}".encode() for d in periods}
    return PreparedSeries(build, lambda: gen["n"])


def test_rebuilt_after_each_scan_and_old_answer_kept_meanwhile(clock):
    calls, gen = [], {"n": 0}
    p = _series(calls, gen)
    assert p.get("90") is None                       # henüz hazır değil: istek kendisi hesaplar
    assert p.refresh() and not p.refresh()
    assert p.get("90") == p.get(None) == b"90:0" and p.get("30") == b"30:0"
    assert p.get("45") is None and p.get("x") is None
    gen["n"] = 1
    assert p.get("90") == b"90:0"                    # yenisi hazırlanana kadar önceki
    assert p.refresh() and p.get("90") == b"90:1"
    clock["t"] += prepared.REFRESH_SECONDS           # uzun tarama
    assert p.refresh() and calls == [0, 1, 1]


def test_stale_answer_is_not_served(clock):
    p = _series([], {"n": 0})
    p.refresh()
    clock["t"] += prepared.MAX_AGE + 1               # iş parçacığı durmuş
    assert p.get("90") is None
    p.refresh()
    clock["day"] = "2027-01-02"                      # dönem dünden sayılmış
    assert p.get("90") is None
    assert p.refresh() and p.get("90")


def test_failed_build_keeps_thread_alive(monkeypatch):
    stop, seen = threading.Event(), []

    def build(periods):
        seen.append(1)
        if len(seen) == 1:
            raise RuntimeError("veritabanı meşgul")
        stop.set()
        return {}
    waits = []
    real = stop.wait
    monkeypatch.setattr(stop, "wait", lambda s: waits.append(s) or real(0))
    PreparedSeries(build, lambda: 0)._loop(stop)
    assert len(seen) == 2 and waits[:2] == [0, 60]


def test_periods_match_page_buttons():
    page = (WEB / "istatistik.html").read_text()
    assert tuple(int(d) for d in re.findall(r'<button data-d="(\d+)"', page)) == PERIODS


def test_endpoint_serves_prepared_answer(monkeypatch, tmp_path):
    pytest.importorskip("httpx2")
    monkeypatch.setenv("HEIMDAL_SCANNER", "0")
    monkeypatch.setenv("HEIMDAL_DATA_DIR", str(tmp_path))
    from fastapi.testclient import TestClient

    import api.app as appmod
    appmod = importlib.reload(appmod)
    c = TestClient(appmod.app)
    live = {d: c.get(f"/api/stats/series?days={d}") for d in PERIODS}
    assert all(r.headers["X-Cache"] == "MISS" for r in live.values())
    monkeypatch.setattr(appmod.prepared, "_ready", None)      # test bitince hazır yanıt kalmasın
    monkeypatch.setattr(appmod, "cache", appmod.ResponseCache(ttl=60))
    appmod.prepared.refresh()
    for d in PERIODS:
        r = c.get(f"/api/stats/series?days={d}")
        assert r.headers["X-Cache"] == "HIT" and r.content == live[d].content
    assert c.get("/api/stats/series").json()["days"] == 90
    assert c.get("/api/stats/series?days=45").headers["X-Cache"] == "MISS"
    assert c.get("/api/stats/series?days=6").status_code == 422
