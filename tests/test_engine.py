"""Tarama motoru: takılan kaynak diğerlerini ve bildirimleri durdurmaz, tam ağ kesintisi arıza sayılır, isteklerin toplam
süresi sınırlıdır. Yalnızca yerel soketler kullanılır."""
import contextlib
import datetime as dt
import io
import ipaddress
import json
import socket
import ssl
import tarfile
import threading
import time
from concurrent.futures import Future
from types import SimpleNamespace

import pytest
import requests

import collectors
from api.routes import system
from collectors import cvelist, patchstatus, vulnrichment
from collectors import poctrust as pt
from collectors.base import Collector
from collectors.patchstatus import PatchStatusCollector
from core import db, exploitability, heartbeat, http, notifier, scanner as scanner_mod
from core.scanner import Scanner
from tests.test_integrity import CVE, Fine, dbx, level, state  # noqa: F401
from tests.test_poctrust_queue import OK_RES, _repos
from tests.test_push_security import AU, K, OK

REAL_DISPATCH = notifier.dispatch


class Down(Collector):
    name, label = "down", "Down"

    def collect(self):
        raise ConnectionError("ağ yok")


class Off(Collector):
    name, label = "off", "Off"

    def disabled_reason(self):
        return "token yok"


def source(name, order=None, collect=None, **attrs):
    def run(self):
        if order is not None:
            order.append(name)
        return collect() if collect else []
    return type("C", (Collector,), {"name": name, "label": name, "snapshot": False, "collect": run, **attrs})()


def marks(conn):
    return {r[0] for r in conn.execute("SELECT item_key FROM feed_items WHERE source = 'heimdal' AND item_key LIKE 'running:%'")}


def mark(conn, name, at=None):
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', ?, ?)", (f"running:{name}", at or db.now()))
    conn.commit()


# ---------------- Başarısız tur ----------------

def test_network_outage_counts_as_failed_round(dbx):  # noqa: F811
    s = Scanner([Down(), Off()])
    assert s.round_failed(s.scan(force=True)) is True


def test_partial_outage_is_not_failure(dbx):  # noqa: F811
    s = Scanner([Down(), Fine()])
    assert s.round_failed(s.scan(force=True)) is False


def test_sources_without_a_question_do_not_hide_an_outage(dbx):  # noqa: F811
    """Kuyruğu boş olan PoC güven analizi ve yama durumu ağa çıkmadan "çalışıyor" biter."""
    s = Scanner([Down(), pt.PocTrustCollector(), PatchStatusCollector()])
    res = s.scan(force=True)
    assert [r["status"] for r in res[:3]] == ["error", "ok", "ok"]
    assert s.round_failed(res) is True


def test_poctrust_with_only_network_errors_does_not_hide_an_outage(dbx, monkeypatch):  # noqa: F811
    _repos(dbx, 1)

    def get(*a, **kw):
        raise requests.ConnectionError("ağ yok")
    monkeypatch.setattr(http, "get", get)
    s = Scanner([Down(), pt.PocTrustCollector()])
    res = s.scan(force=True)
    assert res[1]["status"] == "warn" and s.round_failed(res) is True


def test_not_modified_is_success():
    ok = {"source": "a", "status": "ok", "unchanged": True}
    bad = {"source": "b", "status": "error", "error": "x"}
    assert Scanner.round_failed([ok, bad]) is False
    assert Scanner.round_failed([{"source": "a", "status": "disabled"}, {"source": "push", "status": "ok"}]) is False
    assert Scanner.round_failed([]) is False and Scanner.round_failed(None) is False


def _loop(monkeypatch, s, turns):
    """turns: her turun ardından çağrılacak işlevler; bitince motor durur. Beklemeleri döner."""
    waits, left = [], iter(turns)
    monkeypatch.setattr(s, "_maybe_backup", lambda: None)
    monkeypatch.setattr(s, "_maybe_maintain", lambda: None)

    def waited(t):
        waits.append(t)
        step = next(left, None)
        step() if step else s._stop.set()
    monkeypatch.setattr(s._wake, "wait", waited)
    s.loop()
    return waits


def test_outage_is_a_problem_with_one_loud_message(dbx, monkeypatch):  # noqa: F811
    down = {"on": True}

    def collect():
        if down["on"]:
            raise ConnectionError("ağ yok")
        return []
    a, b = source("a", collect=collect, interval_minutes=0), source("b", collect=collect, interval_minutes=0)
    monkeypatch.setattr(system, "ALL", [a, b])
    s, prev, loud = Scanner([a, b, Off()]), None, []

    def check():
        nonlocal prev
        text, silent, prev = heartbeat.compose(system.health_state(s), {}, prev)
        if not silent:
            loud.append(text)

    def ages(name):         # kaynaklar kesinti sırasında tek tek bayatlar
        def step():
            dbx.execute("UPDATE source_state SET last_ok = '2026-01-01T00:00:00Z' WHERE source = ?", (name,))
            dbx.commit()
            check()
        return step

    def back():
        down["on"] = False
        check()
    for n in "ab":
        db.set_source_state(dbx, n, "ok")
    dbx.commit()
    _loop(monkeypatch, s, [check, check, check, ages("a"), ages("b"), back, check])
    assert len(loud) == 2 and "sorun var" in loud[0] and "art arda 3 tarama" in loud[0] and "giderildi" in loud[1]


def test_one_failing_source_is_not_a_problem(dbx, monkeypatch):  # noqa: F811
    s = Scanner([Down(), Fine()])
    s.collectors[0].interval_minutes = s.collectors[1].interval_minutes = 0
    waits = _loop(monkeypatch, s, [lambda: None] * 4)
    assert s.consecutive_failures == 0 and s.issues() == []
    assert max(waits) <= 300


def test_failed_sources_are_retried_as_soon_as_the_network_is_back(dbx, monkeypatch):  # noqa: F811
    order, down = [], {"on": True}

    def collect():
        if down["on"]:
            raise ConnectionError("ağ yok")
        return []
    s = Scanner([source("often", order, collect, interval_minutes=0), source("daily", order, collect, interval_minutes=1440)])
    _loop(monkeypatch, s, [lambda: down.update(on=False), lambda: None])
    assert order == ["often", "daily", "often", "often", "daily"]


def test_wait_counts_from_round_start(dbx, monkeypatch):  # noqa: F811
    clock = [1000.0]
    monkeypatch.setattr(scanner_mod.time, "monotonic", lambda: clock[0])
    s, took = Scanner([], interval=300), iter([120, 900])
    monkeypatch.setattr(s, "scan", lambda **kw: clock.__setitem__(0, clock[0] + next(took)) or [])
    assert _loop(monkeypatch, s, [lambda: None]) == [180, 30]


def test_five_minute_source_runs_in_every_round(dbx, monkeypatch):  # noqa: F811
    """Turun sonunda biten kaynak, tur başından 5 dk sonra başlayan turda "zamanı gelmedi" diye atlanmaz."""
    order, now = [], [1_800_000_000.0]
    monkeypatch.setattr(scanner_mod.time, "time", lambda: now[0])
    monkeypatch.setattr(db, "now", lambda: scanner_mod._iso(now[0]))
    s = Scanner([source("x", order, lambda: now.__setitem__(0, now[0] + 200) or [])])
    s.scan()
    s.scan()
    assert order == ["x"]
    now[0] = 1_800_000_000.0 + 300
    s.scan()
    assert order == ["x", "x"]


class _SimulatedTime:
    """Sahte saat. İşçi havuzunun her işçisinin kendi saati vardır; her an yalnızca saati en geride olan işçi ilerler, havuz son işçi
    bitince biter. Gerçek iş parçacıklarının sırası sonucu etkilemez: ortak bir saatte işçiler birbirinin süresini tüketir, tur
    yüke göre dakikalarca farklı çıkardı."""

    def __init__(self):
        self.main, self._local = time.time(), threading.local()

    def now(self):
        worker = getattr(self._local, "worker", None)
        return worker.clock if worker else self.main

    def sleep(self, seconds):
        if worker := getattr(self._local, "worker", None):
            worker.clock += seconds
            worker.paused.set()
            worker.go.wait()
            worker.go.clear()
        else:
            self.main += seconds

    def pool(self, max_workers):
        return _SimulatedPool(self, max_workers)


class _SimulatedPool:
    def __init__(self, sim, max_workers):
        self.sim, self.max_workers = sim, max_workers

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def map(self, fn, items):
        jobs = [(i, item) for i, item in enumerate(items)][::-1]
        futures = [Future() for _ in jobs]
        workers = [SimpleNamespace(clock=self.sim.main, go=threading.Event(), paused=threading.Event(), done=False)
                   for _ in range(min(self.max_workers, len(jobs)))]

        def run(worker):
            self.sim._local.worker = worker
            worker.go.wait()
            worker.go.clear()
            while jobs:
                i, item = jobs.pop()
                try:
                    futures[i].set_result(fn(item))
                except Exception as e:
                    futures[i].set_exception(e)
            worker.done = True
            worker.paused.set()
        for w in workers:
            threading.Thread(target=run, args=(w,), daemon=True).start()
        while waiting := [w for w in workers if not w.done]:
            w = min(waiting, key=lambda w: w.clock)
            w.go.set()
            assert w.paused.wait(30), "işçi ilerlemiyor"
            w.paused.clear()
        self.sim.main = max([self.sim.main, *(w.clock for w in workers)])
        return [f.result() for f in futures]


@pytest.mark.parametrize("addresses", [1, 2, 4, 8])
def test_round_of_all_sources_in_a_silent_outage_stays_under_the_watchdog(dbx, monkeypatch, addresses):  # noqa: F811
    """Paketler düşürülüyor (bağlantı reddedilmez, zaman aşımına uğrar). Bağlantı sınırı sunucunun her adresi için ayrı
    işler. Gerçek toplayıcılar, sahte saat."""
    sim = _SimulatedTime()

    def connect(address, timeout=None, *a, **kw):
        sim.sleep(timeout * addresses)
        raise socket.timeout("timed out")
    for token in ("GITHUB_TOKEN", "VULNCHECK_API_TOKEN"):
        monkeypatch.setenv(token, "t")
    _repos(dbx, 5)
    for i in range(60):
        db.add_evidence(dbx, f"CVE-2026-{5000 + i}", "cisa_kev", "active", "u")
    exploitability.recompute(dbx, [r[0] for r in dbx.execute("SELECT cve_id FROM vulns")], emit_events=False)
    dbx.commit()
    s = Scanner(collectors.ALL)
    with monkeypatch.context() as m:
        m.setattr("urllib3.connection.connection.create_connection", connect)
        m.setattr(time, "time", sim.now)
        m.setattr(time, "monotonic", sim.now)
        m.setattr(time, "sleep", sim.sleep)
        m.setattr(patchstatus, "ThreadPoolExecutor", sim.pool)
        m.setattr(cvelist, "ThreadPoolExecutor", sim.pool)
        t0 = sim.main
        res = s.scan(force=True)
        minutes = (sim.main - t0) / 60
    assert s.round_failed(res) is True and len(res) == len(collectors.ALL) + 1
    assert minutes * 60 < scanner_mod.STALL_SECONDS < scanner_mod.WATCHDOG_SECONDS, f"{minutes:.0f} dakika"


# ---------------- Sıra ve bildirimler ----------------

def test_dispatch_runs_before_slow_sources(dbx, monkeypatch):  # noqa: F811
    order = []
    monkeypatch.setattr(notifier, "dispatch", lambda c: order.append("dispatch") or {"status": "ok"})

    class Slow(Fine):
        name, slow = "slow", True

        def collect(self):
            order.append("slow")
            return []
    Scanner([Fine(), Slow()]).scan(force=True)
    assert order == ["dispatch", "slow", "dispatch"]


def _event(conn, cve, new_level, kind="level"):
    db.ensure_vuln(conn, cve)
    conn.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind) VALUES (?,0,?,?,?)", (cve, new_level, db.now(), kind))
    conn.commit()


@pytest.mark.parametrize("lvl,expected", [(3, 3), (2, 2)])
def test_between_slow_sources_only_active_exploitation_is_sent(dbx, monkeypatch, lvl, expected):  # noqa: F811
    sent = []

    def dispatch(conn):
        n = conn.execute("UPDATE events SET notified = 1 WHERE notified = 0").rowcount
        conn.commit()
        sent.append(n)
        return {"status": "ok", "events": n}
    monkeypatch.setattr(notifier, "dispatch", dispatch)
    s = Scanner([source("s1", collect=lambda: _event(dbx, CVE, lvl) or [], slow=True), source("s2", slow=True)])
    res = s.scan(force=True)
    assert len(sent) == expected and sum(sent) == 1
    assert [r for r in res if r["source"] == "push"] == [{"source": "push", "status": "ok", "events": 1}]


def test_conflict_does_not_trigger_an_extra_dispatch(dbx, monkeypatch):  # noqa: F811
    """Çelişki olayı da new_level = 3 taşır ama yeni bir sömürü değildir: turun sonunu bekler."""
    sent = []
    monkeypatch.setattr(notifier, "dispatch", lambda c: sent.append(1) or {"status": "ok"})
    Scanner([source("s1", collect=lambda: _event(dbx, CVE, 3, "conflict") or [], slow=True), source("s2", slow=True)]).scan(force=True)
    assert len(sent) == 2


def test_failed_dispatch_is_reported_and_scan_goes_on(dbx, monkeypatch):  # noqa: F811
    calls = []

    def dispatch(conn):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("x")
        return {"status": "ok"}
    monkeypatch.setattr(notifier, "dispatch", dispatch)
    res = Scanner([source("s", slow=True)]).scan(force=True)
    assert len(calls) == 2 and res[-1] == {"source": "push", "status": "error", "error": "x"}


def test_collection_order():
    names = [c.name for c in collectors.ALL]
    slow = [c.name for c in collectors.ALL if c.slow]
    assert slow == ["poc_trust", "cvelist", "vulnrichment", "nvd", "patchstatus"]
    assert names[-6:] == [*slow, "epss"]            # kanıt kaynakları önce, EPSS en son


def test_interrupted_source_runs_last_after_restart(dbx):  # noqa: F811
    order = []
    mark(dbx, "a")
    s = Scanner([source("a", order), source("b", order)])
    s.scan(force=True)
    assert order == ["b", "a"] and marks(dbx) == set()
    s.scan(force=True)
    assert order == ["b", "a", "a", "b"]            # yalnızca bir kez


def test_notifications_go_out_before_the_interrupted_source(dbx, monkeypatch):  # noqa: F811
    order = []
    monkeypatch.setattr(notifier, "dispatch", lambda c: order.append("dispatch") or {"status": "ok"})
    mark(dbx, "a")
    Scanner([source("a", order), source("b", order)]).scan(force=True)
    assert order == ["b", "dispatch", "a", "dispatch"]


def test_running_mark_is_visible_while_running_and_removed_after(dbx):  # noqa: F811
    seen = []

    def bad():
        seen.append(marks(dbx))
        raise RuntimeError("x")

    class Own(Collector):
        name = label = "own"

        def run(self, conn):
            seen.append(marks(dbx))
            raise RuntimeError("x")
    Scanner([source("ok", collect=lambda: seen.append(marks(dbx)) or []), source("bad", collect=bad), Own()]).scan(force=True)
    assert seen == [{"running:ok"}, {"running:bad"}, {"running:own"}] and marks(dbx) == set()


def test_killed_source_keeps_its_mark_and_two_hanging_sources_take_turns(dbx):  # noqa: F811
    class Killed(BaseException):
        pass

    def die():
        raise Killed
    order = []
    mark(dbx, "a", "2026-12-01T00:00:00Z")          # a daha önce, b şimdi takıldı
    both = [source("a", order), source("b", order, die), source("c", order)]
    with pytest.raises(Killed):
        Scanner(both).scan(force=True)
    assert order == ["b"] and marks(dbx) == {"running:a", "running:b"}
    both[1] = source("b", order)
    Scanner(both).scan(force=True)
    assert order == ["b", "c", "a", "b"] and marks(dbx) == set()


def test_old_mark_of_a_source_that_does_not_run_is_removed(dbx):  # noqa: F811
    mark(dbx, "removed", "2026-01-01T00:00:00Z")
    mark(dbx, "other_process")                      # aynı veritabanında başka bir süreç (scheduler.py --only) çalışıyor olabilir
    Scanner([Fine()]).scan(force=True)
    assert marks(dbx) == {"running:other_process"}


def test_failed_state_write_leaves_a_clean_connection(dbx, monkeypatch):  # noqa: F811
    class Own(Collector):
        name = label = "own"

        def run(self, conn):
            raise RuntimeError("x")
    real, open_tx = db.set_source_state, []

    def set_state(conn, name, *a, **kw):
        real(conn, name, *a, **kw)
        if name == "own":
            raise RuntimeError("disk dolu")
    monkeypatch.setattr(db, "set_source_state", set_state)
    s = Scanner([Own(), Fine()])
    monkeypatch.setattr(s, "_unmark", lambda conn, c: open_tx.append(conn.in_transaction))
    s.scan(force=True)
    assert open_tx == [False, False] and state(dbx, "fine")["status"] == "ok"


# ---------------- Tur içinde birden çok gönderim ----------------

@pytest.fixture
def push(dbx, monkeypatch):  # noqa: F811
    """Gerçek dispatch, tek push abonesi (E1+); gönderimin sonucu push["ok"]'tan gelir."""
    monkeypatch.setattr(notifier, "dispatch", REAL_DISPATCH)
    monkeypatch.setattr(notifier, "_vapid", lambda: None)
    box = {"ok": iter(()), "sent": []}

    def send(sub, payload):
        ok = next(box["ok"], True)
        box["sent"].append(payload["title"])
        return ok, None if ok else 503
    monkeypatch.setattr(notifier, "_push", send)
    dbx.execute("INSERT INTO push_subscriptions(endpoint, p256dh, auth, min_level, notify_trending, created)"
                " VALUES (?,?,?,1,0,'2026-01-01T00:00:00Z')", (OK, K, AU))
    dbx.commit()
    return box


def _fails(conn):
    return [r[0] for r in conn.execute("SELECT fail_count FROM push_subscriptions")]


def _two_dispatch_scan(conn, n):
    fast = source("f", collect=lambda: _event(conn, f"CVE-2026-{2000 + n}", 2) or [])
    slow = source("s", collect=lambda: _event(conn, f"CVE-2026-{3000 + n}", 2) or [], slow=True)
    Scanner([fast, slow]).scan(force=True)


def test_two_bad_dispatches_are_one_bad_round(dbx, push):  # noqa: F811
    push["ok"] = iter([False] * 10)
    for n in range(1, notifier.MAX_FAILS):
        _two_dispatch_scan(dbx, n)
        assert _fails(dbx) == [n]
    _two_dispatch_scan(dbx, 9)
    assert _fails(dbx) == [] and len(push["sent"]) == 10


@pytest.mark.parametrize("results", [(True, False), (False, True)])
def test_one_delivery_makes_the_round_good(dbx, push, results):  # noqa: F811
    dbx.execute("UPDATE push_subscriptions SET fail_count = ?", (notifier.MAX_FAILS - 1,))
    dbx.commit()
    push["ok"] = iter(results)
    _two_dispatch_scan(dbx, 1)
    assert _fails(dbx) == [0]


@pytest.mark.parametrize("verdict,sent", [("supheli", 0), ("belirsiz", 1)])
def test_unchecked_poc_is_not_announced_before_the_check(dbx, push, monkeypatch, verdict, sent):  # noqa: F811
    """Yeni PoC deposunun E1 bildirimi, aynı turda çalışan güven analizinden önce gitmez."""
    url = "https://github.com/x/cve-2026-1000"
    db.set_source_state(dbx, "poc_github", "ok")
    dbx.commit()
    monkeypatch.setattr(pt.PocTrustCollector, "analyze_repo", lambda *a: {**OK_RES, "verdict": verdict})
    seen = []

    def before(self, conn, *a):
        seen.append(list(push["sent"]))
        return [(url, CVE)]
    monkeypatch.setattr(pt.PocTrustCollector, "queue", before)
    listing = source("poc_github", collect=lambda: [{"cve": CVE, "kind": "poc", "url": url}])
    Scanner([listing, pt.PocTrustCollector()]).scan(force=True)
    assert seen == [[]] and len(push["sent"]) == sent
    assert level(dbx) == sent


def test_held_poc_event_goes_out_early_when_the_round_was_cut(dbx, push):  # noqa: F811
    db.add_evidence(dbx, CVE, "poc_github", "poc", "https://github.com/x/cve-2026-1000")
    _event(dbx, CVE, 1)
    notifier.start_round()
    try:
        assert notifier.dispatch(dbx)["events"] == 0
        dbx.execute("UPDATE events SET at = ?", (scanner_mod._iso(time.time() - 3600),))
        dbx.commit()
        assert notifier.dispatch(dbx)["events"] == 1
    finally:
        notifier.finish_round(dbx)


def _record(cve, title="Gerçek başlık", state="PUBLISHED"):
    return {"cveMetadata": {"cveId": cve, "state": state, "datePublished": "2026-12-01T00:00:00Z"},
            "containers": {"cna": {"title": title, "affected": [{"vendor": "Acme", "product": "Box"}]},
                           "adp": [{"metrics": [{"other": {"type": "ssvc", "content": {
                               "options": [{"Exploitation": "active"}, {"Automatable": "yes"}]}}}]}]}}


def test_early_notification_reads_the_cve_record_first(dbx, monkeypatch):  # noqa: F811
    ok, gone, missing, broken = (f"CVE-2026-{n}" for n in (4001, 4002, 4003, 4004))
    for cve in (ok, gone, missing, broken):
        _event(dbx, cve, 2)
    answers = {ok: (_record(ok), None), gone: (_record(gone, state="REJECTED"), None), missing: (None, "404"),
               broken: (None, "zaman aşımı")}
    asked = []
    monkeypatch.setattr(cvelist, "_fetch", lambda cve, deadline=60: asked.append((cve, deadline)) or (cve, *answers[cve]))
    cvelist.CveListCollector().before_dispatch(dbx)
    row = {r["cve_id"]: r for r in dbx.execute("SELECT * FROM vulns")}
    assert (row[ok]["title"], row[ok]["vendor"], row[ok]["ssvc_automatable"]) == ("Gerçek başlık", "Acme", "yes")
    # Asıl tur kaydı baştan okur: SSVC "active" kararını ve olayını o yazar
    assert row[ok]["enriched_at"] is None and row[ok]["ssvc_exploitation"] is None and level(dbx, ok) == 0
    assert dbx.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 0
    assert (row[gone]["record_status"], row[missing]["record_status"], row[broken]["record_status"]) == ("rejected", "missing", None)
    assert {d for _, d in asked} == {10} and not dbx.in_transaction


# ---------------- PoC güven analizinin süresi ----------------

def test_poctrust_stops_after_time_budget(dbx, monkeypatch):  # noqa: F811
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    _repos(dbx, 10)
    clock = [5000.0]
    monkeypatch.setattr(pt.time, "monotonic", lambda: clock[0])

    def analyze(self, root, cve):
        clock[0] += 25
        return OK_RES
    monkeypatch.setattr(pt.PocTrustCollector, "analyze_repo", analyze)
    r = pt.PocTrustCollector().run(dbx)
    assert (r["status"], r["records"]) == ("ok", 3)
    st = state(dbx, "poc_trust")
    assert st["status"] == "ok" and "7 depo bekliyor" in st["message"] and "60 sn süre sınırında durdu" in st["message"]
    assert dbx.execute("SELECT COUNT(*) FROM poc_repos WHERE verdict IS NOT NULL AND error IS NULL").fetchone()[0] == 3


def test_time_limited_round_still_serves_every_queue_share(dbx):  # noqa: F811
    old = "2026-01-01T00:00:00Z"
    groups = [_repos(dbx, 100), _repos(dbx, 100, first_seen=old, start=200),
              _repos(dbx, 100, first_seen=old, verdict="belirsiz", start=400)]
    first = [r for r, _ in pt.PocTrustCollector().queue(dbx, 150)][:20]      # 60 sn'ye ~20 depo sığar
    assert [len(set(first) & set(g)) for g in groups] == [10, 8, 2]


# ---------------- İsteğin toplam süresi ----------------

def _certificate(path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "test")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()) + cert.public_bytes(serialization.Encoding.PEM))
    return str(path)


@pytest.fixture
def server(tmp_path):
    """serve(yanıtla, tls=False) -> (adres, bağlantı sayacı); yanıtla(soket, istek satırı) her istek için çağrılır."""
    stop, listeners = threading.Event(), []

    def serve(answer, tls=False):
        lst = socket.create_server(("127.0.0.1", 0))
        listeners.append(lst)
        ctx = None
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(_certificate(tmp_path / "cert.pem"))
        hits = []

        def handle(c):
            with contextlib.suppress(OSError), c:
                if ctx:
                    c = ctx.wrap_socket(c, server_side=True)
                with c:
                    f = c.makefile("rb")
                    while line := f.readline():
                        while f.readline() not in (b"\r\n", b""):
                            pass
                        hits.append(line.split()[1].decode())
                        if answer(c, hits[-1]) is False:
                            return

        def accept():
            with contextlib.suppress(OSError):
                while True:
                    threading.Thread(target=handle, args=(lst.accept()[0],), daemon=True).start()
        threading.Thread(target=accept, daemon=True).start()
        return f"{'https' if tls else 'http'}://127.0.0.1:{lst.getsockname()[1]}", hits

    def drip(c, first=b"", gap=0.2):
        c.sendall(first)
        while not stop.wait(gap):
            c.sendall(b"x")
        return False
    serve.drip = drip
    yield serve
    stop.set()
    for lst in listeners:
        lst.close()


HEAD = b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n"


def _times_out(url, deadline=1.0, **kw):
    t0 = time.monotonic()
    with pytest.raises(http.DeadlineExceeded):
        http.get(url, deadline=deadline, **kw)
    took = time.monotonic() - t0
    assert deadline <= took < deadline + 10
    return took


def test_slow_drip_response_hits_total_deadline(server):
    url, hits = server(lambda c, _: server.drip(c, HEAD, gap=1))
    t0 = time.monotonic()
    with pytest.raises(http.DeadlineExceeded):
        http.get(url, deadline=2)
    assert time.monotonic() - t0 < 12 and len(hits) == 1


@pytest.mark.parametrize("first", [
    b"HTTP/1.1 200 OK\r\nX-Slow: ",                      # başlık bitmiyor
    b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n",       # uzunluk yok: kesilen gövde tamamlanmış görünürdü
])
def test_deadline_covers_headers_and_unsized_bodies(server, first):
    _times_out(server(lambda c, _: server.drip(c, first))[0])


def test_deadline_covers_tls(server, tmp_path):
    url, _ = server(lambda c, _: server.drip(c, HEAD), tls=True)
    _times_out(url, verify=str(tmp_path / "cert.pem"))


def test_deadline_is_shared_by_redirects(server):
    def answer(c, path):
        time.sleep(0.3)
        c.sendall(b"HTTP/1.1 302 Found\r\nLocation: /n" + path.encode() + b"\r\nContent-Length: 0\r\n\r\n")
    url, hits = server(answer)
    _times_out(url)
    assert 2 <= len(hits) <= 5


def test_deadline_is_shared_by_retries(server):
    def answer(c, _):
        c.sendall(b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n")
    url, hits = server(answer)
    _times_out(url)                 # bekleme (2, 4 sn) kalan süreyle sınırlı
    assert len(hits) >= 2


def test_silent_server_is_not_retried_past_the_deadline(server):
    url, hits = server(lambda c, _: server.drip(c, gap=60))
    _times_out(url)
    assert len(hits) == 1


def test_conditional_get_has_the_same_deadline(server, dbx):  # noqa: F811
    url, _ = server(lambda c, _: server.drip(c, HEAD))
    pending = {}
    with pytest.raises(http.DeadlineExceeded):
        http.get_conditional(dbx, url, pending, deadline=0.5)
    assert pending == {}
    c = source("x", collect=None)
    c._conn, c._pending = dbx, {}
    with pytest.raises(http.DeadlineExceeded):
        c.fetch(url, deadline=0.5)


@pytest.mark.parametrize("given,used", [(60, (10, 60)), (5, (5, 5)), ((10, 30), (10, 30)), ((30, 90), (10, 90)), (None, (10, None))])
def test_connect_timeout_is_short_and_separate(monkeypatch, given, used):
    seen = []

    def get(url, **kw):
        seen.append(kw["timeout"])
        raise requests.ConnectTimeout("x")
    monkeypatch.setattr(http._session, "get", get)
    with pytest.raises(requests.ConnectTimeout):
        http.get("https://example.org", timeout=given)
    assert seen == [used]


def test_retried_error_with_a_dripping_body_is_cut(server):
    """5xx yanıtının gövdesi yeniden denemeden önce okunur; o sırada da soket süreye bağlıdır."""
    url, hits = server(lambda c, _: server.drip(c, b"HTTP/1.1 503 Busy\r\nContent-Length: 1000\r\n\r\n"))
    _times_out(url)
    assert len(hits) == 1


@pytest.mark.parametrize("first", ["/503", "/redirect", "/finished"])
def test_deadline_does_not_cut_a_connection_that_went_back_to_the_pool(server, monkeypatch, first):
    """Yeniden deneme beklenirken, yönlendirilen sunucuya bağlanırken ya da gövde bitince eski bağlantıyı başka bir istek
    kullanıyor olabilir."""
    from urllib3.util import connection as uc
    real = uc.create_connection

    def connect(address, timeout=None, *a, **kw):
        if address[0] == "localhost":
            time.sleep(1.5)
            raise socket.timeout("timed out")
        return real(address, timeout, *a, **kw)
    monkeypatch.setattr("urllib3.connection.connection.create_connection", connect)
    monkeypatch.setattr(http._Retry, "get_backoff_time", lambda self: 2)     # süre, beklemenin ortasında dolsun
    peers = {}

    def answer(c, path):
        peers.setdefault(path, c.getpeername())
        if path == "/503":
            c.sendall(b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n")
        elif path == "/redirect":
            c.sendall(b"HTTP/1.1 302 Found\r\nLocation: http://localhost:9/\r\nContent-Length: 0\r\n\r\n")
        elif path == "/finished":
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        else:
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n")
            for _ in range(10):
                time.sleep(0.12)
                c.sendall(b"x")
    url, _ = server(answer)
    kept = []

    def other():
        with contextlib.suppress(requests.RequestException):
            r = http.get(url + first, deadline=0.8, max_bytes=None)
            r.raw.read()
            kept.append(r)          # okundu ama kapatılmadı
    t = threading.Thread(target=other)
    t.start()
    time.sleep(0.3)
    assert http.get(url + "/innocent", deadline=10).text == "x" * 10
    t.join()
    assert peers["/innocent"] == peers[first]       # aynı bağlantı kullanıldı


def test_error_page_is_read_within_the_deadline(server):
    url, _ = server(lambda c, _: server.drip(c, b"HTTP/1.1 403 No\r\nContent-Length: 1000\r\n\r\n"))
    with pytest.raises(requests.HTTPError) as e:
        http.get(url, deadline=0.5)
    assert e.value.response.status_code == 403 and e.value.response.text == ""


def test_finished_requests_reuse_the_connection_and_leave_no_timer(server):
    clients = set()

    def answer(c, path):
        clients.add(c.getpeername())
        c.sendall(b"HTTP/1.1 " + (b"404 No" if path == "/404" else b"200 OK") + b"\r\nContent-Length: 2\r\n\r\nok")
    url, _ = server(answer)
    assert http.get(url, deadline=0.3).text == "ok"
    with pytest.raises(requests.HTTPError) as e:
        http.get(url + "/404", deadline=0.3)
    assert e.value.response.text == "ok"
    time.sleep(0.4)                 # süresi geçmiş zamanlayıcı havuzdaki bağlantıya dokunmaz
    assert not [t for t in threading.enumerate() if isinstance(t, threading.Timer)]
    assert http.get(url, deadline=5).text == "ok"
    assert len(clients) == 1


def test_vulnrichment_stream_is_cut_at_its_deadline(server, dbx, monkeypatch):  # noqa: F811
    """Arşivi kaynak kendisi okur (max_bytes=None): süre akış sırasında da işler, okunan kayıtlar kalır."""
    buf, data = io.BytesIO(), json.dumps(_record(CVE)).encode()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(f"v/2026/1xxx/{CVE}.json")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    url, _ = server(lambda c, _: server.drip(c, b"HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\n" + buf.getvalue()[:-20]))
    monkeypatch.setattr(vulnrichment, "ARCHIVE", url)
    assert vulnrichment.DEADLINE == 1200
    monkeypatch.setattr(vulnrichment, "DEADLINE", 1)
    t0 = time.monotonic()
    r = vulnrichment.VulnrichmentCollector().run(dbx)
    assert r["status"] == "error" and "1 sn içinde bitmedi" in r["error"] and time.monotonic() - t0 < 10


def test_deadlines_allow_a_slow_line():
    """1 MB/s hatta izin verilen en büyük belge bile süresine sığar."""
    from collectors import patchstatus
    mb = 1_000_000
    assert http.DEFAULT_MAX_BYTES / mb < http.DEFAULT_DEADLINE / 4
    assert patchstatus.MAX_BYTES * patchstatus.PatchStatusCollector.workers / mb < patchstatus.DEADLINE
    assert 120 * mb / mb < vulnrichment.DEADLINE / 5
