"""Linux yama durumu: Red Hat, Ubuntu ve Debian yanıtlarının okunması, kesintide erken durma, sıra ve onarım."""
import threading
from datetime import date
from unittest import mock

import pytest
import requests

from api import filters
from collectors import patchstatus
from collectors.patchstatus import PatchStatusCollector, osv_status, redhat_status
from core import db, http
from core.exploitability import recompute

TODAY = date(2026, 12, 28)


# --- Red Hat ---

def rh(fixed=(), affected=(), nofix=(), inv=(), unaffected=(), rem=()):
    return {"vulnerabilities": [{"product_status": {"fixed": list(fixed), "known_affected": list(affected),
            "under_investigation": list(inv), "known_not_affected": list(unaffected)},
            "remediations": [{"category": "no_fix_planned", "product_ids": list(nofix)}, *rem]}]}


def test_redhat_no_fix_planned_is_not_pending():
    assert redhat_status(rh(["a"], ["b"], ["b"]))[0] == "fixed_except_eol"
    assert redhat_status(rh([], ["b"], ["b"]))[0] == "wont_fix"
    assert redhat_status(rh(["a"], ["b", "c"], ["b"]))[0] == "partial"
    assert redhat_status(rh([], ["b"]))[0] == "pending"
    assert redhat_status(rh(inv=["b"]))[0] == "investigating"


@pytest.mark.parametrize("doc,expected", [
    (rh(["a"]), "fixed"),
    (rh(["a"], unaffected=["c"]), "fixed"),
    (rh(["a"], ["b"]), "partial"),                                       # bir akışta düzeltildi, diğerinde etkileniyor
    (rh(["a"], ["a"]), "partial"),                                       # aynı ürün iki listede: "düzeltildi" denmez
    (rh(["a"], inv=["b"]), "partial"),                                   # incelenen ürün varken "düzeltildi" denmez
    (rh([], ["b", "c"], ["b"]), "pending"),
    (rh([], ["b"], ["b"], inv=["c"]), "investigating"),
    (rh([], ["b"], inv=["c"]), "pending"),
    (rh([], ["b"], ["b"], unaffected=["c"]), "wont_fix"),
    (rh(inv=["b"], unaffected=["c"]), "investigating"),
    (rh(unaffected=["c"]), "not_affected"),
    (rh(), "no_record"),
])
def test_redhat_product_mix(doc, expected):
    assert redhat_status(doc)[0] == expected


@pytest.mark.parametrize("category", ["none_available", "workaround", "mitigation", "vendor_fix"])
def test_redhat_other_remediations_stay_open(category):
    """Yalnızca no_fix_planned "düzeltilmeyecek" demektir; "henüz yok", geçici çözüm ve çelişen düzeltme kaydı değil."""
    rem = [{"category": category, "product_ids": ["b"], "details": "x"}]
    assert redhat_status(rh([], ["b"], rem=rem))[0] == "pending"
    assert redhat_status(rh(["a"], ["b"], rem=rem))[0] == "partial"


@pytest.mark.parametrize("category", ["vendor_fix", "none_available"])
def test_redhat_contradicting_no_fix_stays_open(category):
    rem = [{"category": category, "product_ids": ["b"], "url": "https://rh/RHSA-1"}]
    assert redhat_status(rh(["a"], ["b"], ["b"], rem=rem))[0] == "partial"
    assert redhat_status(rh([], ["b"], ["b"], rem=rem))[0] == "pending"


# --- OSV (Ubuntu, Debian) ---

def pkg(name, fixed, ecosystem=None, events=None, **specific):
    return {"package": {"name": name, **({"ecosystem": ecosystem} if ecosystem else {})},
            "ranges": [{"type": "ECOSYSTEM", "events": events or [{"introduced": "0"}] + ([{"fixed": "1"}] if fixed else [])}],
            "ecosystem_specific": specific}


def osv(*affected):
    return osv_status({"id": "X", "affected": list(affected)}, TODAY)


def test_osv_withdrawn_is_no_record():
    assert osv_status({"withdrawn": "2024-04-01", "affected": [pkg("xz", True)]}) == "no_record"


def test_osv_ubuntu_kernel_uses_main_package():
    assert osv_status({"affected": [pkg("linux", True), pkg("linux-hwe", False), pkg("linux-aws", False)]}) == "fixed"
    assert osv(pkg("linux", False), pkg("linux-hwe", True)) == "pending"
    assert osv(pkg("linux", True, "Ubuntu:22.04:LTS"), pkg("linux", False, "Ubuntu:24.04:LTS")) == "partial"
    # Ana paket kayıtta yoksa hepsine bakılır; çekirdek türevi olmayan paket her zaman sayılır
    assert osv(pkg("linux-aws", True), pkg("linux-hwe", False)) == "partial"
    assert osv(pkg("linux", True), pkg("firefox", False)) == "partial"
    assert osv(pkg("linux", True), pkg("linux-firmware", False)) == "partial"


def test_osv_releases_and_packages():
    assert osv(pkg("a", True, "Debian:12"), pkg("a", True, "Debian:13")) == "fixed"
    assert osv(pkg("a", False, "Debian:12"), pkg("a", True, "Debian:13")) == "partial"
    assert osv(pkg("a", True, "Debian:12"), pkg("b", False, "Debian:12")) == "partial"
    assert osv(pkg("a", False, "Debian:12")) == "pending"
    assert osv() == "no_record"


@pytest.mark.parametrize("events", [
    [{"introduced": "0"}, {"last_affected": "1.2"}],                     # son etkilenen sürüm düzeltmeyi söylemez
    [{"introduced": "0"}, {"fixed": "1"}, {"introduced": "2"}],          # düzeltildi, sonra yeniden açıldı
    [{"introduced": "0"}],
])
def test_osv_open_ranges(events):
    assert osv(pkg("a", False, events=events)) == "pending"


def test_osv_every_range_must_be_fixed():
    a = pkg("a", True)
    a["ranges"].append({"events": [{"introduced": "5"}]})
    assert osv(a) == "pending"
    assert osv({"package": {"name": "a"}, "versions": ["1"]}) == "pending"


@pytest.mark.parametrize("urgency", ["end-of-life", "unimportant"])
def test_debian_no_fix_urgency(urgency):
    closed = pkg("a", False, "Debian:12", urgency=urgency)
    assert osv(closed) == "wont_fix"
    assert osv(closed, pkg("a", True, "Debian:13")) == "fixed_except_eol"
    assert osv(closed, pkg("a", False, "Debian:13", urgency="low")) == "pending"
    assert osv(pkg("a", True, "Debian:12", urgency=urgency)) == "fixed"


def test_ubuntu_pro_fix_is_not_a_fix_for_everyone():
    pro = {"availability": "Available with Ubuntu Pro: https://ubuntu.com/pro"}
    old, current = pkg("a", True, "Ubuntu:Pro:18.04:LTS", **pro), pkg("a", True, "Ubuntu:Pro:22.04:LTS", **pro)
    free = pkg("a", True, "Ubuntu:24.04:LTS", availability="No subscription required")
    assert osv(old, free) == "fixed_except_eol"                          # 18.04'ün olağan desteği bitti
    assert osv(current, free) == "partial"                               # 22.04 destekte ama düzeltme yalnız abonelere
    assert osv(old) == osv(current) == "partial"
    assert osv(pkg("a", True, "Ubuntu:22.04:LTS", **pro), free) == "partial"


def test_subscriber_only_product_fix_is_not_public():
    """FIPS ve Realtime ürünleri yalnız abonelere verilir: düzeltmeleri herkese açık düzeltme yerine geçmez."""
    pro = {"availability": "Available with Ubuntu Pro: https://ubuntu.com/pro"}
    old = [pkg("a", True, f"Ubuntu:Pro:{v}:LTS", **pro) for v in ("18.04", "20.04")]
    for product in ("FIPS", "FIPS-updates", "Realtime"):
        special = pkg("a", True, f"Ubuntu:Pro:{product}:20.04:LTS", **pro)
        assert osv(*old, special) == "partial"
        assert osv(pkg("a", False, "Ubuntu:20.04:LTS"), special) == "partial"
        assert osv(special) == "partial"
        assert osv(pkg("a", True, "Ubuntu:24.04:LTS"), special) == "fixed"       # herkese açık düzeltmeyi de bozmaz


def test_ubuntu_release_out_of_support():
    free = pkg("a", True, "Ubuntu:24.04:LTS")
    assert osv(pkg("a", False, "Ubuntu:18.04:LTS"), free) == "fixed_except_eol"
    assert osv(pkg("a", False, "Ubuntu:22.04:LTS"), free) == "partial"
    assert osv(pkg("a", False, "Ubuntu:25.04"), free) == "fixed_except_eol"   # ara sürüm: 9 ay
    assert osv(pkg("a", False, "Ubuntu:26.10"), free) == "partial"
    # Adında ":LTS" olmasa da çift yılın .04 sürümü LTS'tir
    assert osv(pkg("a", False, "Ubuntu:22.04"), free) == "partial"
    assert osv(pkg("a", False, "Ubuntu:18.04"), free) == "fixed_except_eol"
    # Canonical "düzeltilmeyecek" demiyor; düzeltilen sürüm yoksa beklemede kalır
    assert osv(pkg("a", False, "Ubuntu:18.04:LTS")) == "pending"


# --- istekler ---

def _error(status):
    e = requests.HTTPError(str(status))
    e.response = mock.Mock(status_code=status)
    return e


def _host(url):
    return "redhat" if "redhat" in url else "ubuntu" if "UBUNTU" in url else "debian"


GOOD = {"redhat": rh(["a"]), "ubuntu": {"id": "U", "affected": [pkg("a", True)]}, "debian": {"id": "D", "affected": [pkg("a", False)]}}


def _serve(monkeypatch, answers=None):
    """answers: {kaynak: istisna | belge}; verilmeyen kaynak GOOD yanıtını döner. İstenen (kaynak, CVE) çiftleri döner."""
    calls, lock = [], threading.Lock()

    def get(url, **kw):
        src = _host(url)
        with lock:
            calls.append((src, "CVE-" + url.upper().removesuffix(".JSON").split("CVE-")[-1]))
        a = {**GOOD, **(answers or {})}[src]
        if isinstance(a, Exception):
            raise a
        return mock.Mock(json=lambda: a)
    monkeypatch.setattr(http, "get", get)
    return calls


@pytest.fixture
def conn():
    return db.connect()


def _e3(conn, n):
    cves = [f"CVE-2026-{7000 + i}" for i in range(n)]
    for c in cves:
        db.add_evidence(conn, c, "cisa_kev", "active", "k")
    recompute(conn, set(cves), emit_events=False)
    conn.commit()
    return cves


def _statuses(conn, cve):
    return dict(conn.execute("SELECT source, value FROM context WHERE kind = 'patch_status' AND cve_id = ?", (cve,)))


def _state(conn):
    return tuple(conn.execute("SELECT status, message FROM source_state WHERE source = 'patchstatus'").fetchone())


def test_patchstatus_aborts_early_when_network_down(conn, monkeypatch):
    _e3(conn, 100)
    calls = _serve(monkeypatch, dict.fromkeys(GOOD, requests.ConnectionError("yok")))
    assert PatchStatusCollector().run(conn)["status"] == "error"
    assert 16 <= len({c for _, c in calls}) <= 24
    status, msg = _state(conn)
    assert status == "error" and "Red Hat, Ubuntu, Debian yanıt vermiyor" in msg
    assert len(PatchStatusCollector().due(conn)) == 100                  # hepsi yeniden denenecek


def test_patchstatus_one_distro_down_does_not_stop_others(conn, monkeypatch):
    cves = _e3(conn, 100)
    calls = _serve(monkeypatch, {"redhat": requests.ConnectTimeout("yok")})
    PatchStatusCollector().run(conn)
    asked = [s for s, _ in calls]
    assert asked.count("redhat") <= 24 and asked.count("ubuntu") == asked.count("debian") == 100
    assert _statuses(conn, cves[-1]) == {"ubuntu": "fixed", "debian": "pending"}
    status, msg = _state(conn)
    assert status == "warn" and "Red Hat yanıt vermiyor" in msg and "Ubuntu" not in msg


def test_answers_between_failures_do_not_stop(conn, monkeypatch):
    """Arada yanıt (404 dahil) geliyorsa sunucu ayaktadır: kopuk kopuk hatalar sayılıp kaynağı durdurmaz."""
    _e3(conn, 60)
    seen, lock = [], threading.Lock()

    def get(url, **kw):
        with lock:
            seen.append(url)
            n = len(seen)
        raise _error(404) if n % 5 == 0 else requests.ConnectionError("koptu")
    monkeypatch.setattr(http, "get", get)
    monkeypatch.setattr(PatchStatusCollector, "workers", 1)
    PatchStatusCollector().run(conn)
    assert len(seen) == 180


def test_get_json_does_not_retry_again(monkeypatch):
    """http.get zaten yeniden deniyor; ikinci bir tur kesintide süreyi ikiye katlardı."""
    calls = _serve(monkeypatch, {"redhat": requests.ConnectionError("x")})
    with pytest.raises(requests.ConnectionError):
        patchstatus._get_json("https://redhat/CVE-2026-1.json")
    assert len(calls) == 1


@pytest.mark.parametrize("answer", [_error(500), _error(403), _error(410), requests.ReadTimeout("x"), {}, [], {"message": "bakım"}])
def test_failed_request_keeps_previous_status(conn, monkeypatch, answer):
    [cve] = _e3(conn, 1)
    for src in GOOD:
        db.add_context(conn, cve, src, "patch_status", "partial", "https://eski")
    conn.commit()
    _serve(monkeypatch, {"redhat": answer, "ubuntu": answer})
    PatchStatusCollector().run(conn)
    assert _statuses(conn, cve) == {"redhat": "partial", "ubuntu": "partial", "debian": "pending"}
    assert PatchStatusCollector().due(conn) == [cve]


def test_only_404_is_no_record(conn, monkeypatch):
    [cve] = _e3(conn, 1)
    db.add_context(conn, cve, "redhat", "patch_status", "pending", "https://eski")
    _serve(monkeypatch, {"redhat": _error(404), "debian": _error(404)})
    PatchStatusCollector().run(conn)
    assert _statuses(conn, cve) == {"redhat": "no_record", "ubuntu": "fixed", "debian": "no_record"}
    assert PatchStatusCollector().due(conn) == []


def test_oversized_document_keeps_status_and_waits_a_week(conn, monkeypatch):
    """20 MB'ı aşan belge her tur yeniden indirilmez, "kayıt yok" da sayılmaz."""
    cves = _e3(conn, 30)
    db.add_context(conn, cves[0], "redhat", "patch_status", "partial", "https://eski")
    _serve(monkeypatch, {"redhat": http.ResponseTooLarge("büyük")})
    PatchStatusCollector().run(conn)
    assert _statuses(conn, cves[0]) == {"redhat": "partial", "ubuntu": "fixed", "debian": "pending"}
    assert _statuses(conn, cves[1]) == {"ubuntu": "fixed", "debian": "pending"}
    assert PatchStatusCollector().due(conn) == []
    status, msg = _state(conn)
    assert status == "ok" and "30 belge boyut sınırını aştığı için okunmadı (Red Hat 30)" in msg


def test_requests_run_outside_a_transaction(conn, monkeypatch):
    _e3(conn, 2)
    other = db.connect()
    seen = []

    def get(url, **kw):
        seen.append(conn.in_transaction)
        raise _error(404)
    monkeypatch.setattr(http, "get", get)
    PatchStatusCollector().run(conn)
    other.close()
    assert seen and not any(seen)


# --- sıra ---

def test_half_read_cves_wait_behind_unread_ones(conn, monkeypatch):
    """Red Hat günlerce kapalıyken aynı ilk CVE'ler her tur yeniden sorulup diğerlerinin sırasını tutmasın."""
    cves = _e3(conn, 30)
    monkeypatch.setattr(PatchStatusCollector, "per_run", 10)
    _serve(monkeypatch, {"redhat": requests.ConnectionError("yok")})
    for _ in range(3):
        PatchStatusCollector().run(conn)
    assert all(_statuses(conn, c) for c in cves)
    assert len(PatchStatusCollector().due(conn)) == 10


def test_order_level_then_last_change_with_nulls_last(conn):
    a, b, c, d = _e3(conn, 4)
    conn.execute("UPDATE vulns SET last_change = '2026-12-01T00:00:00Z' WHERE cve_id = ?", (c,))
    conn.execute("UPDATE vulns SET last_change = '2026-12-20T00:00:00Z' WHERE cve_id = ?", (d,))
    conn.execute("UPDATE vulns SET published = '2026-11-01' WHERE cve_id = ?", (b,))
    conn.execute("UPDATE vulns SET e_level = 2, last_change = '2026-12-27T00:00:00Z' WHERE cve_id = ?", (a,))
    assert PatchStatusCollector().due(conn) == [d, c, b, a]


# --- filtre ve onarım ---

def test_distro_pending_filter_only_waiting_states(conn):
    states = ["fixed · 2 RHSA", "fixed_except_eol", "partial · 1 RHSA", "pending", "wont_fix", "investigating",
              "not_affected", "no_record", "bilinmeyen"]
    cves = _e3(conn, len(states))
    for c, s in zip(cves, states):
        db.add_context(conn, c, "redhat", "patch_status", s, "u")
    where, args, _ = filters.build(filters.parse({"distro_pending": "1"}))
    got = {r[0] for r in conn.execute(f"SELECT cve_id FROM vulns v WHERE {' AND '.join(where)}", args)}
    assert got == {cves[2], cves[3]}


def test_rules_repair_requeues_once_and_silently(conn):
    [cve] = _e3(conn, 1)
    db.add_context(conn, cve, "redhat", "patch_status", "partial", "u")
    conn.execute("DELETE FROM feed_items WHERE item_key = 'patchstatus-rules:1'")
    conn.execute("INSERT INTO feed_items VALUES ('patchstatus', ?, ?)", (cve, db.now()))
    conn.execute("INSERT INTO feed_items VALUES ('fortinet', 'x', ?)", (db.now(),))
    before = conn.execute("SELECT e_level, last_change FROM vulns").fetchall(), conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    db._recheck_patchstatus(conn)
    assert PatchStatusCollector().due(conn) == [cve]
    assert _statuses(conn, cve) == {"redhat": "partial"}                 # yenilenene kadar eski durum görünür
    assert conn.execute("SELECT 1 FROM feed_items WHERE source = 'fortinet'").fetchone()
    assert (conn.execute("SELECT e_level, last_change FROM vulns").fetchall(),
            conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]) == before
    conn.execute("INSERT INTO feed_items VALUES ('patchstatus', ?, ?)", (cve, db.now()))
    db._recheck_patchstatus(conn)                                        # ikinci kez iş yapmaz
    assert PatchStatusCollector().due(conn) == []
