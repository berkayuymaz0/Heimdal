"""Push aboneliğinin yaşam döngüsü: tur başına tek hata, adres yenileme, sunucudaki durumun sorulması."""
import json
import logging
import sqlite3

import pytest

pytest.importorskip("httpx2")
from fastapi.testclient import TestClient  # noqa: E402

from core import db, notifier  # noqa: E402
from tests.test_push_security import AU, K, OK, _real_key, _sub, mod, push_service  # noqa: E402, F401

OLD, NEW = OK, "https://fcm.googleapis.com/fcm/send/yeni"
SECRET = "https://fcm.googleapis.com/fcm/send/gizli-adres"


def _rows():
    conn = db.connect()
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM push_subscriptions ORDER BY endpoint")]
    finally:
        conn.close()


def _save(endpoint, level=2, trend=1, fails=0, p256dh=K):
    conn = db.connect()
    conn.execute("INSERT INTO push_subscriptions(endpoint, p256dh, auth, min_level, notify_trending, created, fail_count)"
                 " VALUES (?,?,?,?,?,'2026-01-01T00:00:00Z',?)", (endpoint, p256dh, AU, level, trend, fails))
    conn.commit()
    conn.close()


# ---------------- gönderim turu ----------------

@pytest.fixture
def round_(monkeypatch):
    """Tek abone, tek turda 6 iş (3 seviye + 3 gündem bildirimi); her işin sonucunu test verir."""
    monkeypatch.setattr(notifier, "_vapid", lambda: None)
    conn = db.connect()

    def run(results):
        conn.execute("DELETE FROM events")
        for i in range(3):
            db.ensure_vuln(conn, f"CVE-2026-000{i}")
            for kind in ("level", "trend"):
                conn.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind) VALUES (?,1,3,?,?)",
                             (f"CVE-2026-000{i}", db.now(), kind))
        conn.commit()
        left = iter(results)
        monkeypatch.setattr(notifier, "SEND_WORKERS", 1)               # sonuçlar iş sırasıyla dağıtılsın
        monkeypatch.setattr(notifier, "_push", lambda s, p: next(left))
        r = notifier.dispatch(conn)
        assert next(left, None) is None, "beklenen iş sayısı değişmiş"
        return r
    yield run
    conn.close()


BAD, GOOD, GONE = (False, 503), (True, None), (False, 410)


def test_single_round_counts_one_failure(round_):
    _save(OLD)
    assert round_([BAD] * 6)["sent"] == 0
    assert [r["fail_count"] for r in _rows()] == [1]


@pytest.mark.parametrize("pos", [0, 3, 5])
def test_one_success_resets_counter(round_, pos):
    _save(OLD, fails=notifier.MAX_FAILS - 1)
    results = [BAD] * 6
    results[pos] = GOOD
    assert round_(results)["sent"] == 1
    assert [r["fail_count"] for r in _rows()] == [0] and _rows()[0]["last_ok"]


def test_subscription_removed_after_max_bad_rounds(round_):
    _save(OLD)
    for n in range(1, notifier.MAX_FAILS):
        round_([BAD] * 6)
        assert [r["fail_count"] for r in _rows()] == [n]
    round_([BAD] * 6)
    assert _rows() == []


@pytest.mark.parametrize("status", [404, 410])
@pytest.mark.parametrize("pos", [0, 5])
def test_gone_removes_at_once(round_, status, pos):
    _save(OLD)
    results = [GOOD] * 6
    results[pos] = (False, status)
    round_(results)
    assert _rows() == []


def test_test_message_does_not_use_up_rounds(monkeypatch):
    """Test düğmesi tur değildir: başarısızlığı sayaca yazılmaz; ulaşması sıfırlar, iptal edilmiş abonelik silinir."""
    _save(OLD)
    conn = db.connect()

    def send(result):
        monkeypatch.setattr(notifier, "_push", lambda s, p: result)
        ok = notifier.send(conn, conn.execute("SELECT * FROM push_subscriptions").fetchone(), {})
        conn.commit()
        return ok
    for result in [BAD] * notifier.MAX_FAILS + [(False, None)]:
        assert send(result) is False
    assert [r["fail_count"] for r in _rows()] == [0]
    conn.execute("UPDATE push_subscriptions SET fail_count = 4")
    assert send(BAD) is False and [r["fail_count"] for r in _rows()] == [4]
    assert send(GOOD) is True and [r["fail_count"] for r in _rows()] == [0]
    assert send(GONE) is False and _rows() == []
    conn.close()


def test_network_error_log_hides_endpoint(monkeypatch, caplog):
    def fail(*a, **kw):
        raise OSError(f"Max retries exceeded with url: {SECRET}")
    monkeypatch.setattr(notifier, "webpush", fail)
    with caplog.at_level(logging.DEBUG):
        assert notifier._push({"endpoint": SECRET, "p256dh": K, "auth": AU}, {}) == (False, None)
    assert "OSError" in caplog.text and "gizli-adres" not in caplog.text


# ---------------- yenileme ----------------

def _renew(mod, old=OLD, sub=None):
    return TestClient(mod.app).post("/api/push/renew", json={"old_endpoint": old, "subscription": sub or _sub(NEW)})


def test_renew_carries_preferences(mod):
    _save(OLD, level=2, trend=1, fails=3)
    r = _renew(mod)
    assert r.status_code == 200 and r.json() == {"ok": True}
    row, = _rows()
    assert (row["endpoint"], row["min_level"], row["notify_trending"], row["fail_count"]) == (NEW, 2, 1, 0)


def test_renew_unknown_is_404(mod):
    r = _renew(mod)
    assert r.status_code == 404 and r.json()["detail"] == "Abonelik bulunamadı"
    assert _rows() == []


def test_renew_unknown_keeps_existing_new_row(mod):
    _save(NEW, level=1, trend=0)
    assert _renew(mod).status_code == 404
    assert [(r["endpoint"], r["min_level"]) for r in _rows()] == [(NEW, 1)]


def test_renew_merges_into_existing_row(mod):
    _save(OLD, level=1, trend=1)
    _save(NEW, level=3, trend=0)
    assert _renew(mod).status_code == 200
    assert [(r["endpoint"], r["min_level"], r["notify_trending"]) for r in _rows()] == [(NEW, 1, 1)]


def test_renew_same_endpoint_updates_keys(mod):
    _save(OLD, p256dh="eski", fails=2)
    assert _renew(mod, sub=_sub(OLD)).status_code == 200
    assert [(r["endpoint"], r["p256dh"], r["min_level"], r["fail_count"]) for r in _rows()] == [(OLD, K, 2, 0)]


def test_renew_at_cap(mod, monkeypatch):
    """Dolu kotada yenileme reddedilmez ve kotayı aşmaz; bilinmeyen eski adresle yeni kayıt açılamaz."""
    monkeypatch.setenv("HEIMDAL_MAX_SUBSCRIPTIONS", "1")
    _save(OLD)
    assert _renew(mod).status_code == 200 and len(_rows()) == 1
    assert _renew(mod, sub=_sub(OK + "2")).status_code == 404
    assert [r["endpoint"] for r in _rows()] == [NEW]


def test_renew_is_atomic(tmp_path):
    """Eski ile yeni arasında kesilirse iki kayıt da olduğu gibi kalır."""
    _save(OLD, level=1)
    _save(NEW, level=3)
    before = _rows()
    conn = db.connect()
    conn.execute("CREATE TEMP TRIGGER kes BEFORE UPDATE ON push_subscriptions BEGIN SELECT RAISE(FAIL, 'kesildi'); END")
    with pytest.raises(sqlite3.Error):
        notifier.renew(conn, OLD, *notifier.valid_subscription(_sub(NEW)))
    assert not conn.in_transaction
    conn.close()
    assert _rows() == before


def test_renew_unknown_does_not_wait_for_writer(tmp_path):
    """Bilinmeyen eski adres yazma kilidi istemez: tarama yazarken de hemen yanıtlanır."""
    writer, conn = db.connect(), db.connect()
    conn.execute("PRAGMA busy_timeout = 0")
    writer.execute("BEGIN IMMEDIATE")
    assert notifier.renew(conn, OLD, *notifier.valid_subscription(_sub(NEW))) is False
    writer.rollback()
    writer.close()
    conn.close()


# ---------------- durum ----------------

def test_status(mod):
    _save(OLD, level=2, trend=1)
    c = TestClient(mod.app)
    assert c.post("/api/push/status", json={"endpoint": OLD}).json() == {
        "known": True, "min_level": 2, "notify_trending": True}
    r = c.post("/api/push/status", json={"endpoint": NEW})
    assert r.status_code == 200 and r.json() == {"known": False, "min_level": None, "notify_trending": False}


@pytest.mark.parametrize("path,body", [
    *[("status", b) for b in ("", "[", "[]", "null", "{}", "[" * 15000, '{"endpoint": NaN}', '{"endpoint": 5}',
                              '{"endpoint": "\\ud800"}', '{"endpoint": "https://evil.example/x"}',
                              '{"endpoint": ["' + OK + '"]}', json.dumps({"endpoint": OK + "x" * 3000}))],
    *[("renew", json.dumps(b)) for b in (
        [], {}, {"old_endpoint": OLD}, {"subscription": _sub(NEW)}, {"old_endpoint": None, "subscription": _sub(NEW)},
        {"old_endpoint": "https://evil.example/x", "subscription": _sub(NEW)},
        {"old_endpoint": OLD + "\ud800", "subscription": _sub(NEW)},
        {"old_endpoint": OLD, "subscription": _sub("https://evil.example/x")},
        {"old_endpoint": OLD, "subscription": _sub(NEW, auth="YQ")}, {"old_endpoint": OLD, "subscription": "x"})]])
def test_bad_input_is_400_before_sql(mod, monkeypatch, path, body):
    def no_sql(*a, **kw):
        raise AssertionError("hatalı girdiyle veritabanına gidildi")
    monkeypatch.setattr(db, "connect", no_sql)
    r = TestClient(mod.app, raise_server_exceptions=False).post(
        f"/api/push/{path}", content=body, headers={"Content-Type": "application/json"})
    assert r.status_code == 400 and r.json()["detail"] in (
        "geçersiz istek", "geçersiz abonelik", "desteklenmeyen push servisi")


@pytest.mark.parametrize("path", ["status", "renew"])
def test_new_endpoints_respect_body_limit(mod, path):
    r = TestClient(mod.app).post(f"/api/push/{path}", content=iter([b"x" * 4096] * 5))
    assert r.status_code == 413


def test_endpoint_stays_out_of_logs(mod, caplog, push_service):
    c = TestClient(mod.app)
    with caplog.at_level(logging.INFO):
        c.post("/api/push/status", json={"endpoint": SECRET})
        c.post("/api/push/renew", json={"old_endpoint": SECRET, "subscription": _sub(NEW)})
        c.post("/api/push/renew", json={"old_endpoint": SECRET, "subscription": "x"})
        # Push servisinin hata yanıtı adresi yineleyebilir
        _save(SECRET, p256dh=_real_key())
        push_service(404, body=b"no such subscription: /fcm/send/gizli-adres")
        assert c.post("/api/push/test", json={"endpoint": SECRET}).status_code == 502
    assert "404" in caplog.text and "gizli-adres" not in caplog.text
