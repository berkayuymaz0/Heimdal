"""Telegram kuyruğu: olayla aynı işlemde yazma, mesaj başına commit, kalıcı hata, 429 ve hata metninin sahibi."""
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import requests

from core import db, notifier, settings, telegram, telegram_bot
from core.telegram import SendResult
from tests.test_integrity import CVE

OK = SendResult(True, "ok", 200, None)
T0 = datetime(2026, 12, 18, 10, tzinfo=timezone.utc)
TOKEN = "1:" + "A" * 35


@pytest.fixture
def q(tmp_path, monkeypatch):
    c = db.connect(tmp_path / "q.db")
    vals = {"TELEGRAM_BOT_TOKEN": TOKEN, "TELEGRAM_CHAT_ID": "-1001"}
    monkeypatch.setattr(settings, "get", lambda k: vals.get(k))
    monkeypatch.setattr(telegram, "last_error", None)
    monkeypatch.setattr(telegram, "_setting_changed", threading.Event())
    monkeypatch.setattr(telegram, "_suspect", None, raising=False)
    return c


@pytest.fixture
def unconfigured(q, monkeypatch):
    monkeypatch.setattr(settings, "get", lambda k: None)
    return q


def _event(c):
    db.add_evidence(c, CVE, "cisa_kev", "active", "u")
    c.execute("UPDATE vulns SET e_level=3")
    c.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind) VALUES (?,0,3,?,'level')", (CVE, db.now()))
    c.execute("INSERT INTO push_subscriptions(endpoint, p256dh, auth, min_level, created) VALUES ('e','p','a',3,'x')")
    c.commit()


def _queue(c, *texts):
    for t in texts:
        telegram.enqueue(c, t)
    c.commit()


def _at(c, when=T0):
    """Kuyruktaki mesajlar sabit bir anda yazılmış gibi olsun."""
    ts = when.strftime("%Y-%m-%dT%H:%M:%SZ")
    c.execute("UPDATE telegram_outbox SET created = ?, next_at = ?", (ts, ts))
    c.commit()


def _reply(monkeypatch, status, body):
    """Telegram'ın HTTP cevabı; ağa çıkılmaz. Gönderilen gövdeleri döner."""
    posted = []
    r = SimpleNamespace(status_code=status, ok=status < 400, headers={"content-type": "application/json"}, json=lambda: body)
    monkeypatch.setattr(telegram.requests, "post", lambda url, timeout, json: (posted.append(json), r)[1])
    return posted


def waiting(c):
    return c.execute("SELECT COUNT(*) FROM telegram_outbox").fetchone()[0]


# ---------------- dispatch ----------------

def test_push_failure_keeps_telegram(q, monkeypatch):
    _event(q)
    sent = []
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: sent.append(t) or OK)
    monkeypatch.setattr(notifier, "_vapid", lambda: 1 / 0)
    r = notifier.dispatch(q)
    assert len(sent) == 1 and r["telegram"] == 1 and r["status"] == "error"
    notifier.dispatch(q)
    assert len(sent) == 1                                   # push hatası Telegram'ı yinelemez


def test_enqueue_atomic_with_notified(q, monkeypatch):
    _event(q)
    with monkeypatch.context() as m:
        m.setattr(telegram, "queue_events", lambda e, c: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            notifier.dispatch(q)
    assert not q.in_transaction                             # turun sonraki commit'i yarım işi kalıcı yapmasın
    assert q.execute("SELECT notified FROM events").fetchone()[0] == 0


def test_death_after_commit_keeps_message(q, tmp_path, monkeypatch):
    """Süreç gönderim sırasında ölürse mesaj kuyruktadır ve sonraki turda bir kez gider."""
    _event(q)

    def die(t, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(telegram, "send_text", die)
    monkeypatch.setattr(notifier, "_push", lambda s, p: (True, None))
    with pytest.raises(KeyboardInterrupt):
        notifier.dispatch(q)
    q.close()
    c, sent = db.connect(tmp_path / "q.db"), []
    assert waiting(c) == 1 and c.execute("SELECT notified FROM events").fetchone()[0] == 1
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: sent.append(t) or OK)
    notifier.dispatch(c)
    notifier.dispatch(c)
    assert len(sent) == 1 and CVE in sent[0]


def test_telegram_failure_does_not_stop_push(q, monkeypatch):
    _event(q)
    pushed = []
    monkeypatch.setattr(telegram, "flush", lambda c: 1 / 0)
    monkeypatch.setattr(notifier, "_vapid", lambda: None)
    monkeypatch.setattr(notifier, "_push", lambda s, p: (pushed.append(p), (True, None))[1])
    assert notifier.dispatch(q)["sent"] == 1 and len(pushed) == 1 and waiting(q) == 1


def test_no_transaction_during_push(q, tmp_path, monkeypatch):
    _event(q)
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: OK)
    monkeypatch.setattr(notifier, "_vapid", lambda: None)

    def push(s, p):
        _write_elsewhere(tmp_path)
        return True, None
    monkeypatch.setattr(notifier, "_push", push)
    assert notifier.dispatch(q)["sent"] == 1


def test_cancelled_event_untouched(q, monkeypatch):
    _event(q)
    q.execute("UPDATE events SET notified = 2")
    q.commit()
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: pytest.fail("iptal edilen olay gönderildi"))
    notifier.dispatch(q)
    assert q.execute("SELECT notified FROM events").fetchone()[0] == 2


def test_unconfigured_marks_without_piling_up(unconfigured, monkeypatch):
    _event(unconfigured)
    monkeypatch.setattr(notifier, "_vapid", lambda: None)
    monkeypatch.setattr(notifier, "_push", lambda s, p: (True, None))
    notifier.dispatch(unconfigured)
    assert unconfigured.execute("SELECT notified FROM events").fetchone()[0] == 1 and waiting(unconfigured) == 0


# ---------------- kuyruk ----------------

def _write_elsewhere(tmp_path):
    other = sqlite3.connect(tmp_path / "q.db", timeout=0.1)
    try:
        other.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('t', hex(randomblob(8)), 'x')")
        other.commit()
    finally:
        other.close()


def test_flush_commits_per_message(q, tmp_path, monkeypatch):
    _queue(q, "a", "b")
    sent = []

    def send(t, **k):
        _write_elsewhere(tmp_path)                          # gönderim sürerken yazma kilidi tutulmuyor
        if t == "b":
            raise KeyboardInterrupt
        sent.append(t)
        return OK
    monkeypatch.setattr(telegram, "send_text", send)
    with pytest.raises(KeyboardInterrupt):
        telegram.flush(q)
    q.close()
    c = db.connect(tmp_path / "q.db")
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: sent.append(t) or OK)
    assert telegram.flush(c) == 1 and sent == ["a", "b"]    # "a" ikinci kez gitmez, "b" kaybolmaz


def test_sent_but_locked_message_not_resent(q, tmp_path, monkeypatch):
    """Mesaj gitti ama başka bir yazar kilidi tuttuğu için silinemedi: aynı süreçte yeniden gönderilmez."""
    _queue(q, "a")
    q.execute("PRAGMA busy_timeout = 50")
    locker, sent = sqlite3.connect(tmp_path / "q.db"), []

    def send(t, **k):
        sent.append(t)
        locker.execute("BEGIN IMMEDIATE")
        return OK
    monkeypatch.setattr(telegram, "send_text", send)
    with pytest.raises(sqlite3.OperationalError):
        telegram.flush(q)
    locker.rollback()
    assert waiting(q) == 1
    telegram.flush(q)
    assert sent == ["a"] and waiting(q) == 0


def test_concurrent_flush_sends_once(q, tmp_path, monkeypatch):
    _queue(q, "a")
    inside, go, sent, res = threading.Event(), threading.Event(), [], []

    def send(t, **k):
        sent.append(t)
        inside.set()
        go.wait(5)
        return OK
    monkeypatch.setattr(telegram, "send_text", send)

    def other():
        c = db.connect(tmp_path / "q.db")
        res.append(telegram.flush(c))
        c.close()
    t = threading.Thread(target=other)
    t.start()
    assert inside.wait(5)
    assert telegram.flush(q) == 0
    _queue(q, "b")                                          # süren gönderim yeni mesajı da alır
    go.set()
    t.join(5)
    assert sent == ["a", "b"] and res == [2] and waiting(q) == 0


def test_permanent_error_does_not_block_queue(q, monkeypatch):
    _queue(q, "bozuk <b", "sağlam")
    sent, tries = [], []

    def send(t, **k):
        if "bozuk" in t:
            tries.append(k.get("parse_mode", "HTML"))
            return SendResult(False, "can't parse entities", 400, None)
        sent.append(t)
        return OK
    monkeypatch.setattr(telegram, "send_text", send)
    telegram.flush(q)
    assert sent == ["sağlam"] and waiting(q) == 0 and tries == ["HTML", None] and telegram.last_error is None


def test_bad_html_delivered_as_plain_text(q, monkeypatch):
    _queue(q, "<b>A &amp; B</b> <i>x")
    got = []
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: (got.append(t), SendResult(
        False, "can't parse entities", 400, None) if k.get("parse_mode", "HTML") else OK)[1])
    assert telegram.flush(q) == 1 and got[-1] == "A & B x" and waiting(q) == 0


def test_plain_retry_network_error_keeps_message(q, monkeypatch):
    _queue(q, "a")
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: SendResult(False, "can't parse entities", 400, None)
                        if k.get("parse_mode", "HTML") else SendResult(False, "ConnectionError", None, None))
    assert telegram.flush(q) == 0 and waiting(q) == 1


@pytest.mark.parametrize("why", ["Bad Request: chat not found", "Bad Request: not enough rights to send text messages to the chat",
                                 "Bad Request: CHAT_WRITE_FORBIDDEN"])
def test_chat_level_400_keeps_messages(q, monkeypatch, why):
    """Sohbet ayarındaki sorun mesajın hatası değildir: kimlik düzeltilince mesajlar gidebilsin."""
    _queue(q, "a", "b")
    _reply(monkeypatch, 400, {"ok": False, "description": why})
    telegram.flush(q)
    assert waiting(q) == 2 and why in telegram.last_error


def test_429_pauses_whole_queue(q, monkeypatch):
    _queue(q, "a", "b")
    calls = []
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: calls.append(t) or SendResult(False, "429", 429, 600))
    telegram.flush(q)
    telegram.flush(q)
    assert calls == ["a"]
    _queue(q, "c")                                          # bekleme sırasında gelen mesaj da bekler
    telegram.flush(q)
    assert calls == ["a"]


def test_network_error_pauses_whole_queue(q, monkeypatch):
    _queue(q, "a", "b")
    _at(q)
    calls = []

    def post(*a, **k):
        calls.append(k["json"]["text"])
        raise requests.ConnectionError(f"https://api.telegram.org/bot{TOKEN}/sendMessage")
    monkeypatch.setattr(telegram.requests, "post", post)
    telegram.flush(q, T0)
    telegram.flush(q, T0 + timedelta(seconds=30))
    assert calls == ["a"]
    telegram.flush(q, T0 + timedelta(minutes=1))
    assert calls == ["a", "a"]


def test_old_rows_still_sent(q, monkeypatch):
    """Önceki sürümün bıraktığı satırlar: ilk mesaj denenmiş, ikincisi hiç denenmemiş."""
    old = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    q.executemany("INSERT INTO telegram_outbox(text, silent, created, attempts, next_at) VALUES (?,0,?,?,?)",
                  [("a", old, 3, old), ("b", old, 0, old)])
    q.commit()
    sent = []
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: sent.append(t) or OK)
    assert telegram.flush(q) == 2 and sent == ["a", "b"]


# ---------------- hata metni ----------------

def test_command_failure_not_in_heartbeat(q, monkeypatch):
    _reply(monkeypatch, 400, {"ok": False, "description": "Bad Request: message is too long"})
    msg = {"message": {"message_id": 1, "chat": {"id": -1001}, "text": "/help"}}
    assert telegram_bot.handle(q, msg, dict) is False
    assert telegram.last_error is None
    monkeypatch.setattr(telegram, "last_error", "kuyruk hatası")
    _reply(monkeypatch, 200, {"ok": True})
    assert telegram_bot.handle(q, msg, dict) is True
    assert telegram.last_error == "kuyruk hatası"           # komutun başarısı kuyruğun sorununu gizlemez


def test_flush_owns_last_error(q, monkeypatch):
    _queue(q, "a")
    _at(q)
    _reply(monkeypatch, 401, {"ok": False, "description": "Unauthorized"})
    telegram.flush(q, T0)
    assert "Unauthorized" in telegram.last_error and waiting(q) == 1
    _reply(monkeypatch, 200, {"ok": True})
    assert telegram.flush(q, T0 + timedelta(minutes=2)) == 1 and telegram.last_error is None


def test_migrated_group_names_new_id(q, monkeypatch):
    _queue(q, "a")
    posted = _reply(monkeypatch, 400, {"ok": False, "description": "Bad Request: group chat was upgraded to a supergroup chat",
                                       "parameters": {"migrate_to_chat_id": -100777}})
    telegram.flush(q)
    assert telegram.last_error == "Grup süper gruba taşındı; yeni kimlik: -100777"
    assert waiting(q) == 1 and len(posted) == 1             # mesaj, kimlik düzeltilene kadar bekler


def test_token_never_leaks(q, monkeypatch, caplog):
    _queue(q, "a")

    def post(*a, **k):
        raise requests.ConnectionError(f"https://api.telegram.org/bot{TOKEN}/sendMessage")
    monkeypatch.setattr(telegram.requests, "post", post)
    telegram.flush(q)
    res = telegram.send_text("x")
    assert res == SendResult(False, "ConnectionError", None, None)
    assert TOKEN not in caplog.text and TOKEN not in (telegram.last_error or "")


# ---------------- çelişki ----------------

def _context(c, source, kind, value, date):
    c.execute("INSERT INTO context(cve_id, source, kind, value, url, source_date, seen_at) VALUES (?,?,?,?,'u',?,?)",
              (CVE, source, kind, value, date, db.now()))


def _conflict(c, monkeypatch, source):
    """E3 bir Fortinet CVE'si için çelişki mesajını döner (sömürü 2026-03-01)."""
    db.add_evidence(c, CVE, "cisa_kev", "active", "u", "KEV", source_date="2026-03-01")
    c.execute("UPDATE vulns SET e_level = 3, vendor = 'Fortinet', first_active_at = '2026-03-01'")
    c.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind, source) VALUES (?,3,3,?,'conflict',?)",
              (CVE, db.now(), source))
    c.commit()
    sent = []
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: sent.append(t) or OK)
    notifier.dispatch(c)
    return sent[0]


def test_conflict_message_uses_authoritative_source(q, monkeypatch):
    _context(q, "fortinet", "denial", "Fortinet beyanı", "2026-04-01")
    _context(q, "cisco", "correction", "Cisco beyanı", "2026-05-01")       # başka üreticinin CVE'si: yetkisiz
    text = _conflict(q, monkeypatch, "cisa_kev")
    assert "Fortinet beyanı" in text and "Cisco beyanı" not in text


def test_conflict_message_prefers_event_source(q, monkeypatch):
    _context(q, "fortinet", "denial", "Fortinet beyanı", "2026-04-01")
    _context(q, "certfr", "denial", "CERT-FR beyanı", "2026-05-01")
    assert "Fortinet beyanı" in _conflict(q, monkeypatch, "fortinet")


def test_conflict_message_skips_declaration_older_than_exploitation(q, monkeypatch):
    """Yükselmeyi tetikleyen kaynağın sömürüden önceki beyanı çelişki değildir; çelişkiyi doğuran beyan yazılır."""
    _context(q, "fortinet", "denial", "Eski beyan", "2026-01-01")
    _context(q, "certfr", "denial", "Yeni beyan", "2026-05-01")
    assert "Yeni beyan" in _conflict(q, monkeypatch, "fortinet")


# ---------------- hazırlanamayan olay ----------------

def _events(c, *cves, kind="level"):
    for cve in cves:
        db.add_evidence(c, cve, "cisa_kev", "active", "u")
        c.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind) VALUES (?,0,3,?,?)", (cve, db.now(), kind))
    c.execute("INSERT INTO push_subscriptions(endpoint, p256dh, auth, min_level, notify_trending, created)"
              " VALUES ('e','p','a',3,1,'x')")
    c.commit()


@pytest.fixture
def out(monkeypatch):
    """(giden Telegram metinleri, giden push gövdeleri)"""
    texts, pushes = [], []
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: texts.append(t) or OK)
    monkeypatch.setattr(notifier, "_vapid", lambda: None)
    monkeypatch.setattr(notifier, "_push", lambda s, p: (pushes.append(p), (True, None))[1])
    return texts, pushes


BAD, GOOD1, GOOD2 = "CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"


def test_bad_event_does_not_stop_others(q, out, caplog):
    texts, pushes = out
    _queue(q, "bekleyen")
    _events(q, BAD, GOOD1, GOOD2)
    q.execute("UPDATE vulns SET cvss = 'bozuk', title = x'ff' WHERE cve_id = ?", (BAD,))    # metinleri hazırlanamaz
    q.commit()
    r = notifier.dispatch(q)
    assert r["status"] == "ok" and r["telegram"] == 4 and waiting(q) == 0
    for cve in (BAD, GOOD1, GOOD2):
        assert sum(cve in t for t in texts) == 1
    assert "E3" in next(t for t in texts if BAD in t) and BAD in caplog.text
    assert {GOOD1, GOOD2} <= {p["tag"] for p in pushes}


@pytest.mark.parametrize("kind", ["trend", "conflict"])
def test_bad_trend_and_conflict_events(q, out, kind):
    _events(q, BAD, GOOD1, kind=kind)
    q.execute("UPDATE vulns SET vendor = x'05' WHERE cve_id = ?", (BAD,))
    q.commit()
    assert notifier.dispatch(q)["telegram"] == 2
    assert all(any(cve in t for t in out[0]) for cve in (BAD, GOOD1))


def test_bad_event_in_large_batch_keeps_summary(q, out):
    good = [f"CVE-2026-2{i:03d}" for i in range(30)]
    _events(q, BAD, *good)
    q.execute("UPDATE vulns SET vendor = x'05' WHERE cve_id = ?", (BAD,))
    q.commit()
    assert notifier.dispatch(q)["telegram"] == 2            # 30 ayrı mesaj değil: özet + kısa mesaj
    assert "30 zafiyet" in out[0][0] and BAD in out[0][1]


def test_broken_summary_still_names_cves(monkeypatch, q, out):
    """Özet kurucusu tümüyle bozulsa bile CVE'ler gider."""
    real = telegram.messages
    monkeypatch.setattr(telegram, "messages", lambda ev, base=None: real(ev, base) if len(ev) == 1 else 1 / 0)
    _events(q, GOOD1, GOOD2)
    notifier.dispatch(q)
    assert all(cve in "".join(out[0]) for cve in (GOOD1, GOOD2))


def test_exposure_failure_only_drops_tag(q, out, monkeypatch):
    monkeypatch.setattr(notifier.exposure, "classify", lambda *a: 1 / 0)
    _events(q, GOOD1)
    assert notifier.dispatch(q)["telegram"] == 1 and "AKTİF SÖMÜRÜ" in out[0][0]


def test_queue_write_error_propagates(q, out, monkeypatch):
    _events(q, GOOD1)

    def locked(conn, text, silent=False):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(telegram, "enqueue", locked)
    with pytest.raises(sqlite3.OperationalError):
        notifier.dispatch(q)
    assert q.execute("SELECT notified FROM events").fetchone()[0] == 0


# ---------------- ret, bekleme, kilit ----------------

@pytest.mark.parametrize("why", ["Bad Request: need administrator rights in the channel chat", "Bad Request: CHAT_ADMIN_REQUIRED",
                                 "Bad Request: group chat was deactivated", "Bad Request: bilinmeyen yeni hata"])
def test_unknown_400_keeps_messages(q, monkeypatch, why):
    _queue(q, "a", "b")
    _reply(monkeypatch, 400, {"ok": False, "description": why})
    telegram.flush(q)
    assert waiting(q) == 2 and telegram.last_error == why


def test_rejected_message_identified(q, monkeypatch, caplog):
    _queue(q, f"🔴 <b>AKTİF SÖMÜRÜ</b> · E3\n<b>{CVE}</b>")
    id_ = q.execute("SELECT id FROM telegram_outbox").fetchone()[0]
    _reply(monkeypatch, 400, {"ok": False, "description": "Bad Request: message is too long"})
    telegram.flush(q)
    assert waiting(q) == 0 and "too long" in telegram.last_error
    assert f"#{id_}" in caplog.text and "AKTİF SÖMÜRÜ" in caplog.text and CVE in caplog.text


def test_expired_message_identified(q, monkeypatch, caplog):
    _queue(q, f"başlık\n<b>{CVE}</b>")
    _at(q)
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: pytest.fail("bayat mesaj gönderildi"))
    telegram.flush(q, T0 + timedelta(hours=7))
    assert waiting(q) == 0 and "başlık" in caplog.text and CVE in caplog.text


def _ts(d):
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def test_pause_survives_expiry_of_paused_rows(q, monkeypatch):
    now, sent, limited = datetime.now(timezone.utc), [], [True]
    _queue(q, "a")
    q.execute("UPDATE telegram_outbox SET created = ?", (_ts(now - timedelta(hours=5, minutes=59)),))
    q.commit()
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: SendResult(False, "429", 429, 3600) if limited[0]
                        else sent.append(t) or OK)
    telegram.flush(q, now)
    _queue(q, "b", "c")
    limited[0] = False
    telegram.flush(q, now + timedelta(minutes=5))           # "a" bayatladı, Telegram'ın istediği süre dolmadı
    assert sent == [] and waiting(q) == 2
    telegram.flush(q, now + timedelta(minutes=61))          # yeni mesajlar beklemeyi uzatmadı
    assert sent == ["b", "c"]


def test_impossible_pause_does_not_block_forever(q, monkeypatch):
    """Sunucu saati ileri gidip düzeldiyse kuyruktaki uzak tarih ne kendini bekletir ne yeni mesajlara geçer."""
    _queue(q, "a")
    q.execute("UPDATE telegram_outbox SET created = '2099-01-01T00:00:00Z', next_at = '2099-01-01T00:00:00Z'")
    _queue(q, "b")
    sent = []
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: sent.append(t) or OK)
    telegram.flush(q)
    assert sent == ["a", "b"]


def test_message_committed_before_lock_release_is_sent(q, tmp_path, monkeypatch):
    """Süren gönderim kuyruğu boş gördükten sonra, kilidi bırakmadan önce gelen mesaj sonraki turu beklemez."""
    sent, res = [], []
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: sent.append(t) or OK)

    class Lock:
        def __init__(self):
            self.real, self.first = threading.Lock(), True

        def acquire(self, blocking=True):
            return self.real.acquire(blocking=blocking)

        def release(self):
            if self.first:
                self.first = False
                c = db.connect(tmp_path / "q.db")
                _queue(c, "b")
                res.append(telegram.flush(c))
                c.close()
            self.real.release()
    monkeypatch.setattr(telegram, "_flush_lock", Lock())
    _queue(q, "a")
    assert telegram.flush(q) == 2 and sent == ["a", "b"] and res == [0]


# ---------------- ayar değişikliği ve açılış mesajı ----------------

@pytest.mark.parametrize("method", ["put", "delete"])
def test_saved_setting_lifts_pause(q, monkeypatch, method):
    from api.routes import admin
    monkeypatch.setattr(admin, "_require_local", lambda r: None)
    monkeypatch.setattr(settings, "set_value", lambda k, v: None)
    monkeypatch.setattr(settings, "delete", lambda k: None)
    save = lambda key: admin.settings_set(key, None, "x") if method == "put" else admin.settings_delete(key, None)
    _queue(q, "a", "b")
    _reply(monkeypatch, 400, {"ok": False, "description": "Bad Request: chat not found"})
    telegram.flush(q)
    posted = _reply(monkeypatch, 200, {"ok": True})
    save("NVD_API_KEY")                                     # ilgisiz ayar beklemeyi kaldırmaz
    assert telegram.flush(q) == 0 and posted == [] and telegram.last_error
    save("TELEGRAM_CHAT_ID")
    assert telegram.last_error is None
    assert telegram.flush(q) == 2 and waiting(q) == 0


def test_setting_saved_during_send_retries_at_once(q, monkeypatch):
    """Eski kimlikle süren gönderimin hatası, yeni kaydedilen ayarı bekletmez."""
    _queue(q, "a")
    n = []

    def send(t, **k):
        n.append(t)
        if len(n) == 1:
            telegram.settings_changed()
            return SendResult(False, "Bad Request: chat not found", 400, None)
        return OK
    monkeypatch.setattr(telegram, "send_text", send)
    assert telegram.flush(q) == 1 and telegram.last_error is None


def test_failed_startup_message_logged(q, monkeypatch, caplog):
    from core import heartbeat
    stop = threading.Event()

    def send(t, **k):
        stop.set()
        return SendResult(False, "Forbidden: bot was kicked" if "başlatıldı" in t else "diğer", 403, None)
    monkeypatch.setattr(telegram, "send_text", send)
    monkeypatch.setattr(heartbeat, "source_counts", dict)
    heartbeat.loop(dict, stop, first_wait=0)
    assert "bot was kicked" in caplog.text


# ---------------- tanınmayan 400: suç mesajda mı sohbette mi ----------------

UNKNOWN = SendResult(False, "Bad Request: yeni hata", 400, None)


def _sender(monkeypatch, answer):
    """answer(metin) -> SendResult; istek atılan metinleri (düz metin denemesi hariç) döner."""
    calls = []

    def send(t, **k):
        if k.get("parse_mode", "HTML"):
            calls.append(t)
        return answer(t)
    monkeypatch.setattr(telegram, "send_text", send)
    return calls


def test_unknown_400_rejected_when_next_delivered(q, monkeypatch, caplog):
    _queue(q, f"kötü {CVE}", "b", "c")
    calls = _sender(monkeypatch, lambda t: UNKNOWN if "kötü" in t else OK)
    assert telegram.flush(q) == 2 and waiting(q) == 0
    assert calls == [f"kötü {CVE}", "b", "c"] and CVE in caplog.text and "silindi" in caplog.text


def test_unknown_400_rejection_sets_last_error(q, monkeypatch):
    _queue(q, "kötü", "b")
    _sender(monkeypatch, lambda t: UNKNOWN if t == "kötü" else OK)
    assert telegram.flush(q) == 1 and telegram.last_error == UNKNOWN.reason


@pytest.mark.parametrize("second", [UNKNOWN, SendResult(False, "Bad Request: chat not found", 400, None)])
def test_two_unknown_400s_pause_queue(q, monkeypatch, second):
    _queue(q, "a", "b", "c")
    calls = _sender(monkeypatch, lambda t: UNKNOWN if t == "a" else second)
    telegram.flush(q)
    telegram.flush(q)
    assert waiting(q) == 3 and calls == ["a", "b"]


def test_single_unknown_400_then_new_good_message(q, monkeypatch):
    _queue(q, "kötü")
    calls = _sender(monkeypatch, lambda t: UNKNOWN if t == "kötü" else OK)
    telegram.flush(q)
    telegram.flush(q)
    assert waiting(q) == 1 and calls == ["kötü"]
    _queue(q, "b")
    assert telegram.flush(q) == 1 and waiting(q) == 0       # beklemenin bitmesi gerekmedi


def test_repaired_chat_delivers_suspect_too(q, monkeypatch):
    """Bekleme sırasında sohbet düzeldiyse yeni mesajın gitmesi eskisinin suçlu olduğunu göstermez: o da gider."""
    broken = [True]
    _queue(q, "a")
    _sender(monkeypatch, lambda t: UNKNOWN if broken[0] else OK)
    telegram.flush(q)
    broken[0] = False
    _queue(q, "b")
    assert telegram.flush(q) == 2 and waiting(q) == 0


def test_broken_chat_gets_one_probe_per_new_message(q, monkeypatch):
    _queue(q, "a")
    calls = _sender(monkeypatch, lambda t: UNKNOWN)
    telegram.flush(q)
    _queue(q, "b", "c")
    for _ in range(4):
        telegram.flush(q)
    assert calls == ["a", "b"] and waiting(q) == 3
    _queue(q, "d")
    for _ in range(2):
        telegram.flush(q)
    assert calls == ["a", "b", "d"] and waiting(q) == 4


@pytest.mark.parametrize("res", [SendResult(False, "Too Many Requests", 429, 600), SendResult(False, "ConnectionError", None, None),
                                 SendResult(False, "Bad Request: chat not found", 400, None)])
def test_known_problems_never_probe(q, monkeypatch, res):
    _queue(q, "a", "b")
    calls = _sender(monkeypatch, lambda t: res)
    telegram.flush(q)
    _queue(q, "c")
    telegram.flush(q)
    assert calls == ["a"] and waiting(q) == 3


def test_rate_limited_probe_ends_probing(q, monkeypatch):
    """Karşılaştırma mesajı 429 alırsa Telegram'ın istediği süre geçerlidir; yeni mesaj bunu delmez."""
    _queue(q, "a", "b")
    calls = _sender(monkeypatch, lambda t: UNKNOWN if t == "a" else SendResult(False, "429", 429, 600))
    telegram.flush(q)
    _queue(q, "c")
    telegram.flush(q)
    telegram.flush(q, datetime.now(timezone.utc) + timedelta(minutes=5))
    assert calls == ["a", "b"] and waiting(q) == 3


def test_restart_waits_for_pause_then_compares(q, monkeypatch):
    _queue(q, "kötü")
    calls = _sender(monkeypatch, lambda t: UNKNOWN if t == "kötü" else OK)
    telegram.flush(q)
    monkeypatch.setattr(telegram, "_suspect", None)         # süreç yeniden başladı
    _queue(q, "b")
    assert telegram.flush(q) == 0 and calls == ["kötü"]
    assert telegram.flush(q, datetime.now(timezone.utc) + timedelta(minutes=2)) == 1 and waiting(q) == 0


# ---------------- gönderimle aynı anda kaydedilen ayar ----------------

class _Conn:
    """Commit anında araya giren bağlantı."""
    def __init__(self, conn, on_commit):
        self._conn, self._on_commit = conn, on_commit

    def __getattr__(self, name):
        return getattr(self._conn, name)

    def commit(self):
        self._on_commit()
        self._conn.commit()


def _paused(q, monkeypatch):
    _queue(q, "a")
    _reply(monkeypatch, 400, {"ok": False, "description": "Bad Request: chat not found"})
    telegram.flush(q)
    assert waiting(q) == 1
    return _reply(monkeypatch, 200, {"ok": True})


def test_setting_saved_between_check_and_send_not_lost(q, monkeypatch):
    posted, n = _paused(q, monkeypatch), []

    def save_once():
        if not n:
            telegram.settings_changed()
        n.append(1)
    assert telegram.flush(_Conn(q, save_once)) == 1 and len(posted) == 1


def test_setting_change_kept_when_commit_fails(q, monkeypatch):
    _paused(q, monkeypatch)
    telegram.settings_changed()

    def locked():
        raise sqlite3.OperationalError("database is locked")
    with pytest.raises(sqlite3.OperationalError):
        telegram.flush(_Conn(q, locked))
    assert telegram.flush(q) == 1 and waiting(q) == 0       # bekleme sonraki denemede kalkar


@pytest.mark.parametrize("new_chat_ok", [True, False])
def test_setting_saved_during_probe_keeps_first_message(q, monkeypatch, new_chat_ok):
    """"a" eski kimlikle reddedildi, "b" giderken ayar değişti: "a"nın suçlu olduğu kesin değil, silinmez."""
    _queue(q, "a", "b")
    saved = []

    def answer(t):
        if t == "b":
            telegram.settings_changed()
            saved.append(1)
            return OK
        return OK if saved and new_chat_ok else UNKNOWN
    calls = _sender(monkeypatch, answer)
    assert telegram.flush(q) == (2 if new_chat_ok else 1)
    assert waiting(q) == (0 if new_chat_ok else 1) and calls.count("b") == 1
