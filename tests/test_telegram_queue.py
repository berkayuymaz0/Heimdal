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
