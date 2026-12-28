"""Telegram bildirimleri: eşik, CVE başına tek mesaj, özet, HTML kaçışı ve dispatch entegrasyonu."""
import sqlite3

import pytest

from core import db, notifier, settings, telegram
from core.telegram import SendResult

OK = SendResult(True, "ok", 200, None)


def mem():
    """Telegram kuyruk tablosu olan geçici bellek içi veritabanı."""
    c = sqlite3.connect(":memory:")
    c.executescript(db.SCHEMA)
    return c


def notify(events, conn):
    """Olayları kuyruğa yazıp gönderir (dispatch'in Telegram adımları); gönderilen mesaj sayısı."""
    telegram.queue_events(events, conn)
    return telegram.flush(conn)


def ev(cve, lvl, kind="level", title="T", vendor="V", product="P"):
    return {"cve_id": cve, "new_level": lvl, "kind": kind, "title": title, "vendor": vendor, "product": product,
            "at": "2026-12-18T10:00:00Z"}


@pytest.fixture
def tg(monkeypatch):
    vals = {"TELEGRAM_BOT_TOKEN": "123456789:" + "A" * 35, "TELEGRAM_CHAT_ID": "-1001234567890"}
    monkeypatch.setattr(settings, "get", lambda k: vals.get(k))
    sent = []
    monkeypatch.setattr(telegram, "send_text", lambda text, **kw: (sent.append(text), OK)[1])
    return vals, sent


def test_threshold_dedupe_and_kinds(tg):
    vals, sent = tg
    vals.update(TELEGRAM_MIN_LEVEL="3", TELEGRAM_TRENDING="0")
    n = notify([ev("CVE-2026-0001", 3), ev("CVE-2026-0001", 3), ev("CVE-2026-0002", 2),
                         ev("CVE-2026-0003", 3, kind="trend"), ev("CVE-2026-0004", 3, kind="drop")], mem())
    assert n == 1 and "CVE-2026-0001" in sent[0] and "E3" in sent[0]


def test_min_level_setting(tg):
    vals, sent = tg
    vals["TELEGRAM_MIN_LEVEL"] = "2"
    assert notify([ev("CVE-2026-0001", 3), ev("CVE-2026-0002", 2), ev("CVE-2026-0003", 1)], mem()) == 2


def test_summary_and_escaping():
    many = [ev(f"CVE-2026-{i:04d}", 3) for i in range(1, 30)]
    msgs = telegram.messages(many, "https://h.example")
    assert len(msgs) == 1 and "29 zafiyet" in msgs[0] and "… ve 9 zafiyet daha" in msgs[0] and "/?levels=3&amp;" in msgs[0]
    assert "🔴 <b>E3 · Aktif sömürü</b> (29)" in msgs[0]
    one = telegram.messages([ev("CVE-2026-0001", 3, title="<script>&")], None)[0]
    assert "&lt;script&gt;&amp;" in one and "<b>CVE-2026-0001</b>" in one


def test_not_configured_sends_nothing(monkeypatch):
    monkeypatch.setattr(settings, "get", lambda k: None)
    assert notify([ev("CVE-2026-0001", 3)], mem()) == 0


def test_dispatch_sends_without_push_subscribers(tg, tmp_path, monkeypatch):
    _, sent = tg
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    conn = db.connect()
    db.ensure_vuln(conn, "CVE-2026-0009")
    conn.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind) VALUES ('CVE-2026-0009',0,3,?, 'level')",
                 (db.now(),))
    r = notifier.dispatch(conn)
    assert r["telegram"] == 1 and "CVE-2026-0009" in sent[0]
    assert notifier.dispatch(conn)["telegram"] == 0          # ikinci kez gitmez


def test_default_level_is_e2_and_trends_sent(tg):
    _, sent = tg
    n = notify([ev("CVE-2026-0001", 2), ev("CVE-2026-0002", 1),
                         {**ev("CVE-2026-0003", 1, kind="trend"), "seen_24h": 40}], mem())
    assert n == 2 and "SİLAHLANMIŞ EXPLOIT</b> · E2" in sent[0] and "GÜNDEMDE" in sent[1] and "40 kişi bahsetti" in sent[1]
    assert "<b><b>" not in sent[0]


def test_trends_can_be_disabled(tg):
    vals, sent = tg
    vals["TELEGRAM_TRENDING"] = "0"
    assert notify([{**ev("CVE-2026-0003", 1, kind="trend"), "seen_24h": 40}], mem()) == 0


# ---------------- Durum mesajı ----------------

def test_heartbeat_compose_transitions():
    from core import heartbeat
    ok = {"ok": True, "problems": [], "warnings": [], "issues": [], "last_finished": None}
    bad = {"ok": False, "issues": [{"key": "scan_dead", "text": "tarama iş parçacığı durmuş"},
                                   {"key": "stale:cisa_kev", "text": "CISA KEV 26 saattir güncellenemedi"}]}
    counts = {"ok": 29, "disabled": 2}
    text, silent, prev = heartbeat.compose(ok, counts, None)
    assert text.startswith("✅ <b>Heimdal aktif</b>") and silent and "29 çalışıyor" in text
    text, silent, prev = heartbeat.compose(bad, counts, prev)
    assert "sorun var" in text and not silent and "26 saattir" in text          # yeni sorun: sesli
    text, silent, prev = heartbeat.compose(bad, counts, prev)
    assert "sürüyor" in text and silent                                          # aynı sorun: sessiz hatırlatma
    text, silent, prev = heartbeat.compose(ok, counts, prev)
    assert "giderildi" in text and not silent                                    # düzeldi: sesli


def test_heartbeat_loop_sends(tg, monkeypatch, tmp_path):
    import threading
    from core import heartbeat
    _, sent = tg
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(heartbeat, "interval_minutes", lambda: 15)
    stop = threading.Event()
    calls = []

    def health():
        calls.append(1)
        if len(calls) >= 2:
            stop.set()
        return {"ok": True, "problems": [], "warnings": [], "last_finished": None}
    waits = iter([False, False, True])
    monkeypatch.setattr(stop, "wait", lambda s: next(waits) or stop.is_set())
    heartbeat.loop(health, stop, first_wait=0)
    assert sent[0].startswith("🔄") and sent[1].startswith("✅ <b>Heimdal aktif</b>")


def test_env_values_trimmed(monkeypatch):
    monkeypatch.setattr(settings, "_stored", lambda k: None)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", ' "-1005977353027" \n')
    assert settings.get("TELEGRAM_CHAT_ID") == "-1005977353027"


def test_chat_hint_missing_minus():
    hint = telegram.chat_hint("Bad Request: chat not found", "1005977353027")
    assert "eksi ile başlamalı" in hint and "5977353027" not in hint      # kimlik herkese açık sağlık çıktısına yazılmaz
    assert "getUpdates" in telegram.chat_hint("Bad Request: chat not found", "-1001")


def test_reason_in_messages(tmp_path, monkeypatch):
    from core.exploitability import recompute
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    conn = db.connect()
    cve = "CVE-2015-8103"
    db.add_evidence(conn, cve, "metasploit", "weaponized", "https://msf/x", "exploit: Jenkins CLI RMI (rank excellent)")
    recompute(conn, {cve}, emit_events=False)
    db.add_evidence(conn, cve, "vulncheck_kev", "active", "https://vc/x", "VulnCheck KEV (2026-12-17)")
    db.add_evidence(conn, cve, "cisa_kev", "active", "https://kev/x", "KEV'e eklendi 2026-12-17")
    why = notifier.reason(conn, cve, 3, trigger="cisa_kev")
    assert why == "CISA KEV: KEV'e eklendi 2026-12-17 (+1 kaynak daha)"
    parts = notifier.reason_parts(conn, cve, 3, trigger="cisa_kev")
    msg = telegram.messages([{**ev(cve, 3), "old_level": 2, "why": why, "why_parts": parts, "cvss": 9.8,
                              "epss": 0.87, "kev_date": "2026-12-17"}])[0]
    assert "📈 <b>Neden yükseldi?</b> · E2 → E3" in msg
    assert "<blockquote><b>CISA KEV</b> — KEV&#x27;e eklendi 2026-12-17</blockquote>" in msg
    assert "➕ 1 kaynak daha doğruluyor" in msg
    assert "📊 CVSS <b>9.8</b> (kritik) · EPSS <b>%87</b> · CISA KEV&#x27;de" in msg or "CISA KEV'de" in msg
    many = telegram.messages([{**ev(f"CVE-2026-{i:04d}", 3), "why": "CISA KEV: x (+1 kaynak daha)"} for i in range(1, 8)])[0]
    assert "• <b>V · P</b> — <b>CVE-2026-0006</b>\n" in many                       # ürün satırın başında
    assert "(7) · <i>CISA KEV</i>" in many                                          # ortak kaynak başlıkta bir kez


def test_dispatch_attaches_reason(tg, tmp_path, monkeypatch):
    from core.exploitability import recompute
    _, sent = tg
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    conn = db.connect()
    cve = "CVE-2026-0077"
    db.add_evidence(conn, cve, "nuclei", "weaponized", "https://n/x", "Nuclei şablonu: X RCE (critical)")
    recompute(conn, {cve}, source="nuclei")
    notifier.dispatch(conn)
    assert "<blockquote><b>Nuclei</b> şablonu: X RCE (critical)</blockquote>" in sent[0]


# ---------------- 🌐 İnternetten sömürülebilirlik etiketi ----------------

def test_exposure_tag_in_messages():
    from core import exposure
    open_e = {**ev("CVE-2026-0001", 3), "exposure": "open", "exposure_reason": exposure.R_OPEN}
    acc_e = {**ev("CVE-2026-0002", 2), "exposure": "account", "exposure_reason": exposure.R_ACCOUNT}
    plain = ev("CVE-2026-0003", 2)
    m = telegram.messages([open_e])[0]
    assert "🌐 <b>İnternetten sömürülebilir</b>" in m and "giriş gerektirmez" not in m   # gerekçe satırı yok
    assert "İnternetten, hesapla sömürülebilir" in telegram.messages([acc_e])[0]
    assert "🌐" not in telegram.messages([plain])[0]
    summary = telegram.messages([open_e, acc_e] + [ev(f"CVE-2026-01{i:02d}", 2) for i in range(5)])[0]
    assert "<b>CVE-2026-0001</b> 🌐\n" in summary and "<b>CVE-2026-0002</b> 🌐🔑" in summary
    assert "🌐 internetten, girişsiz · 🌐🔑 internetten, hesapla" in summary
    trend = telegram.trend_messages([{**open_e, "kind": "trend", "seen_24h": 9}])[0]
    assert "İnternetten sömürülebilir" in trend


def test_dispatch_adds_exposure_and_push_prefix(tg, tmp_path, monkeypatch):
    from core.exploitability import recompute
    _, sent = tg
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    conn = db.connect()
    cve = "CVE-2026-0088"
    db.ensure_vuln(conn, cve)
    conn.execute("UPDATE vulns SET cvss_vector='CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' WHERE cve_id=?", (cve,))
    db.add_evidence(conn, cve, "cisa_kev", "active", "https://kev/x", "KEV'e eklendi 2026-12-18")
    recompute(conn, {cve}, source="cisa_kev")
    conn.execute("INSERT INTO push_subscriptions(endpoint, p256dh, auth, min_level, created)"
                 " VALUES ('https://push/x', 'k', 'a', 1, '2026-12-18T00:00:00Z')")
    pushed = []
    monkeypatch.setattr(notifier, "_vapid", lambda: None)
    monkeypatch.setattr(notifier, "_push", lambda s, p: (pushed.append(p), (True, None))[1])
    notifier.dispatch(conn)
    assert "İnternetten sömürülebilir" in sent[0]
    assert pushed[0]["title"].startswith("🌐 E3")


# ---------------- Yeniden deneme kuyruğu ----------------

def test_outbox_retries_then_sends(monkeypatch):
    from datetime import datetime, timedelta, timezone
    monkeypatch.setattr(settings, "get", lambda k: {"TELEGRAM_BOT_TOKEN": "1:" + "A" * 35, "TELEGRAM_CHAT_ID": "-100123"}.get(k))
    conn, sent, fail = mem(), [], [True]

    def fake_send(text, **kw):
        if fail[0]:
            return SendResult(False, "Bad Gateway", 502, None)
        sent.append(text)
        return OK
    monkeypatch.setattr(telegram, "send_text", fake_send)
    t0 = datetime(2026, 12, 18, 10, tzinfo=timezone.utc)
    telegram.enqueue(conn, "a")
    telegram.enqueue(conn, "b")
    conn.execute("UPDATE telegram_outbox SET created='2026-12-18T10:00:00Z', next_at='2026-12-18T10:00:00Z'")
    assert telegram.flush(conn, t0) == 0                                  # ilk hata: durur, sıra korunur
    assert [r[0] for r in conn.execute("SELECT attempts FROM telegram_outbox ORDER BY id")] == [1, 0]
    assert telegram.flush(conn, t0 + timedelta(seconds=30)) == 0          # bekleme süresi dolmadı
    fail[0] = False
    assert telegram.flush(conn, t0 + timedelta(minutes=3)) == 2 and sent == ["a", "b"]
    assert conn.execute("SELECT COUNT(*) FROM telegram_outbox").fetchone()[0] == 0


def test_outbox_respects_429_and_drops_stale(monkeypatch):
    from datetime import datetime, timedelta, timezone
    monkeypatch.setattr(settings, "get", lambda k: {"TELEGRAM_BOT_TOKEN": "1:" + "A" * 35, "TELEGRAM_CHAT_ID": "-100123"}.get(k))
    conn = mem()

    def limited(text, **kw):
        return SendResult(False, "Too Many Requests: retry after 42", 429, 42)
    monkeypatch.setattr(telegram, "send_text", limited)
    t0 = datetime(2026, 12, 18, 10, tzinfo=timezone.utc)
    telegram.enqueue(conn, "x")
    conn.execute("UPDATE telegram_outbox SET created='2026-12-18T10:00:00Z', next_at='2026-12-18T10:00:00Z'")
    telegram.flush(conn, t0)
    assert conn.execute("SELECT next_at FROM telegram_outbox").fetchone()[0] == "2026-12-18T10:00:42Z"
    telegram.flush(conn, t0 + timedelta(hours=7))                          # 6 saatten eski: atılır
    assert conn.execute("SELECT COUNT(*) FROM telegram_outbox").fetchone()[0] == 0


def test_dispatch_flushes_queue_without_new_events(tg, tmp_path, monkeypatch):
    _, sent = tg
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    conn = db.connect()
    telegram.enqueue(conn, "bekleyen mesaj")
    assert notifier.dispatch(conn)["telegram"] == 1 and sent == ["bekleyen mesaj"]


# ---------------- Gündem gürültüsü ve tek mesaj ----------------

def test_e0_trend_filtered_unless_internet(tg):
    _, sent = tg
    trend = lambda cve, lvl, **kw: {**ev(cve, lvl, kind="trend"), "seen_24h": 30, **kw}
    n = notify([trend("CVE-2026-0001", 0), trend("CVE-2026-0002", 0, exposure="open",
                                                          exposure_reason="r"), trend("CVE-2026-0003", 1)], mem())
    assert n == 2 and "CVE-2026-0001" not in "".join(sent)


def test_level_and_trend_same_cve_single_message(tg):
    _, sent = tg
    n = notify([ev("CVE-2026-0005", 3), {**ev("CVE-2026-0005", 3, kind="trend"), "seen_24h": 55}], mem())
    assert n == 1 and "🔥 <b>Gündemde</b> · son 24 saatte 55 kişi bahsetti" in sent[0] and "AKTİF SÖMÜRÜ" in sent[0]


# ---------------- Bot komutları ve günlük özet ----------------

from datetime import datetime, timezone   # noqa: E402

from core import telegram_bot   # noqa: E402

NOW = datetime(2026, 12, 18, 6, 30, tzinfo=timezone.utc)   # TR 09:30


def _seed(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    conn = db.connect()
    rows = [("CVE-2026-0001", 3, "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "ok"),
            ("CVE-2026-0002", 2, "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "ok"),
            ("CVE-2026-0003", 3, "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "rejected")]
    for cve, lvl, vec, status in rows:
        db.ensure_vuln(conn, cve)
        conn.execute("UPDATE vulns SET e_level=?, cvss_vector=?, record_status=?, vendor='Acme', product='Gate',"
                     " title='T' WHERE cve_id=?", (lvl, vec, status, cve))
        conn.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind, notified) VALUES (?,?,?,?,'level',1)",
                     (cve, 0, lvl, "2026-12-18T05:00:00Z"))
    db.add_evidence(conn, "CVE-2026-0001", "cisa_kev", "active", "https://x", "KEV'e eklendi", confidence="high")
    conn.commit()
    return conn


def test_parse_command():
    assert telegram_bot.parse_command("/cve@HeimdalBot cve-2024-3400") == ("cve", "cve-2024-3400", "HeimdalBot")
    assert telegram_bot.parse_command("/durum") == ("durum", "", None)
    assert telegram_bot.parse_command("merhaba /cve") is None


def test_cve_reply(tg, tmp_path, monkeypatch):
    conn = _seed(tmp_path, monkeypatch)
    t = telegram_bot.cve_reply(conn, "cve-2026-0001", None)
    assert "AKTİF SÖMÜRÜ" in t and "Neden bu seviyede?" in t and "CISA KEV" in t and "İnternetten sömürülebilir" in t
    assert "kayıt yok" in telegram_bot.cve_reply(conn, "CVE-2099-0001", None)
    assert "REJECTED" in telegram_bot.cve_reply(conn, "CVE-2026-0003", None)
    assert "Kullanım" in telegram_bot.cve_reply(conn, "", None)


def test_handle_only_own_chat_and_replies(tg, tmp_path, monkeypatch):
    vals, _ = tg
    conn = _seed(tmp_path, monkeypatch)
    calls = []
    monkeypatch.setattr(telegram, "send_text", lambda text, **kw: (calls.append((text, kw)), OK)[1])
    msg = lambda chat, text: {"update_id": 1, "message": {"message_id": 77, "chat": {"id": chat}, "text": text}}
    assert not telegram_bot.handle(conn, msg(-555, "/cve CVE-2026-0001"), dict)        # başka sohbet
    assert not telegram_bot.handle(conn, msg(int(vals["TELEGRAM_CHAT_ID"]), "/bilinmeyen"), dict)
    assert telegram_bot.handle(conn, msg(int(vals["TELEGRAM_CHAT_ID"]), "/cve CVE-2026-0001"), dict)
    assert len(calls) == 1 and calls[0][1]["reply_to"] == 77


def test_poll_skips_old_then_advances_offset(tg, tmp_path, monkeypatch):
    conn = _seed(tmp_path, monkeypatch)
    vals, sent = tg
    batches = [{"result": [{"update_id": 40}]},                                 # ilk açılış: eski mesaj atlanır
               {"result": [{"update_id": 41, "message": {"message_id": 1, "chat": {"id": int(vals["TELEGRAM_CHAT_ID"])},
                                                          "text": "/yardim"}}]}]
    asked = []
    monkeypatch.setattr(telegram_bot, "_api", lambda method, http_timeout, /, **p: (asked.append(p), batches.pop(0))[1])
    cur = {}
    telegram_bot.poll_once(conn, dict, cur)
    assert cur["offset"] == 41 and sent == [] and telegram_bot._state(conn, "init") == "1"
    telegram_bot.poll_once(conn, dict, cur)
    assert cur["offset"] == 42 and "Heimdal komutları" in sent[0]
    # Yeniden başlatma: eski mesajlar atlanmaz, Telegram'ın onaylanmamış listesinden devam edilir
    batches.append({"result": []})
    telegram_bot.poll_once(conn, dict, {})
    assert asked[-1]["offset"] == 0


def test_poll_survives_locked_db(tg, tmp_path, monkeypatch):
    """Tarama yazma kilidini tutarken komut işleme veritabanına yazmaz, kilitte durmaz."""
    import sqlite3
    conn = _seed(tmp_path, monkeypatch)
    telegram_bot._set_state(conn, "init", "1")
    vals, sent = tg
    locker = sqlite3.connect(tmp_path / "t.db")
    locker.execute("BEGIN IMMEDIATE")                       # başka bağlantı yazma kilidini tutuyor
    conn.execute("PRAGMA busy_timeout = 50")
    monkeypatch.setattr(telegram_bot, "_api", lambda method, http_timeout, /, **p: {"result": [
        {"update_id": 7, "message": {"message_id": 1, "chat": {"id": int(vals["TELEGRAM_CHAT_ID"])}, "text": "/cve CVE-2026-0001"}}]})
    cur = {}
    assert telegram_bot.poll_once(conn, dict, cur) == 1 and cur["offset"] == 8 and "AKTİF SÖMÜRÜ" in sent[0]
    locker.rollback()


def test_digest_lock_writes_nothing_then_retries(tg, tmp_path, monkeypatch):
    import sqlite3
    conn = _seed(tmp_path, monkeypatch)
    monkeypatch.setattr(telegram, "flush", lambda c, now=None: 0)
    locker = sqlite3.connect(tmp_path / "t.db")
    locker.execute("BEGIN IMMEDIATE")
    conn.execute("PRAGMA busy_timeout = 50")
    assert not telegram_bot.maybe_send_digest(conn, NOW)    # kilit: ne işaret ne mesaj
    locker.rollback()
    assert telegram_bot._state(conn, "digest") is None
    assert telegram_bot.maybe_send_digest(conn, NOW)        # kilit kalkınca gider
    assert conn.execute("SELECT COUNT(*) FROM telegram_outbox").fetchone()[0] == 1


def test_digest_content_excludes_rejected(tg, tmp_path, monkeypatch):
    conn = _seed(tmp_path, monkeypatch)
    t = telegram_bot.compose_digest(conn, NOW, "https://h")
    assert "Günlük özet" in t and "CVE-2026-0001" in t and "CVE-2026-0002" in t and "CVE-2026-0003" not in t
    assert t.index("İnternetten") < t.index("CVE-2026-0001") < t.index("Diğer E2+") < t.index("CVE-2026-0002")
    assert "🔴 1 aktif sömürü · 🟠 1 silahlanmış" in t


def test_digest_schedule(tg, tmp_path, monkeypatch):
    vals, sent = tg
    conn = _seed(tmp_path, monkeypatch)
    monkeypatch.setattr(telegram, "flush", lambda c, now=None: 0)
    early = datetime(2026, 12, 18, 5, 0, tzinfo=timezone.utc)                  # TR 08:00
    late = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)                   # TR 12:00
    assert not telegram_bot.maybe_send_digest(conn, early)
    assert not telegram_bot.maybe_send_digest(conn, late)
    assert telegram_bot.maybe_send_digest(conn, NOW)
    assert not telegram_bot.maybe_send_digest(conn, NOW)                       # aynı gün ikinci kez yok
    assert conn.execute("SELECT COUNT(*) FROM telegram_outbox").fetchone()[0] == 1
    vals["TELEGRAM_DIGEST_HOUR"] = "off"
    conn.execute("DELETE FROM feed_items WHERE source='telegram'")
    assert not telegram_bot.maybe_send_digest(conn, NOW)


def test_send_text_reply_parameters(monkeypatch):
    got = {}

    class R:
        ok, status_code, headers = True, 200, {"content-type": "application/json"}
        json = staticmethod(lambda: {"ok": True})
    monkeypatch.setattr(telegram.requests, "post", lambda url, timeout, json: (got.update(json), R())[1])
    assert telegram.send_text("x", token="t", chat_id="-1", reply_to=5)[0]
    assert got["reply_parameters"]["message_id"] == 5


def test_rejected_not_dispatched_or_counted(tg, tmp_path, monkeypatch):
    _, sent = tg
    conn = _seed(tmp_path, monkeypatch)
    conn.execute("UPDATE events SET notified=0, at=?", (db.now(),))
    conn.execute("DELETE FROM events WHERE cve_id != 'CVE-2026-0003'")
    conn.commit()
    notifier.dispatch(conn)
    assert sent == [] and conn.execute("SELECT notified FROM events").fetchone()[0] == 1
    from fastapi.testclient import TestClient
    from api.app import app
    levels = TestClient(app).get("/api/stats").json()["levels"]
    assert levels["3"] == 1 and levels["2"] == 1


def test_product_line_prominent():
    e = {"cve_id": "CVE-2026-0009", "new_level": 3, "kind": "level", "vendor": "Palo Alto Networks",
         "product": "PAN-OS", "affected_n": 3, "title": "T"}
    lines = telegram._single_level(e, None).split("\n")
    assert lines[1] == "🏢 <b>Palo Alto Networks · PAN-OS</b> (+2 ürün)"   # seviye başlığının hemen altında
    assert "🏷" not in "\n".join(lines)
    na = telegram._single_level({**e, "vendor": "n/a", "product": "n/a"}, None)
    assert "🏢" not in na


def test_cancelled_rise_is_not_counted(tg, tmp_path, monkeypatch):
    """Gönderilmeden iptal edilen yükselme (notified=2) özet, durum ve üretici yanıtında yükselme sayılmaz."""
    conn = _seed(tmp_path, monkeypatch)
    conn.execute("UPDATE events SET notified = 2 WHERE cve_id = 'CVE-2026-0001'")
    conn.execute("UPDATE vulns SET e_level = 0 WHERE cve_id = 'CVE-2026-0001'")
    t = telegram_bot.compose_digest(conn, NOW, "https://h")
    assert "aktif sömürü" not in t and "CVE-2026-0001" not in t and "🟠 1 silahlanmış" in t
    assert telegram_bot._level_counts_24h(conn, NOW) == {2: 1}
    v = telegram_bot.vendor_reply(conn, "acme", "https://h", NOW)
    assert "CVE-2026-0001" not in v and "CVE-2026-0002" in v


def test_vendor_reply(tg, tmp_path, monkeypatch):
    conn = _seed(tmp_path, monkeypatch)        # Acme · Gate: 0001 E3 🌐, 0002 E2, 0003 REJECTED E3 🌐
    t = telegram_bot.vendor_reply(conn, "acme", "https://h", NOW)
    assert "🏢 <b>Acme</b>" in t and "CVE-2026-0003" not in t
    assert t.index("CVE-2026-0001") < t.index("CVE-2026-0002")                     # 🌐 önde
    assert "🔴 1 aktif sömürü · 🟠 1 silahlanmış seviyesine yükseldi" in t
    assert "🔴 E3 1 · 🟠 E2 1 · 🌐 E2+ 1" in t and "/?vendor=acme" in t
    assert "Gate" in telegram_bot.vendor_reply(conn, "gate", None, NOW)            # ürün adıyla da bulur
    assert "eşleşen" in telegram_bot.vendor_reply(conn, "yokboyle", None, NOW)
    assert "Kullanım" in telegram_bot.vendor_reply(conn, "n/a", None, NOW)
    assert "Kullanım" in telegram_bot.vendor_reply(conn, "a", None, NOW)
    later = datetime(2027, 3, 1, tzinfo=timezone.utc)                              # 30 gün geçti
    old = telegram_bot.vendor_reply(conn, "acme", None, later)
    assert "yükselme yok" in old and "En son aktif sömürülenler" in old and "CVE-2026-0001" in old



def test_compact_format_rules():
    base = {"cve_id": "CVE-2026-0010", "new_level": 1, "kind": "level"}
    # Erişim tek satır; gerekçe yalnızca honeypot gözleminde
    from core import exposure
    lines = telegram._single_level({**base, "exposure": "open", "exposure_reason": "ağ üzerinden · giriş gerektirmez"}, None)
    assert "giriş gerektirmez" not in lines and "🌐 <b>İnternetten sömürülebilir</b>" in lines
    hp = telegram._single_level({**base, "exposure": "open", "exposure_reason": exposure.R_HONEYPOT}, None)
    assert "honeypot'ta görüldü" in hp
    acc = telegram._single_level({**base, "exposure": "account", "exposure_reason": "x"}, None)
    assert "🌐🔑 <b>İnternetten, hesapla sömürülebilir</b>" in acc
    # Ürün adında tekrar eden vendor atılır
    assert telegram._product({"vendor": "Red Hat", "product": "Red Hat Enterprise Linux 10"}) == "Red Hat Enterprise Linux 10"
    assert telegram._product({"vendor": "open5gs", "product": "open5gs"}) == "open5gs"
    assert telegram._product({"vendor": "Microsoft", "product": "Windows 10"}) == "Microsoft · Windows 10"
    # Kısa neden tek satır, kaynak adındaki tekrar atılır
    ssvc = telegram._single_level({**base, "why_parts": {"label": "CISA SSVC (CVE kaydı)",
                                                         "detail": "SSVC Exploitation: poc", "more": 0}}, None)
    assert "<blockquote><b>CISA SSVC</b> — Exploitation: poc</blockquote>" in ssvc


def test_summary_common_source_in_header():
    mk = lambda i, src: {"cve_id": f"CVE-2026-1{i:03d}", "new_level": 1, "kind": "level",
                         "why_parts": {"label": src, "detail": "", "more": 0}}
    same = telegram.messages([mk(i, "CISA SSVC (CVE kaydı)") for i in range(7)])[0]
    assert "(7) · <i>CISA SSVC</i>" in same and same.count("CISA SSVC") == 1
    mostly = telegram.messages([mk(i, "PoC-in-GitHub" if i == 0 else "CISA SSVC (CVE kaydı)") for i in range(7)])[0]
    assert "(7) · <i>çoğu CISA SSVC</i>" in mostly and mostly.count("CISA SSVC") == 1
    assert mostly.count("<i>PoC-in-GitHub</i>") == 1 and "(CVE kaydı)" not in mostly
    split = telegram.messages([mk(i, ["A", "B", "C"][i % 3]) for i in range(7)])[0]
    assert "(7)\n" in split and split.count("<i>A</i>") == 3
    assert telegram._product({"vendor": "PHP Group", "product": "PHP"}) == "PHP"


def test_help_command_name():
    names = [c for c, _ in telegram_bot.COMMANDS]
    assert "help" in names and "yardim" not in names and "/help" in telegram_bot.HELP


# ---------------- Komut hijyeni ----------------

class FakeBot:
    """getMe ve sendMessage'ın yerine geçer; saat elle ilerletilir."""

    def __init__(self, monkeypatch, vals):
        self.vals, self.sent, self.asked, self.names, self.t, self.cur = vals, [], [], {}, 1000.0, {}
        monkeypatch.setattr(telegram, "send_text", lambda text, **kw: (self.sent.append(text), OK)[1])
        monkeypatch.setattr(telegram_bot, "_api", self._api)
        monkeypatch.setattr(telegram_bot, "_clock", lambda: self.t)

    def _api(self, method, http_timeout, /, **params):
        assert method == "getMe" and http_timeout <= 10
        self.asked.append(self.vals["TELEGRAM_BOT_TOKEN"])
        name = self.names.get(self.vals["TELEGRAM_BOT_TOKEN"])
        if isinstance(name, Exception):
            raise name
        return {"ok": True, "result": {"username": name}}

    def say(self, text, chat=None, now=NOW, **msg):
        chat = int(self.vals["TELEGRAM_CHAT_ID"]) if chat is None else chat
        update = {"update_id": 1, "message": {"message_id": 5, "chat": {"id": chat}, "text": text, **msg}}
        return telegram_bot.handle(None, update, dict, self.cur, now)


@pytest.fixture
def bot(tg, monkeypatch):
    b = FakeBot(monkeypatch, tg[0])
    b.names[tg[0]["TELEGRAM_BOT_TOKEN"]] = "HeimdalBot"
    return b


def test_old_command_ignored(bot):
    at = int(NOW.timestamp())
    assert not bot.say("/help", date=at - 11 * 60) and not bot.say("/help", date=at - 601)
    assert bot.sent == []
    assert bot.say("/help", date=at - 600)


@pytest.mark.parametrize("date", [None, "dün", True, 0, -5, [], float("nan"), 10 ** 400, int(NOW.timestamp()) + 90])
def test_bad_or_future_date_counts_as_current(bot, date):
    assert bot.say("/help", date=date)


def test_command_for_other_bot_ignored(bot):
    assert not bot.say("/help@BaskaBot") and bot.sent == []
    assert bot.say("/help@heimdalbOT") and bot.say("/help")
    assert len(bot.asked) == 1                                    # ad bir kez sorulur


def test_bot_name_not_asked_without_need(bot):
    bot.say("/help")
    bot.say("/help@HeimdalBot", chat=-555)                        # başka sohbet
    bot.say("/help@HeimdalBot", date=int(NOW.timestamp()) - 700)  # eski
    bot.say("/bilinmeyen@HeimdalBot")
    assert bot.asked == []


@pytest.mark.parametrize("error", ["TelegramError", "ConnectionError", None])
def test_unknown_bot_name(bot, error):
    """Ad öğrenilemezse: grupta adla yazılan komut yok sayılır, birebir sohbette cevaplanır; sonra yeniden sorulur."""
    token = bot.vals["TELEGRAM_BOT_TOKEN"]
    bot.names[token] = {"TelegramError": telegram_bot.TelegramError(500, "x"),
                        "ConnectionError": telegram_bot.requests.ConnectionError("x")}.get(error)
    assert not bot.say("/help@HeimdalBot") and bot.say("/help")
    bot.vals["TELEGRAM_CHAT_ID"] = "4242"
    assert bot.say("/help@HeimdalBot")
    assert len(bot.asked) == 1                                    # her komutta yeniden sorulmaz
    bot.names[token] = "HeimdalBot"
    bot.t += telegram_bot.BOT_NAME_RETRY
    assert bot.say("/help@HeimdalBot") and not bot.say("/help@BaskaBot")
    assert len(bot.asked) == 2


def test_new_token_forgets_old_name(bot):
    assert bot.say("/help@HeimdalBot")
    bot.vals["TELEGRAM_BOT_TOKEN"] = new = "987654321:" + "B" * 35
    bot.names[new] = telegram_bot.TelegramError(500, "x")
    assert not bot.say("/help@HeimdalBot")
    bot.vals["TELEGRAM_BOT_TOKEN"] = new = "987654321:" + "C" * 35
    bot.names[new] = "YeniBot"                                    # önceki token'ın bekleme süresi de geçersiz
    assert bot.say("/help@YeniBot") and not bot.say("/help@HeimdalBot")


def test_command_rate_limit(bot):
    for _ in range(6):
        assert bot.say("/help")
        bot.t += 5
    assert not bot.say("/help") and len(bot.sent) == 6            # 7. komut: cevap yok
    bot.t = 1000.0 + 59.9
    assert not bot.say("/help")
    bot.t = 1000.0 + 60                                           # ilk komut pencereden çıktı: tek yer açılır
    assert bot.say("/help") and not bot.say("/help")


def test_ignored_messages_do_not_use_up_limit(bot):
    old = int(NOW.timestamp()) - 700
    for _ in range(10):
        bot.say("/help", chat=-555)
        bot.say("merhaba")
        bot.say("/bilinmeyen")
        bot.say("/help@BaskaBot")
        bot.say("/help", date=old)
    assert all(bot.say("/help") for _ in range(6)) and not bot.say("/help")


def test_ignored_commands_are_acknowledged(bot, tmp_path, monkeypatch):
    conn = _seed(tmp_path, monkeypatch)
    telegram_bot._set_state(conn, "init", "1")
    chat = {"id": int(bot.vals["TELEGRAM_CHAT_ID"])}
    texts = ["/help@BaskaBot"] + ["/help"] * 8
    updates = [{"update_id": 9, "message": {"chat": chat, "text": "/help", "date": 1_700_000_000}}] + [
        {"update_id": 10 + i, "message": {"chat": chat, "text": t}} for i, t in enumerate(texts)]
    asked = []

    def api(method, http_timeout, /, **p):
        if method == "getMe":
            return {"result": {"username": "HeimdalBot"}}
        asked.append(p["offset"])
        return {"result": updates if len(asked) == 1 else []}
    monkeypatch.setattr(telegram_bot, "_api", api)
    cur = {}
    assert telegram_bot.poll_once(conn, dict, cur) == 10
    telegram_bot.poll_once(conn, dict, cur)
    assert asked == [0, 19] and len(bot.sent) == 6


# ---------------- Gece yarısını aşan özet penceresi ----------------

def tr(day, hour, minute=0):
    return datetime(2026, 12, day, hour, minute, tzinfo=telegram_bot.TR)


def outbox(conn):
    return [r[0] for r in conn.execute("SELECT text FROM telegram_outbox ORDER BY id")]


def test_digest_window_crosses_midnight(tg, tmp_path, monkeypatch):
    vals, _ = tg
    vals["TELEGRAM_DIGEST_HOUR"] = "23"
    conn = _seed(tmp_path, monkeypatch)
    monkeypatch.setattr(telegram, "flush", lambda c, now=None: 0)
    assert telegram_bot.maybe_send_digest(conn, tr(18, 0, 30))
    assert telegram_bot._state(conn, "digest") == "2026-12-17" and "17.12.2026" in outbox(conn)[0]
    conn.close()
    conn = db.connect()                                            # pencere içinde yeniden başlatma
    assert not telegram_bot.maybe_send_digest(conn, tr(18, 0, 45))
    assert telegram_bot.maybe_send_digest(conn, tr(18, 23))        # sonraki özet normal saatinde
    assert not telegram_bot.maybe_send_digest(conn, tr(19, 0, 30))
    assert telegram_bot._state(conn, "digest") == "2026-12-18" and len(outbox(conn)) == 2


@pytest.mark.parametrize("hour, now, day", [
    (21, tr(18, 20, 59), None), (21, tr(18, 21), "2026-12-18"), (21, tr(18, 22, 59), "2026-12-18"), (21, tr(18, 23), None),
    (22, tr(18, 22), "2026-12-18"), (22, tr(18, 23, 59), "2026-12-18"), (22, tr(19, 0), None),
    (23, tr(18, 22, 59), None), (23, tr(18, 23), "2026-12-18"), (23, tr(19, 0, 59), "2026-12-18"), (23, tr(19, 1), None),
    (0, tr(18, 23, 59), None), (0, tr(18, 0), "2026-12-18"), (0, tr(18, 1, 59), "2026-12-18"), (0, tr(18, 2), None),
    (23, datetime(2027, 1, 1, 0, 30, tzinfo=telegram_bot.TR), "2026-12-31")])
def test_digest_window_length(tg, tmp_path, monkeypatch, hour, now, day):
    tg[0]["TELEGRAM_DIGEST_HOUR"] = str(hour)
    assert telegram_bot.digest_due(_seed(tmp_path, monkeypatch), now) == day


def test_digest_hour_change_after_midnight_sends_no_second(tg, tmp_path, monkeypatch):
    vals, _ = tg
    vals["TELEGRAM_DIGEST_HOUR"] = "0"
    conn = _seed(tmp_path, monkeypatch)
    monkeypatch.setattr(telegram, "flush", lambda c, now=None: 0)
    assert telegram_bot.maybe_send_digest(conn, tr(18, 0, 10))
    vals["TELEGRAM_DIGEST_HOUR"] = "23"
    assert not telegram_bot.maybe_send_digest(conn, tr(18, 0, 30))


def test_digest_failed_send_after_midnight_is_retried_once(tg, tmp_path, monkeypatch):
    vals, sent = tg
    vals["TELEGRAM_DIGEST_HOUR"] = "23"
    conn = _seed(tmp_path, monkeypatch)
    good = telegram.send_text
    monkeypatch.setattr(telegram, "send_text", lambda t, **kw: SendResult(False, "Bad Gateway", 502, None))
    assert telegram_bot.maybe_send_digest(conn, tr(18, 0, 30)) and len(outbox(conn)) == 1
    monkeypatch.setattr(telegram, "send_text", good)
    assert not telegram_bot.maybe_send_digest(conn, tr(18, 0, 40)) and len(outbox(conn)) == 1
    conn.execute("UPDATE telegram_outbox SET next_at = created")   # bekleme süresi doldu
    assert telegram.flush(conn) == 1 and len(sent) == 1 and outbox(conn) == []


# ---------------- Döngünün dayanıklılığı ----------------

class Stop:
    """Beklemeleri kaydeder, gerçekte beklemez; n. beklemede durur."""

    def __init__(self, n):
        self.n, self.waits = n, []

    def is_set(self):
        return len(self.waits) >= self.n

    def wait(self, seconds):
        self.waits.append(seconds)
        return self.is_set()


@pytest.mark.parametrize("broken", ["configured", "connect"])
def test_loop_survives_unreadable_database(tg, tmp_path, monkeypatch, caplog, broken):
    _seed(tmp_path, monkeypatch).close()
    calls, polled, stop = [], [], Stop(4)
    target = {"configured": telegram, "connect": db}[broken]
    real = getattr(target, broken)

    def flaky(*a):
        calls.append(1)
        if len(calls) <= 3:
            raise sqlite3.DatabaseError("database disk image is malformed")
        return real(*a)
    monkeypatch.setattr(target, broken, flaky)
    monkeypatch.setattr(telegram_bot, "maybe_send_digest", lambda c: False)
    monkeypatch.setattr(telegram_bot, "_api", lambda *a, **k: {})
    monkeypatch.setattr(telegram_bot, "poll_once", lambda *a: (polled.append(1), stop.wait(0)))
    telegram_bot.loop(dict, stop)
    assert polled == [1] and stop.waits == [5, 10, 20, 0]         # her hatadan sonra artan bekleme, sonra çalışır
    assert len(caplog.records) == 3


def test_loop_wait_is_capped(monkeypatch, caplog):
    def broken():
        raise sqlite3.DatabaseError("bozuk")
    monkeypatch.setattr(telegram, "configured", broken)
    stop = Stop(10)
    telegram_bot.loop(dict, stop)
    assert stop.waits[-3:] == [300, 300, 300] and len(caplog.records) == 10


def test_loop_survives_close_error(tg, monkeypatch):
    class Conn:
        def close(self):
            raise sqlite3.OperationalError("kapatılamadı")
    monkeypatch.setattr(db, "connect", lambda: Conn())
    monkeypatch.setattr(telegram_bot, "maybe_send_digest", lambda c: False)
    tg[0]["TELEGRAM_COMMANDS"] = "0"
    stop = Stop(3)
    telegram_bot.loop(dict, stop)
    assert stop.waits == [60, 60, 60]


def test_loop_broken_digest_does_not_stop_commands_or_flood_log(tg, tmp_path, monkeypatch, caplog):
    """Özet hata verirken komutlar sürer; art arda komut gelse de (yoklama hemen döner) özet her turda denenmez."""
    _seed(tmp_path, monkeypatch).close()
    t, polled, tried, stop = [0.0], [], [], Stop(1)

    def digest(conn):
        tried.append(t[0])
        raise sqlite3.DatabaseError("bozuk")

    def poll(*a):
        polled.append(1)
        t[0] += 10
        if len(polled) == 60:
            stop.wait(0)
    monkeypatch.setattr(telegram_bot, "_clock", lambda: t[0])
    monkeypatch.setattr(telegram_bot, "maybe_send_digest", digest)
    monkeypatch.setattr(telegram_bot, "_api", lambda *a, **k: {})
    monkeypatch.setattr(telegram_bot, "poll_once", poll)
    telegram_bot.loop(dict, stop)
    assert len(polled) == 60 and tried == [0, 300] and len(caplog.records) == 2


def test_loop_stops_promptly_while_waiting_after_error(monkeypatch):
    import threading
    failed, stop = threading.Event(), threading.Event()

    def broken():
        failed.set()
        raise sqlite3.DatabaseError("bozuk")
    monkeypatch.setattr(telegram, "configured", broken)
    t = telegram_bot.start(dict, stop)
    assert failed.wait(5) and t.is_alive()
    stop.set()
    t.join(2)
    assert not t.is_alive()


def test_loop_releases_write_lock_after_broken_digest(tg, tmp_path, monkeypatch):
    """Özet yazılırken beklenmeyen hata: açık işlem, uzun yoklama boyunca taramayı kilitlemez."""
    _seed(tmp_path, monkeypatch).close()
    stop, wrote = Stop(1), []

    def broken(conn, text):
        raise sqlite3.DatabaseError("bozuk")

    def poll(*a):
        other = sqlite3.connect(tmp_path / "t.db", timeout=0)
        other.execute("BEGIN IMMEDIATE")
        wrote.append(1)
        other.close()
        stop.wait(0)
    monkeypatch.setattr(telegram_bot, "digest_due", lambda conn, now: "2026-12-18")
    monkeypatch.setattr(telegram, "enqueue", broken)
    monkeypatch.setattr(telegram_bot, "_api", lambda *a, **k: {})
    monkeypatch.setattr(telegram_bot, "poll_once", poll)
    telegram_bot.loop(dict, stop)
    assert wrote == [1]


def test_new_token_starts_from_its_own_updates(tg, tmp_path, monkeypatch):
    """Token değişince eski botun offset'i yeni botun bütün komutlarını atlatırdı; komut menüsü de yeniden kaydedilir."""
    conn = _seed(tmp_path, monkeypatch)
    telegram_bot._set_state(conn, "init", "1")
    conn.close()
    vals, stop, calls = tg[0], Stop(1), []
    old, new = vals["TELEGRAM_BOT_TOKEN"], "987654321:" + "B" * 35

    def api(method, http_timeout, /, **p):
        calls.append((vals["TELEGRAM_BOT_TOKEN"], method, p.get("offset")))
        if method != "getUpdates":
            return {}
        if len(calls) == 3:
            vals["TELEGRAM_BOT_TOKEN"] = new
        if len(calls) == 6:
            stop.wait(0)
        return {"result": [{"update_id": 900}] if vals["TELEGRAM_BOT_TOKEN"] == old else [{"update_id": 5}]}
    monkeypatch.setattr(telegram_bot, "maybe_send_digest", lambda c: False)
    monkeypatch.setattr(telegram_bot, "_api", api)
    telegram_bot.loop(dict, stop)
    assert calls == [(old, "setMyCommands", None), (old, "getUpdates", 0), (old, "getUpdates", 901),
                     (new, "setMyCommands", None), (new, "getUpdates", 0), (new, "getUpdates", 6)]


def test_renamed_bot_is_noticed_within_an_hour(bot):
    assert bot.say("/help@HeimdalBot")
    token = bot.vals["TELEGRAM_BOT_TOKEN"]
    bot.names[token] = "YeniBot"
    assert not bot.say("/help@YeniBot") and len(bot.asked) == 1
    bot.t += 3600
    assert bot.say("/help@YeniBot") and not bot.say("/help@BaskaBot") and len(bot.asked) == 2
    bot.t += 3600
    bot.names[token] = telegram_bot.requests.ConnectionError("x")
    assert not bot.say("/help@BaskaBot") and bot.say("/help@YeniBot") and len(bot.asked) == 3    # sorulamazsa ad unutulmaz
