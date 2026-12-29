"""Durum mesajı ve sağlık uyarıları: aynı sorun bir kez ses çıkarır; veritabanı, yedek ve bakım arızası bildirilir."""
import os
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest

import collectors.base as base
from api.routes import system
from core import backup, db, heartbeat, maintenance, settings, telegram
from core.scanner import Scanner
from core.telegram import SendResult

OK = SendResult(True, "ok", 200, None)
FAIL = SendResult(False, "ConnectionError", None, None)
TOKEN = "123456789:" + "A" * 35


def st(*issues, ok=True):
    return {"ok": ok, "problems": [], "warnings": [t for _, t in issues], "last_finished": None,
            "issues": [{"key": k, "text": t} for k, t in issues]}


@pytest.fixture
def tg(monkeypatch):
    """Telegram ayarlı; gönderilen (metin, sessiz mi) listesi."""
    vals = {"TELEGRAM_BOT_TOKEN": TOKEN, "TELEGRAM_CHAT_ID": "-1001"}
    monkeypatch.setattr(settings, "get", lambda k: vals.get(k))
    monkeypatch.setattr(telegram, "last_error", None)
    monkeypatch.setattr(maintenance, "disk_status", lambda: {"low": False})     # testi çalıştıran makinenin diski karışmasın
    sent = []
    monkeypatch.setattr(telegram, "send_text", lambda t, silent=False, **k: sent.append((t, silent)) or OK)
    return sent


def run_loop(monkeypatch, states, minutes=15):
    """Döngüyü her durum için bir tur çalıştırır; saat, beklenen süre kadar ilerler. Kontrol anlarını (sn) döndürür."""
    stop, it = threading.Event(), iter(states)
    left, clock, checks = [len(states)], [1000.0], []
    monkeypatch.setattr(heartbeat, "interval_minutes", lambda: minutes)
    monkeypatch.setattr(heartbeat.time, "monotonic", lambda: clock[0])

    def wait(seconds):
        left[0] -= 1
        clock[0] += seconds
        checks.append(clock[0] - 1000)
        return left[0] < 0
    monkeypatch.setattr(stop, "wait", wait)

    def health():
        s = next(it)
        return s() if callable(s) else s
    heartbeat.loop(health, stop, first_wait=0)
    return checks[:-1]


def keys(state):
    return {i["key"] for i in state["issues"]}


def text_of(state, key):
    return next(i["text"] for i in state["issues"] if i["key"] == key)


def ago(**kw):
    return (datetime.now(timezone.utc) - timedelta(**kw)).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------- mesajın sesi ----------------

def test_same_issue_with_changing_number_is_silent():
    _, s1, prev = heartbeat.compose(st(("stale:cisa_kev", "KEV 5 saattir güncellenemedi")), {}, frozenset())
    _, s2, prev = heartbeat.compose(st(("stale:cisa_kev", "KEV 6 saattir güncellenemedi")), {}, prev)
    assert (s1, s2) == (False, True)


def test_new_issue_is_loud_partial_recovery_silent_full_recovery_loud():
    a, b = ("stale:a", "a"), ("disk_low", "b")
    _, _, p = heartbeat.compose(st(a), {}, frozenset())
    _, s, p = heartbeat.compose(st(a, b), {}, p)
    assert s is False
    _, s, p = heartbeat.compose(st(b), {}, p)
    assert s is True
    t, s, p = heartbeat.compose(st(), {}, p)
    assert s is False and "giderildi" in t


def test_new_issue_visible_in_long_list():
    old = [(f"stale:{i}", f"eski{i}") for i in range(12)]
    _, _, p = heartbeat.compose(st(*old), {}, None)
    t, s, _ = heartbeat.compose(st(*old, ("disk_low", "yeni sorun")), {}, p)
    assert not s and "yeni sorun" in t and "3 sorun daha" in t


def test_db_failure_does_not_forget_reported_sources():
    """Veritabanı okunamazken kaynakların durumu bilinmez: dönünce aynı bayat kaynak yeniden ses çıkarmaz."""
    stale = ("stale:a", "a")
    _, _, p = heartbeat.compose(st(stale), {}, None)
    _, s, p = heartbeat.compose(st(("db", "veritabanı")), {}, p)
    assert s is False
    _, s, p = heartbeat.compose(st(stale), {}, p)
    assert s is True


def test_message_never_contains_token():
    t, _, _ = heartbeat.compose(st(("scan_failures", f"hata /bot{TOKEN}/x 'Bearer ghp_gizli' " + "u" * 5000)), {}, None)
    assert TOKEN not in t and "ghp_gizli" not in t and "hata" in t and len(t) < 4096


def test_telegram_error_not_sent_to_telegram(tg, monkeypatch):
    monkeypatch.setattr(telegram, "last_error", "chat not found")
    state = system.health_state(Scanner([]))
    assert "telegram" in keys(state) and any("chat not found" in w for w in state["warnings"])
    text, silent, sent_keys = heartbeat.compose(state, {}, None)
    assert "chat not found" not in text and silent and sent_keys == frozenset()


def test_unsent_message_is_not_counted_as_reported(monkeypatch, tg):
    sent, answers = [], iter([OK, FAIL, OK, OK, FAIL, OK])      # ilki "başlatıldı"
    monkeypatch.setattr(telegram, "send_text", lambda t, silent=False, **k: sent.append((t, silent)) or next(answers))
    bad = st(("disk_low", "disk"))
    run_loop(monkeypatch, [bad, bad, bad, st(), st()])
    assert [s for _, s in sent[1:]] == [False, False, True, False, False]
    assert "giderildi" in sent[-1][0]


# ---------------- mesaj aralığı ----------------

def test_default_interval_is_hourly(tg):
    assert heartbeat.interval_minutes() == 60 == int(settings.SPECS["TELEGRAM_HEARTBEAT_MINUTES"]["default"])


def test_unchanged_state_is_written_hourly_but_checked_every_15_minutes(monkeypatch, tg):
    checks = run_loop(monkeypatch, [st()] * 9, minutes=60)
    assert checks == [i * 900 for i in range(9)]
    assert len(tg) == 1 + 3 and all(silent for _, silent in tg)       # başlatıldı + 0., 60. ve 120. dakika


def test_problem_and_recovery_do_not_wait_for_the_hour(monkeypatch, tg):
    bad = st(("disk_low", "disk"))
    run_loop(monkeypatch, [st(), bad, bad, st(), st()], minutes=60)
    assert [silent for _, silent in tg[1:]] == [True, False, False]    # aktif, sorun, giderildi; aradakiler yazılmaz


def test_failed_alert_is_retried_before_the_hour(monkeypatch, tg):
    sent, answers = [], iter([OK, OK, FAIL, OK])
    monkeypatch.setattr(telegram, "send_text", lambda t, silent=False, **k: sent.append(silent) or next(answers))
    bad = st(("disk_low", "disk"))
    run_loop(monkeypatch, [st(), bad, bad, bad], minutes=60)
    assert sent[1:] == [True, False, False]


@pytest.mark.parametrize("minutes, expected", [(5, [0, 300, 600]), (20, [0, 900, 1200])])
def test_other_intervals_are_kept(monkeypatch, tg, minutes, expected):
    assert run_loop(monkeypatch, [st()] * 3, minutes=minutes) == expected
    assert len(tg) == 1 + (3 if minutes == 5 else 2)


# ---------------- veritabanı arızası ----------------

def broken_db(*a, **k):
    raise sqlite3.OperationalError("unable to open database file")


def test_heartbeat_reports_db_failure(tg, monkeypatch):
    monkeypatch.setattr(db, "connect", broken_db)
    run_loop(monkeypatch, [lambda: system.health_state(Scanner([]))])
    assert "veritabanı" in tg[-1][0] and tg[-1][1] is False


def test_db_failure_at_startup_uses_env_token(monkeypatch):
    """Ayarlar veritabanından okunamıyorsa ortam değişkenindeki token kullanılır."""
    settings.invalidate()
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", TOKEN)
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "-1001")
    sent = []
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: sent.append((t, k["token"], k["chat_id"])) or OK)
    with monkeypatch.context() as m:
        m.setattr(db, "connect", broken_db)
        run_loop(m, [lambda: system.health_state(Scanner([]))])
    assert "veritabanı" in sent[-1][0] and sent[-1][1:] == (TOKEN, "-1001")


def test_failed_settings_read_is_not_cached(monkeypatch):
    settings.set_value("TELEGRAM_CHAT_ID", "-100222")
    try:
        with monkeypatch.context() as m:
            m.setattr(db, "connect", broken_db)
            with pytest.raises(sqlite3.OperationalError):
                settings.get("TELEGRAM_CHAT_ID")
        assert settings.get("TELEGRAM_CHAT_ID") == "-100222"
    finally:
        settings.invalidate()


def test_health_state_keeps_other_issues_when_db_fails(tg, monkeypatch):
    monkeypatch.setenv("HEIMDAL_SCANNER", "1")
    s = Scanner([])
    s.consecutive_failures, s.last_error, s.backup_error = 3, "x", "y"
    monkeypatch.setattr(db, "connect", broken_db)
    state = system.health_state(s)
    assert not state["ok"] and keys(state) >= {"db", "scan_failures", "backup"}
    assert state["backup_error"] == "y" and "last_backup" in state and "last_finished" in state


# ---------------- sağlık uyarıları ----------------

def test_issues_match_problems_and_warnings(tg, monkeypatch):
    monkeypatch.setenv("HEIMDAL_SCANNER", "1")
    s = Scanner([])
    s.consecutive_failures, s.last_error, s.maintenance_error = 4, "gizli yol", "gizli yol"
    state = system.health_state(s)
    assert keys(state) >= {"scan_failures", "maintenance"}
    assert [i["text"] for i in state["issues"]] == state["problems"] + state["warnings"]
    public = system.health_state(s, public=True)
    assert keys(public) == keys(state) and "gizli yol" in str(state) and "gizli yol" not in str(public)


def test_health_warns_on_backup_error_and_old_backup(tg):
    s = Scanner([])
    assert "backup" not in keys(system.health_state(s))
    db.connect().close()
    f = backup.make_backup()
    assert "backup" not in keys(system.health_state(s))
    old = time.time() - 49 * 3600
    os.utime(f, (old, old))
    assert "49 saat" in text_of(system.health_state(s), "backup")
    s.backup_error = "OSError: disk dolu"
    state = system.health_state(s)
    assert "disk dolu" in text_of(state, "backup") and state["ok"]
    assert [i["key"] for i in state["issues"]].count("backup") == 1
    assert "disk dolu" not in str(system.health_state(s, public=True))


class Src(base.Collector):
    name, label = "src", "Kaynak"
    off = None

    def disabled_reason(self):
        return self.off

    def collect(self):
        raise RuntimeError("404")


@pytest.fixture
def src(tg, monkeypatch):
    c = Src()
    monkeypatch.setattr(system, "ALL", [c])
    return c, Scanner([c])


def _age_marker(**kw):
    conn = db.connect()
    n = conn.execute("UPDATE feed_items SET seen_at = ? WHERE source='heimdal' AND item_key='first_error:src'",
                     (ago(**kw),)).rowcount
    conn.commit()
    conn.close()
    return n


def test_never_ok_source_warns_after_a_day(src):
    c, s = src
    s.scan(force=True)
    assert keys(system.health_state(s)) == set()
    assert _age_marker(hours=25) == 1
    s.scan(force=True)                                      # sonraki hatalar ilk görülmeyi ilerletmez
    assert "Kaynak" in text_of(system.health_state(s), "never_ok:src")
    c.collect = lambda: []
    s.scan(force=True)
    assert keys(system.health_state(s)) == set() and _age_marker(hours=1) == 0


def test_disabled_source_never_warns(src):
    c, s = src
    s.scan(force=True)
    _age_marker(hours=25)
    c.off = "token yok"                                     # kapatıldı; kaynak durumu henüz "hata"
    assert keys(system.health_state(s)) == set()
    s.scan(force=True)
    assert keys(system.health_state(s)) == set()
    c.off = None                                            # yeniden açılınca bir günlük süre baştan başlar
    s.scan(force=True)
    assert keys(system.health_state(s)) == set()


def test_stale_source_key_and_disabled(src):
    c, s = src
    conn = db.connect()
    conn.execute("INSERT INTO source_state(source, last_run, last_ok, status) VALUES ('src', ?, ?, 'error')",
                 (ago(hours=1), ago(hours=10)))
    conn.commit()
    conn.close()
    assert "10 saattir" in text_of(system.health_state(s), "stale:src")
    c.off = "token yok"
    assert keys(system.health_state(s)) == set()


# ---------------- yedek ve bakım denemeleri ----------------

@pytest.fixture
def clock(monkeypatch):
    t = [1000.0]
    monkeypatch.setattr("core.scanner.time.monotonic", lambda: t[0])
    return t


def _raise(calls):
    def fail(*a):
        calls.append(1)
        raise OSError("disk dolu")
    return fail


def test_failed_backup_retried_hourly(clock, monkeypatch):
    s, calls = Scanner([]), []
    monkeypatch.setattr(backup, "backup_if_due", _raise(calls))
    for _ in range(12):                                     # 5 dakikada bir tur
        s._maybe_backup()
        clock[0] += 300
    assert len(calls) == 1 and "disk dolu" in s.backup_error
    s._maybe_backup()
    assert len(calls) == 2
    monkeypatch.setattr(backup, "backup_if_due", lambda: None)
    s._maybe_backup()
    assert s.backup_error                                   # denenmeden düzeldi sayılmaz
    clock[0] += 3600
    s._maybe_backup()
    assert s.backup_error is None


def test_failed_maintenance_reported_and_retried_hourly(clock, monkeypatch):
    s, calls = Scanner([]), []
    monkeypatch.setattr(maintenance, "run_if_due", _raise(calls))
    for _ in range(12):
        s._maybe_maintain()
        clock[0] += 300
    assert len(calls) == 1 and "disk dolu" in s.maintenance_error
    monkeypatch.setattr(maintenance, "run_if_due", lambda conn: None)
    s._maybe_maintain()
    assert s.maintenance_error                              # zamanı gelmemiş bakım arızanın geçtiğini göstermez
    clock[0] += 3600
    monkeypatch.setattr(maintenance, "run_if_due", lambda conn: {"pruned": 0})
    s._maybe_maintain()
    assert s.maintenance_error is None


def test_maintenance_connect_failure_does_not_fail_round(clock, monkeypatch):
    s = Scanner([])
    monkeypatch.setattr(db, "connect", broken_db)
    s._maybe_maintain()
    assert "OperationalError" in s.maintenance_error


def test_connection_error_clears_when_database_is_back(clock, monkeypatch):
    """Geçici bağlantı hatası bir sonraki turda kalkar; bakımın kendi hatası kalkmaz."""
    s = Scanner([])
    monkeypatch.setattr(maintenance, "run_if_due", lambda conn: None)
    with monkeypatch.context() as m:
        m.setattr(db, "connect", broken_db)
        s._maybe_maintain()
        assert s.maintenance_error
    clock[0] += 300
    s._maybe_maintain()
    assert s.maintenance_error is None
    s.maintenance_error = "OperationalError: VACUUM"
    with monkeypatch.context() as m:
        m.setattr(db, "connect", broken_db)
        s._maybe_maintain()
    s._maybe_maintain()
    assert s.maintenance_error == "OperationalError: VACUUM"


# ---------------- açılış ve kararlılık ----------------

def test_old_backup_and_never_ok_wait_for_first_round(src, monkeypatch):
    c, s = src
    s.scan(force=True)
    _age_marker(hours=25)
    conn = db.connect()
    conn.execute("UPDATE source_state SET last_run = ?", (ago(hours=5),))
    conn.commit()
    conn.close()
    f = backup.make_backup()
    old = time.time() - 72 * 3600
    os.utime(f, (old, old))
    assert keys(system.health_state(s)) == {"backup", "never_ok:src"}        # motor bu süreçte çalışmıyor
    s2, seen = Scanner([c]), []
    s2.thread = mock.Mock(is_alive=lambda: True)
    monkeypatch.setattr(s2, "_maybe_backup", lambda: seen.append(keys(system.health_state(s2))))
    monkeypatch.setattr(s2, "_maybe_maintain", lambda: None)
    monkeypatch.setattr(s2, "round_failed", lambda res: False)
    monkeypatch.setattr(s2._wake, "wait", lambda t: s2._stop.set())
    s2.backup_error = "OSError: disk dolu"
    assert keys(system.health_state(s2)) == {"backup"}                       # gerçek hata beklemez
    s2.backup_error = None
    s2.loop()
    assert seen == [set()]                                                   # tur bitti, yedek daha alınmadı
    assert keys(system.health_state(s2)) == {"backup", "never_ok:src"}


@pytest.mark.parametrize("ran,hidden", [({"minutes": 10}, False), ({"hours": 5}, True), (None, True)])
def test_frequent_restarts_do_not_hide_an_old_backup(src, monkeypatch, ran, hidden):
    """Son tarama bir saatten yeniyse sistem kapalı kalmamıştır: eski yedek ve hiç çalışmayan kaynak hemen bildirilir."""
    c, s = src
    if ran:
        s.scan(force=True)
        _age_marker(hours=25)
        conn = db.connect()
        conn.execute("UPDATE source_state SET last_run = ?", (ago(**ran),))
        conn.commit()
        conn.close()
    f = backup.make_backup()
    old = time.time() - 72 * 3600
    os.utime(f, (old, old))
    s2, seen = Scanner([c]), []
    s2.thread = mock.Mock(is_alive=lambda: True)
    assert keys(system.health_state(s2)) == set()                            # daha başlamadı

    def scan(**kw):
        for _ in range(2):                                                   # tur sürerken yazılan last_run ölçülmez
            seen.append(keys(system.health_state(s2)))
            conn = db.connect()
            db.set_source_state(conn, "src", "error")
            conn.commit()
            conn.close()
        return []
    monkeypatch.setattr(s2, "scan", scan)
    monkeypatch.setattr(s2, "_maybe_backup", lambda: None)
    monkeypatch.setattr(s2, "_maybe_maintain", lambda: None)
    monkeypatch.setattr(s2._wake, "wait", lambda t: s2._stop.set())
    s2.loop()
    assert seen == ([set()] * 2 if hidden else [{"backup", "never_ok:src"}] * 2)
    assert "backup" in keys(system.health_state(s2))


def test_disk_warning_does_not_flap(monkeypatch):
    gb, free = 10 ** 9, []
    monkeypatch.setattr(maintenance, "_disk_low", False)
    monkeypatch.setattr("shutil.disk_usage", lambda p: (100 * gb, 0, free[-1]))
    low = []
    for f in (10.1, 9.9, 10.1, 11.9, 12.1, 10.1, 9.9):
        free.append(f * gb)
        low.append(maintenance.disk_status()["low"])
    assert low == [False, True, True, True, False, False, True]


def test_first_error_only_for_own_sources(src):
    c, s = src
    conn = db.connect()
    db.set_source_state(conn, "kaldirilmis", "error")
    conn.commit()
    s.scan(force=True)
    assert [r[0] for r in conn.execute("SELECT item_key FROM feed_items WHERE item_key LIKE 'first_error:%'")] == ["first_error:src"]
    Scanner([]).scan(force=True)                                             # başka kaynakla çalışan süreç işareti silmez
    assert conn.execute("SELECT COUNT(*) FROM feed_items WHERE item_key LIKE 'first_error:%'").fetchone()[0] == 1
    conn.close()
