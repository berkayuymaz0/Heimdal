"""Telegram bildirimleri: eşik, CVE başına tek mesaj, özet, HTML kaçışı ve dispatch entegrasyonu."""
import pytest

from core import db, notifier, settings, telegram


def ev(cve, lvl, kind="level", title="T", vendor="V", product="P"):
    return {"cve_id": cve, "new_level": lvl, "kind": kind, "title": title, "vendor": vendor, "product": product,
            "at": "2026-12-18T10:00:00Z"}


@pytest.fixture
def tg(monkeypatch):
    vals = {"TELEGRAM_BOT_TOKEN": "123456789:" + "A" * 35, "TELEGRAM_CHAT_ID": "-1001234567890"}
    monkeypatch.setattr(settings, "get", lambda k: vals.get(k))
    sent = []
    monkeypatch.setattr(telegram, "send_text", lambda text, **kw: (sent.append(text), (True, "ok"))[1])
    return vals, sent


def test_threshold_dedupe_and_kinds(tg):
    _, sent = tg
    n = telegram.notify([ev("CVE-2026-0001", 3), ev("CVE-2026-0001", 3), ev("CVE-2026-0002", 2),
                         ev("CVE-2026-0003", 3, kind="trend"), ev("CVE-2026-0004", 3, kind="drop")])
    assert n == 1 and "CVE-2026-0001" in sent[0] and "E3" in sent[0]


def test_min_level_setting(tg):
    vals, sent = tg
    vals["TELEGRAM_MIN_LEVEL"] = "2"
    assert telegram.notify([ev("CVE-2026-0001", 3), ev("CVE-2026-0002", 2), ev("CVE-2026-0003", 1)]) == 2


def test_summary_and_escaping():
    many = [ev(f"CVE-2026-{i:04d}", 3) for i in range(1, 30)]
    msgs = telegram.messages(many, "https://h.example")
    assert len(msgs) == 1 and "29 zafiyet" in msgs[0] and "(+9)" in msgs[0] and "preset=urgent" in msgs[0]
    one = telegram.messages([ev("CVE-2026-0001", 3, title="<script>&")], None)[0]
    assert "&lt;script&gt;&amp;" in one and "<b>CVE-2026-0001</b>" in one


def test_not_configured_sends_nothing(monkeypatch):
    monkeypatch.setattr(settings, "get", lambda k: None)
    assert telegram.notify([ev("CVE-2026-0001", 3)]) == 0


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
