"""Bildirim ve bot mesajlarının içeriği: doğru liste bağlantısı, güncel seviye, gündem tanımı, uyarı satırları."""
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlsplit

import pytest

from api import filters
from api.routes.stats import stats
from core import db, notifier, telegram, telegram_bot
from core.exploitability import raised_since
from tests.test_integrity import CVE, dbx  # noqa: F401
from tests.test_telegram import tg  # noqa: F401
from tests.test_telegram_queue import BAD, GOOD1, _events, out, q  # noqa: F401

LONG_AGO = "2000-01-01T00:00:00Z"


def e(n, lvl, exposure=None, **kw):
    return {"cve_id": f"CVE-2026-{n}", "new_level": lvl, "vendor": "V", "product": "P", "title": "T", "at": db.now(),
            "exposure": exposure, "why": None} | kw


def vuln(conn, cve, level, **cols):
    db.ensure_vuln(conn, cve)
    for k, v in ({"e_level": level} | cols).items():
        conn.execute(f"UPDATE vulns SET {k} = ? WHERE cve_id = ?", (v, cve))


def step(conn, cve, old, new, kind="level", notified=1, at=None):
    conn.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind, notified) VALUES (?,?,?,?,?,?)",
                 (cve, old, new, at or db.now(), kind, notified))


# ---------------- Push ----------------

def test_payload_urgent_flag():
    assert notifier._payloads([e(1001, 3, "open")])[0]["urgent"] is True
    assert notifier._payloads([e(1001, 2)])[0]["urgent"] is False
    assert notifier._payloads([e(1000 + i, 1) for i in range(5)] + [e(1009, 3)])[0]["urgent"] is True
    assert notifier._minimal_payload([e(1001, 2, kind="level"), e(1002, 3, kind="level")])[0]["urgent"] is True
    # Gündem bildirimi yeni bir sömürü haberi değildir, E3 için de ekranda kalmaz
    assert notifier._trend_payloads([e(1001, 3, seen_24h=9)])[0]["urgent"] is False
    assert notifier._minimal_payload([e(1001, 3, kind="trend")])[0]["urgent"] is False


def test_push_trend_says_people():
    p = notifier._trend_payloads([e(1001, 1, seen_24h=9)])[0]
    assert "24 saatte 9 kişi" in p["title"] and "bahsetme" not in p["title"]


def test_push_warning_lines_survive_long_title():
    body = notifier._payloads([e(1001, 3, title="x" * 400, e3_basis="VulnCheck", record_status="missing")])[0]["body"]
    assert "resmî doğrulama yok" in body and "CVE Program'da kaydı yok" in body and len(body) <= 240


# ---------------- Özet bağlantısı ----------------

def test_summary_link_matches_levels():
    url = notifier._payloads([e(1000 + i, 2 if i else 1) for i in range(5)])[0]["url"]
    assert url == "/?levels=2,1&date_field=change&days=1&sort=changed"


def test_summary_link_includes_missing_records():
    """Liste kaydı olmayan ID'leri varsayılan olarak gizler; özette varsa bağlantı onları da gösterir."""
    events = [e(1000 + i, 2) for i in range(6)] + [e(1009, 2, record_status="missing")]
    url = notifier._payloads(events)[0]["url"]
    assert url.endswith("&include_missing=1") and filters.parse(dict(parse_qsl(urlsplit(url).query))).include_missing
    assert "&amp;include_missing=1" in telegram.messages(events, "https://h")[0]


def test_telegram_summary_uses_same_link():
    text = telegram.messages([e(1000 + i, 2 if i else 1) for i in range(6)], "https://h")[0]
    assert 'href="https://h/?levels=2,1&amp;date_field=change&amp;days=1&amp;sort=changed"' in text
    assert "preset=urgent" not in text


def test_summary_link_lists_exactly_the_raised_cves(dbx):
    """Bağlantının parametreleri API'de geçerlidir ve yükselen CVE'leri listeler."""
    now = db.now()
    vuln(dbx, "CVE-2026-3001", 2, last_change=now)
    vuln(dbx, "CVE-2026-3002", 1, last_change=now)
    vuln(dbx, "CVE-2026-3003", 3, last_change=now)             # bu özetin konusu değil
    vuln(dbx, "CVE-2026-3004", 2, last_change=LONG_AGO)
    params = dict(parse_qsl(urlsplit(notifier.summary_url([1, 2, 2])).query))
    assert set(params) <= filters.PARAMS
    f = filters.parse(params)
    assert (f.levels, f.date_field, f.days, f.sort) == ((2, 1), "change", 1, "changed")
    where, args, _ = filters.build(f)
    got = dbx.execute(f"SELECT v.cve_id FROM vulns v WHERE {' AND '.join(where)} ORDER BY {filters.SORTS[f.sort]}", args)
    assert [r[0] for r in got] == ["CVE-2026-3001", "CVE-2026-3002"]


# ---------------- raised_since ----------------

def test_raised_since_uses_current_level_once(dbx):
    db.ensure_vuln(dbx, CVE); dbx.execute("UPDATE vulns SET e_level=2")
    for a, b in ((0, 1), (1, 3)):
        dbx.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind) VALUES (?,?,?,?,'level')", (CVE, a, b, db.now()))
    assert raised_since(dbx, LONG_AGO) == {CVE: 2}


@pytest.mark.parametrize("steps,level,expected", [
    ([(0, 3, "level", 2)], 0, None),                                              # duyulmadan iptal edildi
    ([(1, 3, "level", 2), (3, 1, "drop", 2)], 1, None),                           # 1 -> 3 (iptal) -> 1
    ([(0, 1, "level", 1), (1, 3, "level", 2), (3, 1, "drop", 2)], 1, 1),          # iptal edilen değil, ilki sayılır
    ([(2, 3, "level", 1), (3, 2, "drop", 1)], 2, None),                           # başladığı seviyede: yükselmedi
    ([(0, 3, "level", 1), (3, 0, "drop", 1)], 0, None),
    ([(3, 1, "drop", 1), (1, 2, "level", 1)], 2, None),                           # dönem başında E3'tü
    ([(2, 3, "level", 1), (3, 2, "drop", 1), (2, 3, "restore", 1)], 3, 3),
    ([(0, 2, "late", 1)], 2, None),                                               # eski kanıt yeni gelişme değil
    ([(0, 3, "level", 0)], 3, 3),                                                 # bildirimi bekleyen de sayılır
    ([(2, 2, "trend", 1), (2, 3, "level", 1)], 3, 3),
])
def test_raised_since_counts_only_kept_rises(dbx, steps, level, expected):
    vuln(dbx, CVE, level)
    for old, new, kind, notified in steps:
        step(dbx, CVE, old, new, kind, notified)
    assert raised_since(dbx, LONG_AGO) == ({CVE: expected} if expected else {})


def test_raised_since_window_and_listed_only(dbx):
    for i, cols in enumerate(({}, {"record_status": "missing"}, {"record_status": "rejected"}, {"title": "REJECTED"})):
        vuln(dbx, f"CVE-2026-300{i}", 3, **cols)
        step(dbx, f"CVE-2026-300{i}", 0, 3)
    vuln(dbx, CVE, 3)
    step(dbx, CVE, 0, 3, at="2026-01-01T00:00:00Z")
    assert raised_since(dbx, "2026-01-02T00:00:00Z") == {"CVE-2026-3000": 3}
    # Dönemden önceki yükselme başlangıç seviyesini belirlemez, dönem içindeki ilk değişiklik belirler
    vuln(dbx, CVE, 2)
    step(dbx, CVE, 3, 2, "drop", at="2026-01-03T00:00:00Z")
    assert CVE not in raised_since(dbx, "2026-01-02T00:00:00Z")


# ---------------- Günlük özet ve /durum ----------------

def test_digest_counts_match_stats(dbx):
    vuln(dbx, "CVE-2026-3000", 3)
    vuln(dbx, "CVE-2026-3001", 2)                                   # E3'e çıktı, E2'ye düştü
    vuln(dbx, "CVE-2026-3002", 3, record_status="missing")          # listede yok
    vuln(dbx, "CVE-2026-3003", 0)                                   # yükseldi ve tamamen düştü
    vuln(dbx, "CVE-2026-3004", 2, title="REJECTED")
    for i in range(5):
        step(dbx, f"CVE-2026-300{i}", 0, 3)
    dbx.commit()
    text = telegram_bot.compose_digest(dbx, base="https://h")
    assert "Son 24 saat: 🔴 1 aktif sömürü · 🟠 1 silahlanmış\n" in text
    levels = stats()["levels"]
    assert f"📊 Toplam: 🔴 E3 {levels['3']} · 🟠 E2 {levels['2']}" in text and levels["3"] == levels["2"] == 1
    assert re.search(r"CVE-2026-3001</a> 🟠", text)                  # düşmüş CVE aktif sömürü gösterilmez
    assert not re.search("CVE-2026-300[234]", text)
    health = {"ok": True, "problems": [], "warnings": [], "issues": [], "last_finished": None}
    assert "Son 24 saat: 🔴 1 aktif sömürü · 🟠 1 silahlanmış" in telegram_bot.status_reply(dbx, lambda: health)
    assert "/?levels=3,2&amp;date_field=change&amp;days=1" in text


def test_digest_link_without_rises_opens_home(dbx):
    text = telegram_bot.compose_digest(dbx, base="https://h")
    assert "yeni yükselme yok" in text and 'href="https://h"' in text


# ---------------- /cve ----------------

def test_cve_reply_mentions_not_trending(dbx):
    vuln(dbx, CVE, 1, seen_24h=1)
    text = telegram_bot.cve_reply(dbx, CVE, None)
    assert "Gündemde" not in text and "1 kişi bahsetti" in text
    ago = lambda h: (datetime.now(timezone.utc) - timedelta(hours=h)).strftime("%Y-%m-%dT%H:%M:%SZ")
    vuln(dbx, CVE, 1, trending_at=ago(filters.TRENDING_HOURS + 1))
    assert "Gündemde" not in telegram_bot.cve_reply(dbx, CVE, None)
    vuln(dbx, CVE, 1, trending_at=ago(1), seen_24h=7)
    assert "<b>Gündemde</b> · son 24 saatte 7 kişi bahsetti" in telegram_bot.cve_reply(dbx, CVE, None)


# ---------------- Uyarı satırları ----------------

def test_vulncheck_only_line(dbx):
    text = telegram.messages([e(1001, 3, e3_basis="VulnCheck")])[0]
    assert "Yalnız VulnCheck" in text and "resmî doğrulama yok" in text
    assert "resmî doğrulama yok" not in telegram.messages([e(1001, 3, e3_basis=None)])[0]
    assert "resmî doğrulama yok" not in telegram.messages([e(1001, 2, e3_basis="VulnCheck")])[0]
    assert "&lt;b&gt;" in telegram.messages([e(1001, 3, e3_basis="<b>")])[0]
    assert "resmî doğrulama yok" in notifier._payloads([e(1001, 3, e3_basis="VulnCheck")])[0]["body"]
    vuln(dbx, CVE, 3, e3_basis="VulnCheck")
    assert "resmî doğrulama yok" in telegram_bot.cve_reply(dbx, CVE, None)


def test_missing_record_line(dbx):
    for text in (telegram.messages([e(1001, 2, record_status="missing")])[0],
                 telegram.trend_messages([e(1001, 1, record_status="missing", seen_24h=9)])[0],
                 telegram.conflict_messages([e(1001, 3, record_status="missing")])[0],
                 notifier._payloads([e(1001, 2, record_status="missing")])[0]["body"],
                 notifier._trend_payloads([e(1001, 1, record_status="missing", seen_24h=9)])[0]["body"]):
        assert text.count("CVE Program'da kaydı yok") == 1
    assert "kaydı yok" not in telegram.messages([e(1001, 2, record_status="ok")])[0]
    vuln(dbx, CVE, 1, record_status="missing")
    assert telegram_bot.cve_reply(dbx, CVE, None).count("CVE Program'da kaydı yok") == 1


def test_summary_marks_unconfirmed_and_missing():
    events = [e(1001, 3, e3_basis="VulnCheck"), e(1002, 3, record_status="missing"), *(e(1010 + i, 3) for i in range(4))]
    lines = telegram.messages(events)[0].split("\n")
    line = lambda cve: next(x for x in lines if cve in x)
    assert "resmî doğrulama yok" in line("CVE-2026-1001") and "CVE kaydı yok" in line("CVE-2026-1002")
    assert "yok" not in line("CVE-2026-1010")


def test_summary_fits_telegram_limit():
    events = [e(100000 + i, 3, "account", vendor="V" * 80, product="P" * 80, trend_merged=True, record_status="missing",
                e3_basis="CIRCL, Google Project Zero, VulnCheck", why=f"Kaynak adı {i} uzunca: x") for i in range(60)]
    text = telegram.messages(events, "https://heimdal.example")[0]
    assert len(telegram._plain(text)) <= 4096


def test_dispatch_carries_warnings(q, out):
    """Uyarı alanları olay sorgusundan gelir; Telegram ve push'ta görünür."""
    _events(q, GOOD1)
    q.execute("UPDATE vulns SET e3_basis = 'VulnCheck', record_status = 'missing'")
    q.commit()
    notifier.dispatch(q)
    for text in (out[0][0], out[1][0]["body"]):
        assert "resmî doğrulama yok" in text and "CVE Program'da kaydı yok" in text


def test_broken_warning_falls_back_to_minimal(q, out, monkeypatch):
    real = telegram.warnings
    monkeypatch.setattr(telegram, "warnings", lambda ev, **k: 1 / 0 if ev["cve_id"] == BAD else real(ev, **k))
    _events(q, BAD, GOOD1)
    notifier.dispatch(q)
    texts, pushes = out
    for found in (texts, [p["title"] for p in pushes]):
        assert len(found) == 2 and all(any(c in t for t in found) for c in (BAD, GOOD1))
    assert next(p for p in pushes if p["tag"] == BAD)["urgent"] is True


# ---------------- /vendor ----------------

def test_vendor_word_boundary_and_escape(dbx):
    for i, (v, p) in enumerate([("SAP SE", "NetWeaver"), ("Facebook", "WhatsApp")]):
        db.ensure_vuln(dbx, f"CVE-2026-200{i}")
        dbx.execute("UPDATE vulns SET vendor=?, product=?, e_level=3 WHERE cve_id=?", (v, p, f"CVE-2026-200{i}"))
    assert "Facebook" not in telegram_bot.vendor_reply(dbx, "sap", None)
    assert "eşleşen" in telegram_bot.vendor_reply(dbx, "%%", None)
    assert "eşleşen" in telegram_bot.vendor_reply(dbx, "__", None)


def test_vendor_falls_back_to_contains(dbx):
    vuln(dbx, "CVE-2026-2001", 3, vendor="Facebook", product="WhatsApp")
    text = telegram_bot.vendor_reply(dbx, "sap", None)
    assert "Facebook" in text and "ad içinde geçenler" in text
    vuln(dbx, "CVE-2026-2002", 3, vendor="Cisco", product="ASA/IOS_XE")     # noktalamadan sonra da kelime başı
    text = telegram_bot.vendor_reply(dbx, "ios", None)
    assert "Cisco" in text and "ad içinde geçenler" not in text


def test_vendor_argument_is_cut(dbx):
    text = telegram_bot.vendor_reply(dbx, "x" * 5000, None)
    assert "x" * 60 in text and "x" * 61 not in text


def test_vendor_uses_current_level_and_listed(dbx):
    vuln(dbx, "CVE-2026-2001", 2, vendor="Acme", product="Gate")
    vuln(dbx, "CVE-2026-2002", 1, vendor="Acme", product="Gate")
    vuln(dbx, "CVE-2026-2003", 3, vendor="Acme", product="Gate", record_status="missing")
    for i in (1, 2, 3):
        step(dbx, f"CVE-2026-200{i}", 0, 3)
    text = telegram_bot.vendor_reply(dbx, "acme", None)
    assert f"🟠 · {db.now()[8:10]}.{db.now()[5:7]}" in text              # yükselme günü
    assert "🟠 1 silahlanmış seviyesine yükseldi" in text and "aktif sömürü" not in text
    assert "CVE-2026-2002" not in text and "CVE-2026-2003" not in text and "🔴 E3 0 · 🟠 E2 1" in text
