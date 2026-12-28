"""Bildirim ve bot mesajlarının içeriği: doğru liste bağlantısı, güncel seviye, gündem tanımı, uyarı satırları."""
import html
import random
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlsplit

import pytest

from api import filters
from api.routes.stats import stats
from core import db, exploitability, notifier, telegram, telegram_bot
from core.exploitability import raised_since, recompute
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


def test_urgent_summary_is_not_replaced_by_later_one():
    """Aynı etiketli bildirim öncekinin yerine geçer: E3 özeti sonraki E1/E2 özetiyle kapanmamalı."""
    tag = lambda lvl: notifier._payloads([e(1000 + i, lvl) for i in range(5)])[0]["tag"]
    assert tag(3) == "heimdal-summary-e3" and tag(2) == tag(1) == "heimdal-summary"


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
    ([(0, 2, "late", 1), (2, 3, "level", 1), (3, 2, "drop", 1)], 2, None),       # E2'yi geç kanıt verdi, E3 kalmadı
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


# ---------------- Sayılan ile bağlantının açtığı liste ----------------

KIND = {1: "poc", 2: "weaponized", 3: "active"}


@pytest.fixture
def clock(monkeypatch):
    """recompute'un saati; testler ilerletir. Geçmişte başlar: gelecek tarihli kanıtın tarihi atılırdı."""
    t = [datetime(2026, 1, 1, tzinfo=timezone.utc)]
    monkeypatch.setattr(exploitability, "now", lambda: iso(t[0]))
    return t


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def go(conn, clock, cve, level, hours=1, source="s", emit=True, fresh=True, sent=False):
    """CVE'nin kanıtını bu seviyeye getirip gerçek recompute'u çalıştırır; sent: bekleyen olaylar gönderildi."""
    clock[0] += timedelta(hours=hours)
    conn.execute("DELETE FROM evidence WHERE cve_id = ?", (cve,))
    db.ensure_vuln(conn, cve)
    if level:
        db.add_evidence(conn, cve, source, KIND[level], "u", source_date=iso(clock[0])[:10] if fresh else "2020-01-01")
    recompute(conn, {cve}, emit_events=emit, source=source)
    if sent:
        conn.execute("UPDATE events SET notified = 1 WHERE notified = 0")


def linked(conn, now):
    """Günlük özetteki bağlantının API'den getirdiği CVE'ler."""
    url = html.unescape(re.search(r'href="([^"]+)">Yükselenleri', telegram_bot.compose_digest(conn, now, "https://h"))[1])
    where, args, _ = filters.build(filters.parse(dict(parse_qsl(urlsplit(url).query))), now=now)
    return {r[0] for r in conn.execute(f"SELECT v.cve_id FROM vulns v WHERE {' AND '.join(where)}", args)}


@pytest.mark.parametrize("old,levels,expected", [
    (0, (3, 2), 2), (0, (3, 1), 1), (1, (3, 2), 2), (0, (3, 0, 3), 3), (2, (3, 2, 3), 3),
])
def test_digest_link_lists_what_it_counts(dbx, clock, old, levels, expected):
    if old:
        go(dbx, clock, CVE, old, sent=True)
        clock[0] += timedelta(days=3)
    for level in levels:
        go(dbx, clock, CVE, level, sent=True)
    assert raised_since(dbx, iso(clock[0] - timedelta(hours=24))) == {CVE: expected}
    assert linked(dbx, clock[0]) == {CVE}


def test_last_change_repair_is_one_time_and_silent(dbx, clock):
    go(dbx, clock, CVE, 3, sent=True)
    go(dbx, clock, CVE, 2)
    good = dbx.execute("SELECT last_change FROM vulns").fetchone()[0]
    before = dbx.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    dbx.execute("UPDATE vulns SET last_change = NULL")
    db._repair_last_change(dbx)                      # işaret duruyor: dokunmaz
    assert dbx.execute("SELECT last_change FROM vulns").fetchone()[0] is None
    dbx.execute("DELETE FROM feed_items WHERE item_key = 'last-change:1'")
    db._repair_last_change(dbx)
    assert dbx.execute("SELECT last_change FROM vulns").fetchone()[0] == good is not None
    assert dbx.execute("SELECT COUNT(*) FROM events").fetchone()[0] == before


def test_random_histories_nothing_counted_is_missing_from_list(dbx, clock):
    # Her CVE kısa bir geçmiş yaşar: uzun geçmişte her yükselme 14 gün kuralıyla "geri yükselme" olurdu
    rng, extras = random.Random(12), 0
    for i in range(1500):
        go(dbx, clock, f"CVE-2026-{4000 + i // 5}", rng.randrange(4), hours=rng.choice((0, 1, 5)), source=rng.choice("ab"),
           emit=rng.random() < .8, fresh=rng.random() < .8, sent=rng.random() < .5)
        since = iso(clock[0] - timedelta(hours=24))
        counted = raised_since(dbx, since)
        if not counted:
            continue
        listed = linked(dbx, clock[0])
        assert counted.keys() <= listed
        # Listede olup sayılmayan: dönem içinde yükselmiş ama döneme zaten o seviyede ya da üstünde başlamış
        # (ör. E3 → E0 → başka kaynaktan E3); liste son yükselmeyi, özet dönem boyunca kazanılanı gösterir
        for cve in listed - counted.keys():
            extras += 1
            was, top, level = dbx.execute(
                "SELECT (SELECT old_level FROM events WHERE cve_id = v.cve_id AND at >= ? ORDER BY at, id LIMIT 1),"
                " (SELECT MAX(new_level) FROM events WHERE cve_id = v.cve_id AND at >= ? AND kind = 'level'"
                "  AND notified != 2), e_level FROM vulns v WHERE cve_id = ?", (since, since, cve)).fetchone()
            assert was >= min(top, level)
    assert extras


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


def test_unconfirmed_e3_does_not_claim_confirmation():
    parts = {"label": "VulnCheck KEV", "detail": "", "more": 1}
    text = telegram.messages([e(1001, 3, e3_basis="CIRCL, VulnCheck", why_parts=parts)])[0]
    assert "➕ 1 kaynak daha bildiriyor" in text and "doğruluyor" not in text
    assert "➕ 1 kaynak daha doğruluyor" in telegram.messages([e(1001, 3, why_parts=parts)])[0]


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

def test_vendor_matches_by_key_like_panel(dbx):
    """Üretici, panelin vendor filtresiyle aynı anahtarla bulunur: yazımlar birleşir, adı benzeyen başka üretici karışmaz."""
    for i, (v, p) in enumerate([("Fortinet, Inc.", "FortiOS"), ("Fortinet", "FortiWeb"), ("fortinet", "FortiWeb"),
                                ("Fortinet Fan Club", "Fortinet Eklentisi")]):
        vuln(dbx, f"CVE-2026-200{i}", 3, vendor=v, product=p)
    dbx.execute("UPDATE vulns SET record_status = 'rejected' WHERE cve_id = 'CVE-2026-2002'")
    text = telegram_bot.vendor_reply(dbx, "FORTINET inc", "https://h")
    assert "🔴 E3 2 " in text and "CVE-2026-2003" not in text and "adlı üretici yok" not in text
    assert 'href="https://h/?vendor=FORTINET%20inc"' in text


def test_vendor_suggests_similar_names(dbx):
    """Eşleşme yoksa panelle aynı benzer adlar; Telegram'da HTML'den kaçırılır."""
    from core.vendor_search import similar_vendors
    vuln(dbx, "CVE-2026-2001", 3, vendor="Palo Alto Networks", product="PAN-OS")
    vuln(dbx, "CVE-2026-2002", 3, vendor="Palo <b> & Co", product="X")
    text = telegram_bot.vendor_reply(dbx, "palo", None)
    assert "eşleşen" in text and "CVE-" not in text
    assert set(similar_vendors(dbx, "palo")) == {"Palo Alto Networks", "Palo <b> & Co"}
    assert "<code>/vendor Palo Alto Networks</code>" in text and "<code>/vendor Palo &lt;b&gt; &amp; Co</code>" in text
    assert "Benzer" not in telegram_bot.vendor_reply(dbx, "yokboyle", None)
    assert "Benzer" not in telegram_bot.vendor_reply(dbx, "inc.", None)


def test_vendor_word_boundary_and_escape(dbx):
    vuln(dbx, "CVE-2026-2000", 3, vendor="SAP SE", product="NetWeaver")
    vuln(dbx, "CVE-2026-2001", 3, vendor="Facebook", product="WhatsApp")
    assert "Facebook" not in telegram_bot.vendor_reply(dbx, "sap", None)
    assert "eşleşen" in telegram_bot.vendor_reply(dbx, "%%", None)
    assert "eşleşen" in telegram_bot.vendor_reply(dbx, "__", None)


def test_vendor_falls_back_to_product(dbx):
    """Üretici bulunamazsa ürün adına bakılır ve bu söylenir: önce adında bu kelimeyle başlayanlar, yoksa ad içinde geçenler."""
    vuln(dbx, "CVE-2026-2001", 3, vendor="Facebook", product="WhatsApp")
    text = telegram_bot.vendor_reply(dbx, "sap", "https://h")
    assert "Facebook" in text and "adlı üretici yok" in text and "ad içinde geçenler" in text and "/?q=sap" in text
    vuln(dbx, "CVE-2026-2002", 3, vendor="Cisco", product="ASA/IOS_XE")     # noktalamadan sonra da kelime başı
    vuln(dbx, "CVE-2026-2003", 3, vendor="Iosoft", product="Y")
    text = telegram_bot.vendor_reply(dbx, "ios", None)
    assert "Cisco" in text and "adlı üretici yok" in text and "ad içinde geçenler" not in text
    assert "Benzer üreticiler: <code>/vendor Iosoft</code>" in text and "CVE-2026-2003" not in text


@pytest.mark.parametrize("q", ["İOS", "ıos", "ios"])
def test_vendor_product_match_is_turkish_aware(dbx, q):
    """Ürün adı da panelin araması gibi eşleşir: İ, I, ı ve i aynıdır, kelime başı ölçütü korunur."""
    vuln(dbx, "CVE-2026-2001", 3, vendor="Apple", product="iOS")
    vuln(dbx, "CVE-2026-2002", 3, vendor="Örnek", product="WİNDOWS Aracı")
    vuln(dbx, "CVE-2026-2003", 3, vendor="Başka", product="Kiosk")
    text = telegram_bot.vendor_reply(dbx, q, None)
    assert "CVE-2026-2001" in text and "CVE-2026-2003" not in text and "ad içinde geçenler" not in text
    assert "CVE-2026-2002" in telegram_bot.vendor_reply(dbx, "windows", None)


def test_vendor_key_uses_full_name(dbx):
    """60 karakterden uzun ad kesilmeden eşleşir (panel gibi 200 karaktere kadar); yalnızca gösterilen metin kısalır."""
    from urllib.parse import quote
    name = "Shenzhen " + "Uzun " * 11 + "Teknoloji Sanayi"
    vuln(dbx, "CVE-2026-2001", 3, vendor=name, product="X")
    assert len(name) > 60
    text = telegram_bot.vendor_reply(dbx, name, "https://h")
    assert "CVE-2026-2001" in text and f"/?vendor={quote(name)}" in text
    missing = telegram_bot.vendor_reply(dbx, "y" * 150, None)
    assert "y" * 60 + "…" in missing and "y" * 61 not in missing


def test_vendor_argument_is_cut(dbx):
    text = telegram_bot.vendor_reply(dbx, "x" * 5000, None)
    assert "x" * 60 in text and "x" * 61 not in text


def test_vendor_date_ignores_rise_to_lost_level(dbx, clock):
    """0→2, 2→3, sonra E2'ye düşüş: /vendor, E2'yi veren yükselmenin gününü gösterir (last_change ile aynı ölçüt)."""
    vuln(dbx, CVE, 0, vendor="Acme", product="Gate")
    go(dbx, clock, CVE, 2, sent=True)
    risen = clock[0]
    go(dbx, clock, CVE, 3, hours=96, sent=True)
    lost = clock[0]
    go(dbx, clock, CVE, 2, hours=96)
    text = telegram_bot.vendor_reply(dbx, "acme", None, clock[0])
    assert f"🟠 · {risen:%d.%m}" in text and f"{lost:%d.%m}" not in text


def test_vendor_uses_current_level_and_listed(dbx):
    vuln(dbx, "CVE-2026-2001", 2, vendor="Acme", product="Gate", last_change=db.now())
    vuln(dbx, "CVE-2026-2002", 1, vendor="Acme", product="Gate")
    vuln(dbx, "CVE-2026-2003", 3, vendor="Acme", product="Gate", record_status="missing")
    for i in (1, 2, 3):
        step(dbx, f"CVE-2026-200{i}", 0, 3)
    text = telegram_bot.vendor_reply(dbx, "acme", None)
    assert f"🟠 · {db.now()[8:10]}.{db.now()[5:7]}" in text              # yükselme günü
    assert "🟠 1 silahlanmış seviyesine yükseldi" in text and "aktif sömürü" not in text
    assert "CVE-2026-2002" not in text and "CVE-2026-2003" not in text and "🔴 E3 0 · 🟠 E2 1" in text


# ---------------- Karar inceleyici: düşük güvenin nedeni ----------------

@pytest.fixture
def detail(dbx, monkeypatch):
    """CVE'nin detay yanıtı (GET /api/vulns/{cve})."""
    from fastapi.testclient import TestClient
    import api.app as appmod
    monkeypatch.setattr(appmod.limiter, "limit", 0)
    monkeypatch.setattr(appmod, "cache", appmod.ResponseCache(ttl=0, max_items=1))

    def get():
        dbx.commit()
        appmod.cache._d.clear()
        return TestClient(appmod.app).get(f"/api/vulns/{CVE}").json()
    return get


NEWS, COMMUNITY, SUSPECT, RELAY = ("haber kaynağı", "topluluk bildirimi", "şüpheli/kaldırılmış PoC deposu", "başkasından aktarım")


@pytest.mark.parametrize("source, kind, url, text, reason", [
    ("thehackernews", "active", "https://thn.test/a", "Başlık — “cümle”", NEWS),
    ("bleepingcomputer", "poc", "https://bc.test/a", None, NEWS),
    ("securityweek", "active", "https://sw.test/a", None, NEWS),
    ("therecord", "active", "https://tr.test/a", None, NEWS),
    ("helpnetsecurity", "poc", "https://hns.test/a", None, NEWS),
    ("circl", "active", "https://t.me/k/1", "Sömürü bildirimi: t.me", COMMUNITY),
    ("circl", "active", "https://github.com/bad/cve-poc", "Sömürü bildirimi: github.com", COMMUNITY),
    ("circl", "poc", "https://t.me/k/2", "Public PoC: t.me", COMMUNITY),
    ("circl", "poc", "https://github.com/advisories/GHSA-1", "Public PoC: github.com", COMMUNITY),
    ("circl", "poc", "https://github.com/bad/cve-poc", "Public PoC: github.com", SUSPECT),
    ("circl", "poc", "https://github.com/bad/cve-poc/tree/main/x", "Public PoC: github.com", SUSPECT),
    ("poc_github", "poc", "https://github.com/bad/cve-poc", "a/b", SUSPECT),
    ("trickest", "poc", "https://github.com/gone/x", "a/b", SUSPECT),
    ("circl_kev", "active", "https://c.test/1", "KEV kataloğu: Previdian (CIRCL)", RELAY),
    ("circl_kev", "active", "https://c.test/2", "KEV kataloğu: CISA (CIRCL) · şüpheli", RELAY),
    ("circl", "active", "https://c.test/3", "KEV kataloğu: SiberKapan (CIRCL)", RELAY),
    ("rapid7", "active", "https://r7.test/a", None, RELAY),
    ("rapid7", "poc", "https://r7.test/b", None, RELAY),
])
def test_low_reason_for_each_source(dbx, detail, source, kind, url, text, reason):
    dbx.executemany("INSERT INTO poc_repos(url, cve_id, verdict, analyzed_at) VALUES (?, 'CVE-2026-9999', ?, ?)",
                    [("https://github.com/bad/cve-poc", "supheli", db.now()), ("https://github.com/gone/x", "kaldirilmis", db.now())])
    db.add_evidence(dbx, CVE, source, kind, url, text, confidence="low")
    db.add_evidence(dbx, CVE, "exploitdb", "poc", "https://edb.test/1", "EDB")
    rows = {e["source"]: e for e in detail()["evidence"]}
    assert rows[source]["low_reason"] == reason
    assert "low_reason" not in rows["exploitdb"]                 # yalnızca düşük güvenli kanıtta


def test_requeued_repo_keeps_its_verdict(dbx, detail):
    """Yeniden analiz sırasına alınan deponun kararı geçerlidir: satırda hem "şüpheli" hem "analiz yapılmadı" yazmaz."""
    url = "https://github.com/bad/cve-poc"
    db.add_evidence(dbx, CVE, "poc_github", "poc", url, "a/b", confidence="low")
    dbx.execute("INSERT INTO poc_repos(url, cve_id, verdict) VALUES (?, ?, 'supheli')", (url, CVE))
    e = detail()["evidence"][0]
    assert (e["low_reason"], e["unanalyzed"]) == (SUSPECT, False)


def test_every_low_only_source_has_news_reason_except_rapid7():
    """Düşük güvenli yeni bir haber kaynağı eklenince nedeni de "haber kaynağı" olmalı."""
    from api.routes.vulns import NEWS_SOURCES
    from collectors import ALL
    assert {c.name for c in ALL if c.confidence == "low"} <= NEWS_SOURCES and "rapid7" not in NEWS_SOURCES


def test_exploitdb_reclassification_is_told_apart(dbx, detail):
    """Exploit-DB'nin E2 → E1 göçü `reclassified` işaretlidir; aynı kaynağın sonraki gerçek düşüşleri değildir."""
    url = "https://www.exploit-db.com/exploits/1"
    flags = lambda: [(x["old_level"], x["new_level"], x["reclassified"]) for x in detail()["events"]]
    dbx.execute("DELETE FROM feed_items WHERE item_key = 'edb-poc:1'")
    db.add_evidence(dbx, CVE, "exploitdb", "weaponized", url, "EDB-1: Foo")
    recompute(dbx, {CVE}, emit_events=False)
    db._demote_exploitdb(dbx)
    assert flags() == [(2, 1, True)]
    later = (datetime.now(timezone.utc) + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for old, new, source in ((2, 1, "exploitdb"), (1, 0, "exploitdb"), (2, 1, "metasploit")):
        dbx.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind, source, notified) VALUES (?,?,?,?,'drop',?,1)",
                    (CVE, old, new, later, source))
    assert flags() == [(2, 1, True), (2, 1, False), (1, 0, False), (2, 1, False)]


def test_exploitdb_removal_before_the_change_is_not_reclassification(dbx, detail):
    """Göçten önce silinen doğrulanmış kayıt: geriye doğrulanmamış PoC kaldı, tür değişmedi."""
    db.add_evidence(dbx, CVE, "exploitdb", "poc", "https://www.exploit-db.com/exploits/2", "EDB-2: Bar")
    marker = dbx.execute("SELECT seen_at FROM feed_items WHERE item_key = 'edb-poc:1'").fetchone()[0]
    step(dbx, CVE, 2, 1, kind="drop", at=marker)
    dbx.execute("UPDATE events SET source = 'exploitdb'")
    assert [x["reclassified"] for x in detail()["events"]] == [False]


def test_detail_trending_matches_list_filter(dbx, detail):
    from fastapi.testclient import TestClient
    import api.app as appmod
    client = TestClient(appmod.app)
    where, args, _ = filters.build(filters.parse({"levels": "0", "trending": "1"}))
    for at, hype, expected in ((None, None, False), (db.now(), None, True), (None, db.now(), True), (LONG_AGO, LONG_AGO, False)):
        vuln(dbx, CVE, 0, trending_at=at, hype_at=hype)
        assert detail()["trending"] is expected
        assert client.get("/api/vulns?levels=0").json()["items"][0]["trending"] is expected      # listenin 🔥 rozeti
        assert bool(dbx.execute(f"SELECT 1 FROM vulns v WHERE {' AND '.join(where)}", args).fetchone()) is expected
