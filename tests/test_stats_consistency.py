"""Sayaçlar ve istatistikler, bağlantılarının açtığı listelerle aynı sayıyı verir."""
import json
import random
import shutil
import sqlite3
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import pytest

from core import db
from core.exploitability import _refresh_last_change, recompute

pytest.importorskip("httpx2")
from fastapi.testclient import TestClient  # noqa: E402

from api import app as appmod  # noqa: E402

NOW = datetime.now(timezone.utc)
STATUSES = ("ok", "missing", "rejected")


def iso(hours_ago: float = 0) -> str:
    return (NOW - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def day(days_ago: int = 0) -> str:
    return iso(days_ago * 24)[:10]


@pytest.fixture
def conn():
    return db.connect()


@pytest.fixture
def get(conn, monkeypatch):
    monkeypatch.setattr(appmod.limiter, "limit", 0)
    c = TestClient(appmod.app)

    def call(url, **params):
        conn.commit()
        appmod.scanner.generation += 1          # önbellekteki yanıt gelmesin
        r = c.get(url, params=params or None)
        assert r.status_code == 200, r.text
        return r.json()
    return call


def vuln(conn, cve, level, **cols):
    cols = {"title": "x", "record_status": "ok", "first_seen": iso(), "e_level": level} | cols
    conn.execute(f"INSERT INTO vulns(cve_id, {', '.join(cols)}) VALUES (?{', ?' * len(cols)})", (cve, *cols.values()))


def event(conn, cve, old, new, at, kind="level", notified=1):
    conn.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind, notified) VALUES (?,?,?,?,?,?)",
                 (cve, old, new, at, kind, notified))


def evidence(conn, cve, source, kind="active", detail=None, source_date=None):
    db.add_evidence(conn, cve, source, kind, f"https://{source}", detail, source_date=source_date)


def test_raised_24h_matches_changed_list(conn, get):
    for source, kind in (("exploitdb", "poc"), ("cisa_kev", "active")):      # aynı gün önce E1, sonra E3
        evidence(conn, "CVE-2026-0001", source, kind)
        recompute(conn, {"CVE-2026-0001"}, source=source)
    vuln(conn, "CVE-2026-0002", 0)                                           # yükselmesi duyulmadan iptal edildi
    event(conn, "CVE-2026-0002", 0, 3, iso(1), notified=2)
    assert conn.execute("SELECT COUNT(*) FROM events WHERE kind = 'level' AND notified != 2").fetchone()[0] == 2
    s = get("/api/stats")
    assert s["raised_24h"] == 1 and s["events_24h"] == {"1": 0, "2": 0, "3": 1}
    assert get("/api/vulns", levels="3,2,1", date_field="change", days=1)["total"] == s["raised_24h"]


def test_reraised_cve_is_in_the_card_as_in_the_list(conn, get):
    """E3 → E0 → başka kaynaktan E3: liste son yükselmeyi gösterir, kart da onu sayar; net kazanç (özet) yoktur."""
    vuln(conn, "CVE-2026-0001", 3, last_change=iso(1))
    event(conn, "CVE-2026-0001", 3, 0, iso(2), "drop")
    event(conn, "CVE-2026-0001", 0, 3, iso(1))
    s = get("/api/stats")
    assert s["raised_24h"] == 1 == get("/api/vulns", levels="3,2,1", date_field="change", days=1)["total"]
    assert s["events_24h"]["3"] == 0


def test_single_source_stat_matches_filter(conn, get):
    rows = {
        "CVE-2026-0001": [("cisa_kev", None), ("cisa_ssvc", None)],                               # iki kaynak, tek kurum
        "CVE-2026-0002": [("circl_kev", "KEV kataloğu: CISA (CIRCL)")],                           # CISA'nın kopyası
        "CVE-2026-0003": [("vulncheck_kev", None)],
        "CVE-2026-0004": [("cisa_kev", None), ("msrc", "Exploited:Yes")],                         # iki kurum
        "CVE-2026-0005": [("cisa_kev", None)],                                                     # listede görünmez
    }
    for cve, sources in rows.items():
        vuln(conn, cve, 0, record_status="missing" if cve.endswith("5") else "ok")
        for source, detail in sources:
            evidence(conn, cve, source, detail=detail)
    recompute(conn, rows)
    single = get("/api/stats/series")["single_group_e3"]
    assert single == {"total": 3, "by_group": [{"group": "CISA", "n": 2}, {"group": "VulnCheck", "n": 1}]}
    assert get("/api/vulns", levels="3", single_source=1)["total"] == single["total"]


def test_series_returns_events_since(conn, get):
    assert get("/api/stats/series", days=30)["events_since"] is None
    vuln(conn, "CVE-2026-0001", 3)
    event(conn, "CVE-2026-0001", 0, 1, iso(24 * 200))
    event(conn, "CVE-2026-0001", 1, 3, iso(24 * 3))
    d = get("/api/stats/series", days=30)                 # dönemdeki ilk olayın değil, kaydın başladığı gün
    assert d["events_since"] == day(200) and [x["date"] for x in d["daily"]] == [day(3)]


def test_recording_starts_with_the_first_seen_cve(conn, get):
    """İlk tarama yükselme olayı yazmaz: kayıt, ilk olaydan önce ilk görülen CVE ile başlamıştır."""
    vuln(conn, "CVE-2026-0001", 0, first_seen=iso(24 * 9))
    assert get("/api/stats/series", days=30)["events_since"] == day(9)
    vuln(conn, "CVE-2026-0002", 3, first_seen=iso(24 * 5))
    event(conn, "CVE-2026-0002", 0, 3, iso(24 * 4))
    assert get("/api/stats/series", days=30)["events_since"] == day(9)


def test_stats_closes_its_connection_on_error(conn, monkeypatch):
    from api.routes import stats
    opened, connect = [], db.connect

    def tracked():
        opened.append(connect())
        return opened[-1]
    monkeypatch.setattr(stats.db, "connect", tracked)
    monkeypatch.setattr(stats, "raised_since", lambda *a: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        stats.stats()
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        opened[0].execute("SELECT 1")


def test_period_is_whole_utc_days(conn, get):
    """Dönemin ilk günü de tamdır: gün, isteğin yapıldığı saatten kesilmez."""
    vuln(conn, "CVE-2026-0001", 3)
    event(conn, "CVE-2026-0001", 0, 3, day(30) + "T00:00:00Z")
    vuln(conn, "CVE-2026-0002", 3)
    event(conn, "CVE-2026-0002", 0, 3, day(31) + "T23:59:59Z")
    d = get("/api/stats/series", days=30)
    assert d["since"] == day(30) and [(x["date"], x["3"]) for x in d["daily"]] == [(day(30), 1)]


def test_stats_exclude_rejected(conn, get):
    for i, status in enumerate(STATUSES):
        cve = f"CVE-2026-000{i}"
        vuln(conn, cve, 3, record_status=status, vendor="Acme", vendor_key="acme", kev_date=day(2), published=iso(48),
             first_active_at=day(1), first_poc_at=day(1), ransomware=1, trending_at=iso(1), seen_7d=9, last_change=iso(1))
        event(conn, cve, 0, 3, iso(1))
        evidence(conn, cve, "cisa_kev", source_date=day(2))
        evidence(conn, cve, "shadowserver", source_date=day(5))
        evidence(conn, cve, "exploitdb", "poc")
        conn.execute("INSERT INTO context(cve_id, source, kind, value, seen_at) VALUES (?, 'certcc', 'correction', 'x', ?)",
                     (cve, iso()))
    d, s = get("/api/stats/series", days=30), get("/api/stats")
    assert (s["raised_24h"], s["events_24h"]["3"], s["ransomware"], s["trending_48h"], s["total"]) == (1, 1, 1, 1, 1)
    assert [(x["3"], x["kev"]) for x in d["daily"]] == [(0, 1), (1, 0)]
    assert d["vendors"] == [{"vendor": "Acme", "count": 1}]
    assert {x["source"]: (x["active"], x["poc"]) for x in d["sources"]} == {
        "cisa_kev": (1, 0), "shadowserver": (1, 0), "exploitdb": (0, 1)}
    assert (d["kev_lead"]["total"], d["kev_lead"]["earlier"], d["conflicts"]["count"]) == (1, 1, 1)
    assert len(d["trending"]) == len(d["conflicts"]["items"]) == 1
    assert [sum(b["count"] for b in d["speed"][k]) for k in ("active", "poc_recent")] == [1, 1]


def test_conflict_count_not_capped(conn, get):
    for i in range(201):
        cve = f"CVE-2026-{1000 + i}"
        vuln(conn, cve, 3)
        conn.execute("INSERT INTO context(cve_id, source, kind, value, seen_at) VALUES (?, 'certcc', 'correction', 'x', ?)",
                     (cve, iso()))
    c = get("/api/stats/series")["conflicts"]
    assert c["count"] == 201 and len(c["items"]) == 20
    assert get("/api/vulns", levels="3,2,1,0", conflict=1)["total"] == 201


@pytest.mark.parametrize("event_source,notified,first", [
    ("certfr", 1, "certfr"), ("certfr", 0, "certfr"), ("cisa_kev", 1, "fortinet"), (None, 1, "fortinet"), ("", 1, "fortinet"),
    ("certfr", 2, "fortinet")])                       # iptal edilen olay sayılmaz: CVE bildirimsiz çelişkilidir
def test_stats_drawer_and_message_name_the_same_statement(conn, get, event_source, notified, first):
    """Yetkisiz üreticinin, sömürüden önceki ve çelişkiyi doğuran beyanlar: üçü de aynı kuralla seçer ve sıralar."""
    from core.exploitability import conflict_statement
    cve = "CVE-2026-0001"
    vuln(conn, cve, 3, vendor="Fortinet", first_active_at="2026-03-01")
    for source, kind, date in (("cisco", "correction", "2026-06-01"), ("certcc", "denial", "2026-01-01"),
                               ("certfr", "denial", "2026-04-01"), ("fortinet", "denial", "2026-05-01")):
        db.add_context(conn, cve, source, kind, f"{source} beyanı", "u", date)
    event(conn, cve, 3, 3, iso(1), kind="conflict")
    conn.execute("UPDATE events SET source = ?, notified = ?", (event_source, notified))
    row = get("/api/stats/series", days=30)["conflicts"]["items"][0]
    statements = [c for c in get(f"/api/vulns/{cve}")["context"] if c["kind"] in ("denial", "correction")]
    message = conflict_statement(conn, cve, event_source if notified != 2 else None)
    assert message["source"] == row["denied_by"] == statements[0]["source"] == first
    assert message["kind"] == row["denial_kind"] == "denial"
    assert {c["source"] for c in statements if c["contradicts"]} == {"certfr", "fortinet"}
    assert {c["source"] for c in statements if not c["contradicts"]} == {"cisco", "certcc"}


def test_speed_respects_publish_window(conn, get):
    vuln(conn, "CVE-2026-0001", 1, published=iso(24 * 20), first_poc_at=day(18), first_active_at=day(18))
    vuln(conn, "CVE-2026-0002", 1, published=iso(24 * 20), first_poc_at=day(300))
    vuln(conn, "CVE-2026-0003", 1, published=iso(24 * 60), first_poc_at=day(300), first_active_at=day(300))

    def counts(days, key):
        return {b["label"]: b["count"] for b in get("/api/stats/series", days=days)["speed"][key] if b["count"]}
    assert counts(30, "poc_recent") == {"CVE kaydından önce": 1, "0–7 gün": 1}
    assert counts(90, "poc_recent") == {"CVE kaydından önce": 2, "0–7 gün": 1}
    assert counts(30, "active") == counts(90, "active") == {"açıklamadan önce (0-day)": 1, "0–7 gün": 1}


def test_trending_list_marks_only_current_trends(conn, get):
    vuln(conn, "CVE-2026-0001", 0, seen_7d=9)
    vuln(conn, "CVE-2026-0002", 0, seen_7d=8, trending_at=iso(47))
    vuln(conn, "CVE-2026-0003", 0, seen_7d=7, trending_at=iso(49))
    vuln(conn, "CVE-2026-0004", 0, seen_7d=6, hype_at=iso(1))
    assert [t["trending"] for t in get("/api/stats/series")["trending"]] == [False, True, False, True]


# ---------------- Bağlantılı bütün sayılar ----------------

def linked_numbers(stats: dict, series: dict) -> list[dict]:
    """Sayfaların bu yanıtlarla çizdiği, bir listeye bağlanan sayılar: [{where, shown, url}] (sayfaların kendi JS'iyle)."""
    script = Path(__file__).parent / "js" / "linked_numbers.js"
    r = subprocess.run(["node", str(script)], input=json.dumps({"stats": stats, "series": series}), capture_output=True,
                       text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


ODD_VENDOR = 'Şirket & "Oğul" %20 + #1 <A.Ş.>'         # adreste ve HTML'de özel olan karakterler


@pytest.mark.skipif(shutil.which("node") is None, reason="node yüklü değil")
def test_every_linked_number_equals_its_list(conn, get):
    rng = random.Random(26)
    vendors = ("Acme", "Acme Inc.", "ACME", "Cisco", "Cisco Systems", "Fortinet", ODD_VENDOR, "n/a", None)
    for i in range(400):
        cve, ago = f"CVE-2026-{1000 + i}", rng.choice((1, 20, 30, 24 * 5))
        level = rng.choice((0, 1, 2, 3, 3))
        vuln(conn, cve, level, record_status=rng.choice(("ok", None, "ok", *STATUSES)), vendor=rng.choice(vendors),
             title=rng.choice(("x", "x", "x", "REJECTED")), published=iso(ago), ransomware=rng.random() < .3,
             trending_at=rng.choice((None, iso(ago))), hype_at=rng.choice((None, iso(ago))),
             last_change=iso(ago) if level and rng.random() < .5 else None)
        if level == 3:
            for source in rng.sample(("cisa_kev", "cisa_ssvc", "vulncheck_kev", "shadowserver", "msrc"), rng.choice((1, 1, 2))):
                evidence(conn, cve, source)
        if rng.random() < .3:
            conn.execute("INSERT INTO context(cve_id, source, kind, value, seen_at) VALUES (?, 'certcc', ?, 'x', ?)",
                         (cve, rng.choice(("denial", "correction")), iso()))
        # İki CVE'nin PoC'si aynı depodur; bazı CVE'lerin birden çok şüpheli deposu vardır
        for n in range(rng.choice((0, 0, 1, 2))):
            url = f"https://github.com/a/r{i // 2}-{n}"
            db.add_evidence(conn, cve, "poc_github", "poc", url)
            conn.execute("INSERT OR IGNORE INTO poc_repos(url, cve_id, verdict, analyzed_at) VALUES (?, ?, ?, 'x')",
                         (url, cve, rng.choice(("guvenilir", "supheli", "kaldirilmis"))))
    from core.provenance import refresh_groups
    refresh_groups(conn)
    numbers = linked_numbers(get("/api/stats"), get("/api/stats/series", days=30))
    places = {n["where"] for n in numbers}
    assert places == {"kart:level3", "kart:level2", "kart:level1", "kart:all_levels", "kart:urgent24", "kart:new24",
                      "kart:ransomware", "kart:trending", "kart:suspicious", "üretici çubuğu", "üretici tablosu",
                      "tek kurum", "çelişki"}
    for where in ("üretici çubuğu", "üretici tablosu"):
        assert ODD_VENDOR in [dict(parse_qsl(urlsplit(n["url"]).query)).get("vendor") for n in numbers if n["where"] == where]
    for n in numbers:
        assert n["shown"] > 0, n                          # veri her sayıyı sınıyor
        assert get("/api/vulns", **dict(parse_qsl(urlsplit(n["url"]).query)))["total"] == n["shown"], n


def test_list_gives_levels_of_the_last_rise(conn, get):
    """old_level/new_level, last_change'i belirleyen olayındır: iptal edilen, geri yükselen, geç gelen ve şimdiki
    seviyenin altından başlamayan yükselmeler ona karışmaz; düşüşten sonra da tarihle uyumlu kalır."""
    def rise(cve):
        v = get("/api/vulns?levels=3,2,1,0&sort=changed&q=" + cve)["items"][0]
        return v["last_change"] and v["last_change"][:10], v["old_level"], v["new_level"]

    vuln(conn, "CVE-2026-7001", 3)
    event(conn, "CVE-2026-7001", 0, 1, "2026-12-01T00:00:00Z")
    event(conn, "CVE-2026-7001", 1, 3, "2026-12-10T00:00:00Z")
    event(conn, "CVE-2026-7001", 3, 2, "2026-12-12T00:00:00Z", kind="drop")
    event(conn, "CVE-2026-7001", 2, 3, "2026-12-13T00:00:00Z", kind="restore")
    event(conn, "CVE-2026-7001", 0, 3, "2026-12-14T00:00:00Z", notified=2)
    vuln(conn, "CVE-2026-7002", 1)                                  # E3'ten E1'e düştü: E1'den başlayan yükselme geçersiz
    event(conn, "CVE-2026-7002", 0, 1, "2026-12-01T00:00:00Z")
    event(conn, "CVE-2026-7002", 1, 3, "2026-12-10T00:00:00Z")
    vuln(conn, "CVE-2026-7003", 3)                                  # aynı saniyede iki basamak: sonuncusu
    event(conn, "CVE-2026-7003", 0, 1, "2026-12-10T00:00:00Z")
    event(conn, "CVE-2026-7003", 1, 3, "2026-12-10T00:00:00Z")
    vuln(conn, "CVE-2026-7004", 3)                                  # ilk taramada sessizce E3
    event(conn, "CVE-2026-7004", 1, 3, "2026-12-10T00:00:00Z", kind="late")
    for cve, level in (("CVE-2026-7001", 3), ("CVE-2026-7002", 1), ("CVE-2026-7003", 3), ("CVE-2026-7004", 3)):
        _refresh_last_change(conn, cve, level)
    conn.commit()
    assert rise("CVE-2026-7001") == ("2026-12-10", 1, 3)
    assert rise("CVE-2026-7002") == ("2026-12-01", 0, 1)
    assert rise("CVE-2026-7003") == ("2026-12-10", 1, 3)
    assert rise("CVE-2026-7004") == (None, None, None)
