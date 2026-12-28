"""Yeni özellikler: Project Zero / CERT kaynakları, KEV son tarihi, exploit hızı, istatistik, yedek, hız sınırı."""
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from api import filters
from api.guard import RateLimiter, ResponseCache, client_ip
from collectors.feeds import CertCcCollector, rss_items
from collectors.kev import KevCollector
from collectors.zeroday_itw import parse_sheet, sheet_gids
from core import backup, db
from core.exploitability import refresh_speed
from core.textclass import classify_per_cve

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    return db.connect()


def run(conn, **kw):
    f = filters.parse({k: str(v) for k, v in kw.items()})
    where, args, _ = filters.build(f, now=NOW)
    order = filters.SORTS[f.sort]
    return [r[0] for r in conn.execute(f"SELECT cve_id FROM vulns v WHERE {' AND '.join(where)} ORDER BY {order}", args)]


# ---------------- Project Zero ----------------

def test_project_zero_sheet_parsing():
    html = '<a href="#gid=0">Giriş</a><a href="#gid=111">2026</a><a href="#gid=111">x</a>'
    assert sheet_gids(html) == ["0", "111"]
    assert parse_sheet('"0day ""In the Wild"""\nLast updated', "0") == []
    csv_text = ("CVE,Vendor,Product,Type,Description,Date Discovered,Date Patched,Advisory\n"
                "CVE-2026-0001,Google,Chrome,Memory,UAF,2026-03-01,2026-03-05,https://a\n"
                "CVE-2026-0002,Apple,iOS,Memory,OOB,???,2026-04-02,https://b\n"
                ",,,,,,,\n")
    r = parse_sheet(csv_text, "111")
    assert [(x["cve"], x["kind"], x["source_date"]) for x in r] == [
        ("CVE-2026-0001", "active", "2026-03-01"), ("CVE-2026-0002", "active", "2026-04-02")]
    assert "keşif 2026-03-01" in r[0]["detail"] and "yama 2026-04-02" in r[1]["detail"]


# ---------------- CERT/CC, JPCERT ----------------

def test_rss_items_atom_and_rdf():
    atom = b"""<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>VU#1</title>
      <link href="https://kb.cert.org/vuls/id/1" rel="alternate"/><id>https://kb.cert.org/vuls/id/1</id>
      <updated>2026-12-01T00:00:00Z</updated><summary>CVE-2026-0001 is being exploited in the wild.</summary></entry></feed>"""
    a = rss_items(atom)[0]
    assert a["link"] == "https://kb.cert.org/vuls/id/1" and a["guid"].endswith("/1") and "exploited" in a["description"]
    rdf = b"""<rdf:RDF xmlns="http://purl.org/rss/1.0/" xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
      xmlns:dc="http://purl.org/dc/elements/1.1/"><item rdf:about="https://www.jpcert.or.jp/english/at/1.html">
      <title>Alert</title><link>https://www.jpcert.or.jp/english/at/1.html</link><dc:date>2026-12-01</dc:date></item></rdf:RDF>"""
    r = rss_items(rdf)[0]
    assert r["link"] == "https://www.jpcert.or.jp/english/at/1.html" and r["pubDate"] == "2026-12-01"


def test_certcc_negation_not_active():
    item = {"title": "VU#2: PACS bugs", "link": "https://kb.cert.org/vuls/id/2",
            "summary": "<p>CVE-2026-1111 and CVE-2026-2222 allow code execution.</p>"
                       "<p>There are no indications that these vulnerabilities have been exploited.</p>"}
    cves, per, _, _ = CertCcCollector().process(item)
    assert cves == {"CVE-2026-1111", "CVE-2026-2222"} and all(k is None for k, _ in per.values())


def test_classify_per_cve_multi():
    text = ("Microsoft released updates for CVE-2026-0001, CVE-2026-0002, CVE-2026-0003 and CVE-2026-0004. "
            "Microsoft has published information on the following vulnerabilities that have been exploited. "
            "CVE-2026-0005 Windows Kernel. Please apply updates.")
    r = classify_per_cve(text, {f"CVE-2026-000{i}" for i in range(1, 6)})
    assert r["CVE-2026-0005"][0] == "active"
    assert r["CVE-2026-0001"][0] is None
    single = classify_per_cve("Attacks exploiting CVE-2026-0009 have been observed.", {"CVE-2026-0009"})
    assert single["CVE-2026-0009"][0] == "active"


# ---------------- KEV son tarihi ----------------

def test_kev_due_and_filters(conn):
    records = [{"cve": c, "raw": {"dateAdded": "2026-12-01", "dueDate": due}} for c, due in
               [("CVE-2026-0001", "2026-12-20"), ("CVE-2026-0002", "2026-12-10"), ("CVE-2026-0003", "2027-03-01")]]
    for r in records:
        db.ensure_vuln(conn, r["cve"])
    conn.execute("UPDATE vulns SET e_level = 3")
    KevCollector().after_sync(conn, records)
    assert conn.execute("SELECT kev_due FROM vulns WHERE cve_id='CVE-2026-0001'").fetchone()[0] == "2026-12-20"
    assert run(conn, kev_due=14) == ["CVE-2026-0001"]
    assert run(conn, kev_due="overdue") == ["CVE-2026-0002"]
    assert run(conn, sort="kev_due")[:3] == ["CVE-2026-0002", "CVE-2026-0001", "CVE-2026-0003"]
    for bad in ("0", "999", "soon"):
        with pytest.raises(ValueError):
            filters.parse({"kev_due": bad})


# ---------------- exploit hızı ----------------

def test_source_date_bootstrap_vs_later(conn):
    db.add_evidence(conn, "CVE-2026-0001", "x", "poc", "u1")                          # ilk çalıştırma, tarihsiz
    db.add_evidence(conn, "CVE-2026-0001", "x", "poc", "u2", seen_is_date=True)       # sonradan görüldü
    db.add_evidence(conn, "CVE-2026-0001", "x", "poc", "u3", source_date="2025-01-02T03:04:05Z")
    got = dict(conn.execute("SELECT url, source_date FROM evidence").fetchall())
    assert got["u1"] is None and got["u2"] == db.now()[:10] and got["u3"] == "2025-01-02"
    db.add_evidence(conn, "CVE-2026-0001", "x", "poc", "u1", source_date="2024-05-05")   # tarih sonradan dolar
    assert conn.execute("SELECT source_date FROM evidence WHERE url='u1'").fetchone()[0] == "2024-05-05"


def test_refresh_speed_and_sort(conn):
    for cve, pub in [("CVE-2026-0001", "2026-01-01T00:00:00Z"), ("CVE-2026-0002", "2026-01-01T00:00:00Z"),
                     ("CVE-2026-0003", "2026-01-01T00:00:00Z")]:
        db.ensure_vuln(conn, cve)
        conn.execute("UPDATE vulns SET published = ?, e_level = 3 WHERE cve_id = ?", (pub, cve))
    db.add_evidence(conn, "CVE-2026-0001", "cisa_kev", "active", "k1", source_date="2026-01-04")
    db.add_evidence(conn, "CVE-2026-0002", "cisa_kev", "active", "k2", source_date="2026-03-01")
    db.add_evidence(conn, "CVE-2026-0003", "zeroday_itw", "active", "z", source_date="2025-12-20")   # 0-day
    db.add_evidence(conn, "CVE-2026-0001", "circl", "active", "c", "x", "low", source_date="2025-01-01")  # düşük güven sayılmaz
    db.add_evidence(conn, "CVE-2026-0001", "exploitdb", "weaponized", "e", source_date="2026-01-03")
    conn.execute("INSERT INTO poc_repos(url, cve_id, verdict, repo_created) VALUES ('g', 'CVE-2026-0001', 'belirsiz', '2026-01-02T10:00:00Z')")
    conn.execute("INSERT INTO poc_repos(url, cve_id, verdict, repo_created) VALUES ('s', 'CVE-2026-0001', 'supheli', '2025-06-01T00:00:00Z')")
    refresh_speed(conn)
    v = conn.execute("SELECT first_poc_at, first_weapon_at, first_active_at FROM vulns WHERE cve_id='CVE-2026-0001'").fetchone()
    assert tuple(v) == ("2026-01-02", "2026-01-03", "2026-01-04")
    assert run(conn, sort="speed") == ["CVE-2026-0003", "CVE-2026-0001", "CVE-2026-0002"]
    assert run(conn, fast=7, sort="speed") == ["CVE-2026-0003", "CVE-2026-0001"]


# ---------------- istatistik ----------------

def test_stats_series_shape(conn, monkeypatch):
    pytest.importorskip("httpx2")
    import importlib
    monkeypatch.setenv("HEIMDAL_SCANNER", "0")
    monkeypatch.setenv("HEIMDAL_PUBLIC", "0")
    from fastapi.testclient import TestClient
    import api.app as appmod
    appmod = importlib.reload(appmod)
    db.ensure_vuln(conn, "CVE-2026-0001")
    conn.execute("UPDATE vulns SET e_level=3, vendor='Cisco', published='2026-01-01', first_active_at='2026-01-03',"
                 " kev_date=? WHERE cve_id='CVE-2026-0001'", (db.now()[:10],))
    db.add_evidence(conn, "CVE-2026-0001", "cisa_kev", "active", "k")
    conn.execute("INSERT INTO events(cve_id, old_level, new_level, at) VALUES ('CVE-2026-0001', 1, 3, ?)", (db.now(),))
    conn.commit()
    d = TestClient(appmod.app).get("/api/stats/series?days=30").json()
    assert d["vendors"] == [{"vendor": "Cisco", "count": 1}]
    assert d["daily"][-1]["3"] == 1 and d["daily"][-1]["kev"] == 1
    assert d["sources"][0]["source"] == "cisa_kev" and d["sources"][0]["sole_active"] == 1
    assert next(b for b in d["speed"]["active"] if b["label"] == "0–7 gün")["count"] == 1


# ---------------- yedek ----------------

def test_backup_rotation_and_restore(conn, monkeypatch):
    db.ensure_vuln(conn, "CVE-2026-0001")
    conn.commit()
    monkeypatch.setattr(backup, "KEEP", 3)
    for day in range(1, 6):
        backup.make_backup(datetime(2026, 12, day, tzinfo=timezone.utc))
    names = [b.name for b in backup.list_backups()]
    assert names == ["heimdal-20261203.db.gz", "heimdal-20261204.db.gz", "heimdal-20261205.db.gz"]
    assert oct(backup.list_backups()[0].stat().st_mode)[-3:] == "600"
    assert backup.backup_if_due() is None                            # yeni yedek var: gerek yok
    conn.execute("DELETE FROM vulns")
    conn.commit()
    conn.close()
    backup.restore(backup.last_backup())
    assert db.connect().execute("SELECT cve_id FROM vulns").fetchall()[0][0] == "CVE-2026-0001"
    assert list(db.DB_PATH.parent.glob("t.db.before-restore-*"))     # önceki veritabanı saklandı


def test_restore_rejects_corrupt(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    bad = tmp_path / "bad.db"
    bad.write_bytes(b"SQLite format 3\x00" + b"\x00" * 200)
    with pytest.raises(Exception):
        backup.restore(bad)


# ---------------- hız sınırı / önbellek ----------------

def test_rate_limiter_window():
    rl = RateLimiter(3, window=60)
    assert [rl.hit("a", now=t)[0] for t in (0, 1, 2, 3)] == [True, True, True, False]
    assert rl.hit("b", now=3)[0] is True                               # başka IP etkilenmez
    assert rl.hit("a", now=61)[0] is True                              # pencere kaydı
    # t=62'de pencere (2, 62]: 2 düştü; 61 + iki yeni istek = 3, dördüncüsü reddedilir
    assert [rl.hit("a", now=62)[0] for _ in range(3)] == [True, True, False]


def test_rate_limiter_memory_bound():
    rl = RateLimiter(5, window=60, max_keys=10)
    for i in range(50):
        rl.hit(f"ip{i}", now=i)
    assert len(rl._hits) <= 10


def _req(headers, host="10.0.0.1"):
    from starlette.datastructures import Headers
    pairs = headers.items() if isinstance(headers, dict) else headers        # liste: aynı başlık birden çok satırda
    raw = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in pairs]
    return SimpleNamespace(headers=Headers(raw=raw), client=SimpleNamespace(host=host))


def test_client_ip_precedence():
    assert client_ip(_req({"X-Real-IP": "1.1.1.1", "X-Forwarded-For": "9.9.9.9, 2.2.2.2"}), True) == "1.1.1.1"
    assert client_ip(_req({"X-Forwarded-For": "9.9.9.9, 2.2.2.2"}), True) == "2.2.2.2"
    assert client_ip(_req({}), True) == "10.0.0.1"
    assert client_ip(_req({"X-Real-IP": "1.1.1.1"}), False) == "10.0.0.1"   # yerelde başlıklar yok sayılır


@pytest.mark.parametrize("header", ["X-Real-IP", "X-Forwarded-For"])
@pytest.mark.parametrize("value,ip", [
    ("1.2.3.4:5678", "1.2.3.4"), ("[2001:db8::1]:443", "2001:db8::1"), ("[2001:db8::1]", "2001:db8::1"),
    ("2001:db8::1", "2001:db8::1"), ("  1.2.3.4  ", "1.2.3.4"),
])
def test_client_ip_drops_port_and_brackets(header, value, ip):
    assert client_ip(_req({header: value}), True) == ip


@pytest.mark.parametrize("header", ["X-Real-IP", "X-Forwarded-For"])
@pytest.mark.parametrize("value", [
    "uydurma", "unknown", "1.2.3.4:", "1.2.3.4:abc", "1.2.3.4:123456", "1.2.3", "01.2.3.4", "[2001:db8::1", "2001:db8::1]:443",
    "[2001:db8::1]443", "[]", "[]:443", "[1.2.3.4]:80", ":443", "::1::2", "\xe9", "1.2.3.4:\xb2", "9.9.9.9, ", "9.9.9.9, uydurma", "a" * 5000,
])
def test_malformed_client_address_falls_back_to_connection(header, value):
    assert client_ip(_req({header: value}), True) == "10.0.0.1"


def test_malformed_real_ip_does_not_fall_back_to_forwarded_for():
    """Yalnız X-Real-IP yazan bir vekilde X-Forwarded-For istemcinindir."""
    assert client_ip(_req({"X-Real-IP": "uydurma", "X-Forwarded-For": "9.9.9.9"}), True) == "10.0.0.1"
    assert client_ip(_req({"X-Real-IP": "", "X-Forwarded-For": "2.2.2.2"}), True) == "2.2.2.2"


@pytest.mark.parametrize("name", ["X-Real-IP", "X-Forwarded-For"])
def test_repeated_header_uses_the_line_the_proxy_added(name):
    """Vekil başlığı ayrı bir satır olarak eklerse ilk satır istemcinin yazdığıdır."""
    assert client_ip(_req([(name, "9.9.9.9"), (name, "2.2.2.2")]), True) == "2.2.2.2"


def test_response_cache_ttl_and_lru():
    c = ResponseCache(ttl=10, max_items=2)
    c.put("a", b"1", now=0)
    c.put("b", b"2", now=0)
    assert c.get("a", now=5) == b"1"
    c.put("c", b"3", now=5)                                            # en az kullanılan (b) atılır
    assert c.get("b", now=5) is None and c.get("a", now=5) == b"1"
    assert c.get("a", now=11) is None                                  # süresi doldu


def test_middleware_429_health_exempt_and_cache(conn, monkeypatch):
    pytest.importorskip("httpx2")
    import importlib
    monkeypatch.setenv("HEIMDAL_SCANNER", "0")
    monkeypatch.setenv("HEIMDAL_PUBLIC", "1")
    monkeypatch.setenv("HEIMDAL_RATE_LIMIT", "5")
    from fastapi.testclient import TestClient
    import api.app as appmod
    appmod = importlib.reload(appmod)
    c = TestClient(appmod.app)
    h = {"X-Real-IP": "5.5.5.5"}
    r1, r2 = c.get("/api/stats", headers=h), c.get("/api/stats", headers=h)
    assert r1.headers["X-Cache"] == "MISS" and r2.headers["X-Cache"] == "HIT"
    appmod.scanner.generation += 1                                    # tarama bitti: önbellek geçersiz
    assert c.get("/api/stats", headers=h).headers["X-Cache"] == "MISS"
    codes = [c.get("/api/sources", headers=h).status_code for _ in range(3)]
    assert codes[-1] == 429 and "Retry-After" in c.get("/api/sources", headers=h).headers
    assert c.get("/api/health", headers=h).status_code == 200          # sağlık kontrolü muaf
    assert c.get("/api/stats", headers={"X-Real-IP": "6.6.6.6"}).status_code == 200


def test_merge_vendors():
    from api.app import _merge_vendors
    rows = [("Microsoft", 392), ("Microsoft Corporation", 42), ("n/a", 2361), ("Unknown", 209),
            ("Apache Software Foundation", 127), ("Apache", 5), ("Cisco", 90)]
    assert _merge_vendors(rows) == [{"vendor": "Microsoft", "count": 434},
                                    {"vendor": "Apache Software Foundation", "count": 132},
                                    {"vendor": "Cisco", "count": 90}]
