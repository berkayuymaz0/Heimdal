"""Üretici anahtarı, çok kelimeli arama ve CVE detay ucu (H1, H3, H7)."""
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api import filters
from core import db, vendors
from core.vendors import vendor_key
from tests.test_filters import NOW, P, conn, run  # noqa: F401

ALL = "3,2,1,0"


# ---------------- üretici anahtarı ----------------

@pytest.mark.parametrize("n,k", [
    ("Microsoft Corporation", "microsoft"), ("Fortinet, Inc.", "fortinet"), ("Apache Software Foundation", "apache"),
    ("APACHE", "apache"), ("n/a", None), ("", None), (None, None), ("Cisco Systems, Inc.", "cisco"), ("cisco systems", "cisco"),
    ("  SolarWinds ", "solarwinds"), ("SAP_SE", "sap"), ("SAP SE", "sap"), ("Selea S.r.l.", "selea"), ("McAfee,LLC", "mcafee"),
    ("Sangfor Technologies Co., Ltd.", "sangfor technologies"), ("The Eclipse Foundation", "eclipse"),
    ("Hewlett Packard Enterprise (HPE)", "hewlett packard enterprise"), ("code-projects", "code projects"),
    ("[UNKNOWN]", None), ("None", None), (b"\x05", None), ("TÜBİTAK BİLGEM", "tübitak bilgem"), ("---", "---")])
def test_vendor_key(n, k):
    assert vendor_key(n) == k


@pytest.mark.parametrize("a,b", [("Linux", "Linux Foundation"), ("CData", "C-DATA"), ("Hewlett Packard Enterprise", "HP Inc."),
                                 ("Swift Project", "swift"), ("tinyhttp", "tiny-http"), ("Alpha Systems", "Alpha"),
                                 ("Jenkins Project", "Jenkins X")])
def test_different_vendors_stay_apart(a, b):
    assert vendor_key(a) != vendor_key(b)


@pytest.mark.parametrize("n,k", [("Inc.", "inc."), ("Software Foundation", "software foundation"), ("Co., Ltd.", "co."),
                                 ("Systems, Inc.", "systems inc."), ("The Group Ltd", "group ltd"), ("The", "the")])
def test_name_never_reduced_to_nothing_or_generic(n, k):
    assert vendor_key(n) == k


def test_keys_are_stable():
    """Anahtarın anahtarı kendisidir; takma ad tablosu da kendi kurallarından geçmiş biçimle yazılır."""
    for alias, key in vendors.ALIASES.items():
        assert vendor_key(alias) == key and vendor_key(key) == key, alias


# ---------------- anahtar her yazmada güncellenir ----------------

def _key(c, cve="CVE-2026-0001"):
    return c.execute("SELECT vendor_key FROM vulns WHERE cve_id = ?", (cve,)).fetchone()[0]


def test_key_follows_every_write(tmp_path):
    """Anahtarı yazan kod unutabilir: db.connect() bağlantısında vendor yazan her sorgu onu da günceller."""
    c = db.connect(tmp_path / "t.db")
    db.update_vuln(c, "CVE-2026-0001", {"vendor": "Fortinet, Inc."})
    assert _key(c) == "fortinet"
    c.execute("UPDATE vulns SET vendor = 'Oracle Corporation', product = 'x' WHERE cve_id = 'CVE-2026-0001'")
    assert _key(c) == "oracle"
    c.executemany("UPDATE vulns SET vendor = ?, vendor_key = 'yanlış' WHERE cve_id = ?", [("Arm Ltd", "CVE-2026-0001")])
    assert _key(c) == "arm"
    c.execute("UPDATE vulns SET vendor = NULL")
    assert _key(c) is None
    c.execute("INSERT INTO vulns(cve_id, first_seen, vendor) VALUES ('CVE-2026-0002', 'x', 'IBM Corporation')")
    assert _key(c, "CVE-2026-0002") == "ibm"
    c.execute("INSERT INTO vulns(cve_id, first_seen, vendor) VALUES ('CVE-2026-0002', 'x', 'IBM') ON CONFLICT(cve_id)"
              " DO UPDATE SET vendor = 'Intel Corporation'")
    assert _key(c, "CVE-2026-0002") == "intel"


def _reopen(path):
    db._initialized.discard(str(path.resolve()))
    return db.connect(path)


def test_older_version_can_write_and_next_start_repairs(tmp_path):
    p = tmp_path / "t.db"
    c = db.connect(p)
    for i, v in enumerate(("Cisco", "Microsoft", "n/a")):
        db.ensure_vuln(c, f"CVE-2026-000{i}")
        c.execute("UPDATE vulns SET vendor = ? WHERE cve_id = ?", (v, f"CVE-2026-000{i}"))
    c.commit(); c.close()
    old = sqlite3.connect(p)                      # vendor_key'i bilmeyen sürüm: hata almadan yazar
    old.execute("UPDATE vulns SET vendor = 'Red Hat, Inc.' WHERE cve_id = 'CVE-2026-0000'")
    old.execute("UPDATE vulns SET vendor = NULL WHERE cve_id = 'CVE-2026-0001'")
    old.execute("INSERT INTO vulns(cve_id, first_seen, vendor) VALUES ('CVE-2026-0009', 'x', 'Apache')")
    old.commit(); old.close()
    c = _reopen(p)
    assert [_key(c, f"CVE-2026-000{i}") for i in (0, 1, 2, 9)] == ["red hat", None, None, "apache"]


def test_upgrade_fills_keys_and_interrupted_upgrade_resumes(tmp_path, monkeypatch):
    p = tmp_path / "t.db"
    c = db.connect(p)
    db.update_vuln(c, "CVE-2026-0001", {"vendor": "Cisco Systems, Inc."})
    c.commit(); c.close()
    raw = sqlite3.connect(p)                      # sütunun hiç olmadığı eski veritabanı
    raw.execute("DROP INDEX ix_vulns_vendor_key")
    raw.execute("ALTER TABLE vulns DROP COLUMN vendor_key")
    raw.execute("CREATE INDEX ix_vulns_vendor ON vulns(vendor COLLATE NOCASE)")
    raw.commit(); raw.close()
    with monkeypatch.context() as m:
        def crash(_name):
            raise KeyboardInterrupt
        m.setattr(vendors, "vendor_key", crash)
        with pytest.raises(KeyboardInterrupt):
            _reopen(p)
    c = _reopen(p)
    assert _key(c) == "cisco"
    assert c.execute("SELECT 1 FROM sqlite_master WHERE name = 'ix_vulns_vendor'").fetchone() is None
    assert c.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0


# ---------------- üretici filtresi ve arama ----------------

def test_vendor_filter_merges_spellings(conn):  # noqa: F811
    conn.execute("UPDATE vulns SET vendor='Cisco Systems, Inc.', vendor_key='cisco' WHERE cve_id='CVE-2026-0002'")
    assert {"CVE-2026-0001", "CVE-2026-0002"} <= set(run(conn, vendor="Cisco"))
    assert run(conn, vendor="cisco systems") == run(conn, vendor="Cisco")
    assert run(conn, vendor="n/a", levels=ALL) == []


def test_multiword_search_any_order_across_fields(conn):  # noqa: F811
    conn.execute("UPDATE vulns SET title='RCE in Struts' WHERE cve_id='CVE-2026-0004'")
    assert run(conn, q="struts apache") == ["CVE-2026-0004"]
    assert run(conn, q='"in struts" apache') == ["CVE-2026-0004"]
    assert run(conn, q='"struts in"') == [] and run(conn, q="struts cisco") == []


def test_like_escape(conn):  # noqa: F811
    assert run(conn, q="%") == [] and run(conn, q="_") == []


@pytest.mark.parametrize("q,w", [
    ('palo "pan os"', ["palo", "pan os"]), ('"pan os', ['"pan', "os"]), ('6.5" ekran', ['6.5"', "ekran"]),
    ('"a b" "c', ["a b", '"c']), ('" pan   os "x', ["pan os", "x"]), ('""', []), ("", []), (None, []),
    ("bir iki BİR üç", ["bir", "iki", "üç"]), ("a b c d e f g h", list("abcdef"))])
def test_words(q, w):
    assert filters.words(q) == w


def test_empty_quotes_are_no_search_and_extra_words_are_announced(conn):  # noqa: F811
    assert P(q='""').q is None
    assert filters.build(P(q="a b c d e f g"))[2] == [{"key": "q", "label": "Arama: a b c d e f g (ilk 6 kelime)"}]
    assert filters.build(P(q="a b c d e f"))[2] == [{"key": "q", "label": "Arama: a b c d e f"}]


def test_turkish_letters_match_both_ways(conn):  # noqa: F811
    conn.execute("UPDATE vulns SET title='TÜBİTAK Yazılım 100%' WHERE cve_id='CVE-2026-0004'")
    for q in ("tübitak", "TÜBİTAK", "yazilim", "YAZILIM", "yazılım", "tübİtak 100%", '"tübitak yazilim"'):
        assert run(conn, q=q) == ["CVE-2026-0004"], q
    assert run(conn, q="t_bitak") == [] and run(conn, q="tubitak") == []
    assert run(conn, q="MİCROSOFT") == run(conn, q="microsoft") == ["CVE-2026-0003"]


def test_exact_cve_search_ignores_level_filter(conn):  # noqa: F811
    assert run(conn, q="CVE-2026-0005", levels="3") == ["CVE-2026-0005"]
    assert run(conn, q='"cve-2026-0005"', levels="3") == ["CVE-2026-0005"]
    # Kullanıcının seçtiği diğer filtreler geçerli kalır; çip olarak görünür ve kaldırılabilirler
    assert run(conn, q="CVE-2026-0005", vendor="cisco") == [] and run(conn, q="CVE-2026-0005", kev="yes") == []
    assert run(conn, q="CVE-2026-000", levels="3") == ["CVE-2026-0001"]      # tam numara değil: olağan arama
    applied = filters.build(P(q="CVE-2026-0005", levels="3"))[2]
    assert applied == [{"key": "q", "label": "Arama: CVE-2026-0005 (tüm seviyeler)"}]


def test_sorts_are_total_orders_and_keep_index(conn):  # noqa: F811
    where, args, _ = filters.build(P(levels=ALL), now=NOW)
    conn.execute("UPDATE vulns SET published = '2026-01-01', e_level = 1, last_change = NULL, kev_date = NULL")
    for name, order in filters.SORTS.items():
        sql = f"SELECT cve_id FROM vulns v WHERE {' AND '.join(where)} ORDER BY {order}"
        got = [r[0] for r in conn.execute(sql, args)]
        assert len(got) == 5 and got == sorted(got, reverse=True), name
    plan = [r[3] for r in conn.execute("EXPLAIN QUERY PLAN SELECT v.* FROM vulns v WHERE v.e_level IN (3,2,1)"
                                       f" ORDER BY {filters.SORTS['level']} LIMIT 50")]
    assert "ix_vulns_last_change" in plan[0] and "LAST" in plan[1], plan      # yalnızca son terimler ayrıca sıralanır
    where, args, _ = filters.build(P(vendor="cisco"))
    plan = [r[3] for r in conn.execute(f"EXPLAIN QUERY PLAN SELECT 1 FROM vulns v WHERE {' AND '.join(where)}", args)]
    assert "ix_vulns_vendor_key" in plan[0], plan


# ---------------- API ----------------

@pytest.fixture
def api(conn, monkeypatch):  # noqa: F811
    """test_filters'ın küçük veritabanı üzerinde API; (istemci, veritabanı bağlantısı)."""
    from api import app as appmod
    conn.execute("UPDATE vulns SET vendor = 'Fortinet, Inc.' WHERE cve_id = 'CVE-2026-0002'")
    conn.execute("UPDATE vulns SET vendor = 'Fortinet', e_level = 3 WHERE cve_id IN ('CVE-2026-0003', 'CVE-2026-0004')")
    conn.commit()
    monkeypatch.setattr(db, "DB_PATH", Path(conn.execute("PRAGMA database_list").fetchone()["file"]))
    monkeypatch.setattr(appmod.limiter, "limit", 0)
    monkeypatch.setattr(appmod.cache, "get", lambda key: None)
    return TestClient(appmod.app), conn


def _list(c, **params):
    r = c.get("/api/vulns", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def test_detail_same_repo_two_urls(api):
    c, conn = api  # noqa: F811
    for url in ("https://github.com/a/poc", "https://github.com/A/PoC/tree/main/x", "https://github.com/c/other"):
        conn.execute("INSERT INTO evidence(cve_id, source, kind, url, first_seen) VALUES ('CVE-2026-0001', 'poc_github',"
                     " 'poc', ?, 'x')", (url,))
    conn.execute("INSERT INTO poc_repos(url, cve_id, verdict, analyzed_at) VALUES ('https://github.com/a/poc', 'CVE-2026-0001',"
                 " 'guvenilir', 'x')")
    conn.commit()
    r = c.get("/api/vulns/cve-2026-0001")
    assert r.status_code == 200
    assert {e["url"]: e["unanalyzed"] for e in r.json()["evidence"]} == {
        "https://github.com/a/poc": False, "https://github.com/A/PoC/tree/main/x": False, "https://github.com/c/other": True}
    assert c.get("/api/vulns/CVE-2026-0005").status_code == 200          # hiç deposu olmayan


def test_vendor_chart_count_equals_filtered_list(api):
    c, conn = api  # noqa: F811
    conn.execute("UPDATE vulns SET e_level = 3, vendor = 'Fortinet' WHERE cve_id = 'CVE-2026-9999'")   # kaydı yok: listede gizli
    conn.execute("UPDATE vulns SET e_level = 3")
    conn.commit()
    chart = c.get("/api/stats/series").json()["vendors"]
    assert {v["vendor"]: v["count"] for v in chart} == {"Fortinet": 3, "Cisco": 1, "Apache": 1}
    for v in chart:
        assert _list(c, vendor=v["vendor"], levels="3")["total"] == v["count"], v


def test_vendor_suggestion_counts_cover_all_spellings(api):
    c, _ = api
    assert c.get("/api/facets/vendors", params={"q": "fortinet, i"}).json() == [{"vendor": "Fortinet", "count": 3}]
    assert c.get("/api/facets/vendors", params={"q": "CİSCO"}).json() == [{"vendor": "Cisco", "count": 1}]
    for v in c.get("/api/facets/vendors").json():
        assert _list(c, vendor=v["vendor"])["total"] == v["count"], v


def test_unmatched_vendor_suggests(api):
    c, _ = api
    d = _list(c, vendor="forti")
    assert d["total"] == 0 and d["suggestions"] == ["Fortinet"]
    assert _list(c, vendor="fortinet")["suggestions"] == []
    assert _list(c, vendor="fortinet", q="yok")["suggestions"] == []       # ad doğru, başka filtre eliyor
    assert _list(c, vendor="zzz")["suggestions"] == _list(c, vendor="n/a")["suggestions"] == []


def test_rejected_exact_search_returns_note(api):
    c, conn = api  # noqa: F811
    conn.execute("UPDATE vulns SET record_status = 'rejected' WHERE cve_id = 'CVE-2026-0001'")
    conn.commit()
    d = _list(c, q="CVE-2026-0001")
    assert d["total"] == 0 and d["note"] == "rejected"
    assert _list(c, q="CVE-2026-0005", kev="yes")["note"] == "filtered"
    assert _list(c, q="CVE-2026-7777")["note"] is None and _list(c, q="yok")["note"] is None
    found = _list(c, q="CVE-2026-0005", levels="3")
    assert found["total"] == 1 and found["note"] is None and found["levels"] == [3, 2, 1, 0]
    assert found["facets"]["levels"] == {"0": 1, "1": 0, "2": 0, "3": 0}


def test_turkish_i(api):
    c, conn = api  # noqa: F811
    conn.execute("UPDATE vulns SET vendor = 'Microsoft' WHERE cve_id = 'CVE-2026-0002'")
    conn.commit()
    for params in ({"q": "MİCROSOFT"}, {"q": "microsoft"}, {"vendor": "MİCROSOFT"}, {"vendor": "mıcrosoft"}):
        assert [i["cve_id"] for i in _list(c, **params)["items"]] == ["CVE-2026-0002"], params


def test_text_search_totals_facets_and_pages_agree(api):
    """Metin araması eşleşenleri bir kez bulur: sayılar, seviye filtresi, sıralama ve sayfalama aynı kümeden gelir."""
    c, _ = api
    d = _list(c, q="fortinet", levels="3", sort="published")
    assert d["total"] == 2 and d["facets"]["levels"] == {"0": 0, "1": 0, "2": 1, "3": 2} and d["levels"] == [3]
    assert [i["cve_id"] for i in d["items"]] == ["CVE-2026-0004", "CVE-2026-0003"]
    page = _list(c, q="fortinet", levels="3", sort="published", limit=1, offset=1)
    assert page["total"] == 2 and [i["cve_id"] for i in page["items"]] == ["CVE-2026-0003"]
    assert _list(c, q="yok böyle")["items"] == []


def test_search_and_suggestions_do_not_fetch_every_match(api, monkeypatch):
    """Eşleşen bütün satırlar Python'a alınırsa eşzamanlı aramalar GIL'de birbirini bekler: SQL toplar, yalnızca sayfa alınır."""
    c, conn = api  # noqa: F811
    for i in range(400):
        conn.execute("INSERT INTO vulns(cve_id, first_seen, vendor, title, e_level) VALUES (?, 'x', ?, 'ortak kelime', ?)",
                     (f"CVE-2025-{10000 + i}", f"Firma {i}", 1 + i % 3))
    conn.commit()
    fetched, connect = [], db.connect

    def counting(*a):
        k = connect(*a)
        k.row_factory = lambda cur, row: fetched.append(1) or sqlite3.Row(cur, row)
        return k
    monkeypatch.setattr(db, "connect", counting)
    d = _list(c, q="ortak kelime", limit=10)
    assert d["total"] == 400 and sum(d["facets"]["levels"].values()) == 400 and len(d["items"]) == 10
    assert len(fetched) <= 10 + 4, len(fetched)                 # sayfa + seviye başına bir satır
    fetched.clear()
    assert len(c.get("/api/facets/vendors", params={"q": "firma", "limit": 5}).json()) == 5
    assert len(fetched) <= 5, len(fetched)


def test_letters_are_folded_only_where_one_is_stored(conn):  # noqa: F811
    """Harf çevirme (replace) her satırda çalışırsa kısa Türkçe aramalar işlemciyi doldurur."""
    calls = []
    conn.create_function("replace", 3, lambda s, a, b: calls.append(1) or s.replace(a, b), deterministic=True)
    conn.execute("UPDATE vulns SET title = 'plain ascii title', description = 'nothing to fold in here'")
    assert run(conn, q="işçğöü", levels=ALL) == [] and calls == []
    conn.execute("UPDATE vulns SET title = 'İŞÇĞÖÜ' WHERE cve_id = 'CVE-2026-0004'")
    assert run(conn, q="işçğöü", levels=ALL) == ["CVE-2026-0004"] and calls


@pytest.mark.parametrize("vendor,stored,want", [
    ("palo-alto", "Palo Alto Networks", ["Palo Alto Networks"]), ("paloalto", "Palo Alto Networks", ["Palo Alto Networks"]),
    ("code proj", "code-projects", ["code-projects"]), ("tp link sys", "TP-Link Systems Inc.", ["TP-Link Systems Inc."]),
    ("trend_mic", "Trend Micro, Inc.", ["Trend Micro, Inc."]),
    ("Inc.", "Trend Micro, Inc.", []), ("co., ltd", "Yonyou Co., Ltd.", []), ("-", "code-projects", [])])
def test_suggestions_ignore_separators_and_bare_suffixes(api, vendor, stored, want):
    c, conn = api  # noqa: F811
    conn.execute("UPDATE vulns SET vendor = ? WHERE cve_id = 'CVE-2026-0001'", (stored,))
    conn.commit()
    d = _list(c, vendor=vendor)
    assert d["total"] == 0 and d["suggestions"] == want


@pytest.mark.parametrize("name,joined,yes", [
    ("MediaTek Inc.", "tekinc", True), ("MediaTek Inc.", "ekinc", False), ("GITLAB Inc", "labinc", False),
    ("NVIDIA Corporation", "ac", False), ("KuzeyI\u0307zTek", "iztek", True), ("", "a", False)])
def test_word_start_in_the_original_spelling(name, joined, yes):
    from core.vendor_search import _joined_at_word
    assert _joined_at_word(name, joined) is yes


def test_separator_free_match_does_not_add_noise(api):
    """Ayraçsız arama yalnızca hiçbir ad bulunamayınca denenir: "ac", "nvidia corporation" içinde aranmaz."""
    c, conn = api  # noqa: F811
    conn.execute("UPDATE vulns SET vendor = 'NVIDIA Corporation' WHERE cve_id = 'CVE-2026-0001'")
    conn.execute("UPDATE vulns SET vendor = 'Acer' WHERE cve_id = 'CVE-2026-0002'")
    conn.commit()
    assert [v["vendor"] for v in c.get("/api/facets/vendors", params={"q": "ac"}).json()] == ["Acer"]


@pytest.mark.parametrize("q", ["ışçğöü", "palo-alto", "bulunmayan"])
def test_separator_free_search_costs_per_name_not_per_record(conn, q):  # noqa: F811
    """Ayraçlar her kayıtta ve her karşılaştırmada yeniden atılırsa tek istemci küçük bir sunucunun işlemcisini doldurur."""
    from core.vendor_search import vendor_counts
    conn.executemany("INSERT INTO vulns(cve_id, first_seen, vendor, e_level) VALUES (?, 'x', ?, 1)",
                     [(f"CVE-2025-{10000 + i}", f"Firma {i % 5}") for i in range(500)])
    calls = []
    conn.create_function("replace", 3, lambda s, a, b: calls.append(1) or s.replace(a, b), deterministic=True)
    assert vendor_counts(conn, q, 5) == []
    names = conn.execute("SELECT COUNT(DISTINCT vendor) FROM vulns").fetchone()[0]
    assert names < 12 and len(calls) == 4 * names          # ad başına dört ayraç


@pytest.mark.parametrize("q,stored,found", [
    ("a-b", "GitLab", False), ("GM-OD", "Beijing Zhongqing Modern Technology", False), ("a c", "NVIDIA Corporation", False),
    ("a-b", "N-able", True), ("free-desk", "[freedesktop.org]", True), ("alto-net", "Palo Alto Networks", True),
    ("TÜBİ-TAK", "TÜBİTAK BİLGEM", True), ("soft corp", "Microsoft Corporation", True), ("soft", "Microsoft Corporation", True),
    ("alto n", "Palo Alto Networks", True),
    # Bitişik yazılmış adda küçükten büyük harfe geçiş de kelime başıdır
    ("Cloud Platform", "GoogleCloudPlatform", True), ("Tek Inc", "MediaTek Inc.", True), ("ışık tek", "KuzeyIşıkTek", True),
    ("loud platform", "GoogleCloudPlatform", False)])
def test_suggestion_starts_at_a_word(api, q, stored, found):
    """Kelimeler birleştirilince ortadan eşleşme ilgisiz adlar verir. "Acer" ve "Able", "a c" ve "a-b" için uygun adlardır."""
    c, conn = api  # noqa: F811
    for cve, vendor in (("CVE-2026-0001", stored), ("CVE-2026-0002", "Acer"), ("CVE-2026-0003", "Able"), ("CVE-2026-0004", "X")):
        conn.execute("UPDATE vulns SET vendor = ? WHERE cve_id = ?", (vendor, cve))
    conn.commit()
    assert (stored in _list(c, vendor=q)["suggestions"]) == found
    assert (stored in [v["vendor"] for v in c.get("/api/facets/vendors", params={"q": q}).json()]) == found
