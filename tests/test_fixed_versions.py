"""Düzeltildiği sürüm: dal bilgisi, hâlâ etkilenen ve sürüm olmayan değerlerin elenmesi. Yanlış bir düzeltme sürümü
kullanıcıya güvende olduğunu söyler; emin olunamayan her değer boş bırakılır."""
import json
import time

import pytest

from api.routes.vulns import fixed_versions


def aff(*v): return [{"vendor": "V", "product": "P", "versions": json.dumps(list(v))}]
def a(ver, lt, **k): return {"status": "affected", "version": ver, "lessThan": lt} | k
def le(ver, lte, **k): return {"status": "affected", "version": ver, "lessThanOrEqual": lte} | k
def one(ver, status="affected", **k): return {"status": status, "version": ver} | k
def fixed_at(*at): return {"changes": [{"at": x, "status": "unaffected"} for x in at]}


def pairs(affected, description=None):
    r = fixed_versions(affected, description)["items"]
    return [(x["branch"], x["fixed"]) for x in r[0]["versions"]] if r else []


def got(*v): return pairs(aff(*v))
def rows(*r): return pairs([x for v in r for x in aff(*v)])
def named(vendor, product, *v): return pairs([{"vendor": vendor, "product": product, "versions": json.dumps(list(v))}])


def test_keep_branch():
    p = {"versionType": "patch"}
    assert named("NetScaler", "ADC", a("14.1", "43.56", **p), a("13.1", "58.32", **p)) == [("14.1", "43.56"), ("13.1", "58.32")]


def test_wildcard_branch_name():
    assert got(a("8.2.*", "8.2.35"), a("8.3.x", "8.3.36")) == [("8.2", "8.2.35"), ("8.3", "8.3.36")]
    # Juniper noktasız yazar (CVE-2023-36846): 21.1* bütün 21.1 dalıdır
    assert got(a("21.1", "21.1*"), a("21.2", "21.2R3-S6")) == [("21.2", "21.2R3-S6")]
    assert got(a("21.1", "21.1*"), one("21.1R3", "unaffected")) == []
    assert got(a("8.2*", "8.2.35")) == [("8.2", "8.2.35")]


def test_no_branch_when_starts_at_zero():
    assert got(a("0", "2.5.1")) == [(None, "2.5.1")]
    assert got(a("unspecified", "2.5.1")) == got(a("0.0", "2.5.1")) == [(None, "2.5.1")]


def test_reject_placeholders():
    for bad in ("publication", "https://aka.ms/OfficeSecurityReleases", "unspecified", "All", "n/a", "master",
                "", "*", "0", "6.0.*", "1.x", "2.0 AND 4.8", "12.1.7, 12.1.4-h6", "log4j2", "https://x.y/1.2", "2026-10-10", "30-04-2025", "2.0.0-prerelease3",
                "5c6b4880357ab3e72967c1c45cae0f96ffabc535", "5c6b488", None, True, 2.1, [], {"a": 1}, "9" * 41):
        assert got(a("1.0", bad)) == [], bad


def test_not_inside_other_affected_range():
    # [2.0, 3.0) ve [3.0, 3.4): 3.0 hâlâ etkileniyor; 2.x dalının düzeltmesi 3.4
    assert got(a("2.0.0", "3.0.0"), a("3.0.0", "3.4.0")) == [(None, "3.4.0")]
    assert got(a("2.0", "3.0"), one("3.0.0")) == []                       # farklı uzunluk, aynı sürüm
    assert got(a("2.0", "3.0"), le("3.0.0", "3.4")) == []
    assert got(a("2.0", "3.0.1"), one("3.0.x")) == []


def test_okio_chains_keep_their_start():   # CVE-2023-3635
    assert got(a("0.5.0", "1.0.0"), a("1.0.0", "1.17.6"), a("2.0.0", "3.0.0"), a("3.0.0", "3.4.0")) \
        == [("0.5.0", "1.17.6"), ("2.0.0", "3.4.0")]


def test_unlabelled_value_is_above_every_affected_range():
    # 1.5 dalsız yazılsa 2.1 kullanan kişi kendini güvende sanır
    assert got(a("0", "1.5"), a("2.0", "2.3")) == [("2.0 öncesi", "1.5"), ("2.0", "2.3")]
    assert got(a("2.0", "3.0"), a("3.0", "3.4"), le("4.0", "4.2")) == [("2.0", "3.4")]


def test_reports_truncation():
    r = fixed_versions([{"vendor": "V", "product": f"P{i}", "versions": json.dumps([a("0", "1.2")])} for i in range(9)])
    assert len(r["items"]) == 6 and r["more_products"] == 3
    r = fixed_versions(aff(*(a(f"{i}.0", f"{i}.5") for i in range(1, 12))))
    assert len(r["items"][0]["versions"]) == 8 and r["items"][0]["more"] == 3 and r["more_products"] == 0


def test_less_than_or_equal_names_no_fix():
    assert got(le("1.0", "1.5")) == []
    assert got(le("1.0", "1.5"), one("1.6", "unaffected")) == [("1.0", "1.6")]
    assert got(le("n/a", "2.4.1", **fixed_at("2.4.2"))) == [(None, "2.4.2")]
    assert got(le("0", "4.2.0", **fixed_at("4.2.0"))) == []               # kayıt kendisiyle çelişiyor


def test_changes():
    assert got(one("8.0", **fixed_at("8.0.3"))) == [("8.0", "8.0.3")]
    # 10.2.8-h3 yalnızca 10.2.8'in düzeltmesi; 10.2.9 hâlâ etkileniyor
    assert got(a("10.2.0", "10.2.9-h1", **fixed_at("10.2.9-h1", "10.2.8-h3"))) == [("10.2.0", "10.2.9-h1")]
    again = {"changes": [{"at": "9.16.6", "status": "unaffected"}, {"at": "9.17.0", "status": "affected"}]}
    assert got(a("9.15.6", "*", **again)) == []
    assert got(a("0", "2.0"), one("1.0", "unaffected", changes=[{"at": "2.0", "status": "affected"}])) == []


def test_unaffected_entries():
    linux = [one("4.9"), one("0", "unaffected", lessThan="4.9"),
             one("5.10.200", "unaffected", lessThanOrEqual="5.10.*"), one("6.7", "unaffected", lessThanOrEqual="*")]
    assert got(*linux) == [("5.10", "5.10.200"), (None, "6.7")]
    assert got(a("5.4.295", "5.5"), a("5.10.90", "5.10.200"), *linux) == got(*linux)     # 5.5: dalın sonu, düzeltme değil
    assert rows([a("6.6.18", "6.6.51")], [one("6.8"), one("6.6.51", "unaffected", lessThanOrEqual="6.6.*"),
                                          one("6.11", "unaffected", lessThanOrEqual="*")]) == [("6.6", "6.6.51"), (None, "6.11")]
    assert got(one("7.0"), one("8.0"), one("7.0.1", "unaffected"), one("8.0.2", "unaffected")) \
        == [("7.0", "7.0.1"), ("8.0", "8.0.2")]
    assert got(one("1.0"), one("1.1"), one("1.2", "unaffected")) == [(None, "1.2")]
    assert got(a("9.0", "9.0.9"), one("9.1.0", "unaffected", lessThan="9.1*")) == [("9.0", "9.0.9")]   # dalın tamamı etkilenmiyor
    assert got(le("2.10", "2.10.1"), one("3.0.0", "unaffected", lessThan="3.0*")) == [("2.10", "3.0.0")]
    # Aynı düzeltme hem aralıkta hem "unaffected" girdisinde yazılı (PAN-OS, CVE-2021-3031): bir kez gösterilir
    assert got(a("8.1", "8.1.18"), a("9.0", "9.0.12"), one("8.1.18", "unaffected", lessThan="8.1*"),
               one("9.0.12", "unaffected", lessThan="9.0*")) == [("8.1", "8.1.18"), ("9.0", "9.0.12")]
    assert got(one("9.1.0", "unaffected")) == []                          # etkilenen sürüm bilinmiyor
    mozilla = [one("140.13", "unaffected", lessThanOrEqual="140.*"), one("152.0.6", "unaffected", lessThanOrEqual="*")]
    assert got(*mozilla) == [("140", "140.13"), (None, "152.0.6")]
    assert rows(mozilla[1:], [one("153", "unaffected", lessThanOrEqual="*")]) == []
    assert got(one("4.18.0-553.el8", "unaffected", lessThan="*", versionType="rpm")) == []    # Red Hat: paket adı yok
    assert got(one("5.0"), one("4.0", "unaffected")) == []                # açık girmeden önceki sürüm
    assert got(a("0", "2.0"), one("2.0", "unknown")) == []


def test_unsure_comparison_drops_the_value():
    assert got(a("1.0", "1.2.3-rc1")) == got(a("1.0", "2.0.0b2")) == got(a("1.0", "2.0-SNAPSHOT")) == []
    assert got(a("1.0", "1.2.3"), one("1.2.3-build7")) == []
    assert got(a("7.0.0-rc.1", "7.0.0")) == [("7.0.0-rc.1", "7.0.0")]
    assert got(a("9.18.0", "9.18.28"), a("9.18.11-S1", "9.18.28-S1")) == []
    assert got(a("0", "R81.20 Jumbo Take 99")) == got(a("0", "1:2.4")) == []
    assert got(a("0", "2.4.49_1")) == [(None, "2.4.49_1")]
    assert got(a("0", "2.4.49_1"), one("2.4.49")) == []
    assert got(a("21.4", "21.4R3-S5"), a("22.1", "22.1R3")) == [("21.4", "21.4R3-S5"), ("22.1", "22.1R3")]
    assert got(a("5.0", "5.06"), a("5.1", "5.6")) == []                   # 5.06 ondalık da olabilir
    assert got(a("0", "2.0"), one("all versions")) == []
    assert got(a("0", "2.0"), one("< 3.0")) == []


def test_start_equal_to_or_above_the_fix():
    assert got(a("137.0.7151.55", "137.0.7151.55")) == [(None, "137.0.7151.55")]  # Chrome, WPScan: "X öncesi"
    # CVE-2023-2533: "2.1.1" yazılsa 22.0.9 kullanan herkes kendini güvende sanır
    assert named("PaperCut", "PaperCut NG/MF", a("22.0.10", "2.1.1"), one("21.2.12", "unaffected"), one("20.1.8", "unaffected")) == []
    assert got(a("10.0.19043.0", "10.0.19041.3570")) == got(a("19.0.0", "16.0.10417.20207")) == []
    assert named("Microsoft", "Windows 8.1", a("6.3.0", "6.3.9600.20045"), a("6.3.0", "1.0.0.0")) == []
    assert named("Microsoft", "AspNetCore.OData", a("9.0.0", "7.8.1")) == []
    # Başlangıcın ürün adı olduğu bilinen Microsoft ürünleri
    assert named("Microsoft", "Microsoft Office 2019", a("19.0.0", "16.0.10417.20207")) == [(None, "16.0.10417.20207")]
    assert named("Microsoft", "Skype for Business Server 2019 CU8", a("2046.0", "7.0.2046.879")) == [(None, "7.0.2046.879")]
    assert named("Microsoft", "Windows Admin Center", a("1809.0", "2.8.1.6")) == [(None, "2.8.1.6")]
    assert named("Microsoft", "Windows Admin Center", a("1809.0", "2.7.4")) == [(None, "2.7.4")]
    assert named("Microsoft", "Windows Admin Center", a("2009.0", "2.7.4")) == []
    assert named("Microsoft", "Windows Subsystem for Linux (WSL2)", a("5.0.0.0", "2.7.8")) == []
    assert named("Acme", "Office", a("19.0.0", "16.0.10417.20207")) == []


def test_builds_counted_from_the_branch():
    p = {"versionType": "patch"}
    assert named("Citrix", "NetScaler ADC", a("14.1", "8.50", **p), a("13.1", "49.15", **p), a("13.1 FIPS and NDcPP", "37.164", **p)) \
        == [("14.1", "8.50"), ("13.1", "49.15"), ("13.1 FIPS and NDcPP", "37.164")]
    assert named("Cloud Software Group", "NetScaler ADC", a("13.1", "47.48", **p), a("14.1", "59.22", **p)) \
        == [("13.1", "47.48"), ("14.1", "59.22")]
    assert named("Citrix", "ADC", a("14.1", "43.56", **p), a("14.1", "47.48", **p)) == []    # aynı dal, iki farklı yapı
    assert named("Cloud Software Group", "Citrix StoreFront", a("2308 Current Release", "1", **p),
                 a("2311 Current Release", "0", **p)) == []                                  # CVE-2023-5914
    # Tür ve üretici birlikte tutmuyorsa sıradan aralıktır: 5.0 hâlâ etkileniyor
    assert got(a("1.0", "9.0"), a("2.0", "5.0")) == got(a("1.0", "9.0", **p), a("2.0", "5.0", **p)) == [("1.0", "9.0")]
    assert named("Citrix", "ADC", a("1.0", "9.0"), a("2.0", "5.0")) == [("1.0", "9.0")]


def test_windows_builds_of_different_systems():   # CVE-2021-26419, Internet Explorer 11
    assert got(a("1.0.0", "10.0.14393.4401"), a("1.0.0", "10.0.19041.982"), a("1.0.0", "6.1.7601.24597")) == []
    assert got(a("0", "10.0.17763.5122"), a("0", "10.0.17763.5100")) == [(None, "10.0.17763.5122")]
    assert got(a("0", "6.0.6.1"), a("0", "6.1.7.3")) == [(None, "6.1.7.3")]     # Rails: Windows yapısı değil
    # CVE-2021-26411: tek satır da olsa Windows yapısı başka Windows sürümleri için yanlıştır
    assert named("Microsoft", "Internet Explorer 11", a("1.0.0", "10.0.17134.2087")) == []
    assert named("Microsoft", "Internet Explorer 9", a("1.0.0", "6.0.6003.21192")) == []
    assert named("Microsoft", "Internet Explorer 11", a("11.0.0", "11.0.220")) == [("11.0.0", "11.0.220")]
    assert named("Microsoft", "Windows 10 Version 1803", a("10.0.17134.0", "10.0.17134.2087")) == [("10.0.17134.0", "10.0.17134.2087")]


def test_highest_only_is_reported():
    def flags(*v): return [i["highest_only"] for i in fixed_versions(aff(*v))["items"]]
    assert flags(a("0", "15.8.4"), a("0", "26.7.4"), a("0", "27.3")) == [True]
    assert flags(le("0", "7.8.11"), le("0", "9.0.0"), one("7.8.12", "unaffected"), one("9.0.1", "unaffected")) == [True]
    assert flags(a("0", "2.0")) == flags(a("2.0", "3.0"), a("3.0", "3.4")) == flags(a("1.0", "1.5"), a("2.0", "2.3")) == [False]
    assert flags(a("0", "2.0"), a("0", "2.0.0")) == [False]


@pytest.mark.parametrize("text", [
    "MK2 (V1.31.460 and prior)", "plugin through 1.31.460 lets", "up to and including 1.31.460.", "v1.31.460 and earlier",
    "versions 1.31.460 and below", "up to, and including, 1.31.460", "1.31.460 or lower", "1.30.X to 1.30.9, 1.31.X to 1.31.460, and 2.0", "1.31.460 and all prior versions",
    "through version 1.31.460, and 2.0 through 2.2"])
def test_description_says_still_affected(text):
    assert pairs(aff(a("0", "V1.31.460")), text) == []
    assert pairs(aff(a("0", "1.31.460"), a("2.0", "2.3")), text) == [("2.0", "2.3")]


@pytest.mark.parametrize("fixed, text", [
    ("R3.09.50", "CENTUM CS 3000 R3.09.50 and earlier"), ("3.09.50", "through R3.09.50"),               # CVE-2014-0781
    ("9.2.0.006", "affecting versions 5.1.3.001-9.2.0.006."), ("9.2", "versions 5.1 – 9.2"), ("9.2", "v5.1 - v9.2")])   # CVE-2023-2868
def test_description_prefix_and_hyphen_range(fixed, text):
    assert pairs(aff(a("0", fixed)), text) == []


@pytest.mark.parametrize("text", [
    "versions 5.1-9.2.1", "versions 5.1-9.2, fixed in 9.2", "versions 5.1-9.2 (exclusive)", "CVE-2023-9.2", "build 5-9.2", "9.2-9.5"])
def test_hyphen_that_is_not_a_range_to_the_fix(text):
    assert pairs(aff(a("0", "9.2")), text) == [(None, "9.2")]


@pytest.mark.parametrize("text", [
    None, "", 5, "before 2.3", "prior to 2.3", "through 2.3.2", "through 12.3", "through 2.31", "2.3.2 and earlier", "1.2.3 and earlier",
    "through 2.2, fixed in 2.3", "2.3 and later", "through 2.3-rc1", "up to 2.3 (exclusive)", "through 2.3 (excluding)",
    "2.2.x prior to 2.3, and older unsupported versions", "free before 2.3, pro through 2.3", "up to 2.3 and 1.0 up to 1.4",
    "through 2.3. This was patched in versions 2.3 and 3.0", "from 2.0 through 2.3 beta 2", "2.2 and prior to 2.3", "2.3 and prior to 2.5 are safe"])
def test_description_about_another_version(text):
    assert pairs(aff(a("0", "2.3")), text) == [(None, "2.3")]


def test_description_scan_is_linear():
    for text in ("through " * 100_000, "1.1-" * 100_000, "1.1-2.2 " * 60_000, "1.1 " + "- " * 200_000, "1." * 200_000, "2.3 and " * 100_000, "2.3" + " " * 500_000 + "and earlier", "9" * 500_000,
                 "".join(f"through {i}.1, before {i}.2 " for i in range(20_000))):
        t = time.perf_counter()
        pairs(aff(a("0", "2.3.9")), text)
        assert time.perf_counter() - t < 1


def test_same_product_in_several_rows():
    assert rows([a("0", "16.6")], [a("0", "15.7")]) == []                 # platform farkı olabilir: hangisi bilinmiyor
    assert rows([a("0", "16.6")], [le("0", "15.7")]) == []
    assert rows([a("0", "16.6")], [a("0", "16.6")]) == [(None, "16.6")]
    assert rows([a("2.6.0", "2.21.10")], [a("3.0.0", "3.1.10")]) == [("2.6.0", "2.21.10"), ("3.0.0", "3.1.10")]
    assert rows([a("0", "2.0")], [one("n/a")]) == []
    assert rows([a("5.10", "5.10.200")], [a("1da177e4c3f4", "0123456789abcdef0123", versionType="git")]) \
        == [("5.10", "5.10.200")]
    r = fixed_versions([x | {"product": n} for n, v in (("iOS", "16.6"), ("macOS", "13.5")) for x in aff(a("0", v))])
    assert [(i["product"], i["versions"][0]["fixed"]) for i in r["items"]] == [("iOS", "16.6"), ("macOS", "13.5")]


@pytest.mark.parametrize("versions", [
    None, "", "{", "null", "1", '"x"', "{}", "[1, null, []]", "[" * 100_000, '[{"status": "affected"}]',
    '[{"status": ["affected"], "version": {}, "lessThan": [1], "changes": 5}]',
    '[{"status": "affected", "version": "1", "changes": [1, {"at": {}, "status": []}]}]',
    '[{"status": "affected", "version": 1e999, "lessThan": NaN}]'])
def test_malformed_record_is_empty(versions):
    assert fixed_versions([{"vendor": "V", "product": "P", "versions": versions}]) == {"items": [], "more_products": 0}


def test_spelling_variants_are_one_product():   # CVE-2026-34336
    def r(*v): return fixed_versions([{"vendor": n, "product": p, "versions": json.dumps([a("10.0", e)])} for n, p, e in v])["items"]
    assert r(("Microsoft", "Windows 11 version 23H2", "10.0.5"), ("Microsoft", "Windows 11 Version 23H2", "10.0.7")) == []
    same = r(("Microsoft", " Windows 11 version  23H2", "10.0.5"), ("MICROSOFT", "Windows 11 Version 23H2", "10.0.5"))
    assert [(i["vendor"], i["product"]) for i in same] == [("Microsoft", "Windows 11 version  23H2")]


def test_text_that_is_not_unicode():
    # Kayıttaki yarım Unicode karakteri ("\\ud800") yanıta yazılamaz: okunamayan sürüm ya da ad sayılır
    assert got(a("13.1 \ud800", "37.1")) == [(None, "37.1")]
    assert got(a("1.0", "2.0\ud800")) == []
    p = {"versionType": "patch"}
    assert named("Citrix", "ADC", a("13.1 \ud800", "37.1", **p), a("14.1", "8.50", **p)) == [("14.1", "8.50")]
    assert fixed_versions([{"vendor": "V\ud800", "product": "P", "versions": json.dumps([a("0", "2.0")])}])["items"][0]["vendor"] is None


def test_detail_endpoint_survives_broken_unicode(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from api import app as appmod
    from core import db
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "h.db")
    monkeypatch.setattr(appmod.limiter, "limit", 0)     # ortak istek sınırından sonraki testlerin payını yemesin
    conn = db.connect()
    conn.execute("INSERT INTO vulns(cve_id, first_seen, e_level, description) VALUES ('CVE-2025-1002', '2026-01-01', 3,"
                 " 'Affects 9.9 and earlier')")
    for product, versions in (("P", [a("13.1 \ud800", "37.1")]), ("Q", [a("0", "9.9")])):
        conn.execute("INSERT INTO affected VALUES ('CVE-2025-1002', 'Citrix', ?, ?, '[]')", (product, json.dumps(versions)))
    conn.execute("INSERT INTO poc_repos(cve_id, url, verdict, reasons) VALUES ('CVE-2025-1002', 'https://github.com/a/b',"
                 " 'supheli', ?)", (json.dumps(["dosya: x\ud800.exe"]),))
    conn.commit()
    conn.close()
    r = TestClient(appmod.app, raise_server_exceptions=False).get("/api/vulns/CVE-2025-1002")
    assert r.status_code == 200
    assert [(i["product"], i["versions"]) for i in r.json()["fixed_versions"]["items"]] == [("P", [{"branch": None, "fixed": "37.1"}])]
    assert r.json()["poc_repos"][0]["reasons"] == ["dosya: x?.exe"]


def test_health_and_scan_survive_broken_unicode(monkeypatch):
    """Kendi durum koduyla dönen iki uç da varsayılan yanıt sınıfıyla aynı güvenceyi taşır."""
    import importlib
    from fastapi.testclient import TestClient
    from api import app as appmod
    from api.routes import admin, system
    monkeypatch.setenv("HEIMDAL_PUBLIC", "0")
    appmod = importlib.reload(appmod)         # önceki bir test uygulamayı herkese açık modda bırakmış olabilir
    monkeypatch.setattr(appmod.limiter, "limit", 0)
    monkeypatch.setattr(system, "health_state", lambda *_: {"ok": False, "last_error": "x\ud800"})
    monkeypatch.setattr(admin, "_require_local", lambda request: None)
    monkeypatch.setenv("HEIMDAL_SCANNER", "1")
    monkeypatch.setattr(appmod.app.state, "scanner", type("S", (), {
        "trigger": lambda self: False, "status": lambda self: {"last_error": "x\ud800"}})())
    c = TestClient(appmod.app, raise_server_exceptions=False)
    for r, code in ((c.get("/api/health"), 503), (c.post("/api/scan", headers={"X-Heimdal": "1"}), 409)):
        assert (r.status_code, r.json()["last_error"]) == (code, "x?")


def test_many_large_products_stay_cheap():
    big = json.dumps([a(f"{j}.0", f"{j}.5") for j in range(1, 199)])
    t = time.perf_counter()
    r = fixed_versions([{"vendor": "V", "product": f"P{i}", "versions": big} for i in range(50)])
    assert time.perf_counter() - t < 1                                    # ölçülen: 0,2 sn altı; yavaş makineye pay
    assert r["items"] and len(r["items"]) + r["more_products"] == 50      # bakılmayan ürün "daha var" sayılır


def test_malformed_rows_and_long_text():
    empty = {"items": [], "more_products": 0}
    assert fixed_versions(None) == fixed_versions([None, 3, {}]) == empty
    r = fixed_versions([{"vendor": "V" * 5000, "product": ["x"], "versions": json.dumps([a("0", 25)])}])["items"][0]
    assert len(r["vendor"]) <= 200 and r["product"] is None and r["versions"] == [{"branch": None, "fixed": "25"}]
    assert got(a("1." + "0" * 60 + "1", "2.0")) == [(None, "2.0")]        # okunamayacak kadar uzun başlangıç dal olmaz
    # Aşırı büyük kayıt sunucuyu oyalamaz
    assert got(*(a(f"{i}.0", f"{i}.5") for i in range(1, 5000))) == []
    assert got(a("1.0", "9.0", **fixed_at(*(f"2.{i}" for i in range(5000))))) == []


@pytest.mark.parametrize("text,gone,kept", [
    ("kernel 2.6.32-754.35.1.el6 and earlier", ["2.6.32-754.35.1.el6"], "2.6.32-754.35.2.el6"),
    ("versions 7.0.2-12.5 and earlier", ["7.0.2-12.5", "12.5"], "7.0.2-12.6"),        # sürüm eki mi aralık mı belirsiz: ikisi de
    ("affecting versions 5.1.3.001-9.2.0.006.", ["9.2.0.006"], "5.1.3.001"),
])
def test_hyphen_in_still_affected_version(text, gone, kept):
    def shown(v):
        rows = [{"vendor": "A", "product": "B", "versions": json.dumps([{"version": "0", "lessThan": v, "status": "affected"}])}]
        return bool(fixed_versions(rows, text)["items"])
    assert not any(map(shown, gone)) and shown(kept)
