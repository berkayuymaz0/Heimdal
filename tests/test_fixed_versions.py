"""Düzeltildiği sürüm: dal bilgisi, hâlâ etkilenen ve sürüm olmayan değerlerin elenmesi. Yanlış bir düzeltme sürümü
kullanıcıya güvende olduğunu söyler; emin olunamayan her değer boş bırakılır."""
import json

import pytest

from api.routes.vulns import fixed_versions


def aff(*v): return [{"vendor": "V", "product": "P", "versions": json.dumps(list(v))}]
def a(ver, lt, **k): return {"status": "affected", "version": ver, "lessThan": lt} | k
def le(ver, lte, **k): return {"status": "affected", "version": ver, "lessThanOrEqual": lte} | k
def one(ver, status="affected", **k): return {"status": status, "version": ver} | k
def fixed_at(*at): return {"changes": [{"at": x, "status": "unaffected"} for x in at]}


def pairs(affected):
    r = fixed_versions(affected)["items"]
    return [(x["branch"], x["fixed"]) for x in r[0]["versions"]] if r else []


def got(*v): return pairs(aff(*v))
def rows(*r): return pairs([x for v in r for x in aff(*v)])


def test_keep_branch():
    assert got(a("14.1", "43.56"), a("13.1", "58.32")) == [("14.1", "43.56"), ("13.1", "58.32")]


def test_wildcard_branch_name():
    assert got(a("8.2.*", "8.2.35"), a("8.3.x", "8.3.36")) == [("8.2", "8.2.35"), ("8.3", "8.3.36")]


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
    assert got(a("19.0.0", "16.0.10417.20207")) == [(None, "16.0.10417.20207")]   # 19: ürün adı, sürüm değil
    assert got(a("10.0.19043.0", "10.0.19041.3570")) == []                       # aynı dizide ters: kayıt hatalı


def test_builds_counted_from_the_branch():
    p = {"versionType": "patch"}
    assert got(a("14.1", "8.50", **p), a("13.1", "49.15", **p), a("13.1 FIPS and NDcPP", "37.164", **p)) \
        == [("14.1", "8.50"), ("13.1", "49.15"), ("13.1 FIPS and NDcPP", "37.164")]
    assert got(a("13.1", "47.48", **p), a("14.1", "59.22", **p)) == [("13.1", "47.48"), ("14.1", "59.22")]
    assert got(a("14.1", "43.56", **p), a("14.1", "47.48", **p)) == []    # aynı dal, iki farklı yapı
    # Sıralı sürüm türünde iç içe aralık dal yapısı değildir
    s = {"versionType": "semver"}
    assert got(a("1.0", "8.0", **s), a("2.0", "5.0", **s)) == [("1.0", "8.0")]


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


def test_malformed_rows_and_long_text():
    empty = {"items": [], "more_products": 0}
    assert fixed_versions(None) == fixed_versions([None, 3, {}]) == empty
    r = fixed_versions([{"vendor": "V" * 5000, "product": ["x"], "versions": json.dumps([a("0", 25)])}])["items"][0]
    assert len(r["vendor"]) <= 200 and r["product"] is None and r["versions"] == [{"branch": None, "fixed": "25"}]
    assert got(a("1." + "0" * 60 + "1", "2.0")) == [(None, "2.0")]        # okunamayacak kadar uzun başlangıç dal olmaz
    # Aşırı büyük kayıt sunucuyu oyalamaz
    assert got(*(a(f"{i}.0", f"{i}.5") for i in range(1, 5000))) == []
    assert got(a("1.0", "9.0", **fixed_at(*(f"2.{i}" for i in range(5000))))) == []
