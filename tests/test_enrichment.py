"""CVE kaydı ile NVD birbirini tamamlar: üretici/ürün çifti, CVSS'in kaynağı, NVD penceresi ve tek CVE sorguları (ağ yok)."""
from datetime import datetime, timedelta, timezone

import pytest
import requests

from collectors import nvd
from collectors.cvelist import parse_record, store_parsed
from core import db
from core.exploitability import recompute
from tests.test_integrity import CVE, _rec, dbx, level, state  # noqa: F401

NA = [{"vendor": "n/a", "product": "n/a"}]


def row(c, cve=CVE):
    return c.execute("SELECT * FROM vulns WHERE cve_id=?", (cve,)).fetchone()


def pair(c, cve=CVE):
    return row(c, cve)["vendor"], row(c, cve)["product"]


def score(c, cve=CVE):
    r = row(c, cve)
    return r["cvss"], r["cvss_vector"], r["cvss_source"]


def rec(cna=None, adp=None, cna_score=None, adp_score=None):
    """cna/adp: affected listesi; *_score: (puan, vektör)."""
    r = _rec(CVE)
    for c, affected, s in ((r["containers"]["cna"], cna, cna_score), (r["containers"]["adp"][0], adp, adp_score)):
        if affected is not None:
            c["affected"] = [dict(zip(("vendor", "product"), a)) if isinstance(a, tuple) else a for a in affected]
        if s:
            c.setdefault("metrics", []).append({"cvssV3_1": {"baseScore": s[0], "vectorString": s[1]}})
    return r


def store(c, *a, **kw):
    store_parsed(c, parse_record(rec(*a, **kw)))


def nvd_item(cve=CVE, score=None, vector=None, cpe=None):
    metrics = {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score, "vectorString": vector}}]} if score else {}
    conf = [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": f"cpe:2.3:a:{cpe}:*:*:*"}]}]}] if cpe else []
    return {"cve": {"id": cve, "metrics": metrics, "configurations": conf}}


# ---------------- Üretici ve ürün ----------------

def test_reread_na_vendor_keeps_nvd_value(dbx):  # noqa: F811
    store_parsed(dbx, parse_record(_rec(CVE)))
    dbx.execute("UPDATE vulns SET vendor='apache', product='http server'")
    store(dbx, cna=NA)
    assert pair(dbx) == ("apache", "http server")


def test_vendor_falls_back_to_adp():
    p = parse_record(rec(cna=NA, adp=[("acme", "gw")]))
    assert (p["vendor"], p["product"]) == ("acme", "gw")


@pytest.mark.parametrize("cna,adp,want", [
    ([(" N/A ", "Unspecified"), ("Acme", "GW")], None, ("Acme", "GW")),          # ilk dolu çift
    ([("n/a", "Android")], [("google", "android")], ("google", "android")),      # kapsayıcılar karışmaz
    ([("Acme", "n/a")], [("n/a", "gw")], ("Acme", None)),
    ([("n/a", "Android")], [("google", "-")], ("google", None)),
    ([("n/a", "Android")], None, (None, "Android")),
    ([("Acme", "NA Gateway")], None, ("Acme", "NA Gateway")),                    # daha uzun metin yer tutucu değildir
    ([("Unknown Worlds", "n/a pass")], None, ("Unknown Worlds", "n/a pass")),
    ([("Acme", "GW")], [("other", "x")], ("Acme", "GW")),
    ([(None, "UNKNOWN"), ("-", "")], [("NA", None)], (None, None)),
    ([], [], (None, None)),
])
def test_vendor_and_product_are_a_pair(cna, adp, want):
    p = parse_record(rec(cna=cna, adp=adp))
    assert (p["vendor"], p["product"]) == want


@pytest.mark.parametrize("stored,cna,want", [
    (("apache", "http server"), ("Apache", "HTTP Server"), ("Apache", "HTTP Server")),   # kayıt daha yetkili
    (("google", "android"), ("n/a", "Android"), ("google", "android")),                  # yarım çift dolu çifti bozmaz
    (("Microsoft", None), ("n/a", "Windows"), ("Microsoft", None)),
    (("n/a", "eski"), ("n/a", "yeni"), (None, "yeni")),
    (("n/a", "n/a"), ("n/a", "n/a"), (None, None)),                                      # yer tutucu saklanmaz
])
def test_record_overwrites_only_with_at_least_as_much(dbx, stored, cna, want):  # noqa: F811
    db.ensure_vuln(dbx, CVE)
    dbx.execute("UPDATE vulns SET vendor=?, product=?", stored)
    store(dbx, cna=[cna])
    assert pair(dbx) == want


@pytest.mark.parametrize("stored,cpe,want", [
    (("n/a", "Android"), "google:android", ("google", "android")),
    ((" Unspecified ", None), "acme:gw", ("acme", "gw")),
    (("n/a", "Android"), "google:*", ("n/a", "Android")),
    (("Acme", None), "acme:gw", ("Acme", "gw")),
    (("Acme", None), "other:gw", ("Acme", None)),
    (("Acme", "X"), "acme:gw", ("Acme", "X")),
    (("n/a", "n/a"), r"n\/a:n\/a", ("n/a", "n/a")),
])
def test_nvd_fills_product_as_a_pair(dbx, stored, cpe, want):  # noqa: F811
    db.ensure_vuln(dbx, CVE)
    dbx.execute("UPDATE vulns SET vendor=?, product=?", stored)
    changed = nvd.fill_missing(dbx, [nvd_item(cpe=cpe)])
    assert pair(dbx) == want and changed == (stored != want)


# ---------------- CVSS ----------------

def test_cvss_and_vector_updated_together(dbx):  # noqa: F811
    store_parsed(dbx, parse_record(_rec(CVE)))
    dbx.execute("UPDATE vulns SET cvss=9.8, cvss_vector='CVSS:3.1/AV:N', cvss_source='nvd'")
    store(dbx, cna_score=(4.3, None))
    assert score(dbx) == (4.3, None, "cna")


def test_cna_score_is_preferred_over_adp(dbx):  # noqa: F811
    store(dbx, cna_score=(5.0, "C"), adp_score=(9.0, "A"))
    assert score(dbx) == (5.0, "C", "cna")
    store(dbx, adp_score=(9.0, "A"))
    assert score(dbx) == (9.0, "A", "adp")


@pytest.mark.parametrize("source", ["cna", "adp"])
def test_withdrawn_record_score_is_dropped_and_nvd_fills(dbx, source):  # noqa: F811
    store(dbx, cna_score=(5.0, "C"))
    dbx.execute("UPDATE vulns SET cvss_source=?", (source,))
    store(dbx)
    assert score(dbx) == (None, None, None)
    assert nvd.fill_missing(dbx, [nvd_item(score=7.5, vector="N")]) == 1
    assert score(dbx) == (7.5, "N", "nvd")
    store(dbx)                                                            # kayıtta hâlâ puan yok: NVD'ninki kalır
    assert score(dbx) == (7.5, "N", "nvd")


def test_old_score_of_unknown_source_is_kept_as_nvd(dbx):  # noqa: F811
    """Eski sürüm NVD'den aldığı puanın kaynağını yazmıyordu: kayıtta puan yoksa puan NVD'nindir, silinmez."""
    store(dbx)
    dbx.execute("UPDATE vulns SET cvss=9.8, cvss_vector='V', cvss_source=NULL")
    store(dbx)
    assert score(dbx) == (9.8, "V", "nvd")
    assert nvd.fill_missing(dbx, [nvd_item(score=5.0, vector="N")]) == 1
    store(dbx)
    assert score(dbx) == (5.0, "N", "nvd")
    dbx.execute("UPDATE vulns SET cvss_source=NULL")
    store(dbx, cna_score=(4.0, "C"))                                      # kayıtta puan varsa kaydınki geçerli
    assert score(dbx) == (4.0, "C", "cna")


def test_nvd_correction_updates_nvd_score(dbx):  # noqa: F811
    db.ensure_vuln(dbx, CVE)
    nvd.fill_missing(dbx, [nvd_item(score=9.8, vector="A")])
    assert nvd.fill_missing(dbx, [nvd_item(score=9.8, vector="A")]) == 0
    assert nvd.fill_missing(dbx, [nvd_item(score=5.0)]) == 1
    assert score(dbx) == (5.0, None, "nvd")                               # eski vektör yeni puanın yanında kalmaz
    nvd.fill_missing(dbx, [{"cve": {"id": CVE}}])                         # metrics alanı yok: puan çekilmiş sayılmaz
    assert score(dbx) == (5.0, None, "nvd")
    nvd.fill_missing(dbx, [nvd_item()])
    assert score(dbx) == (None, None, None)
    for source in ("cna", "adp", None):
        dbx.execute("UPDATE vulns SET cvss=4.0, cvss_vector=NULL, cvss_source=?", (source,))
        assert nvd.fill_missing(dbx, [nvd_item(score=9.8, vector="A")]) == nvd.fill_missing(dbx, [nvd_item()]) == 0
        assert score(dbx) == (4.0, None, source)


@pytest.mark.parametrize("source", ["cna", "adp", "nvd", None])
def test_nvd_fills_row_without_score_whatever_its_source(dbx, source):  # noqa: F811
    db.ensure_vuln(dbx, CVE)
    dbx.execute("UPDATE vulns SET cvss_vector='eski', cvss_source=?", (source,))
    nvd.fill_missing(dbx, [nvd_item(score=9.8)])
    assert score(dbx) == (9.8, None, "nvd")


# ---------------- NVD penceresi ----------------

NOW = datetime.now(timezone.utc).replace(microsecond=0)


def ts(**ago):
    return (NOW - timedelta(**ago)).strftime(nvd.FMT)


class FakeNvd:
    """NVD'nin cevapları: pencere/tam tarama için `items`, tek CVE için `single`. İstek sırasında yazma kilidi açık olmamalı."""

    def __init__(self, conn, items=(), single=()):
        self.conn, self.items, self.single, self.asked = conn, list(items), {i["cve"]["id"]: i for i in single}, []
        self.before = lambda n, params: None

    def __call__(self, url, params, **kw):
        assert not self.conn.in_transaction
        self.asked.append(params)
        answer = self.before(len(self.asked), params)
        if answer is None:
            if "cveId" in params:
                found = [i for i in [self.single.get(params["cveId"])] if i]
                answer = {"totalResults": len(found), "vulnerabilities": found}
            else:
                at = params["startIndex"]
                answer = {"totalResults": len(self.items), "vulnerabilities": self.items[at:at + params["resultsPerPage"]]}
        return type("R", (), {"json": lambda self: answer})()

    @property
    def starts(self):
        return [a["startIndex"] for a in self.asked if "startIndex" in a]

    @property
    def cves(self):
        return [a["cveId"] for a in self.asked if "cveId" in a]


@pytest.fixture
def api(dbx, monkeypatch):  # noqa: F811
    f = FakeNvd(dbx)
    f.slept = []
    monkeypatch.setattr(nvd.http, "get", f)
    monkeypatch.setattr(nvd.time, "sleep", f.slept.append)
    monkeypatch.setattr(nvd.settings, "get", lambda k: None)
    return f


def set_state(conn, *keys):
    conn.execute("DELETE FROM feed_items WHERE source='nvd'")
    conn.executemany("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('nvd', ?, ?)", [(k, db.now()) for k in keys])
    conn.commit()


def keys(conn, prefix=""):
    return sorted(r[0] for r in conn.execute("SELECT item_key FROM feed_items WHERE source='nvd'") if r[0].startswith(prefix))


def many(n, first=1):
    return [nvd_item(f"CVE-2025-{100000 + i}", 5.0) for i in range(first, first + n)]


def run(conn, budget=20):
    c = nvd.NvdCollector()
    c.pages_per_run = budget
    return c.run(conn)


def since(conn):
    return datetime.strptime(keys(conn, "since:")[0][6:], nvd.FMT).replace(tzinfo=timezone.utc)


class FrozenClock(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW


def test_nvd_incremental_resumes_after_budget(dbx, api, monkeypatch):  # noqa: F811
    monkeypatch.setattr(nvd, "datetime", FrozenClock)       # iki tur arasında saniye değişirse sıradaki pencere de okunur
    set_state(dbx, f"since:{ts(days=1)}")
    api.items = many(5000)
    assert run(dbx, 2)["status"] == "ok"
    first = api.asked[0]
    assert api.starts == [0, 2000]
    assert keys(dbx, "window:") == [f"window:{first['lastModStartDate']}|{first['lastModEndDate']}|4000"]
    assert keys(dbx, "since:") == [f"since:{ts(days=1)}"]                 # pencere bitmeden ilerlemez
    run(dbx, 2)
    assert api.starts[2] == 4000
    assert (api.asked[2]["lastModStartDate"], api.asked[2]["lastModEndDate"]) == (first["lastModStartDate"], first["lastModEndDate"])
    assert since(dbx) >= NOW and keys(dbx, "window") == []


def test_nvd_window_is_at_most_120_days_and_catches_up(dbx, api):  # noqa: F811
    set_state(dbx, f"since:{ts(days=300)}")
    run(dbx)
    spans = [(datetime.strptime(a["lastModStartDate"], nvd.FMT), datetime.strptime(a["lastModEndDate"], nvd.FMT)) for a in api.asked]
    assert len(spans) == 3 and all(b - a <= timedelta(days=120) for a, b in spans)
    assert all(later[0] <= earlier[1] for earlier, later in zip(spans, spans[1:]))
    assert spans[0][0] <= (NOW - timedelta(days=300)).replace(tzinfo=None) and since(dbx) >= NOW


@pytest.mark.parametrize("answer", [
    requests.ConnectionError("yok"), {}, {"message": "bakım"}, [], {"totalResults": 5000}, {"totalResults": 5000, "vulnerabilities": []},
    {"totalResults": None, "vulnerabilities": []}])
def test_nvd_window_never_passes_a_failed_page(dbx, api, answer):  # noqa: F811
    set_state(dbx, f"since:{ts(days=1)}")
    api.items = many(5000)

    def before(n, params):
        if n == 2 and isinstance(answer, Exception):
            raise answer
        return answer if n == 2 else None
    api.before = before
    assert run(dbx)["status"] == "error" and state(dbx, "nvd")["status"] == "error"
    assert keys(dbx, "window:")[0].endswith("|2000") and keys(dbx, "since:") == [f"since:{ts(days=1)}"]
    assert run(dbx)["status"] == "ok"
    assert api.starts[:4] == [0, 2000, 2000, 4000]                        # kaldığı yerden


def test_nvd_short_page_is_not_skipped_over(dbx, api):  # noqa: F811
    set_state(dbx, f"since:{ts(days=1)}")
    api.items = many(3000)
    api.before = lambda n, p: {"totalResults": 3000, "vulnerabilities": api.items[:500]} if n == 1 else None
    run(dbx)
    assert api.starts == [0, 500, 2500]


@pytest.mark.parametrize("budget", [20, 1])
@pytest.mark.parametrize("change", ["front", "end", "leaves"])
def test_nvd_list_changing_while_paging_skips_nothing(dbx, api, change, budget):  # noqa: F811
    set_state(dbx, f"since:{ts(days=1)}")
    api.items = many(5000)
    extra = many(3, first=9000)
    want = {i["cve"]["id"] for i in api.items} | ({i["cve"]["id"] for i in extra} if change != "leaves" else set())
    got = set()

    def before(n, params):
        if n == 2:
            api.items = {"front": extra + api.items, "end": api.items + extra, "leaves": api.items[700:]}[change]
        at = params["startIndex"]
        got.update(i["cve"]["id"] for i in api.items[at:at + nvd.PAGE])
    api.before = before
    for _ in range(12):
        run(dbx, budget)
        if not keys(dbx, "window"):
            break
    assert got == want and since(dbx) >= NOW


def test_nvd_unstable_total_does_not_stall_window(dbx, api):  # noqa: F811
    """Toplamı her cevapta değişen sunucu pencereyi sonsuza dek başa döndürmez."""
    set_state(dbx, f"since:{ts(days=1)}")
    api.items = many(5000)
    api.before = lambda n, p: {"totalResults": 5000 - n % 2 * 3, "vulnerabilities": api.items[p["startIndex"]:][:nvd.PAGE]}
    run(dbx)
    assert since(dbx) >= NOW and len(api.asked) < 10


@pytest.mark.parametrize("window", [
    "x", "|", "a|b|c", f"{ts(days=2)}|{ts(days=1)}", f"{ts(days=2)}|{ts(days=1)}|-5", f"{ts(days=2)}|{ts(days=1)}|x",
    f"{ts(days=1)}|{ts(days=2)}|0", f"{ts(days=400)}|{ts(hours=1)}|2000",
    f"{ts(hours=5)}|{ts(hours=1)}|2000", f"{ts(days=9)}|{ts(days=8)}|2000"])
def test_nvd_malformed_window_restarts_from_since(dbx, api, window):  # noqa: F811
    set_state(dbx, f"since:{ts(days=1)}", f"window:{window}")
    assert run(dbx)["status"] == "ok"
    assert api.starts == [0] and api.asked[0]["lastModStartDate"] == ts(days=1, minutes=10)
    assert since(dbx) >= NOW and keys(dbx, "window") == []


@pytest.mark.parametrize("states,starts", [
    ([], [0, 2000]), (["since:bozuk"], [0, 2000]), (["since:2999-01-01T00:00:00.000Z"], [0, 2000]),
    ([f"started:{ts(days=1)}", "cursor:2000"], [2000]),                   # eski sürümün yarım taraması sürer
    (["started:bozuk", "cursor:2000"], [0, 2000]), (["cursor:2000"], [0, 2000]),
    ([f"started:{ts(days=1)}", "cursor:bozuk"], [0, 2000]),
    ([f"since:{ts(days=1)}", "cursor:bozuk"], [0, 2000])])
def test_nvd_full_scan_state(dbx, api, states, starts):  # noqa: F811
    set_state(dbx, *states)
    api.items = many(2500)
    assert run(dbx)["status"] == "ok"
    assert api.starts == starts and all("lastModStartDate" not in a for a in api.asked)
    kept = [s for s in states if s == f"since:{ts(days=1)}"]
    started = [f"since:{s[8:]}" for s in states if s == f"started:{ts(days=1)}" and "cursor:2000" in states]
    assert keys(dbx, "cursor:") == keys(dbx, "started:") == [] and len(keys(dbx, "since:")) == 1
    if kept or started:
        assert keys(dbx, "since:") == (kept or started)
    else:
        assert since(dbx) >= NOW


@pytest.mark.parametrize("budget", [20, 1])
def test_nvd_full_scan_steps_back_when_list_shrinks(dbx, api, budget):  # noqa: F811
    set_state(dbx, f"since:{ts(days=1)}", "cursor:0")
    api.items = many(5000)
    want, got = {i["cve"]["id"] for i in api.items}, set()

    def before(n, params):
        if n == 2:
            api.items = api.items[700:]                                   # okunmuş sayfadan çıkanlar sonrakileri öne kaydırır
        got.update(i["cve"]["id"] for i in api.items[params["startIndex"]:][:nvd.PAGE])
    api.before = before
    for _ in range(12):
        run(dbx, budget)
        if not keys(dbx, "cursor"):
            break
    assert got == want and keys(dbx, "cursor") == []
    assert all("lastModStartDate" not in a for a in api.asked)


def test_nvd_full_scan_stops_at_failed_page(dbx, api):  # noqa: F811
    set_state(dbx)
    api.items = many(5000)
    api.before = lambda n, p: {} if n == 2 else None
    assert run(dbx)["status"] == "error" and keys(dbx, "cursor:") == ["cursor:2000"]


# ---------------- Tek CVE sorguları ----------------

def track(conn, *cves, e=0, **fields):
    for c in cves:
        db.ensure_vuln(conn, c)
        conn.execute("UPDATE vulns SET e_level=? WHERE cve_id=?", (e, c))
        for k, v in fields.items():
            conn.execute(f"UPDATE vulns SET {k}=? WHERE cve_id=?", (v, c))
    conn.commit()


def test_nvd_fills_cve_tracked_after_full_scan(dbx, api):  # noqa: F811
    set_state(dbx, f"since:{ts(hours=2)}")
    track(dbx, CVE)
    track(dbx, "CVE-2026-1001", "CVE-2026-1002")
    api.single = {CVE: nvd_item(score=9.8, vector="V", cpe="acme:gw")}
    assert run(dbx)["records"] == 1
    assert score(dbx) == (9.8, "V", "nvd") and pair(dbx) == ("acme", "gw")
    assert sorted(api.cves) == [CVE, "CVE-2026-1001", "CVE-2026-1002"]    # boş cevap da cevaptır
    assert keys(dbx, "tried:") == [f"tried:{c}" for c in sorted(api.cves)]
    api.asked.clear()
    run(dbx)
    assert api.cves == []
    dbx.execute("UPDATE feed_items SET seen_at=? WHERE item_key LIKE 'tried:%'",
                ((NOW - timedelta(days=31)).strftime("%Y-%m-%dT%H:%M:%SZ"),))
    dbx.commit()
    run(dbx)
    assert sorted(api.cves) == ["CVE-2026-1001", "CVE-2026-1002"]         # tamamlanan yeniden sorulmaz
    assert keys(dbx, "tried:") == ["tried:CVE-2026-1001", "tried:CVE-2026-1002"]


@pytest.mark.parametrize("key,want,pause", [(None, 10, 6.0), ("k", 30, 0.6)])
def test_nvd_single_queries_take_half_the_budget_e3_first(dbx, api, monkeypatch, key, want, pause):  # noqa: F811
    monkeypatch.setattr(nvd.settings, "get", lambda k: key)
    set_state(dbx, f"since:{ts(hours=2)}")
    levels = {f"CVE-2026-{2000 + i}": i % 4 for i in range(80)}
    for c, e in levels.items():
        track(dbx, c, e=e)
    run(dbx)
    asked = [levels[c] for c in api.cves]
    assert len(asked) == want and asked == sorted(asked, reverse=True) and asked[:10] == [3] * 10
    assert len(api.slept) == len(api.asked) and min(api.slept) >= pause


def test_nvd_single_queries_do_not_starve_or_block_window(dbx, api):  # noqa: F811
    set_state(dbx, f"since:{ts(days=1)}")
    track(dbx, *(f"CVE-2026-{2000 + i}" for i in range(30)))
    api.items = many(30000)
    run(dbx, 10)
    assert len(api.starts) == 5 and len(api.cves) == 5


def test_nvd_single_queries_wait_for_full_scan(dbx, api):  # noqa: F811
    set_state(dbx)
    track(dbx, CVE)
    api.items = many(5000)
    run(dbx, 2)
    assert api.cves == [] and api.starts == [0, 2000]


def test_nvd_single_query_only_for_incomplete_listed_cves(dbx, api):  # noqa: F811
    set_state(dbx, f"since:{ts(hours=2)}")
    track(dbx, "CVE-2026-3000", vendor="Acme", product="GW", cvss=5.0)
    track(dbx, "CVE-2026-3001", vendor=" Unknown", product="GW", cvss=5.0)
    track(dbx, "CVE-2026-3002", vendor="Acme", product="GW")
    track(dbx, "CVE-2026-3003", record_status="rejected")
    track(dbx, "CVE-2026-3004", record_status="missing")
    run(dbx)
    assert sorted(api.cves) == ["CVE-2026-3001", "CVE-2026-3002"]


def test_nvd_failed_single_query_is_not_marked(dbx, api):  # noqa: F811
    set_state(dbx, f"since:{ts(hours=2)}")
    track(dbx, CVE, e=3)
    track(dbx, "CVE-2026-1001")

    def before(n, params):
        if params.get("cveId") == CVE:
            raise http_error(404)
    api.before = before
    assert run(dbx)["status"] == "ok"                                     # tek bozuk kayıt diğerlerini durdurmaz
    assert keys(dbx, "tried:") == ["tried:CVE-2026-1001"] and "1 sorgu" in state(dbx, "nvd")["message"]
    dbx.execute("DELETE FROM feed_items WHERE item_key LIKE 'refused:%'")
    dbx.commit()
    assert run(dbx)["status"] == "warn"                                   # hiçbiri cevaplanmadı
    dbx.execute("DELETE FROM feed_items WHERE item_key LIKE 'refused:%'")
    dbx.commit()
    api.before = lambda n, p: {} if "cveId" in p else None                # biçimi bozuk cevap da cevap değildir
    run(dbx)
    assert keys(dbx, "tried:") == ["tried:CVE-2026-1001"]


def http_error(status):
    return requests.HTTPError(str(status), response=type("R", (), {"status_code": status})())


@pytest.mark.parametrize("bad", [400, 404, "biçim"])
def test_nvd_refused_cves_do_not_block_the_queue(dbx, api, bad):  # noqa: F811
    set_state(dbx, f"since:{ts(hours=2)}")
    poison = {f"CVE-2026-{2000 + i}" for i in range(4)}
    track(dbx, *poison, e=3)
    track(dbx, *(f"CVE-2026-{3000 + i}" for i in range(20)))

    def before(n, params):
        if params.get("cveId") in poison:
            if bad == "biçim":
                return {"message": "x"}
            raise http_error(bad)
    api.before = before
    assert run(dbx)["status"] == "ok" and len(api.cves) == 10
    assert keys(dbx, "refused:") == sorted(f"refused:{c}" for c in poison) and len(keys(dbx, "tried:")) == 6
    api.asked.clear()
    run(dbx)
    assert len(api.cves) == 10 and not poison & set(api.cves)             # bir gün sorulmaz
    dbx.execute("UPDATE feed_items SET seen_at=? WHERE item_key LIKE 'refused:%'",
                ((NOW - timedelta(hours=25)).strftime("%Y-%m-%dT%H:%M:%SZ"),))
    dbx.commit()
    api.asked.clear()
    run(dbx)
    assert poison <= set(api.cves) and len(keys(dbx, "refused:")) == 4


@pytest.mark.parametrize("status", [403, 429, 500, 503])
def test_nvd_throttling_and_server_errors_end_the_round(dbx, api, status):  # noqa: F811
    set_state(dbx, f"since:{ts(hours=2)}")
    track(dbx, *(f"CVE-2026-{2000 + i}" for i in range(10)))

    def before(n, params):
        if "cveId" in params:
            raise http_error(status)
    api.before = before
    assert run(dbx)["status"] == "error" and len(api.cves) == 3
    assert keys(dbx, "tried:") == []
    assert keys(dbx, "refused:") == (sorted(f"refused:{c}" for c in api.cves) if status >= 500 else [])


def test_nvd_cves_failing_with_server_error_do_not_block_the_queue(dbx, api):  # noqa: F811
    """Yalnızca üç kaydın sorgusu hep 500 veriyor: tur bir kez biter, sonraki tur diğerlerini sorar."""
    set_state(dbx, f"since:{ts(hours=2)}")
    poison = {f"CVE-2026-{2000 + i}" for i in range(3)}
    track(dbx, *poison, e=3)
    track(dbx, *(f"CVE-2026-{3000 + i}" for i in range(5)))

    def before(n, params):
        if params.get("cveId") in poison:
            raise http_error(500)
    api.before = before
    assert run(dbx)["status"] == "error" and set(api.cves) == poison
    api.asked.clear()
    assert run(dbx)["status"] == "ok" and len(keys(dbx, "tried:")) == 5 and not poison & set(api.cves)


@pytest.mark.parametrize("errors, refused", [((500, None, 503), [0, 2]), ((500, 500, None), []), ((500, 429, 429), []),
                                             ((500, 404, 500, 500, 500), [1, 2, 3, 4])])
def test_nvd_marks_only_server_errors_that_end_the_round(dbx, api, errors, refused):  # noqa: F811
    """None: bağlantı hatası. Kesintide sorulan CVE'ler bekletilmez."""
    set_state(dbx, f"since:{ts(hours=2)}")
    track(dbx, *(f"CVE-2026-{2000 + i}" for i in range(10)))

    def before(n, params):
        if "cveId" in params:
            status = errors[len(api.cves) - 1]
            raise http_error(status) if status else requests.ConnectionError("yok")
    api.before = before
    assert run(dbx)["status"] == "error" and len(api.cves) == len(errors)
    assert keys(dbx, "refused:") == sorted(f"refused:{api.cves[i]}" for i in refused)


@pytest.mark.parametrize("stored, want", [
    ((None, "Android"), ("MediaTek", "Multiple Chipsets")), (("n/a", "Android"), ("MediaTek", "Multiple Chipsets")),
    ((None, None), ("MediaTek", "Multiple Chipsets")), (("Google", "Android"), ("Google", "Android"))])
def test_kev_writes_vendor_and_product_together(dbx, stored, want):  # noqa: F811
    """CVE-2020-0069: kayıtta yalnızca ürün ("Android") var; KEV'in üreticisi onunla birleşip "MediaTek · Android" olmaz."""
    from collectors.kev import KevCollector
    track(dbx, CVE, e=3)
    dbx.execute("UPDATE vulns SET vendor = ?, product = ? WHERE cve_id = ?", (*stored, CVE))
    for vendor in ("MediaTek", "Unknown"):                                # yer tutucu üretici çifti bozmaz
        KevCollector().after_sync(dbx, [{"cve": CVE, "raw": {"dateAdded": "2026-12-01", "vendorProject": vendor,
                                                             "product": "Multiple Chipsets"}}])
        assert pair(dbx) == want


def test_withdrawn_score_lets_nvd_be_asked_again(dbx, api):  # noqa: F811
    set_state(dbx, f"since:{ts(hours=2)}")
    store(dbx, cna=NA, cna_score=(5.0, "C"))
    dbx.commit()
    run(dbx)
    store(dbx, cna=NA, cna_score=(6.0, "C"))                              # puan değişti, eksilmedi: işaret kalır
    assert keys(dbx, "tried:") == [f"tried:{CVE}"]
    store(dbx, cna=NA)
    dbx.commit()
    api.asked.clear()
    run(dbx)
    assert api.cves == [CVE]
    store(dbx, cna=NA)                                                    # puansız kaydı yeniden okumak işareti silmez
    assert keys(dbx, "tried:") == [f"tried:{CVE}"]


# ---------------- Saklanmış yer tutucular ----------------

def test_stored_placeholders_are_cleared_once(dbx):  # noqa: F811
    rows = {"CVE-2026-2001": (("n/a", "N/A "), (None, None)), "CVE-2026-2002": (("Acme", "unspecified"), ("Acme", None)),
            "CVE-2026-2003": ((" Unknown", "Android"), (None, "Android")), "CVE-2026-2004": (("NA Gateway", "x -"), ("NA Gateway", "x -")),
            "CVE-2026-2005": (("", "\t-\n"), (None, None)), "CVE-2026-2006": ((None, None), (None, None))}
    for c, (stored, _) in rows.items():
        track(dbx, c, e=3, vendor=stored[0], product=stored[1])
    dbx.execute("DELETE FROM feed_items WHERE item_key = 'vendor-placeholders:1'")
    db._clear_vendor_placeholders(dbx)
    assert {c: pair(dbx, c) for c in rows} == {c: want for c, (_, want) in rows.items()}
    assert dbx.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0 and level(dbx, "CVE-2026-2001") == 3
    db.update_vuln(dbx, "CVE-2026-2001", {"vendor": "Acme", "product": "GW"}, only_if_empty=True)
    assert pair(dbx, "CVE-2026-2001") == ("Acme", "GW")                   # KEV artık doldurabilir
    dbx.execute("UPDATE vulns SET vendor = 'n/a'")
    db._clear_vendor_placeholders(dbx)                                    # ikinci kez iş yapmaz
    assert pair(dbx, "CVE-2026-2001") == ("n/a", "GW")


def test_no_source_writes_a_placeholder(dbx):  # noqa: F811
    db.update_vuln(dbx, CVE, {"title": "t", "vendor": "Unknown", "product": " n/a"}, only_if_empty=True)
    assert pair(dbx) == (None, None) and row(dbx)["title"] == "t"
    db.update_vuln(dbx, CVE, {"vendor": "Acme"})
    db.update_vuln(dbx, CVE, {"vendor": "n/a"})
    assert pair(dbx) == ("Acme", None)


def test_unknown_vendor_is_shown_everywhere(dbx):  # noqa: F811
    from fastapi.testclient import TestClient

    from api.app import app
    from core import notifier, telegram_bot
    db.add_evidence(dbx, CVE, "cisa_kev", "active", "u")
    recompute(dbx, {CVE})
    dbx.execute("UPDATE vulns SET title='t', product='Android', published='2026-12-01T00:00:00Z', record_status='ok'")
    db.add_evidence(dbx, "CVE-2026-1001", "cisa_kev", "active", "u")
    recompute(dbx, {"CVE-2026-1001"})
    dbx.commit()
    c = TestClient(app)
    assert {i["cve_id"] for i in c.get("/api/vulns?levels=3").json()["items"]} == {CVE, "CVE-2026-1001"}
    assert [i["cve_id"] for i in c.get("/api/vulns?levels=3&q=android").json()["items"]] == [CVE]
    assert c.get("/api/facets/vendors").json() == [] and c.get(f"/api/vulns/{CVE}").json()["vendor"] is None
    assert c.get("/api/stats").status_code == c.get("/api/events").status_code == 200
    assert "Android" in telegram_bot.cve_reply(dbx, CVE, None) and "None" not in telegram_bot.cve_reply(dbx, "CVE-2026-1001", None)
    assert CVE in telegram_bot.vendor_reply(dbx, "android", None)
    assert notifier._prod({"vendor": None, "product": None}) == "" and notifier._prod({"vendor": None, "product": "A"}) == "A"
    assert notifier._prod({"vendor": "Vim", "product": "Vim"}) == "Vim"             # Telegram'daki adla aynı kural
    assert notifier._prod({"vendor": "PHP Group", "product": "PHP"}) == "PHP"
    assert notifier._prod({"vendor": "Cisco", "product": "IOS XE"}) == "Cisco · IOS XE"


def test_nvd_unreachable_ends_single_queries_early(dbx, api):  # noqa: F811
    set_state(dbx, f"since:{ts(hours=2)}")
    track(dbx, *(f"CVE-2026-{2000 + i}" for i in range(10)))

    def before(n, params):
        if "cveId" in params:
            raise requests.ConnectionError("yok")
    api.before = before
    assert run(dbx)["status"] == "error" and len(api.cves) == 3 and len(api.slept) == len(api.asked) - 1
    assert since(dbx) >= NOW and keys(dbx, "tried:") == []


def test_enrichment_changes_no_level_and_writes_no_event(dbx, api):  # noqa: F811
    set_state(dbx, f"since:{ts(hours=2)}")
    db.add_evidence(dbx, CVE, "cisa_kev", "active", "u")
    recompute(dbx, {CVE}, emit_events=False)
    dbx.commit()
    api.single = {CVE: nvd_item(score=9.8, vector="V", cpe="acme:gw")}
    run(dbx)
    assert score(dbx)[2] == "nvd" and level(dbx) == 3
    assert dbx.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
    assert dbx.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 1
