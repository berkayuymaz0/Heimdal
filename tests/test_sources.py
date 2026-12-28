"""Yeni kaynaklar: Apple, Chrome, Android, CERT-FR, CISA ICS, Trickest, NVD, CNA beyanı ve sınıflandırıcı (ağ yok)."""
import pytest

from collectors import android, apple, nvd, trickest
from collectors.cvelist import parse_record, store_parsed
from collectors.feeds import ChromeCollector, certfr_table, ics_statement
from core import db
from core.textclass import classify, classify_per_cve


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    return db.connect()


# ---------------- sınıflandırıcı ----------------

@pytest.mark.parametrize("text,kind", [
    ("Apple is aware of a report that this issue may have been exploited in an extremely sophisticated attack.", "active"),
    ("Google is aware that an exploit for CVE-2026-1234 exists in the wild.", "active"),
    ("Note: There are indications that CVE-2026-0001 may be under limited, targeted exploitation.", "active"),
    ("At least one instance of malicious exploitation has been reported to the Juniper SIRT.", "active"),
    ("Juniper SIRT is not aware of any malicious exploitation of this vulnerability.", None),
    ("No known public exploitation specifically targeting these vulnerabilities has been reported to CISA at this time.", None),
    ("Microsoft indique que la vulnérabilité CVE-2026-0001 est activement exploitée.", "active"),
    ("Selon l'éditeur, la vulnérabilité fait l'objet d'une exploitation active.", "active"),
    ("Le CERT-FR a connaissance d'une preuve de concept publique pour la vulnérabilité CVE-2026-0001.", "poc"),
    ("Le CERT-FR n'a pas connaissance d'exploitation active.", None),
    ("L'exploitation de cette vulnérabilité permet donc une écriture arbitraire.", None),
])
def test_classify_new_phrases(text, kind):
    assert classify(text)[0] == kind


def test_named_cve_sentence_applies_only_to_named():
    """Az CVE'li bildirimde "CVE-A sömürülüyor" cümlesi CVE-B'yi işaretlemez; CVE adı vermeyen cümle hepsine uygulanır."""
    text = "Multiples vulnérabilités dans FortiManager. Fortinet indique que la vulnérabilité CVE-2024-47575 est activement exploitée."
    r = classify_per_cve(text, {"CVE-2024-47575", "CVE-2024-50566"})
    assert r["CVE-2024-47575"][0] == "active" and r["CVE-2024-50566"][0] is None
    r = classify_per_cve("Fixes CVE-2026-0001 and CVE-2026-0002. These have been exploited in the wild.", {"CVE-2026-0001", "CVE-2026-0002"})
    assert r["CVE-2026-0001"][0] == r["CVE-2026-0002"][0] == "active"


# ---------------- Apple ----------------

APPLE_INDEX = """<table><tr><th>Name</th></tr>
<tr><td><a href="https://support.apple.com/en-us/150141">iOS 27.3</a></td><td>14 Dec 2026</td></tr>
<tr><td>Safari 27 <br>This update has no published CVE entries.</td><td>14 Dec 2026</td></tr>
<tr><td><a href="https://support.apple.com/en-us/150142">macOS 27.3</a></td><td>14 Dec 2026</td></tr></table>"""

APPLE_PAGE = """<h3>Audio</h3><p>Available for: iPhone XS</p>
<p>Impact: An app may be able to leak sensitive user information</p><p>Description: A logic issue was addressed.</p>
<p>CVE-2026-65339: Researcher</p>
<h3>CoreGraphics</h3><p>Available for: iPhone XS</p>
<p>Impact: Processing a maliciously crafted file may lead to arbitrary code execution. Apple is aware of a report that
this issue may have been exploited in an extremely sophisticated attack.</p>
<p>Description: An out-of-bounds write issue was addressed.</p><p>CVE-2026-86950: Meta Product Security</p>"""


def test_apple_links_and_bulletin():
    links = apple.bulletin_links(APPLE_INDEX)
    assert [u for u, _, _ in links] == ["https://support.apple.com/en-us/150141", "https://support.apple.com/en-us/150142"]
    assert links[0][1:] == ("iOS 27.3", "2026-12-14")
    assert list(apple.parse_bulletin(APPLE_PAGE)) == ["CVE-2026-86950"]


# ---------------- Android ----------------

def test_android_links_and_bulletin():
    idx = ('<a href="/docs/security/bulletin/2026/2026-11-01">Nov</a>'
           '<a href="/docs/security/bulletin/2026/2026-12-01">Dec</a><a href="/docs/security/bulletin/pixel">Pixel</a>')
    assert android.bulletin_links(idx, 1) == ["https://source.android.com/docs/security/bulletin/2026/2026-12-01"]
    page = ("<p>The most severe of these issues is CVE-2026-1111 in System.</p>"
            "<p>Note: There are indications that CVE-2026-2222 may be under limited, targeted exploitation.</p>")
    assert list(android.parse_bulletin(page)) == ["CVE-2026-2222"]


# ---------------- Chrome / CISA ICS / CERT-FR ----------------

def test_chrome_marks_only_itw_cve():
    desc = ("<p>[N/A][1] High CVE-2026-0001: Type Confusion in V8.</p><p>[N/A][2] High CVE-2026-0002: UAF in Blink.</p>"
            "<p>[N/A][3] Medium CVE-2026-0003: Bad cast.</p><p>[N/A][4] Low CVE-2026-0004: Inappropriate implementation.</p>"
            "<p>Google is aware that an exploit for CVE-2026-0001 exists in the wild.</p>")
    cves, per, _, _ = ChromeCollector().process({"description": desc, "link": "https://chromereleases.googleblog.com/x"})
    assert per["CVE-2026-0001"][0] == "active" and per["CVE-2026-0002"][0] is None


def _ics(statement, vuln_note="Out-of-bounds write."):
    return {"document": {"notes": [
                {"category": "summary", "title": "Advisory Summary", "text": "Successful exploitation could allow code execution."},
                {"category": "legal_disclaimer", "title": "Legal Notice", "text": "Exploited in the wild disclaimer text."},
                {"category": "general", "title": "Recommended Practices", "text": statement}]},
            "vulnerabilities": [{"cve": "CVE-2026-0001"}, {"cve": "CVE-2026-0002", "notes": [{"text": vuln_note}]}]}


@pytest.mark.parametrize("statement,kind", [
    ("No known public exploitation specifically targeting these vulnerabilities has been reported to CISA at this time.", None),
    ("No known public exploits specifically target this vulnerability.", None),
    ("Known public exploitation specifically targeting this vulnerability has been reported to CISA.", "active"),
    ("Known public exploits specifically target this vulnerability.", "poc"),
    ("CISA recommends users take defensive measures to minimize the risk of exploitation of these vulnerabilities.", None),
])
def test_cisa_ics_statement(statement, kind):
    per = ics_statement(_ics(statement))
    assert {c: k for c, (k, _) in per.items()} == {"CVE-2026-0001": kind, "CVE-2026-0002": kind}


def test_cisa_ics_ignores_vulnerability_text():
    """Açık açıklamasındaki "PoC" kod parçası veya "exploited" sözcüğü bildirimi işaretlemez."""
    note = "A PoC is available: bpf_trampoline_put(); This has been exploited in the wild according to a blog."
    per = ics_statement(_ics("No known public exploits specifically target these vulnerabilities.", note))
    assert {k for k, _ in per.values()} == {None}


def test_certfr_table():
    content = ("| Exploitation | 15 décembre 2026 | [CISA KEV](https://cisa.gov) | CVE-2026-0001 | Haute |\n"
               "| Publication | 24 novembre 2026 | Publication d'une preuve de concept | CVE-2026-0002 | Modérée |\n"
               "| Correctif | 1 novembre 2026 | Éditeur | CVE-2026-0003 | |")
    t = certfr_table(content)
    assert t["CVE-2026-0001"][0] == "active" and t["CVE-2026-0002"][0] == "poc" and "CVE-2026-0003" not in t


# ---------------- Trickest ----------------

def test_trickest_keeps_repos_named_after_cve():
    text = ("CVE-2021-44228 - https://github.com/a/CVE-2021-44228-PoC\n"
            "CVE-2021-44228 - https://github.com/b/awesome-security-list\n"
            "CVE-2021-44228 - https://github.com/c/cve_2021_44228_scanner\n"
            "CVE-0000-0000 - https://github.com/d/CVE-0000-0000\n")
    assert list(trickest.parse(text)) == [("CVE-2021-44228", "https://github.com/a/CVE-2021-44228-PoC"),
                                          ("CVE-2021-44228", "https://github.com/c/cve_2021_44228_scanner")]


# ---------------- NVD ----------------

def _nvd(cve, score, vector, kind="cvssMetricV31", typ="Primary"):
    return {"cve": {"id": cve, "metrics": {kind: [{"type": typ, "cvssData": {"baseScore": score, "vectorString": vector}}]}}}


def test_nvd_fills_only_empty_tracked(conn):
    db.update_vuln(conn, "CVE-2026-0001", {"title": "a"})
    db.update_vuln(conn, "CVE-2026-0002", {"cvss": 5.0, "cvss_vector": "CNA"})
    n = nvd.fill_missing(conn, [_nvd("CVE-2026-0001", 9.8, "AV:N/PR:N"), _nvd("CVE-2026-0002", 9.9, "NVD"),
                                _nvd("CVE-2026-0003", 7.0, "X")])
    rows = dict(conn.execute("SELECT cve_id, cvss FROM vulns").fetchall())
    assert n == 1 and rows == {"CVE-2026-0001": 9.8, "CVE-2026-0002": 5.0}   # izlenmeyen CVE-2026-0003 için satır açılmaz


def test_nvd_prefers_newest_version_and_primary():
    m = {"cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": 5.0, "vectorString": "v2"}}],
         "cvssMetricV31": [{"type": "Secondary", "cvssData": {"baseScore": 7.0, "vectorString": "cna"}},
                           {"type": "Primary", "cvssData": {"baseScore": 8.0, "vectorString": "nvd"}}]}
    assert nvd.pick_cvss(m) == (8.0, "nvd")


# ---------------- CNA exploit beyanı ----------------

def _record(cve, exploits):
    return {"cveMetadata": {"state": "PUBLISHED", "cveId": cve},
            "containers": {"cna": {"providerMetadata": {"shortName": "juniper"},
                                   "descriptions": [{"lang": "en", "value": "x"}],
                                   **({"exploits": [{"lang": "en", "value": exploits}]} if exploits else {})}}}


def test_cna_exploits_evidence_lifecycle(conn):
    cve = "CVE-2026-103406"
    store_parsed(conn, parse_record(_record(cve, "At least one instance of malicious exploitation has been reported to the Juniper SIRT.")))
    ev = conn.execute("SELECT kind, detail FROM evidence WHERE cve_id=? AND source='cna_exploits'", (cve,)).fetchone()
    assert ev["kind"] == "active" and ev["detail"].startswith("juniper beyanı")
    # Beyan olumsuza dönerse kanıt silinir
    store_parsed(conn, parse_record(_record(cve, "Juniper SIRT is not aware of any malicious exploitation of this vulnerability.")))
    assert conn.execute("SELECT 1 FROM evidence WHERE cve_id=? AND source='cna_exploits'", (cve,)).fetchone() is None


# ---------------- Genel hata kontrolü (regresyon) ----------------

@pytest.mark.parametrize("text,kind", [
    ("No exploitation of this vulnerability has been reported.", None),
    ("No malicious exploitation has been reported to the Juniper SIRT.", None),
    ("Currently, no public exploitation has been reported.", None),
    ("No exploit exists in the wild at this time.", None),
    ("Exploitation of this issue has been reported by Google TAG.", "active"),
    ("No user interaction is required to exploit this; it has been exploited in the wild.", "active"),
])
def test_negated_exploitation_not_active(text, kind):
    assert classify(text)[0] == kind


def test_per_cve_previous_sentence_naming_other_cve():
    """>3 CVE'li metinde "CVE-A sömürülüyor." cümlesi sonraki cümledeki CVE-B'yi işaretlemez."""
    text = ("Updates fix CVE-2026-0001, CVE-2026-0002, CVE-2026-0003 and CVE-2026-0004. "
            "Fortinet indique que la vulnérabilité CVE-2026-0001 est activement exploitée. "
            "CVE-2026-0002 permet un déni de service.")
    r = classify_per_cve(text, {f"CVE-2026-000{i}" for i in range(1, 5)})
    assert r["CVE-2026-0001"][0] == "active" and r["CVE-2026-0002"][0] is None


class _Resp:
    def __init__(self, status):
        self.status_code = status


class _HttpErr(Exception):
    def __init__(self, status):
        super().__init__(f"HTTP {status}")
        self.response = _Resp(status)


def _feed_collector(fail_status):
    from collectors.feeds import FeedCollector

    class Fake(FeedCollector):
        name = "fake_feed"
        label = "Fake"

        def fetch(self, url, **kw):
            class R:
                content = (b"<rss><channel>"
                           b"<item><guid>a</guid><link>https://x/a</link><title>A</title></item>"
                           b"<item><guid>b</guid><link>https://x/b</link><title>B</title></item>"
                           b"</channel></rss>")
            return R()

        def process(self, item):
            if item["guid"] == "a":
                raise _HttpErr(fail_status)
            return {"CVE-2026-0007"}, "active", "has been exploited", item["link"]
    return Fake()


@pytest.mark.parametrize("status,state,a_done", [(503, "warn", False), (404, "ok", True)])
def test_feed_item_error_does_not_block_source(conn, status, state, a_done):
    r = _feed_collector(status).run(conn)
    keys = {k for (k,) in conn.execute("SELECT item_key FROM feed_items WHERE source='fake_feed'")}
    assert r["status"] == state
    assert conn.execute("SELECT 1 FROM evidence WHERE cve_id='CVE-2026-0007' AND source='fake_feed'").fetchone()
    keys = {k.rsplit("|", 1)[0] for k in keys}         # sondaki gövde özeti
    assert ("a|" in keys) is a_done and "b|" in keys   # geçici hata: yeniden denenir; 404: atlanır


def test_cisa_ics_window_after_first_run(conn, monkeypatch):
    from collectors import feeds
    rows = "\n".join(f'"2026/icsa-26-{i:03d}.json","2026-12-01T00:00:00Z"' for i in range(500))
    fetched = []

    class R:
        text = rows
    c = feeds.CisaIcsCollector()
    monkeypatch.setattr(c, "fetch", lambda url, **kw: R())
    monkeypatch.setattr(feeds.http, "get", lambda url, **kw: fetched.append(url) or type("J", (), {"json": lambda s: {}})())
    db.set_source_state(conn, "cisa_ics", "ok")
    c.max_items = 1000
    c.run(conn)
    assert len(fetched) == c.window


# ---------------- NVD vendor/ürün tamamlama ve başlık kısaltma ----------------

def _nvd_cpe(cid, criteria, vulnerable=True):
    return {"cve": {"id": cid, "metrics": {}, "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"},
        {"vulnerable": vulnerable, "criteria": criteria}]}]}]}}


def test_nvd_pick_vendor():
    from collectors.nvd import pick_vendor
    assert pick_vendor(_nvd_cpe("CVE-1", "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")["cve"]) == ("apache", "http server")
    assert pick_vendor(_nvd_cpe("CVE-1", "cpe:2.3:a:apache:http_server:*", vulnerable=False)["cve"]) == (None, None)
    assert pick_vendor({"configurations": []}) == (None, None)


def test_nvd_fill_vendor_only_when_missing(tmp_path):
    from core import db
    from collectors.nvd import fill_missing
    conn = db.connect(tmp_path / "t.db")
    for cid, vendor in (("CVE-2005-0771", "n/a"), ("CVE-2026-0001", "Cisco"), ("CVE-2026-0002", None)):
        db.ensure_vuln(conn, cid)
        conn.execute("UPDATE vulns SET vendor=?, product=?, cvss=5 WHERE cve_id=?", (vendor, vendor, cid))
    n = fill_missing(conn, [_nvd_cpe("CVE-2005-0771", "cpe:2.3:a:veritas:backup_exec:9.0:*"),
                            _nvd_cpe("CVE-2026-0001", "cpe:2.3:a:other:thing:1:*"),
                            _nvd_cpe("CVE-2026-0002", "cpe:2.3:h:acme:router_x:-:*"),
                            _nvd_cpe("CVE-2099-0001", "cpe:2.3:a:x:y:1:*")])          # izlenmiyor: satır açılmaz
    got = {r[0]: (r[1], r[2]) for r in conn.execute("SELECT cve_id, vendor, product FROM vulns")}
    assert n == 2
    assert got["CVE-2005-0771"] == ("veritas", "backup exec")
    assert got["CVE-2026-0001"] == ("Cisco", "Cisco")                                 # CNA değeri korunur
    assert got["CVE-2026-0002"] == ("acme", "router x") and "CVE-2099-0001" not in got


def test_nvd_vendor_backfill_marker(tmp_path):
    from core import db
    conn = db.connect(tmp_path / "t.db")
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('nvd','since:2026-12-01T00:00:00.000Z','x')")
    conn.execute("DELETE FROM feed_items WHERE item_key='vendor-backfill:1'")
    db._start_nvd_vendor_backfill(conn)
    keys = {r[0] for r in conn.execute("SELECT item_key FROM feed_items WHERE source='nvd'")}
    assert {"cursor:0", "vendor-backfill:1"} <= keys and any(k.startswith("since:") for k in keys)
    conn.execute("UPDATE feed_items SET item_key='cursor:4000' WHERE item_key='cursor:0'")
    db._start_nvd_vendor_backfill(conn)                                               # bir kez çalışır
    assert conn.execute("SELECT item_key FROM feed_items WHERE item_key LIKE 'cursor:%'").fetchone()[0] == "cursor:4000"


def test_short_title_and_repair(tmp_path):
    from core import db
    from collectors.cvelist import short_title
    assert short_title("Kısa açıklama.") == "Kısa açıklama."
    long = "The Jenkins CLI subsystem in Jenkins before 1.638 and LTS before 1.625.2 allows remote attackers to " \
           "execute arbitrary code via a crafted serialized Java object."
    t = short_title(long)
    assert len(t) <= 140 and t.endswith("crafted…") and short_title(None) is None
    assert short_title("x" * 300).endswith("…") and len(short_title("x" * 300)) == 140   # tek uzun kelime
    conn = db.connect(tmp_path / "t.db")
    db.ensure_vuln(conn, "CVE-2015-8103")
    db.ensure_vuln(conn, "CVE-2026-0001")
    conn.execute("UPDATE vulns SET description=?, title=? WHERE cve_id='CVE-2015-8103'", (long, long[:140]))
    conn.execute("UPDATE vulns SET description=?, title='Gerçek başlık' WHERE cve_id='CVE-2026-0001'", (long,))
    db._fix_cut_titles(conn)
    assert conn.execute("SELECT title FROM vulns WHERE cve_id='CVE-2015-8103'").fetchone()[0] == t
    assert conn.execute("SELECT title FROM vulns WHERE cve_id='CVE-2026-0001'").fetchone()[0] == "Gerçek başlık"
