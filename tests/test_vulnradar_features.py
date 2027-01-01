"""VulnRadar'dan uyarlanan özellikler: çelişkili kanıt, haber belirsizliği, bağımsız kaynak grupları, CWE ve
düzeltilmiş sürüm, geçici çözüm, Rapid7 / ZDI / yama durumu kaynakları, yanıt boyutu sınırı ve güvenlik başlıkları."""
import base64
import hashlib
import io
import re
from datetime import date

import pytest
import requests

from api import filters
from collectors import zdi
from collectors.cvelist import _cwe, parse_record
from collectors.feeds import FeedCollector, NewsCollector, csaf_workarounds
from collectors.patchstatus import osv_status, redhat_status
from collectors.rapid7 import Rapid7Collector
from collectors.zdi import ZdiCollector
from core import db, http, notifier, settings, telegram
from core.exploitability import in_conflict, level_from_evidence, recompute
from core.provenance import cve_groups, groups
from core.textclass import classify, denial


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    return db.connect()


# ---------------- resmî yalanlama / düzeltme ----------------

@pytest.mark.parametrize("text,kind", [
    ("Fortinet is not aware of any exploitation of this vulnerability in the wild.", "denial"),
    ("The Cisco PSIRT is aware that proof-of-concept exploit code is available. The Cisco PSIRT is not aware of any "
     "malicious use of the vulnerability.", "denial"),
    ("Juniper SIRT is not aware of any malicious exploitation of this vulnerability.", "denial"),
    ("Le CERT-FR n'a pas connaissance d'exploitation.", "denial"),
    ("Reports of active exploitation were incorrect.", "correction"),
    ("This advisory was incorrectly listed as actively exploited.", "correction"),
    ("There is no known workaround.", None),                       # sömürüyle ilgisiz olumsuzluk
    ("No known public exploit code is available.", None),          # yalnızca kodun yokluğu
    ("This vulnerability may be under limited, targeted exploitation.", None),
    ("Has Microsoft observed exploitation?", None),
    ("Fortinet has observed this to be exploited in the wild.", None),
    ("Fortinet has observed exploitation in the wild. It is not aware of other attacks.", None),   # olumlu baskın
])
def test_denial(text, kind):
    assert denial(text)[0] == kind


def test_news_hedge_only_for_news():
    hedged = "The flaw is actively exploited, according to researchers. CVE-2026-0001"
    assert classify(hedged)[0] == "active"                      # vendor/CERT metninde aynı
    assert classify(hedged, hedge=True)[0] is None              # haberde iddia sayılmaz
    assert classify("CVE-2026-0001 is actively exploited.", hedge=True)[0] == "active"
    c = NewsCollector()
    assert c.process({"title": "Flaw reportedly exploited", "description": "CVE-2026-0001 was reportedly exploited."}) == (
        {"CVE-2026-0001"}, {"CVE-2026-0001": (None, None)}, None, "")
    assert c.process({"title": "Zero-day", "description": "CVE-2026-0001 is actively exploited in attacks."})[1][
        "CVE-2026-0001"][0] == "active"


def _vendor_feed(items):
    class Fake(FeedCollector):
        name = "fortinet"
        label = "Fortinet"

        def fetch(self, url, **kw):
            body = "".join(f"<item><guid>{g}</guid><link>https://x/{g}</link><title>T{g}</title>"
                           f"<pubDate>{d}</pubDate><description><![CDATA[{t}]]></description></item>" for g, d, t in items)
            return type("R", (), {"content": f"<rss><channel>{body}</channel></rss>".encode()})()

        def process(self, item):
            text = next(t for g, _, t in items if g == item["guid"])
            self._text = text
            return {"CVE-2026-0100"}, *classify(text), item["link"]
    return Fake()


def _active(conn, cve, date):
    db.add_evidence(conn, cve, "cisa_kev", "active", "kev", "KEV", source_date=date)
    recompute(conn, {cve}, emit_events=False)
    conn.execute("UPDATE vulns SET first_active_at = ?, vendor = 'Fortinet' WHERE cve_id = ?", (date, cve))


def test_old_denial_is_not_conflict(conn):
    """Sömürü başlamadan önceki "henüz sömürü yok" beyanı çelişki değildir."""
    _vendor_feed([("a", "2026-01-01", "Fortinet is not aware of any exploitation of this issue.")]).run(conn)
    _active(conn, "CVE-2026-0100", "2026-03-01")
    assert conn.execute("SELECT kind FROM context WHERE cve_id='CVE-2026-0100'").fetchone()[0] == "denial"
    assert not in_conflict(conn, "CVE-2026-0100")


def test_later_denial_is_conflict_and_event_once(conn):
    db.set_source_state(conn, "fortinet", "ok")            # ilk çalıştırma değil: olay yazılır
    _active(conn, "CVE-2026-0100", "2026-03-01")
    _vendor_feed([("a", "2026-04-01", "Fortinet is not aware of any exploitation of this issue.")]).run(conn)
    assert in_conflict(conn, "CVE-2026-0100")
    assert conn.execute("SELECT e_level FROM vulns WHERE cve_id='CVE-2026-0100'").fetchone()[0] == 3   # seviye değişmez
    _vendor_feed([("b", "2026-05-01", "Fortinet is not aware of any exploitation, update.")]).run(conn)
    assert conn.execute("SELECT COUNT(*) FROM events WHERE kind='conflict'").fetchone()[0] == 1
    where, args, _ = filters.build(filters.parse({"conflict": "1"}))
    assert [r[0] for r in conn.execute(f"SELECT cve_id FROM vulns v WHERE {' AND '.join(where)}", args)] == ["CVE-2026-0100"]


def test_vendor_denial_only_for_own_products(conn):
    """Palo Alto'nun başka üreticinin CVE'si için "haberdar değiliz" demesi o açığın sömürüsünü yalanlamaz."""
    db.set_source_state(conn, "fortinet", "ok")
    _active(conn, "CVE-2026-0100", "2026-03-01")
    conn.execute("UPDATE vulns SET vendor = 'Microsoft' WHERE cve_id = 'CVE-2026-0100'")
    fake = _vendor_feed([("a", "2026-04-01", "Fortinet is not aware of any exploitation of this issue.")])
    fake.vendor = "Fortinet"
    fake.run(conn)
    assert not conn.execute("SELECT 1 FROM context").fetchone() and not in_conflict(conn, "CVE-2026-0100")
    conn.execute("UPDATE vulns SET vendor = 'Fortinet, Inc.' WHERE cve_id = 'CVE-2026-0100'")
    fake2 = _vendor_feed([("b", "2026-04-02", "Fortinet is not aware of any exploitation of this issue.")])
    fake2.vendor = "Fortinet"
    fake2.run(conn)
    assert in_conflict(conn, "CVE-2026-0100")


def test_correction_is_conflict_regardless_of_date(conn):
    _active(conn, "CVE-2026-0100", "2026-03-01")
    _vendor_feed([("a", "2026-01-01", "Reports of active exploitation were incorrect.")]).run(conn)
    assert in_conflict(conn, "CVE-2026-0100")
    # Düzeltme cümlesi kendisi aktif sömürü kanıtı üretmez (eskiden "active exploitation" ifadesiyle E3 sayılıyordu)
    assert not conn.execute("SELECT 1 FROM evidence WHERE source='fortinet'").fetchone()
    assert classify("Reports of active exploitation were incorrect.")[0] is None
    assert not conn.execute("SELECT 1 FROM events WHERE kind='conflict'").fetchone()   # ilk çalıştırma: olay yok


def test_news_does_not_record_denials(conn):
    class News(NewsCollector):
        name = "thehackernews"

        def fetch(self, url, **kw):
            return type("R", (), {"content": b"<rss><channel><item><guid>a</guid><title>CVE-2026-0100</title>"
                                             b"<description>Vendor is not aware of any exploitation.</description>"
                                             b"</item></channel></rss>"})()
    News().run(conn)
    assert not conn.execute("SELECT 1 FROM context").fetchone()


def test_conflict_telegram_only(conn, monkeypatch):
    vals = {"TELEGRAM_BOT_TOKEN": "123456789:" + "A" * 35, "TELEGRAM_CHAT_ID": "-1001"}
    monkeypatch.setattr(settings, "get", lambda k: vals.get(k))
    sent = []
    monkeypatch.setattr(telegram, "send_text", lambda text, **kw: (sent.append(text), telegram.SendResult(True, "ok", 200, None))[1])
    db.set_source_state(conn, "fortinet", "ok")
    _active(conn, "CVE-2026-0100", "2026-03-01")
    _vendor_feed([("a", "2026-04-01", "Fortinet is not aware of any exploitation of <this> issue.")]).run(conn)
    r = notifier.dispatch(conn)
    assert r["telegram"] == 1 and "ÇELİŞKİLİ KANIT" in sent[0] and "&lt;this&gt;" in sent[0] and "CISA KEV" in sent[0]


# ---------------- bağımsız kaynak grupları ----------------

def test_groups():
    assert groups([("cisa_kev", "KEV"), ("cisa_ssvc", "SSVC Exploitation: active"),
                   ("circl", "KEV kataloğu: CISA (CIRCL)")]) == ["CISA"]
    assert groups([("cisa_kev", ""), ("msrc", "Exploited:Yes")]) == ["CISA", "Microsoft"]
    assert groups([("vulncheck_kev", "VulnCheck KEV (2026-10-19)")]) == ["VulnCheck"]          # yalnız toplayıcı
    assert groups([("vulncheck_kev", ""), ("cisa_kev", "")]) == ["CISA"]                       # toplayıcı sayılmaz
    assert groups([("circl", "KEV kataloğu: ENISA (CIRCL)"), ("euvd", "")]) == ["ENISA"]
    # CISA'yı anan üretici bülteni üreticinin kendi beyanıdır; aktaran CERT'inki CISA'ya dayanır
    assert groups([("fortinet", "Fortinet: added to CISA's Known Exploited Vulnerabilities")]) == ["Fortinet"]
    assert groups([("certcc", "added to CISA's Known Exploited Vulnerabilities")]) == ["CISA"]


def test_e3_groups_and_single_source_filter(conn):
    db.add_evidence(conn, "CVE-2026-0200", "cisa_kev", "active", "k")
    db.add_evidence(conn, "CVE-2026-0200", "cisa_ssvc", "active", "s")
    db.add_evidence(conn, "CVE-2026-0200", "thehackernews", "active", "n", confidence="low")   # düşük güven sayılmaz
    recompute(conn, {"CVE-2026-0200"}, emit_events=False)
    assert conn.execute("SELECT e3_groups FROM vulns WHERE cve_id='CVE-2026-0200'").fetchone()[0] == 1
    db.add_evidence(conn, "CVE-2026-0200", "msrc", "active", "m")
    recompute(conn, {"CVE-2026-0200"}, emit_events=False)
    assert cve_groups(conn, "CVE-2026-0200") == ["CISA", "Microsoft"]
    assert conn.execute("SELECT e3_groups FROM vulns WHERE cve_id='CVE-2026-0200'").fetchone()[0] == 2
    assert level_from_evidence([("active", "high")]) == 3


# ---------------- CWE, düzeltilmiş sürüm, geçici çözüm ----------------

def test_cwe_and_type():
    assert _cwe([{"problemTypes": [{"descriptions": [{"cweId": "CWE-78", "description": "CWE-78 OS Command Injection"}]}]}]) \
        == ("CWE-78", "OS Command Injection")
    assert _cwe([{}, {"problemTypes": [{"descriptions": [{"description": "CWE-787: Out-of-bounds Write"}]}]}]) \
        == ("CWE-787", "Out-of-bounds Write")
    assert _cwe([{"problemTypes": [{"descriptions": [{"description": "Buffer overflow"}]}]}]) == (None, None)
    assert filters.cwe_type("CWE-78") == "cmd" and filters.cwe_type("CWE-9999") is None
    rec = {"cveMetadata": {"state": "PUBLISHED", "cveId": "CVE-2026-0300"},
           "containers": {"cna": {"descriptions": [{"lang": "en", "value": "x"}],
                                  "problemTypes": [{"descriptions": [{"cweId": "CWE-502", "description": "CWE-502 Deserialization"}]}]}}}
    assert parse_record(rec)["cwe"] == "CWE-502"
    where, args, _ = filters.build(filters.parse({"cwe_type": "deser"}))
    assert "CWE-502" in args
    with pytest.raises(ValueError):
        filters.parse({"cwe_type": "bad"})


def test_fixed_versions():
    from api.app import fixed_versions
    aff = [{"vendor": "Acme", "product": "Gate", "versions": '[{"version": "7.0", "lessThan": "7.2.5", "status": "affected"},'
            ' {"version": "8.0", "status": "affected", "changes": [{"at": "8.0.3", "status": "unaffected"}]},'
            ' {"version": "abc", "lessThan": "0123456789abcdef0123", "status": "affected", "versionType": "git"},'
            ' {"version": "0", "status": "unaffected"}]'}]
    assert fixed_versions(aff) == {"items": [{"vendor": "Acme", "product": "Gate", "more": 0, "highest_only": False, "versions": [
        {"branch": "7.0", "fixed": "7.2.5"}, {"branch": "8.0", "fixed": "8.0.3"}]}], "more_products": 0}


def test_csaf_workarounds_skip_generic():
    doc = {"vulnerabilities": [
        {"cve": "CVE-2026-0400", "remediations": [
            {"category": "mitigation", "details": "CISA recommends users take defensive measures."},
            {"category": "mitigation", "details": "Disable the <b>SSL-VPN</b> web portal."},
            {"category": "vendor_fix", "details": "Upgrade to 7.2.5"}]},
        {"cve": "CVE-2026-0401", "remediations": [{"category": "workaround", "details": "Block port 8443."},
                                                   {"category": "mitigation", "details": "Other."}]},
        {"cve": "CVE-2026-0402", "remediations": [{"category": "mitigation", "details": "Minimize network exposure."}]}]}
    assert csaf_workarounds(doc) == {"CVE-2026-0400": "Disable the SSL-VPN web portal.", "CVE-2026-0401": "Block port 8443."}


# ---------------- yeni kaynaklar ----------------

def test_rapid7_own_observation_high_others_low():
    c = Rapid7Collector()
    item = {"title": "ETR: CVE-2026-0500 and CVE-2026-0501", "link": "https://r7/x", "description":
            "<p>On December 1, Rapid7 MDR detected exploitation of CVE-2026-0500 in a customer environment.</p>"
            "<p>Per Ivanti, CVE-2026-0501 is actively exploited in the wild.</p>"}
    cves, per, _, _ = c.process(item)
    assert per["CVE-2026-0500"][0] == "active" and per["CVE-2026-0500"][2] == "high"
    assert per["CVE-2026-0501"][0] == "active" and per["CVE-2026-0501"][2] == "low"
    neg = {"title": "CVE-2026-0502", "link": "l", "description": "Rapid7 has not observed exploitation in the wild."}
    assert c.process(neg)[1] == {}
    hedged = {"title": "CVE-2026-0503", "link": "l", "description": "Rapid7 observed what may be exploitation attempts."}
    assert "CVE-2026-0503" not in c.process(hedged)[1]


KEV_NOTE = ("was added to the U.S. Cybersecurity and Infrastructure Security Agency's (CISA) list of known exploited"
            " vulnerabilities (KEV){} based on evidence of active exploitation.")


@pytest.mark.parametrize("comma", [",", " ,", ""])
def test_rapid7_kev_boilerplate_is_not_a_claim_about_the_page(comma):
    """Sayfanın yalnızca bir CVE'si KEV'dedir; "U.S." noktası cümleyi CVE'nin adından ayırıyor, kalanı hepsine yazılıyordu."""
    cves = ("CVE-2026-0500", "CVE-2026-0501")
    text = f"The bypass is tracked as {cves[1]}. On October 21, {cves[0]} {KEV_NOTE.format(comma)} "
    _, per, _, _ = Rapid7Collector().process({"title": " and ".join(cves), "link": "l", "description": text})
    assert per == {}
    _, per, _, _ = Rapid7Collector().process({"title": cves[0], "link": "l", "description":
                                              text + f"Rapid7 observed active exploitation of {cves[0]}."})
    assert {c: r[2] for c, r in per.items()} == {cves[0]: "high"}
    _, per, _, _ = Rapid7Collector().process({"title": cves[0], "link": "l", "description":
                                              f"{cves[0]} is on CISA's list of known exploited vulnerabilities (KEV),"
                                              f" based on evidence of active exploitation. {cves[1]} is not."})
    assert {c: r[2] for c, r in per.items()} == {cves[0]: "low"}      # CVE'nin adını veren cümle bir aktarımdır


def test_rapid7_confidence_reaches_db(conn, monkeypatch):
    c = Rapid7Collector()
    monkeypatch.setattr(c, "fetch", lambda url, **kw: type("R", (), {"content":
        b"<rss><channel><item><guid>g</guid><link>https://r7/x</link><title>CVE-2026-0500</title><description>"
        b"Rapid7 observed active exploitation of CVE-2026-0500 across customer environments.</description></item>"
        b"</channel></rss>"})())
    c.run(conn)
    assert conn.execute("SELECT confidence FROM evidence WHERE source='rapid7'").fetchone()[0] == "high"
    assert conn.execute("SELECT e_level FROM vulns WHERE cve_id='CVE-2026-0500'").fetchone()[0] == 3


def test_zdi_context_only(conn, monkeypatch):
    c = ZdiCollector()
    xml = (b"<rss><channel>"
           b"<item><title>ZDI-26-1269: (0Day) Siemens SICAM RCE</title><link>http://www.zerodayinitiative.com/advisories/ZDI-26-1269/</link>"
           b"<description>The following CVEs are assigned: CVE-2026-0600.</description><pubDate>Thu, 17 Dec 2026 00:00:00 -0600</pubDate></item>"
           b"<item><title>ZDI-26-1285: Apache Pinot RCE</title><link>http://www.zerodayinitiative.com/advisories/ZDI-26-1285/</link>"
           b"<description>The following CVEs are assigned: CVE-2026-0601.</description></item>"
           b"</channel></rss>")
    monkeypatch.setattr(c, "fetch", lambda url, **kw: type("R", (), {"content": xml})())
    c.run(conn)
    rows = dict(conn.execute("SELECT cve_id, kind FROM context").fetchall())
    assert rows == {"CVE-2026-0600": "zdi_0day", "CVE-2026-0601": "zdi"}
    assert tuple(conn.execute("SELECT url, source_date FROM context WHERE cve_id='CVE-2026-0600'").fetchone()) == \
        ("https://www.zerodayinitiative.com/advisories/ZDI-26-1269/", "2026-12-17")
    assert not conn.execute("SELECT 1 FROM evidence").fetchone()


@pytest.mark.parametrize("today, old_has_items, ok", [
    ("2027-01-01", True, True),         # yılbaşı: yeni yılın listesi boş, önceki yılınki okunur
    ("2027-01-31", False, False),       # ikisi de boş: biçim değişmiş
    ("2027-02-01", True, False),        # ocaktan sonra boş liste arızadır, eski yıl onu gizlemez
])
def test_zdi_feed_is_empty_at_new_year(conn, monkeypatch, today, old_has_items, ok):
    empty = b"<rss><channel><title>ZDI: Published Advisories</title></channel></rss>"
    old = (b"<rss><channel><item><title>ZDI-26-1300: X RCE</title><link>http://www.zerodayinitiative.com/advisories/ZDI-26-1300/</link>"
           b"<description>CVE-2026-0700</description></item></channel></rss>")
    pages = {ZdiCollector.feed_url: empty, ZdiCollector.feed_url + "2026/": old if old_has_items else empty}
    c = ZdiCollector()
    monkeypatch.setattr(zdi, "_today", lambda: date.fromisoformat(today))
    monkeypatch.setattr(c, "fetch", lambda url, **kw: type("R", (), {"content": pages[url]})())
    if ok:
        c.run(conn)
        assert [r[0] for r in conn.execute("SELECT cve_id FROM context")] == ["CVE-2026-0700"]
    else:
        with pytest.raises(RuntimeError, match="beslemede öğe yok"):
            c.collect()


def test_patch_status_parsers():
    assert redhat_status({"vulnerabilities": [{"product_status": {"fixed": ["a"], "known_affected": ["b"]},
                                               "remediations": [{"category": "vendor_fix", "url": "https://access.redhat.com/errata/RHSA-1"},
                                                                {"category": "workaround", "details": "Disable  module."}]}]}) \
        == ("partial", ["https://access.redhat.com/errata/RHSA-1"], "Disable module.")
    assert redhat_status({"vulnerabilities": [{"product_status": {"fixed": ["a"]}}]})[0] == "fixed"
    assert redhat_status({"vulnerabilities": [{"product_status": {"known_affected": ["b"]}}]})[0] == "pending"
    assert redhat_status({"vulnerabilities": [{"product_status": {"known_not_affected": ["b"]}}]})[0] == "not_affected"
    assert osv_status({"affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2"}]}]}]}) == "fixed"
    assert osv_status({"affected": [{"ranges": [{"events": [{"introduced": "0"}]}]}]}) == "pending"
    assert osv_status({"affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2"}]}]},
                                    {"ranges": [{"events": [{"introduced": "0"}]}]}]}) == "partial"
    assert osv_status({}) == "no_record"


def test_patch_status_collector_and_filter(conn, monkeypatch):
    from collectors import patchstatus
    db.add_evidence(conn, "CVE-2026-0700", "cisa_kev", "active", "k")
    recompute(conn, {"CVE-2026-0700"}, emit_events=False)
    monkeypatch.setattr(patchstatus, "check", lambda cve, outage: {"redhat": ("fixed", ["https://rh/RHSA-1"], None),
                                                          "ubuntu": ("pending", [], None), "debian": ("no_record", [], None)})
    patchstatus.PatchStatusCollector().run(conn)
    got = dict(conn.execute("SELECT source, value FROM context WHERE kind='patch_status'").fetchall())
    assert got == {"redhat": "fixed · 1 RHSA", "ubuntu": "pending", "debian": "no_record"}
    assert patchstatus.PatchStatusCollector().due(conn) == []                 # 7 gün içinde yeniden kontrol edilmez
    where, args, _ = filters.build(filters.parse({"distro_pending": "1"}))
    assert [r[0] for r in conn.execute(f"SELECT cve_id FROM vulns v WHERE {' AND '.join(where)}", args)] == ["CVE-2026-0700"]


# ---------------- HTTP boyut sınırı ----------------

def _resp(body: bytes, headers=None):
    r = requests.Response()
    r.status_code, r.raw, r.url = 200, io.BytesIO(body), "https://x/y"
    r.headers.update(headers or {})
    return r


def test_response_size_limit(monkeypatch):
    monkeypatch.setattr(http._session, "get", lambda url, **kw: _resp(b"x" * 5000))
    assert http.get("https://x/y", max_bytes=10_000).text == "x" * 5000
    with pytest.raises(http.ResponseTooLarge):
        http.get("https://x/y", max_bytes=4000)
    monkeypatch.setattr(http._session, "get", lambda url, **kw: _resp(b"{}", {"Content-Length": "999999"}))
    with pytest.raises(http.ResponseTooLarge):
        http.get("https://x/y", max_bytes=1000)


# ---------------- güvenlik başlıkları ----------------

def test_security_headers_and_csp_hashes(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    import api.app as appmod
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    c = TestClient(appmod.app)
    r = c.get("/")
    csp = r.headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in csp and "object-src 'none'" in csp
    assert csp.split("script-src")[1].split(";")[0].strip() == "'self'"          # hash yok, satır içi yok
    # Satır içi script CSP'ye takılır: JS her zaman ayrı dosyada (web/*.js) olmalı
    for page in appmod.WEB.glob("*.html"):
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", page.read_text("utf-8")), page.name
    assert r.headers["Cache-Control"] == "no-cache" and c.get("/index.js").headers["Cache-Control"] == "no-cache"
    assert r.headers["X-Content-Type-Options"] == "nosniff" and r.headers["Referrer-Policy"] == "same-origin"
    api = c.get("/api/config")
    assert api.headers["X-Content-Type-Options"] == "nosniff" and "Content-Security-Policy" not in api.headers


def test_cwe_backfill_runs_once(tmp_path):
    """CWE kolonu önceden eklenmiş olsa da E1+ kayıtlar bir kez yeniden okunmak üzere kuyruğa alınır."""
    c = db.connect(tmp_path / "b.db")
    db.ensure_vuln(c, "CVE-2026-0800")
    c.execute("UPDATE vulns SET e_level = 2, record_status = 'ok', enriched_at = 'x' WHERE cve_id = 'CVE-2026-0800'")
    c.execute("DELETE FROM feed_items WHERE item_key = 'cwe-backfill:1'")
    db._start_cwe_backfill(c)
    assert c.execute("SELECT enriched_at FROM vulns").fetchone()[0] is None
    c.execute("UPDATE vulns SET enriched_at = 'y'")
    db._start_cwe_backfill(c)                                   # ikinci kez çalışmaz
    assert c.execute("SELECT enriched_at FROM vulns").fetchone()[0] == "y"
