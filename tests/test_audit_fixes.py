"""2026-12-19 mantık denetiminde doğrulanan hataların regresyon testleri."""
import json
from pathlib import Path
from unittest import mock

import pytest

from api.app import fixed_versions
from collectors import cvelist
from collectors.euvd import euvd_date
from collectors.feeds import CertFrCollector, PaloAltoCollector
from collectors.patchstatus import osv_status
from core import db
from core.exploitability import in_conflict, recompute
from core.provenance import groups
from core.textclass import classify, denial

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    return db.connect()


# --- sınıflandırıcı: varsayım/önleme cümleleri ve olumsuzluk boşlukları ---

@pytest.mark.parametrize("text,kind", [
    ("If the vulnerability was exploited, an attacker could execute arbitrary code.", None),
    ("Customers are urged to patch to prevent active exploitation.", None),
    ("This update helps protect against zero-day attacks.", None),
    ("There is a risk of active exploitation once details are public.", None),
    ("The vulnerability is likely to be actively exploited soon.", None),
    ("Fortinet has observed that this is not exploited in the wild.", None),
    ("The flaw has not yet been exploited in the wild.", None),
    ("No PoC is available.", None),
    ("A proof-of-concept is not publicly available.", None),
    # CERT-FR, CVE-2025-31324: "bülten sömürüden söz etmiyor"
    ("Le bulletin a été mis à jour pour indiquer cette vulnérabilité sans faire mention de son exploitation active.", None),
    # Resmî beyanlar korunur
    ("There are indications that CVE-2026-1 may be under limited, targeted exploitation.", "active"),
    ("Apple is aware of a report that this issue may have been exploited in an extremely sophisticated attack.", "active"),
    ("Google is aware that an exploit for CVE-2026-1 exists in the wild.", "active"),
    ("In November 2026, the Cisco PSIRT became aware of active exploitation of this vulnerability.", "active"),
    ("The Cisco PSIRT is aware that proof-of-concept exploit code is available.", "poc"),
    ("Fortinet is aware of an instance where this vulnerability was exploited in the wild.", "active"),
])
def test_classifier_hypothetical_and_negation(text, kind):
    assert classify(text)[0] == kind


def test_sans_mention_is_not_a_denial():
    assert denial("Le bulletin a été mis à jour sans faire mention de son exploitation active.")[0] is None


# --- CERT-FR: tablo satırı yalnızca kendi CVE'sine ---

def test_certfr_table_not_flattened():
    d = json.loads((FIX / "certfr-2026-avi-1743.json").read_text())
    with mock.patch("core.http.get") as g:
        g.return_value.json.return_value = d
        cves, per, _, _ = CertFrCollector().process({"link": "https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1743/"})
    got = {c: per.get(c, (None,))[0] for c in cves}
    assert got.pop("CVE-2026-150691") is None
    assert set(got.values()) == {"poc"} and len(got) == 4


# --- kanıt türü yükseltme ---

def test_same_url_upgrade_poc_to_active(conn):
    assert db.add_evidence(conn, "CVE-2026-0900", "fortinet", "poc", "https://fg/1", "PoC", seen_is_date=True)
    recompute(conn, {"CVE-2026-0900"}, emit_events=False)
    assert db.add_evidence(conn, "CVE-2026-0900", "fortinet", "active", "https://fg/1", "exploited", seen_is_date=True)
    assert recompute(conn, {"CVE-2026-0900"}) == 1
    assert conn.execute("SELECT e_level FROM vulns").fetchone()[0] == 3
    # Düşürme yok, düşük güven yükseltmez
    assert not db.add_evidence(conn, "CVE-2026-0900", "fortinet", "poc", "https://fg/1", "PoC")
    db.add_evidence(conn, "CVE-2026-0901", "circl", "poc", "https://gh/x", "PoC")
    assert not db.add_evidence(conn, "CVE-2026-0901", "circl", "active", "https://gh/x", "report", "low")
    assert tuple(conn.execute("SELECT kind, confidence FROM evidence WHERE cve_id='CVE-2026-0901'").fetchone()) == ("poc", "high")


# --- cvelist deltaLog imleci ---

def test_cvelist_delta_cursor_does_not_skip_changes_during_run(conn, monkeypatch):
    log = [{"fetchTime": "2026-12-19T10:00:00.000Z", "new": [{"cveId": "CVE-2026-1001"}], "updated": []}]
    monkeypatch.setattr(cvelist.http, "get_conditional", lambda *a, **kw: mock.Mock(json=lambda: log))
    monkeypatch.setattr(cvelist, "_fetch", lambda cve: (cve, None, "ağ"))
    db.set_source_state(conn, "cvelist", "ok")
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('cvelist', 'delta:2026-12-19T09:00:00.000Z', 'x')")
    c = cvelist.CveListCollector()
    assert "CVE-2026-1001" in c._delta_cves(conn)
    # Tur bittikten (last_ok) sonra deltaLog'a düşen ama fetchTime'ı tur sırasına ait girdi kaçmaz
    c.run(conn)
    conn.execute("UPDATE source_state SET last_ok = '2026-12-19T10:20:00Z' WHERE source = 'cvelist'")
    log.append({"fetchTime": "2026-12-19T10:05:00.000Z", "new": [], "updated": [{"cveId": "CVE-2026-1002"}]})
    assert "CVE-2026-1002" in c._delta_cves(conn)


# --- bağımsız kaynak grupları ---

def test_groups_vendor_cna_enisa_and_relays():
    rows = [("cisa_kev", "KEV'e eklendi"), ("euvd", "EUVD-1 exploited since"), ("cisco", "Cisco ASA — “became aware”"),
            ("cna_exploits", "cisco beyanı — “In November 2026, the Cisco PSIRT became aware…”"),
            ("certfr", "Vulnérabilité dans Cisco ASA — “Cisco indique que la vulnérabilité est activement exploitée.”"),
            ("circl", "KEV kataloğu: ENISA (CIRCL)"), ("vulncheck_kev", "VulnCheck KEV")]
    assert groups(rows) == ["CISA", "Cisco"]
    # "L'éditeur indique" CVE'nin üreticisine bağlanır; CERT-FR'ın kendi gözlemi ayrı gruptur
    assert groups([("certfr", "x — “L'éditeur indique que cette vulnérabilité est activement exploitée.”")], "Ivanti") == ["Ivanti"]
    assert groups([("certfr", "x — “Le CERT-FR constate des exploitations actives.”")]) == ["CERT-FR"]
    assert groups([("euvd", "EUVD-1")]) == ["ENISA"]                     # KEV'de yoksa ENISA sayılır


def test_euvd_date():
    assert euvd_date("Dec 16, 2026, 12:00:00 AM") == "2026-12-16"
    assert euvd_date("2026-01-02T00:00:00Z") == "2026-01-02"
    assert euvd_date("?") is None


# --- vendor yalanlaması: yalnızca kendi ürünü ---

def test_vendor_denial_requires_known_matching_vendor(conn):
    db.add_evidence(conn, "CVE-2026-0950", "cisa_kev", "active", "k", source_date="2026-01-01")
    recompute(conn, {"CVE-2026-0950"}, emit_events=False)
    conn.execute("UPDATE vulns SET first_active_at = '2026-01-01', vendor = 'n/a'")
    db.add_context(conn, "CVE-2026-0950", "paloalto", "denial", "not aware", "u", "2026-02-01")
    assert not in_conflict(conn, "CVE-2026-0950")                         # üretici bilinmiyor
    conn.execute("INSERT INTO affected(cve_id, vendor, product) VALUES ('CVE-2026-0950', 'Palo Alto Networks', 'PAN-OS')")
    assert in_conflict(conn, "CVE-2026-0950")                             # CVE kaydı Palo Alto ürünü diyor
    db.add_context(conn, "CVE-2026-0951", "certfr", "denial", "x", "u", "2026-02-01")   # CERT'ler her CVE için


def test_feed_active_clears_own_old_denial(conn):
    from tests.test_vulnradar_features import _vendor_feed
    db.set_source_state(conn, "fortinet", "ok")
    db.add_context(conn, "CVE-2026-0100", "fortinet", "denial", "old", "https://x/a", "2026-01-01")
    _vendor_feed([("b", "2026-04-02", "Fortinet is aware of an instance where this was exploited in the wild.")]).run(conn)
    assert not conn.execute("SELECT 1 FROM context WHERE cve_id='CVE-2026-0100' AND kind='denial'").fetchone()


def test_multi_cve_bulletin_does_not_assign_vendor(conn):
    from collectors.feeds import FeedCollector

    class Bulletin(FeedCollector):
        name, label, vendor = "paloalto", "PA", "Palo Alto Networks"

        def fetch(self, url, **kw):
            return mock.Mock(content=b"<rss><channel><item><guid>g</guid><link>https://x/g</link>"
                                     b"<title>Impact of OSS CVEs</title></item></channel></rss>")

        def process(self, item):
            return {f"CVE-2026-20{i}" for i in range(10, 15)}, None, None, item["link"]
    Bulletin().run(conn)
    assert conn.execute("SELECT COUNT(*) FROM vulns WHERE vendor IS NOT NULL").fetchone()[0] == 0


# --- onarım ---

def test_repair_removes_verified_false_evidence(conn):
    db.add_evidence(conn, "CVE-2026-150691", "certfr", "poc", "https://cf/1743",
                    "Multiples — “…| Publication | 17 décembre 2026 | Publication d'une preuve de concept pour la "
                    "vulnérabilité CVE-2026-128988 | Non qualif”")
    db.add_evidence(conn, "CVE-2026-128988", "certfr", "poc", "https://cf/1743",
                    "Multiples — “Publication | 17 décembre 2026 | Publication d'une preuve de concept pour la "
                    "vulnérabilité CVE-2026-128988 | Non qualifié”")
    db.add_evidence(conn, "CVE-2025-31324", "certfr", "active", "https://cf/x",
                    "SAP — “Le bulletin a été mis à jour sans faire mention de son exploitation active.”")
    db.add_evidence(conn, "CVE-2026-131530", "cisco", "active", "https://c/1",
                    "ASA — “In December 2026, the Cisco PSIRT became aware of active exploitation of this vulnerability.”")
    recompute(conn, {"CVE-2026-150691", "CVE-2026-128988", "CVE-2025-31324", "CVE-2026-131530"}, emit_events=False)
    conn.execute("DELETE FROM feed_items WHERE item_key = 'audit-repair:1'")
    db._repair_text_evidence(conn)
    left = {r[0] for r in conn.execute("SELECT cve_id FROM evidence")}
    assert left == {"CVE-2026-128988", "CVE-2026-131530"}
    assert conn.execute("SELECT e_level FROM vulns WHERE cve_id = 'CVE-2026-150691'").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM events WHERE notified = 0").fetchone()[0] == 0   # bildirim yok


# --- düşük öncelik ---

def test_fixed_versions_skip_wildcards_and_compound():
    aff = [{"vendor": "Linux", "product": "Linux", "versions": json.dumps([
        {"version": "6.0", "lessThan": "6.0.*", "status": "affected"},
        {"version": "0", "lessThan": "2.0.50727.9073 AND 4.7.4150.0", "status": "affected"},
        {"version": "5.10", "lessThan": "5.10.200", "status": "affected"}])}]
    # 6.0.* bütün 6.0 dalıdır; birleşik değerin nerede bittiği bilinmez, o aralık açık sayılır ve hiçbir aday kalmaz
    assert fixed_versions(aff) == {"items": [], "more_products": 0}
    versions = json.loads(aff[0]["versions"])
    aff[0]["versions"] = json.dumps([versions[0], versions[2]])
    assert fixed_versions(aff) == {"items": [{"vendor": "Linux", "product": "Linux", "more": 0, "highest_only": False, "versions": [
        {"branch": "5.10", "fixed": "5.10.200"}]}], "more_products": 0}


def test_osv_partial():
    fixed = {"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1"}]}]}
    open_ = {"ranges": [{"events": [{"introduced": "0"}]}]}
    assert osv_status({"affected": [fixed, open_]}) == "partial"


def test_paloalto_transient_error_retries_item():
    err = Exception("bağlantı koptu")
    with mock.patch("core.http.get", side_effect=err), pytest.raises(Exception):
        PaloAltoCollector().process({"link": "https://security.paloaltonetworks.com/CVE-2026-0001",
                                     "title": "CVE-2026-0001 PAN-OS"})
    e404 = Exception("yok")
    e404.response = mock.Mock(status_code=404)
    with mock.patch("core.http.get", side_effect=e404):
        cves, *_ = PaloAltoCollector().process({"link": "https://security.paloaltonetworks.com/CVE-2026-0001",
                                                "title": "CVE-2026-0001 PAN-OS"})
    assert cves == {"CVE-2026-0001"}


# --- arayüz: liste rozetinin rengi gerçek kanıt türünden ---

def test_list_badge_kind_is_actual_evidence_kind(conn):
    from fastapi.testclient import TestClient
    import api.app as appmod
    db.add_evidence(conn, "CVE-2026-0960", "cisa_ssvc", "poc", "u", "SSVC Exploitation: poc")
    db.add_evidence(conn, "CVE-2026-0960", "circl", "active", "c1", "Sömürü bildirimi", "low")
    db.add_evidence(conn, "CVE-2026-0960", "vulncheck_kev", "active", "v1", "VulnCheck KEV")
    db.add_evidence(conn, "CVE-2026-0960", "vulncheck_kev", "poc", "v2", "XDB")
    recompute(conn, {"CVE-2026-0960"}, emit_events=False)
    conn.commit()
    item = TestClient(appmod.app).get("/api/vulns?levels=3,2,1,0").json()["items"][0]
    assert item["evidence_kind"] == {"cisa_ssvc": "poc", "circl": "low", "vulncheck_kev": "active"}
    assert item["evidence"] == {"cisa_ssvc": 1, "circl": 1, "vulncheck_kev": 2}
