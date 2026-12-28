"""Bülten toplayıcıları: sömürü beyanı yalnızca adı geçen CVE'ye yazılır (denetim bulguları B1, B4, B6, B9, B10)."""
import time
from unittest import mock

import pytest

from collectors import android, apple, feeds
from collectors.base import classify_own
from collectors.cvelist import parse_record, store_parsed
from collectors.rapid7 import Rapid7Collector
from core import db
from core.exploitability import recompute

C = "CVE-2026-138046"
TABLE = ("| Exploitation | Date | Référence | Confiance |\n|---|---|---|---|\n"
         "| Publication d'une preuve de concept | 12/12/2026 | x | y |")
# Yalın classify bu cümleyi "active" sayar; iddia yalnızca adı geçen eski CVE'ye aittir
MIXED = "CVE-2025-0001 has been exploited, but exploitation of this vulnerability has not been observed."


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "t.db")
    yield c
    c.close()


def _kinds(per):
    return {c: r[0] for c, r in per.items() if r[0]}


def _json(monkeypatch, doc):
    monkeypatch.setattr(feeds.http, "get", lambda *a, **k: mock.Mock(json=lambda: doc))


def _rss(*items):
    body = "".join("<item>" + "".join(f"<{k}><![CDATA[{v}]]></{k}>" for k, v in it.items()) + "</item>" for it in items)
    return mock.Mock(content=f"<rss><channel>{body}</channel></rss>".encode())


def _run(monkeypatch, conn, collector, *items):
    monkeypatch.setattr(collector, "fetch", lambda url, **kw: _rss(*items))
    collector.run(conn)
    return conn.execute("SELECT status, message FROM source_state WHERE source = ?", (collector.name,)).fetchone()


# --- CERT-FR tablosu (B1) ---

def test_certfr_table_header_row_is_not_exploitation():
    assert feeds.certfr_table(TABLE, {C})[C][0] == "poc"


def test_certfr_exploitation_row_still_active():
    t = "| Type | Date |\n|---|---|\n| Exploitation | Depuis novembre 2026 |"
    assert feeds.certfr_table(t, {C})[C][0] == "active"


def test_certfr_header_without_separator_or_with_poc_words():
    assert feeds.certfr_table("| Exploitation | Date | Référence |", {C}) == {}
    assert feeds.certfr_table("| Preuve de concept | Date |\r\n| :--- | ---: |\r\n", {C}) == {}


@pytest.mark.parametrize("rows,kind", [
    ("| Exploitation | 12 mai 2026 | x |\n|---|---|---|", "active"),          # tarihli satır hiçbir zaman başlık değildir
    ("| Exploitation | 12 mai 2026 | x |\n| - | - | - |", "active"),
    ("| Exploitation | Depuis plusieurs semaines | x |\n| - | - | - |", "active"),   # "| - |" ayraç değil, boş satır
    ("| Exploitation | Depuis plusieurs semaines | CERT-FR |", "active"),
    ("| Exploitation | En cours | CERT-FR |", "active"),
    ("| Exploitation | CERT-FR | 12 mai 2026 |\n|---|---|---|", "active"),
    ("| Exploitation | Référence | Confiance |", None),
    ("| Exploitation | Période | Origine |\n|:---|:---:|---:|", None),
    ("| Preuve de concept | 12 mai 2026 | x |\n| - | - | - |", "poc"),
])
def test_certfr_header_rule(rows, kind):
    assert feeds.certfr_table(rows, {C}).get(C, (None,))[0] == kind


EMPTY_ROWS = ["Exploitation | | |", "Exploitation | - | - |", "Exploitation | – | — |", "Exploitation | N/A | n/a |"]
NEGATED_ROWS = [f"Exploitation | {c} | CERT-FR | Validé" for c in (
    "Aucune", "Aucune connue", "Aucune connue à ce jour", "**Aucune**", "Non", "Non.", "Non connue", "Pas de cas connu",
    "Pas d'exploitation connue", "Pas d’exploitation connue", "Aucune exploitation connue", "Non exploitée",
    "Non rapportée", "Jamais observée", "Pas connue", "Absence d'exploitation connue")]
STATED_ROWS = [f"Exploitation | {c} | CERT-FR | Validé" for c in (
    "Date inconnue", "Depuis plusieurs semaines", "Non datée", "Aucune date", "Pas de date précise", "Inconnue",
    "Aucune information sur la date", "Aucun détail public", "Pas de détails", "-", "", "12 mai 2026")]


@pytest.mark.parametrize("row,active", [(r, False) for r in EMPTY_ROWS + NEGATED_ROWS] + [(r, True) for r in STATED_ROWS])
def test_certfr_empty_or_negated_exploitation_row(conn, row, active):
    content = f"| Type | Date | Référence | Confiance |\n|---|---|---|---|\n| {row} |"
    assert _kinds(feeds.certfr_table(content, {C})) == ({C: "active"} if active else {})
    _seed(conn, C, row.strip(" |"))                       # onarım aynı kuralı saklanan satıra uygular
    recompute(conn, {C}, emit_events=False)
    _repair(conn)
    assert _evidence(conn) == ({C: "active"} if active else {})
    assert conn.execute("SELECT e_level FROM vulns").fetchone()[0] == (3 if active else 0)


def _certfr(monkeypatch, kind, doc):
    _json(monkeypatch, doc)
    link = f"https://www.cert.cyber.gouv.fr/{kind}/CERTFR-2026-ALE-001/"
    return feeds.CertFrCollector().process({"link": link})


@pytest.mark.parametrize("kind,active", [("alerte", 5), ("avis", 0)])
def test_certfr_alert_page_level_claim_covers_all_cves(monkeypatch, kind, active):
    """Tek konulu uyarıda "ces vulnérabilités" 3'ten fazla CVE için de geçerlidir; aviste değildir (B9)."""
    ids = [f"CVE-2026-1000{i}" for i in range(5)]
    _, per, _, _ = _certfr(monkeypatch, kind, {"summary": "", "cves": [{"name": c} for c in ids],
                                               "content": "Ces vulnérabilités sont activement exploitées."})
    assert len(_kinds(per)) == active


def test_certfr_reads_cve_from_summary_only_as_last_resort(monkeypatch):
    summary = f"Incidents corrélés à la vulnérabilité {C}."
    assert _certfr(monkeypatch, "alerte", {"summary": summary, "content": "x"})[0] == {C}
    doc = {"summary": summary, "content": "x", "cves": [{"name": "CVE-2026-0001"}]}
    assert _certfr(monkeypatch, "alerte", doc)[0] == {"CVE-2026-0001"}


def test_certfr_claim_about_flaws_without_cve_id(monkeypatch):
    """CERTFR-2026-ALE-018: numarasız yeni açıklar hakkındaki cümle bildirimdeki CVE'lere yazılmaz."""
    summary = "L'éditeur indique que des nouvelles vulnérabilités, sans identifiants CVE, sont activement exploitées."
    _, per, _, _ = _certfr(monkeypatch, "alerte", {"summary": summary, "content": "", "cves": [{"name": C}]})
    assert _kinds(per) == {}


# --- Vendor bültenleri (B4) ---

def _cisco(monkeypatch, ids, note):
    _json(monkeypatch, {"document": {"notes": [{"title": "Exploitation and Public Announcements", "text": note}]},
                        "vulnerabilities": [{"cve": c} for c in ids]})
    return feeds.CiscoCollector()


SDWAN = [f"CVE-2026-2012{i}" for i in (2, 6, 8, 9)]
SDWAN_NOTE = ("The Cisco PSIRT is not aware of any malicious use of CVE-2026-20126 and CVE-2026-20129. "
              "The Cisco PSIRT is aware of active exploitation of CVE-2026-20128 and CVE-2026-20122 only.")


def test_cisco_named_cves_only(monkeypatch):
    _, per, _, _ = _cisco(monkeypatch, SDWAN, SDWAN_NOTE).process({"guid": "https://x/cisco-sa-1", "description": ""})
    assert {c for c, r in per.items() if r[0] == "active"} == {"CVE-2026-20122", "CVE-2026-20128"}


def test_cisco_page_level_claim_covers_all_cves(monkeypatch):
    note = "The Cisco PSIRT is aware of active exploitation of these vulnerabilities."
    _, per, _, _ = _cisco(monkeypatch, SDWAN, note).process({"guid": "https://x/cisco-sa-1"})
    assert set(_kinds(per)) == set(SDWAN)


@pytest.mark.parametrize("note,active,denied", [
    (SDWAN_NOTE, {"CVE-2026-20122", "CVE-2026-20128"}, {"CVE-2026-20126", "CVE-2026-20129"}),
    # Bültenin geneli için yalanlama, sömürüldüğü adıyla söylenen CVE'ye yazılmaz
    ("The Cisco PSIRT is not aware of any malicious use of these vulnerabilities. "
     "In April 2026, the Cisco PSIRT became aware of active exploitation of CVE-2026-20122.",
     {"CVE-2026-20122"}, {"CVE-2026-20126", "CVE-2026-20128", "CVE-2026-20129"}),
])
def test_same_item_never_gives_active_and_denial(monkeypatch, conn, note, active, denied):
    _run(monkeypatch, conn, _cisco(monkeypatch, SDWAN, note), {"guid": "https://x/cisco-sa-1", "title": "T"})
    assert {r[0] for r in conn.execute("SELECT cve_id FROM evidence WHERE kind = 'active'")} == active
    assert {r[0] for r in conn.execute("SELECT cve_id FROM context WHERE kind = 'denial'")} == denied


def test_fortinet_and_paloalto_named_cves_only(monkeypatch):
    a, b = "CVE-2026-0001", "CVE-2026-0002"
    text = f"Fortinet is aware of active exploitation of {a} only."
    _, per, _, _ = feeds.FortinetCollector().process({"description": f"{text} Fixes {a}, {b}."})
    assert _kinds(per) == {a: "active"}
    _json(monkeypatch, {"exploit": [{"lang": "en", "value": text}], "cves": [a, b]})
    cves, per, _, _ = feeds.PaloAltoCollector().process({"link": "https://security.paloaltonetworks.com/PAN-SA-1"})
    assert cves == {a, b} and _kinds(per) == {a: "active"}


def test_mixed_sentence_names_another_cve(monkeypatch, conn):
    _, per, _, _ = _cisco(monkeypatch, [C], MIXED).process({"guid": "https://x/cisco-sa-1"})
    assert _kinds(per) == {}
    store_parsed(conn, parse_record({
        "cveMetadata": {"state": "PUBLISHED", "cveId": C},
        "containers": {"cna": {"providerMetadata": {"shortName": "acme"}, "descriptions": [{"lang": "en", "value": "x"}],
                               "exploits": [{"lang": "en", "value": MIXED}]}}}))
    assert not conn.execute("SELECT 1 FROM evidence").fetchone()
    assert conn.execute("SELECT cve_id, kind FROM context").fetchall()[0][:] == (C, "denial")


# --- Yalnızca yabancı CVE anan cümle ---

OWN = {"CVE-2026-0001", "CVE-2026-0002"}
FOREIGN = [("This is similar to CVE-2026-0005, which was exploited in the wild.", set()),
           ("Cisco is aware of continued exploitation of CVE-2026-0005.", set()),
           ("This vulnerability is similar to CVE-2026-0005, which was exploited in the wild.", set()),
           ("CVE-2026-0005 was not exploited at first, but it is now being exploited in the wild.", set()),
           # Cümlenin kendisi bültenin açığından söz ediyor ya da hiç CVE anmıyor
           ("Cisco is aware of exploitation of this vulnerability in conjunction with CVE-2026-0005.", OWN),
           ("This vulnerability, a bypass of CVE-2026-0005, is being exploited in the wild.", OWN),
           ("This is a bypass of CVE-2026-0005. This vulnerability is being exploited in the wild.", OWN),
           ("Cisco is aware of active exploitation of these vulnerabilities.", OWN)]


def _cna(conn, text):
    store_parsed(conn, parse_record({
        "cveMetadata": {"state": "PUBLISHED", "cveId": "CVE-2026-0001"},
        "containers": {"cna": {"providerMetadata": {"shortName": "acme"}, "descriptions": [{"lang": "en", "value": "x"}],
                               "exploits": [{"lang": "en", "value": text}]}}}))


@pytest.mark.parametrize("text,active", FOREIGN)
def test_claim_about_foreign_cve_is_not_ours(monkeypatch, conn, text, active):
    _cna(conn, text)
    assert {r[0] for r in conn.execute("SELECT cve_id FROM evidence")} == active & {"CVE-2026-0001"}
    vulns = [{"cve": c, "notes": [{"text": text}]} for c in sorted(OWN)]
    _json(monkeypatch, {"document": {"notes": [{"title": "Exploitation", "text": text}]}, "vulnerabilities": vulns})
    _, per, _, _ = feeds.CiscoCollector().process({"guid": "https://x/cisco-sa-1"})
    assert set(_kinds(per)) == active
    _, per, _, _ = feeds.FortinetCollector().process({"description": "", "ns/csaf|link": "https://x/csaf"})
    assert set(_kinds(per)) == active


# {b}, {c}: yabancı CVE'ler. Beyan yabancı CVE'ye açıkça bağlı değilse bültenin kendi açığına aittir
OURS_ACTIVE = [
    "This vulnerability is a patch bypass of {b} and is being exploited in the wild.",
    "This vulnerability exists because of an incomplete fix for {b} and has been exploited in the wild.",
    "This vulnerability (a bypass of {b}) is being actively exploited in the wild.",
    "Exploited in the wild together with {b}.",
    "This has been exploited in the wild in conjunction with {b}.",
    "{b}'s fix was incomplete; the issue is being actively exploited.",
    "The Cisco PSIRT is aware of active exploitation of the vulnerability that is described in this advisory in conjunction"
    " with {b}.",
    "It is being actively exploited in the wild, chained with {b}.",
    "Exploited: Yes (see also {b})",
    "Active exploitation has been observed, see also {b}.",
    "Observed active exploitation chaining {b} with this issue.",
    "This vulnerability and {b} have been exploited in the wild.",
    "This vulnerability, along with {b}, has been exploited in the wild.",
    "A bypass of {b} is being exploited in the wild.",
    "This is similar to {b}, which was exploited in 2024, and is now being exploited in the wild.",
    "Unlike {b}, which has not been exploited, this vulnerability is being exploited in the wild.",
    "{b} is being exploited in the wild together with this vulnerability.",
    "Cisco is aware of active exploitation of {b} and this vulnerability.",
    "This issue was found after {b} was patched and is being exploited in the wild.",
    "The vulnerability (a variant of an earlier flaw, {b}) has been exploited in the wild.",
    "{b} was fixed in the May update, but the issue is being actively exploited in the wild.",
    "This vulnerability is a regression of {b} that is being exploited in the wild.",
    "This vulnerability is being actively exploited in the wild; {b} is not known to be exploited.",
    "Fortinet has confirmed that this vulnerability and {b} are being exploited in the wild.",
    "The Cisco PSIRT is aware that this vulnerability and {b} are being actively exploited in the wild.",
    "Cisco has confirmed that this vulnerability, {b} and {c} have been exploited in the wild.",
    "There is evidence that this vulnerability and {b} have been exploited in the wild.",
    "This vulnerability was reported by Mandiant, and it and {b} have been exploited in the wild.",
    "Active exploitation of {b} and this vulnerability has been observed.",
    "Active exploitation of both {b} and this vulnerability has been observed.",
    "Active exploitation of {b} combined with this vulnerability has been observed in the wild.",
    "{b} was patched in October but a bypass is being exploited in the wild.",
    "{b} was fixed in October, but a new variant is being exploited in the wild.",
    "{b} was fixed in October and customers are now being exploited through this vulnerability in the wild.",
    "{b}, together with this vulnerability, has been exploited in the wild.",
    "{b}, along with this vulnerability, has been exploited in the wild.",
    "{b}, as well as this vulnerability, has been exploited in the wild.",
    "{b}, chained with this vulnerability, has been exploited in the wild.",
    "{b} was incompletely patched and is still being exploited in the wild.",
    "This vulnerability is a bypass of {b}, which was fixed in October and is being exploited in the wild.",
    "The zero-day and {b} have been exploited in the wild.",
    "It has been exploited in the wild after exploitation of {b}.",
    "Cisco became aware of active exploitation in November 2026, similar to attacks against {b}.",
    "Cisco is not aware of exploitation of {b}, but this vulnerability has been exploited in the wild.",
    "A vulnerability in FortiOS, different from {b}, has been exploited in the wild.",
    "A critical vulnerability in Cisco ASA, unlike {b}, is being actively exploited in the wild.",
    "A second flaw, found after {b}, has been exploited in the wild.",
    "A command injection vulnerability and {b} have been exploited in the wild.",
    "{b} and another flaw in the same component have been exploited in the wild.",
    "{b} is a different flaw; it has been exploited in the wild.",
    "{b} was fixed in October, but it can still be exploited through another endpoint and is being exploited in the wild.",
    "{b} covers the management interface, while the VPN flaw has been exploited in the wild.",
    "{b} has been exploited in the wild, and so has this vulnerability.",
    "{b} was exploited in October, and this vulnerability is now being exploited in the wild.",
    "{b} was exploited in October; the product is being exploited in the wild again.",
    "{b} (patched in October) did not address the root cause, which is being exploited in the wild.",
    "{b} was exploited in October, and version 7.6 is being actively exploited.",
    "{b} was exploited in October, and unpatched firewalls are being exploited in the wild.",
    "{b} was exploited in October, yet attackers are now exploiting this vulnerability in the wild.",
    "{b} was exploited in October, FortiOS has been exploited in the wild since November.",
    "{b}, which was exploited in the wild, led us to a new flaw that is being exploited in the wild.",
    "FortiOS, {b} and {c} have been exploited in the wild.",
    "This vulnerability is being exploited in the wild in the same campaign where {b} was exploited.",
    "This vulnerability has been exploited in the wild on devices where {b} had already been exploited.",
    "Fortinet has observed this vulnerability being exploited in the wild on devices where {b} was previously exploited.",
    "Exploitation of this vulnerability has been observed in the wild in the same attacks where {b} was exploited.",
    "Fortinet confirmed active exploitation of this vulnerability in the wild and that {b} was exploited earlier.",
    "This vulnerability has been exploited in the wild, which suggests that {b} was also exploited.",
]
OURS_NONE = [
    "This is similar to {b}, which was exploited in the wild.",
    "Cisco is aware of continued exploitation of {b}.",
    "This issue is not related to {b}, which is being actively exploited.",
    "It was discovered while investigating {b}, which was exploited in the wild.",
    "{b} and {c} have been exploited in the wild.",
    "{b} has not been exploited.",
    "Cisco is not aware of any malicious use of {b}.",
    "{b}, a flaw in another product, has been exploited in the wild.",
    "{b} was disclosed in May and has been exploited in the wild.",
    "{b} was exploited in May, and it is still being exploited in the wild.",
    "Threat actors are actively exploiting {b}.",
    "Cisco is aware of attacks exploiting {b} in the wild.",
    "Cisco is aware of active exploitation of the vulnerabilities that are described in {b} and {c} only.",
    "Proof-of-concept exploit code for {b} is publicly available.",
    "La vulnérabilité {b} est activement exploitée.",
    "An earlier vulnerability, {b}, has been exploited in the wild.",
    "The previous flaw ({b}) was exploited in the wild.",
    "Note that {b} is on the KEV list and is being actively exploited in the wild.",
    "{b} has a public proof of concept.",
    "{b} has not been exploited in the wild, but exploitation attempts have been observed.",
    "No exploitation of {b} has been observed, but a PoC is available.",
    "Fortinet has observed {b} being exploited in the wild.",
    "There are reports of {b} being exploited in the wild.",
    "{b} (FortiWeb) and {c} (FortiOS) have been exploited in the wild.",
    "Neither {b} nor {c} has been exploited in the wild.",
    "For {b}, active exploitation has been observed in the wild.",
    "{b}: exploited in the wild",
    "The vulnerability tracked as {b} has been exploited in the wild.",
    "{b} was exploited in May; it was patched in June, and it is still being exploited in the wild.",
    "{b} has been exploited in the wild, and a public PoC exploit is available.",
    "{b} was exploited in October but has not been exploited since.",
    "Although exploitation of {b} has not been observed, a PoC is public.",
    "Cisco is not aware of any exploitation of {b} at this time.",
    "{b} was fixed in June and has since been exploited in the wild.",
    "The FortiWeb flaw {b} was exploited in the wild before it was fixed.",
]
OURS_DENIED = [
    "Cisco is not aware of any malicious use of the vulnerability; {b} is a separate issue.",
    "This vulnerability has not been exploited, unlike {b}, which was exploited in the wild.",
    "{b} has been exploited, but exploitation of this vulnerability has not been observed.",
    "There is no evidence that this vulnerability or {b} has been exploited in the wild.",
    "Cisco is not aware that this vulnerability or {b} has been exploited in the wild.",
    "Neither this vulnerability nor {b} has been exploited in the wild.",
    "Exploitation of {b} or this vulnerability has not been observed.",
    "No exploitation of {b} or this vulnerability has been observed in the wild.",
    "Cisco is not aware of any malicious use of {b} or of this vulnerability.",
    "There are no reports of exploitation in the wild; {b} was exploited in October.",
    "Cisco is not aware of any malicious use, unlike the exploitation of {b}.",
    "A flaw distinct from {b} has not been exploited in the wild.",
    "{b} was exploited in October, but Cisco is not aware of any malicious use of the product.",
    "{b} was exploited in October, but no exploitation has been observed here.",
    "Only {b} has been exploited in the wild; the others have not been exploited.",
    "Although {b} has been exploited in the wild, Cisco is not aware of any malicious use of this vulnerability.",
    "{b} is being exploited in the wild, but it has not been exploited.",
    "{b} was exploited in October, FortiOS has not been exploited.",
    "Cisco is not aware of any exploitation of this vulnerability on devices where {b} was exploited.",
    "This vulnerability has not been exploited in the campaign where {b} was exploited.",
    "There is no evidence that this vulnerability was exploited in the incidents where {b} was exploited.",
    "{b} was fixed in June and has not been exploited, and neither has this vulnerability been exploited in the wild.",
]
OURS_POC = [
    "A proof-of-concept exploit for {b} and this vulnerability is publicly available.",
    "A PoC is publicly available, derived from the PoC for {b}.",
    "The proof of concept for {b} is publicly available and works against the product.",
    "A PoC for {b} and it is publicly available.",
    "{b} was exploited in October, and a public PoC exploit exists for this vulnerability.",
]


@pytest.mark.parametrize("text,kind,denied", [(t, "active", False) for t in OURS_ACTIVE] + [(t, None, False) for t in OURS_NONE]
                         + [(t, None, True) for t in OURS_DENIED] + [(t, "poc", False) for t in OURS_POC])
@pytest.mark.parametrize("path", ["cisco", "fortinet", "cna"])
def test_foreign_cve_sentence_through_real_paths(monkeypatch, conn, path, text, kind, denied):
    own, text = "CVE-2026-0001", text.format(b="CVE-2025-0005", c="CVE-2025-0006")
    if path == "cna":
        _cna(conn, text)
    elif path == "cisco":
        _run(monkeypatch, conn, _cisco(monkeypatch, [own], text), {"guid": "https://x/cisco-sa-1", "title": "T"})
    else:
        _json(monkeypatch, {"vulnerabilities": [{"cve": own, "notes": [{"text": text}]}]})
        c = feeds.FortinetCollector()
        monkeypatch.setattr(c, "fetch", lambda url, **kw: mock.Mock(content=(
            '<rss xmlns:csaf="http://csaf"><channel><item><guid>g</guid><title>T</title><link>https://x/g</link>'
            '<csaf:link>https://x/csaf</csaf:link></item></channel></rss>').encode()))
        c.run(conn)
    assert [tuple(r) for r in conn.execute("SELECT cve_id, kind FROM evidence")] == ([(own, kind)] if kind else [])
    assert [tuple(r) for r in conn.execute("SELECT cve_id, kind FROM context")] == ([(own, "denial")] if denied else [])


@pytest.mark.parametrize("unit", ["CVE-2025-0005, ", "CVE-2025-0005 is known and was seen and ", "active exploitation of ",
                                  "active exploitation of the thing CVE-2025-0005 patch ", "CVE-2025-0005 was exploited, ",
                                  "CVE-2025-0005 was exploited and it is fixed and ", "CVE-2025-0005 was exploited; ",
                                  "it was fixed, but CVE-2025-0005 was exploited, but "])
def test_long_foreign_sentence_is_linear(unit):
    """500 KB'lık tek cümle: süre metnin karesiyle artarsa burada dakikalar sürer (hedef 2 sn; sınır yavaş makine payıyla)."""
    text = ("CVE-2025-0005 " + unit * (500_000 // len(unit) + 1))[:500_000]
    start = time.monotonic()
    classify_own(text, {"CVE-2026-0001"})
    assert time.monotonic() - start < 6


def test_paloalto_foreign_cve_beyond_scanned_part(monkeypatch):
    """JSON'un yalnızca ilk 200.000 karakterindeki CVE'ler bültenindir; sonrasında adı geçen yabancıdır."""
    _json(monkeypatch, {"cves": sorted(OWN), "pad": "x" * 200000, "exploit": FOREIGN[1][0]})
    cves, per, _, _ = feeds.PaloAltoCollector().process({"link": "https://security.paloaltonetworks.com/PAN-SA-1"})
    assert cves == OWN and _kinds(per) == {}


@pytest.mark.parametrize("text,denied", [
    ("CVE-2026-0005 has not been exploited.", set()),
    ("Cisco is not aware of any malicious use of these vulnerabilities.", OWN)])
def test_denial_about_foreign_cve_is_not_ours(monkeypatch, conn, text, denied):
    _run(monkeypatch, conn, _cisco(monkeypatch, sorted(OWN), text), {"guid": "https://x/cisco-sa-1", "title": "T"})
    assert {r[0] for r in conn.execute("SELECT cve_id FROM context WHERE kind = 'denial'")} == denied
    conn.execute("DELETE FROM context")
    _cna(conn, text)
    assert {r[0] for r in conn.execute("SELECT cve_id FROM context")} == denied & {"CVE-2026-0001"}


def test_certfr_and_ics_foreign_cve(monkeypatch):
    summary = "La vulnérabilité CVE-2026-0005 est activement exploitée."
    _, per, _, _ = _certfr(monkeypatch, "alerte", {"summary": summary, "content": "x", "cves": [{"name": C}]})
    assert _kinds(per) == {}
    assert _kinds(feeds.ics_statement(_ics("CVE-2026-0005 has been actively exploited."))) == {}


# --- Ivanti (B6) ---

def _ivanti(n_links, text):
    links = "".join(f'<a href="https://forums.ivanti.com/s/article/X-CVE-2026-100{i}">x</a>' for i in range(n_links))
    return {"guid": "g", "title": "Update", "description": f"<p>{text}</p>{links}", "link": ""}


@pytest.mark.parametrize("text,table", [
    ("We are aware of a limited number of customers whose solution has been exploited.", "evidence"),
    ("We have no evidence of these vulnerabilities being exploited in the wild.", "context")])
def test_ivanti_visible_cves_decide_page_level(monkeypatch, conn, text, table):
    """Bağlantılardaki CVE'ler yazıyı 3 sınırının üstüne taşıyıp görünür CVE'nin beyanını düşürmez."""
    _run(monkeypatch, conn, feeds.IvantiCollector(), _ivanti(3, f"CVE-2026-0001 is fixed. {text}"))
    assert [r[0] for r in conn.execute(f"SELECT cve_id FROM {table}")] == ["CVE-2026-0001"]
    assert conn.execute("SELECT COUNT(*) FROM vulns").fetchone()[0] == 4          # bağlantıdakiler yine izlenir


def test_ivanti_links_only_uses_link_set():
    claim = "We are aware of a limited number of customers whose solution has been exploited."
    assert len(_kinds(feeds.IvantiCollector().process(_ivanti(3, claim))[1])) == 3
    assert _kinds(feeds.IvantiCollector().process(_ivanti(4, claim))[1]) == {}


def test_ivanti_cves_from_links():
    body = ('<a href="https://forums.ivanti.com/s/article/X-CVE-2026-104935">EPMM</a> We are aware of a limited'
            ' number of customers whose solution has been exploited.')
    cves, per, _, _ = feeds.IvantiCollector().process({"title": "Update", "description": body, "link": ""})
    assert cves == {"CVE-2026-104935"} and per["CVE-2026-104935"][0] == "active"


# --- Haber, Android, Apple, CISA ICS ---

def test_news_claim_only_for_named_cve():
    _, per, _, _ = feeds.NewsCollector().process({
        "title": "Patch day", "description": "CVE-2026-0001 is actively exploited in attacks. CVE-2026-0002 is a DoS bug."})
    assert _kinds(per) == {"CVE-2026-0001": "active"}


def test_android_and_apple_named_cve_only():
    page = "<p>CVE-2026-0001 has been exploited in the wild, but CVE-2026-0002 has not been exploited.</p>"
    assert set(android.parse_bulletin(page)) == {"CVE-2026-0001"}
    page = "WebKit Impact: Apple is aware that CVE-2026-0001 has been exploited. Description: x CVE-2026-0001 CVE-2026-0002"
    assert set(apple.parse_bulletin(page)) == {"CVE-2026-0001"}


def _ics(text, n=2):
    return {"document": {"notes": [{"category": "general", "text": text}]},
            "vulnerabilities": [{"cve": f"CVE-2026-{i:04}"} for i in range(1, n + 1)]}


def test_ics_named_cve_only():
    assert _kinds(feeds.ics_statement(_ics("CVE-2026-0001 has been actively exploited."))) == {"CVE-2026-0001": "active"}


def test_ics_page_level_statement_covers_large_bulletin():
    r = feeds.ics_statement(_ics("Known public exploitation targeting these vulnerabilities has been reported to CISA.", 150))
    assert len(_kinds(r)) == 150


@pytest.mark.parametrize("sentence,kind", [
    ("Known public exploits target this vulnerability.", "poc"),
    ("There is no public PoC among the known public exploits that target this product.", None),
    ("No known public exploits specifically target this vulnerability.", None),
])
def test_ics_poc_honours_non_claims(sentence, kind):
    assert set(_kinds(feeds.ics_statement(_ics(sentence))).values()) == ({kind} if kind else set())


# --- CVE okunamayan öğe uyarısı (B10) ---

class _Blind(feeds.FeedCollector):
    name, label, vendor = "blind", "Blind", "X"

    def process(self, item):
        return set(), None, None, ""


def test_feed_warns_when_raw_has_cve_but_none_extracted(monkeypatch, conn):
    items = [{"guid": "a", "title": "Update", "description": f'<a href="https://x/{C}">x</a>'}, {"guid": "b", "title": "x"}]
    st = _run(monkeypatch, conn, _Blind(), *items)
    assert st["status"] == "warn" and "1 öğede CVE okunamadı" in st["message"]
    # Öğe okunmuş sayılır: uyarı her turda yinelenmez, geçici hata gibi yeniden denenmez
    assert "yeniden denenecek" not in st["message"]
    assert _run(monkeypatch, conn, _Blind(), *items)["status"] == "ok"


@pytest.mark.parametrize("collector,item", [
    (_Blind, {"title": "Sample CVE-2077-00666"}),                                              # uydurma numara
    (feeds.JpcertCollector, {"title": f"Alert {C}", "link": "https://example.com/x"}),         # yabancı adres
    (feeds.CertFrCollector, {"title": C, "link": "https://www.cert.ssi.gouv.fr/actualite/CERTFR-2026-ACT-001/"}),
    (feeds.NewsCollector, {"title": "News", "description": f'<a href="https://x/{C}">related</a>'}),
    (Rapid7Collector, {"title": "Report", "description": f'<a href="https://x/{C}">related</a>'}),
])
def test_no_warning_for_invalid_or_skipped_items(monkeypatch, conn, collector, item):
    assert _run(monkeypatch, conn, collector(), {"guid": "a", **item})["status"] == "ok"


def test_certfr_counts_unread_items_of_both_feeds(monkeypatch, conn):
    c = feeds.CertFrCollector()
    monkeypatch.setattr(c, "process", lambda item: (set(), None, None, ""))
    monkeypatch.setattr(c, "fetch", lambda url, **kw: _rss({"guid": url, "title": C}))
    c.run(conn)
    assert "2 öğede CVE okunamadı" in conn.execute("SELECT message FROM source_state").fetchone()[0]


# --- Tek seferlik onarım ---

HEADER = "Exploitation | Date | Référence | Confiance"


def _seed(conn, cve, snippet, source="certfr", kind="active"):
    db.add_evidence(conn, cve, source, kind, f"https://cf/{cve}", f"Vulnérabilité dans X — “{snippet}”")


def _repair(conn):
    conn.execute("DELETE FROM feed_items WHERE source = 'heimdal' AND item_key = 'certfr-header:1'")
    db._repair_certfr_headers(conn)


def _evidence(conn):
    return {r[0]: r[1] for r in conn.execute("SELECT cve_id, kind FROM evidence WHERE source = 'certfr'")}


def test_repair_removes_certfr_header_evidence(conn):
    _seed(conn, C, HEADER)
    recompute(conn, {C})                                  # bildirimi henüz gönderilmemiş yanlış yükselme
    assert conn.execute("SELECT COUNT(*) FROM events WHERE notified = 0").fetchone()[0] == 1
    conn.commit()
    _repair(conn)
    assert conn.in_transaction                            # göç işleminin içinde çalışır, commit etmez
    assert _evidence(conn) == {}
    assert conn.execute("SELECT e_level, e3_groups FROM vulns").fetchone()[:] == (0, None)
    assert conn.execute("SELECT COUNT(*) FROM events WHERE notified = 0").fetchone()[0] == 0
    assert conn.execute("SELECT source FROM events WHERE kind = 'drop'").fetchone()[0] == "onarım"


def test_repair_keeps_genuine_rows(conn):
    kept = {"CVE-2026-0001": "Exploitation | Depuis novembre 2026 | CSIRT Italie | Validé",
            "CVE-2026-0002": "Exploitation | Depuis plusieurs semaines | CERT-FR | Validé",
            "CVE-2026-0008": "Exploitation | Date inconnue | CERT-FR | Validé",
            "CVE-2026-0009": "Exploitation | En cours | 12 mai 2026 | Validé",
            "CVE-2026-0003": "L'éditeur indique que cette vulnérabilité est activement exploitée.",
            # Başlıkla aynı saklanan metinde gerçek satır da var
            "CVE-2026-0004": f"{HEADER} | |---|---|---|---| | Exploitation | 11 décembre 2026 | Ajout au KEV | Validé"}
    for cve, snip in kept.items():
        _seed(conn, cve, snip)
    poc = "| |---|---|---|---| | Publication | 23 décembre 2026 | Publication d'une preuve de concept"
    _seed(conn, "CVE-2026-0005", f"{HEADER} {poc} | Qualifié")
    _seed(conn, "CVE-2026-0006", f"{HEADER} {poc} pour CVE-2026-9999 | Qualifié")      # satır başka bir CVE'nin
    _seed(conn, "CVE-2026-0007", HEADER, source="jpcert")
    recompute(conn, {f"CVE-2026-000{i}" for i in range(1, 10)}, emit_events=False)
    _repair(conn)
    assert _evidence(conn) == {**dict.fromkeys(kept, "active"), "CVE-2026-0005": "poc"}
    levels = dict(conn.execute("SELECT cve_id, e_level FROM vulns").fetchall())
    assert (levels["CVE-2026-0005"], levels["CVE-2026-0006"], levels["CVE-2026-0007"]) == (1, 0, 3)


def test_repair_never_queues_a_rise(conn):
    """Seviyesi kanıtından geride kalmış CVE onarımda yükselirse bildirim olayı oluşmaz."""
    _seed(conn, C, HEADER)
    db.add_evidence(conn, C, "trickest", "poc", "https://gh/x", "PoC")
    _repair(conn)
    assert conn.execute("SELECT e_level FROM vulns").fetchone()[0] == 1
    assert not conn.execute("SELECT 1 FROM events WHERE notified = 0").fetchone()


def test_repair_tolerates_evidence_without_vuln_row(conn):
    """Hata göçü geri alır ve veritabanı hiç açılmazdı."""
    _seed(conn, C, HEADER)
    conn.execute("DELETE FROM vulns")
    _repair(conn)
    assert _evidence(conn) == {}


def test_repair_refreshes_groups_once(conn):
    db.add_evidence(conn, C, "cisa_kev", "active", "u", "KEV")
    recompute(conn, {C}, emit_events=False)
    conn.execute("UPDATE vulns SET e3_groups = 9, e3_basis = 'eski'")
    _repair(conn)
    assert conn.execute("SELECT e3_groups, e3_basis FROM vulns").fetchone()[:] == (1, None)
    conn.execute("UPDATE vulns SET e3_groups = 9")
    db._repair_certfr_headers(conn)                       # işaret var: ikinci kez çalışmaz
    assert conn.execute("SELECT e3_groups FROM vulns").fetchone()[0] == 9


def test_repair_runs_in_migration(tmp_path):
    path = tmp_path / "m.db"
    c = db.connect(path)
    _seed(c, C, HEADER)
    recompute(c, {C}, emit_events=False)
    c.execute("DELETE FROM feed_items WHERE source = 'heimdal' AND item_key = 'certfr-header:1'")
    c.commit()
    c.close()
    db._initialized.discard(str(path.resolve()))
    c = db.connect(path)
    assert _evidence(c) == {} and not c.in_transaction
    c.close()
