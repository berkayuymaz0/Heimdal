"""Bülten toplayıcıları: sömürü beyanı yalnızca adı geçen CVE'ye yazılır (denetim bulguları B1, B4, B6, B9, B10)."""
import pathlib
import time
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest
import requests

from collectors import android, apple, feeds, msrc
from collectors.base import classify_own
from collectors.cvelist import parse_record, store_parsed
from collectors.rapid7 import Rapid7Collector
from core import db
from core.exploitability import recompute
from tests.test_integrity import dbx  # noqa: F401
from tests.test_vulnradar_features import _vendor_feed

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
    "Non rapportée", "Jamais observée", "Pas connue", "Absence d'exploitation connue",
    "Aucune information sur une exploitation", "Aucune information d'exploitation", "Pas d'information sur une exploitation",
    "Aucune information publique concernant d’éventuelles exploitations", "N'a pas été exploitée", "N’est pas exploitée",
    "Cette vulnérabilité n'a pas encore été exploitée", "Pas à ce jour", "Non, pas à ce jour", "Pas encore",
    "Aucune source ne confirme", "Aucune source ne confirme une exploitation", "**Aucune source publique ne confirme**")]
STATED_ROWS = [f"Exploitation | {c} | CERT-FR | Validé" for c in (
    "Date inconnue", "Depuis plusieurs semaines", "Non datée", "Aucune date", "Pas de date précise", "Inconnue",
    "Aucune information sur la date", "Aucun détail public", "Pas de détails", "Aucune information sur la date d'exploitation",
    "Aucune information sur la date d'une exploitation", "Aucune date d'exploitation", "Aucun détail sur l'exploitation",
    "Aucune source ne confirme la date", "N'a pas été datée", "N'a pas été exploitée avant le 12 mai", "Aucune source", "-", "", "12 mai 2026",
    # Yadsıma yalnızca kapsamı daraltıyor, hücrenin geri kalanı gerçekleşmiş sömürüyü bildiriyor
    "N'a pas été exploitée massivement, mais une exploitation ciblée a été constatée",
    "N’a pas été exploitée massivement mais des exploitations ciblées ont été observées le 12 mai 2026 par l’éditeur.",
    "Aucune exploitation massive, toutefois des attaques limitées et ciblées ont été signalées par le CERT-FR",
    "Pas d'exploitation massive. Cependant, des cas d'exploitation active ont été confirmés depuis mai 2026",
    "Aucune exploitation massive, mais la vulnérabilité est activement exploitée")]
# Karşıtlık var ama hücre bu açığın gerçekten sömürüldüğünü açıkça söylemiyor: olumsuz kalır
NEGATED_ROWS += [f"Exploitation | {c} | CERT-FR | Validé" for c in (
    "N'a pas été exploitée, mais une exploitation est possible", "N'a pas été exploitée, mais une exploitation ciblée est probable",
    "Pas d'exploitation connue, mais une preuve de concept a été constatée", "Aucune, mais un code d'exploitation a été observé",
    "Pas d'exploitation connue, mais une exploitation ciblée a été constatée en laboratoire",
    "Pas d'exploitation connue, mais une exploitation ciblée n'a pas été exclue",
    "Pas d'exploitation connue, mais une exploitation ciblée a été constatée pour une autre vulnérabilité",
    "Pas d'exploitation connue, mais une exploitation ciblée de CVE-2020-0001 a été constatée",
    "Pas d'exploitation connue, mais une autre vulnérabilité est activement exploitée",
    "Aucune exploitation connue, mais si une exploitation ciblée a été constatée, contacter le CERT-FR",
    "Aucune exploitation connue, mais l'éditeur craint qu'une exploitation ciblée a été constatée",
    "Pas d'exploitation massive, mais une exploitation ciblée aurait été constatée",
    "Pas d'exploitation massive, mais une exploitation ciblée a été constatée, mais non confirmée",
    "Pas d'exploitation massive, mais son exploitation a été confirmée", "Pas d'exploitation massive ni ciblée constatée")]
# Yadsıma ile karşıtlık arasında kapsam ve zaman sözlerinden başka bir şey var: beyan başka bir şey hakkında olabilir
NEGATED_ROWS += [f"Exploitation | {c} | CERT-FR | Validé" for c in (
    "Aucune exploitation connue. La faille voisine est corrigée, mais elle est activement exploitée",
    "Aucune exploitation connue. Une autre vulnérabilité du produit est corrigée, mais une exploitation ciblée a été constatée",
    "Aucune exploitation connue de cette faille. La CVE-2023-1234 est ancienne, mais une exploitation active a été confirmée",
    "Pas d'exploitation connue ; tests en laboratoire uniquement, mais une exploitation active a été constatée",
    "Aucune exploitation connue. Si le module est actif, le risque existe, mais une exploitation ciblée a été constatée",
    "Aucune exploitation. Des rumeurs non vérifiées circulent, mais une exploitation active a été rapportée",
    "Pas d'exploitation connue (faux positif : l'annonce de mai a été retirée), mais une exploitation active a été signalée",
    "Aucune exploitation connue, contrairement à CVE-2023-1234, mais des attaques ciblées ont été observées",
    "Aucune exploitation connue pour la version 9 (la version 8 n'est pas concernée), mais la vulnérabilité est activement exploitée",
    "Aucune exploitation confirmée par l'éditeur ; un chercheur affirme le contraire, mais une exploitation active a été signalée",
    "N'a pas été exploitée dans nos tests, mais une exploitation active a été signalée",
    "Aucune vulnérabilité connue, mais une exploitation active a été signalée")]
STATED_ROWS += [f"Exploitation | {c} | CERT-FR | Validé" for c in (
    "Pas d'exploitation généralisée, mais des attaques ciblées ont été observées",
    "Aucune exploitation de masse, cependant des cas d'exploitation ciblée ont été signalés par la CISA",
    "N'est pas exploitée à grande échelle, mais elle est activement exploitée",
    "Aucune exploitation connue avant le correctif, mais une exploitation ciblée a été constatée depuis le 4 mai 2026",
    "Aucune exploitation connue à ce jour. Néanmoins, la vulnérabilité est exploitée activement",
    "Pas d'exploitation connue à l'origine, mais une exploitation active a été détectée le 3 juin 2026",
    "Aucune exploitation massive n'a été constatée à ce jour, mais une exploitation ciblée a été signalée",
    "Aucune, mais une exploitation ciblée a été constatée")]

# "Non" ile başlayan hücre: ardından gelen söz aynı kapalı listelerle sömürü bildirmedikçe olumsuzdur
NEGATED_ROWS += [f"Exploitation | {c} | CERT-FR | Validé" for c in (
    "Non, mais une autre vulnérabilité est exploitée", "Non, mais une exploitation ciblée a été constatée en laboratoire",
    "Non mais une exploitation est possible", "Non, aucune exploitation connue", "Non : preuve de concept uniquement",
    "**Non**, mais un code d'exploitation a été observé", "Non (preuve de concept uniquement)",
    "Non – exploitation jugée probable", "Non. Une exploitation reste possible")]
STATED_ROWS += [f"Exploitation | {c} | CERT-FR | Validé" for c in (
    "Non, mais une exploitation ciblée a été constatée", "Non mais la vulnérabilité est activement exploitée",
    "Non, pas massivement, mais des attaques ciblées ont été observées", "Non précisée", "Non communiquée", "Non-datée",
    "Novembre 2026")]


@pytest.mark.parametrize("cell", [
    "Non" + ", non" * 30000 + ", mais x", "Non" + " " * 100000 + "mais", "Aucune exploitation" + " connue" * 30000 + ", mais une exploitation ciblée a été constatée", "Aucune" + " massive, à ce jour" * 10000,
    "Aucune exploitation" + " " * 100000 + "mais", "Aucune" + ", mais" * 30000, "Aucune exploitation n'a " + "été " * 40000 + ", mais x"])
def test_certfr_hostile_cell_is_read_in_linear_time(cell):
    started = time.perf_counter()
    feeds.certfr_row_kind(f"| Exploitation | {cell} |")
    assert time.perf_counter() - started < 0.5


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


# --- Güncellenen bültenlerin yeniden okunması (B5) ---

A = "CVE-2026-0100"   # _vendor_feed öğelerinin CVE'si
EXPLOITED = "It was exploited in the wild."


def _ago(**delta):
    return (datetime.now(timezone.utc) - timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _seen(conn, source, *keys):
    conn.executemany("INSERT INTO feed_items(source, item_key, seen_at) VALUES (?, ?, 'x')", [(source, k) for k in keys])


def _level(conn, cve=A):
    row = conn.execute("SELECT e_level FROM vulns WHERE cve_id = ?", (cve,)).fetchone()
    return row and row[0]


def _pending(conn):
    return [tuple(r) for r in conn.execute("SELECT cve_id, new_level FROM events WHERE notified = 0")]


def test_feed_item_reprocessed_when_body_changes(dbx):
    db.set_source_state(dbx, "fortinet", "ok")
    _vendor_feed([("a", "2026-12-01", "A flaw was fixed.")]).run(dbx)
    _vendor_feed([("a", "2026-12-01", "A flaw was fixed. It was exploited in the wild.")]).run(dbx)
    row = dbx.execute("SELECT kind, source_date FROM evidence WHERE cve_id=?", (A,)).fetchone()
    assert row["kind"] == "active" and row["source_date"] == db.now()[:10]   # eklenme günü, yayın günü değil
    assert _pending(dbx) == [(A, 3)]


def test_poc_bulletin_updated_to_exploited_is_dated_today(dbx):
    """Aynı adresteki PoC kanıtı sömürüye yükselirse tarihi eski yayın günü değildir (yoksa "geç kanıt" sayılıp susardı)."""
    db.set_source_state(dbx, "fortinet", "ok")
    _vendor_feed([("a", "2026-01-05", "A public proof-of-concept exploit is available.")]).run(dbx)
    assert dbx.execute("SELECT kind, source_date FROM evidence").fetchone()[:] == ("poc", "2026-01-05")
    _vendor_feed([("a", "2026-01-05", EXPLOITED)]).run(dbx)
    assert dbx.execute("SELECT kind, source_date FROM evidence").fetchone()[:] == ("active", db.now()[:10])
    assert _pending(dbx) == [(A, 3)]


def test_first_reread_after_upgrade_is_silent(dbx):
    db.set_source_state(dbx, "fortinet", "ok")
    f = _vendor_feed([("a", "2026-12-20", EXPLOITED)])
    dbx.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('fortinet', 'a|2026-12-20', 'x')")
    f.run(dbx)
    assert dbx.execute("SELECT e_level FROM vulns WHERE cve_id=?", (A,)).fetchone()[0] == 3
    assert dbx.execute("SELECT COUNT(*) FROM events WHERE notified=0").fetchone()[0] == 0
    # Beyanın tarihi yükseltme günü değil, ilk kurulumdaki gibi yayın günü
    assert dbx.execute("SELECT source_date FROM evidence").fetchone()[0] == "2026-12-20"
    assert dbx.execute("SELECT first_active_at, disclosed_at FROM vulns").fetchone()[:] == ("2026-12-20", "2026-12-20")


def test_silent_reread_without_publication_date_has_no_date(dbx):
    db.set_source_state(dbx, "fortinet", "ok")
    _seen(dbx, "fortinet", "a|")
    _vendor_feed([("a", "", EXPLOITED)]).run(dbx)
    assert _level(dbx) == 3 and dbx.execute("SELECT source_date FROM evidence").fetchone()[0] is None


@pytest.mark.parametrize("revisions,expected", [
    ([("2026-01-10", "Version initiale"), ("2026-01-20", "Ajout de l'exploitation"), ("2026-03-01", "Forme")], "2026-01-20"),
    ([], "2026-01-10"),                                    # revizyon yoksa yayın günü
])
def test_certfr_silent_reread_date(monkeypatch, conn, revisions, expected):
    db.set_source_state(conn, "certfr", "ok")
    _seen(conn, "certfr", f"{CERTFR_URL}|2026-01-10")
    c, _ = _certfr_site(monkeypatch, "2026-01-10", {CERTFR_URL: _certfr_doc(CLAIM, *revisions)})
    c.run(conn)
    assert conn.execute("SELECT kind, source_date FROM evidence").fetchone()[:] == ("active", expected)
    assert _level(conn, C) == 3 and _pending(conn) == []


def test_change_after_upgrade_notifies(dbx):
    """Eski anahtar tabloda kalır; sessizlik yalnızca ilk yeniden okuma içindir."""
    db.set_source_state(dbx, "fortinet", "ok")
    _seen(dbx, "fortinet", "a|2026-12-20", "b|2026-12-01")
    _vendor_feed([("a", "2026-12-20", "A flaw was fixed.")]).run(dbx)
    _vendor_feed([("a", "2026-12-20", EXPLOITED)]).run(dbx)
    assert _pending(dbx) == [(A, 3)]


def test_new_version_after_upgrade_notifies(dbx):
    db.set_source_state(dbx, "fortinet", "ok")
    _seen(dbx, "fortinet", "a|2026-12-01")                 # eski sürüm yalnızca önceki tarihli hâlini okumuştu
    _vendor_feed([("a", "2026-12-20", EXPLOITED)]).run(dbx)
    assert _pending(dbx) == [(A, 3)]


@pytest.mark.parametrize("old,new,pending", [
    (EXPLOITED, EXPLOITED, [(A, 3)]),                                  # yeni öğe aynı turda susturulmaz
    (EXPLOITED, "A public proof-of-concept exploit is available.", [(A, 1)]),   # yalnızca kendi seviyesini bildirir
])
def test_silent_reread_does_not_swallow_new_item(dbx, old, new, pending):
    db.set_source_state(dbx, "fortinet", "ok")
    _seen(dbx, "fortinet", "a|2026-12-20")
    _vendor_feed([("a", "2026-12-20", old), ("b", db.now()[:10], new)]).run(dbx)
    assert _level(dbx) == 3 and _pending(dbx) == pending


def test_silent_reread_of_denial_raises_no_conflict(dbx):
    db.set_source_state(dbx, "fortinet", "ok")
    db.add_evidence(dbx, A, "cisa_kev", "active", "kev", source_date="2026-01-01")
    recompute(dbx, {A}, emit_events=False)
    dbx.execute("UPDATE vulns SET first_active_at = '2026-01-01', vendor = 'Fortinet'")
    denial = "Fortinet is not aware of any exploitation of this issue."
    _seen(dbx, "fortinet", "a|2026-04-01")
    _vendor_feed([("a", "2026-04-01", denial)]).run(dbx)
    assert dbx.execute("SELECT kind FROM context").fetchone()[0] == "denial" and _pending(dbx) == []
    _vendor_feed([("b", "2026-04-02", denial)]).run(dbx)   # hiç görülmemiş öğe: çelişki bildirilir
    assert _pending(dbx) == [(A, 3)]


def test_upgrade_reread_is_bounded_and_completes(dbx):
    db.set_source_state(dbx, "fortinet", "ok")
    items = [(f"g{i:02}", "2026-12-20", "A flaw was fixed.") for i in range(50)] + [("new", "2026-12-21", "New flaw.")]
    _seen(dbx, "fortinet", *(f"{g}|{d}" for g, d, _ in items[:50]))
    read = []

    def run():
        f, n = _vendor_feed(items), len(read)
        process = f.process
        f.process = lambda item: read.append(item["guid"]) or process(item)
        assert f.run(dbx)["status"] == "ok"
        return len(read) - n
    assert run() == 41 and "new" in read                   # yeni öğe sınıra takılmaz
    assert run() == 10 and run() == 0 and len(set(read)) == 51


def _feed_304(monkeypatch, conn, items):
    """Beslemenin ETag'i eşleşiyor: koşullu istek 304, koşulsuz istek içeriği verir."""
    f = _vendor_feed(items)
    content = f.fetch("")

    def not_modified(url, **kw):
        raise feeds.NotModified(url)
    monkeypatch.setattr(f, "fetch", not_modified)
    monkeypatch.setattr(feeds.http, "get", lambda url, **kw: content)
    return f.run(conn)


def test_304_after_upgrade_does_not_leave_silence_armed(monkeypatch, dbx):
    db.set_source_state(dbx, "fortinet", "ok")
    _seen(dbx, "fortinet", "a|2026-12-20")
    _feed_304(monkeypatch, dbx, [("a", "2026-12-20", "A flaw was fixed.")])
    assert _feed_304(monkeypatch, dbx, [("a", "2026-12-20", "A flaw was fixed.")]).get("unchanged")   # tek sefer
    _vendor_feed([("a", "2026-12-20", EXPLOITED)]).run(dbx)
    assert _level(dbx) == 3 and _pending(dbx) == [(A, 3)]


def test_silent_pass_survives_failed_first_run(monkeypatch, dbx):
    db.set_source_state(dbx, "fortinet", "ok")
    _seen(dbx, "fortinet", "a|2026-12-20")
    dbx.commit()                                           # başarısız tur geri alınır, tohum kalsın
    broken = _vendor_feed([])
    assert broken.run(dbx)["status"] == "error"            # besleme okunamadı
    f = _vendor_feed([("a", "2026-12-20", EXPLOITED)])
    monkeypatch.setattr(f, "process", mock.Mock(side_effect=ConnectionError("x")))
    assert f.run(dbx)["status"] == "warn"                  # öğe okunamadı
    _feed_304(monkeypatch, dbx, [("a", "2026-12-20", EXPLOITED)])
    assert _level(dbx) == 3 and _pending(dbx) == []
    assert _feed_304(monkeypatch, dbx, [("a", "2026-12-20", EXPLOITED)]).get("unchanged")


def test_items_over_the_limit_are_read_silently_then_silence_ends(monkeypatch, dbx):
    db.set_source_state(dbx, "fortinet", "ok")
    items = [(f"g{i:02}", "2026-12-20", "A flaw was fixed.") for i in range(45)]
    items[44] = ("g44", "2026-12-20", EXPLOITED)
    _seen(dbx, "fortinet", *(f"{g}|{d}" for g, d, _ in items), "gone|2026-12-20")
    _feed_304(monkeypatch, dbx, items)
    assert _level(dbx) == 0
    _feed_304(monkeypatch, dbx, items)                     # 304 kalan öğeleri gizlemez
    assert _level(dbx) == 3 and _pending(dbx) == []
    dbx.execute("DELETE FROM evidence")
    recompute(dbx, {A}, emit_events=False)
    _vendor_feed([*items[:44], ("gone", "2026-12-20", EXPLOITED)]).run(dbx)      # geçiş bitti: artık bildirilir
    assert _pending(dbx) == [(A, 3)]


def _keys(conn, source="fortinet"):
    return sorted(r[0] for r in conn.execute("SELECT item_key FROM feed_items WHERE source = ? AND item_key LIKE '%|%'",
                                             (source,)))


def test_markup_noise_is_not_a_new_version(dbx):
    reads = []
    for i in range(3):
        f = _vendor_feed([("a", "2026-12-20", f'<p data-n="{i}">A flaw{" " * i} was fixed.</p>')])
        process = f.process
        f.process = lambda item, process=process: reads.append(1) or process(item)
        f.run(dbx)
    assert len(reads) == 1 and len(_keys(dbx)) == 1


def test_cve_added_only_in_a_link_is_a_new_version():
    key = feeds.FeedCollector().item_key
    assert key({"guid": "a", "description": "<a href='/x'>x</a>"}) != key({"guid": "a", "description": f"<a href='/{C}'>x</a>"})


def test_superseded_keys_are_deleted_but_item_stays_known(dbx):
    db.set_source_state(dbx, "fortinet", "ok")
    _seen(dbx, "fortinet", "a|2026-12-01", "ab|2026-12-01|x")
    for i in range(20):
        _vendor_feed([("a", f"2026-12-{i % 2 + 1:02}", f"Seen {i} times.")]).run(dbx)
    assert len(_keys(dbx)) == 2 and "ab|2026-12-01|x" in _keys(dbx)
    _vendor_feed([("a", "2026-12-02", EXPLOITED)]).run(dbx)
    assert dbx.execute("SELECT source_date FROM evidence").fetchone()[0] == db.now()[:10]     # bilinen öğe
    assert _pending(dbx) == [(A, 3)]


def test_same_guid_twice_in_feed_is_read_once(dbx):
    items = [("a", "2026-12-01", "One."), ("a", "2026-12-02", "Two.")]
    _vendor_feed(items).run(dbx)
    assert len(_keys(dbx)) == 2
    f = _vendor_feed(items)
    f.process = mock.Mock(side_effect=AssertionError("yeniden okundu"))
    assert f.run(dbx)["status"] == "ok"


CERTFR_URL = "https://www.cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-001/"
CLAIM = "Cette vulnérabilité est activement exploitée."


def _certfr_doc(content="x", *revisions):
    revs = [{"revision_date": f"{d}T00:00:00.000000", "description": t} for d, t in revisions]
    return {"title": "Vulnérabilité dans X", "cves": [{"name": C}], "content": content, "revisions": revs}


def _certfr_site(monkeypatch, published, docs):
    """Besleme hep 304; koşulsuz istenince tek öğe. docs: {url: belge ya da hata}. Okunan JSON adreslerini döner."""
    feed = _rss({"guid": CERTFR_URL, "link": CERTFR_URL, "title": "Vuln", "pubDate": published})
    empty = _rss({"guid": "x", "link": "https://www.cert.cyber.gouv.fr/actualite/x", "title": "x"})
    fetched = []

    def get(url, **kw):
        if url.endswith("/feed/"):
            return feed if "/alerte/" in url else empty
        fetched.append(url)
        doc = docs[url.removesuffix("json/")]
        if isinstance(doc, Exception):
            raise doc
        return mock.Mock(json=lambda: doc)

    def not_modified(url, **kw):
        raise feeds.NotModified(url)
    monkeypatch.setattr(feeds.http, "get", get)
    c = feeds.CertFrCollector()
    monkeypatch.setattr(c, "fetch", not_modified)
    return c, fetched


def _rewind(conn, source, hours):
    conn.execute("UPDATE feed_items SET item_key = ? WHERE source = ? AND item_key LIKE 'reread:%'",
                 (f"reread:{_ago(hours=hours)}", source))


def test_certfr_recent_items_reread(monkeypatch, conn):
    published, added = _ago(days=10)[:10], _ago(days=1)[:10]
    db.set_source_state(conn, "certfr", "ok")
    docs = {CERTFR_URL: _certfr_doc("x", (published, "Version initiale"))}
    c, fetched = _certfr_site(monkeypatch, published, docs)
    c.run(conn)
    docs[CERTFR_URL] = _certfr_doc(CLAIM, (published, "Version initiale"), (added, "Ajout de l'exploitation"),
                                   (db.now()[:10], "Correction de forme"))
    c.run(conn)
    assert len(fetched) == 1                               # 6 saat dolmadı
    _rewind(conn, "certfr", 7)
    assert c.run(conn)["status"] == "ok" and len(fetched) == 2
    assert conn.execute("SELECT kind, source_date FROM evidence").fetchone()[:] == ("active", added)
    assert _pending(conn) == [(C, 3)]                      # gerçek gelişme: bildirilir
    assert conn.execute("SELECT COUNT(*) FROM feed_items WHERE item_key LIKE 'reread:%'").fetchone()[0] == 1


def test_only_failed_rereads_are_retried(monkeypatch, conn):
    today, reads, broken = db.now()[:10], [], set()

    class Reread(_Blind):
        reread_days = 30

        def process(self, item):
            reads.append(item["guid"])
            if item["guid"] in broken:
                raise ConnectionError("x")
            return set(), None, None, ""
    items = [{"guid": g, "title": g, "pubDate": today} for g in "abc"]
    c = Reread()
    _run(monkeypatch, conn, c, *items)
    broken.add("b")
    _rewind(conn, "blind", 7)
    assert _run(monkeypatch, conn, c, *items)["status"] == "warn"

    def not_modified(url, **kw):
        raise feeds.NotModified(url)
    monkeypatch.setattr(c, "fetch", not_modified)          # besleme değişmese de okunamayan bülten bekliyor
    monkeypatch.setattr(feeds.http, "get", lambda url, **kw: _rss(*items))
    for expected in ("warn", "warn", "ok"):
        reads.clear()
        if expected == "ok":
            broken.clear()
        assert c.run(conn)["status"] == expected and reads == ["b"]
    assert c.run(conn).get("unchanged")


def test_failed_reread_warning_ends_when_item_leaves_window(monkeypatch, conn):
    class Reread(_Blind):
        reread_days = 30
    c, item = Reread(), {"guid": "a", "title": "a", "pubDate": db.now()[:10]}
    _run(monkeypatch, conn, c, item)
    _seen(conn, "blind", f"retry:{c.item_key(item)}")
    assert _run(monkeypatch, conn, c, {"guid": "b", "title": "b"})["status"] == "ok"
    assert not conn.execute("SELECT 1 FROM feed_items WHERE item_key LIKE 'retry:%'").fetchone()


def test_certfr_old_item_is_not_reread(monkeypatch, conn):
    c, fetched = _certfr_site(monkeypatch, _ago(days=40)[:10], {CERTFR_URL: _certfr_doc()})
    c.run(conn)
    _rewind(conn, "certfr", 7)
    c.run(conn)
    assert len(fetched) == 1


@pytest.mark.parametrize("revisions,expected", [
    # Son yeniden okumadan (bugün) önceki notlar değil, sonra yapılan revizyon
    ([("2026-01-01", "Version initiale"), ("2026-02-01", "Ajout de l'exploitation"), (None, "Mise à jour")], None),
    ([("2026-01-01", "Version initiale"), ("2026-02-01", "Ajout de l'exploitation"), ("2026-03-01", "x")], "2026-02-01"),
    ([("2026-01-01", "Version initiale"), ("2026-03-01", "Publication d'un code d'exploitation")], "2026-03-01"),
])
def test_certfr_revision_date(conn, revisions, expected):
    today = db.now()[:10]
    _seen(conn, "certfr", f"reread:{db.now()}")
    c = feeds.CertFrCollector()
    c._conn, c._revisions = conn, [(d or today, t) for d, t in revisions]
    assert c._revision_date("active") == (expected or today)


def test_jpcert_page_reread(monkeypatch, conn):
    db.set_source_state(conn, "jpcert", "ok")
    link, pages = "https://www.jpcert.or.jp/english/at/2026/at260001.html", [f"{C} was fixed."]
    monkeypatch.setattr(feeds.http, "get", lambda url, **kw: mock.Mock(content=pages[-1].encode()))
    c = feeds.JpcertCollector()
    monkeypatch.setattr(c, "fetch", lambda url, **kw: _rss({"link": link, "title": "Alert", "pubDate": _ago(days=5)}))
    c.run(conn)
    pages.append(f"{C} was fixed. {C} has been exploited in the wild.")
    c.run(conn)
    assert _level(conn, C) == 0
    _rewind(conn, "jpcert", 7)
    c.run(conn)
    assert _level(conn, C) == 3 and conn.execute("SELECT source_date FROM evidence").fetchone()[0] == db.now()[:10]


def test_failed_reread_and_unread_cve_are_both_reported(monkeypatch, conn):
    """Yeniden okunamayan bülten ile CVE'si okunamayan öğe uyarıları birbirini gizlemez."""
    class Mixed(_Blind):
        reread_days = 30

        def process(self, item):
            if item["guid"] == "a" and len(items) == 2:
                raise ConnectionError("x")
            return set(), None, None, ""
    today = db.now()[:10]
    items = [{"guid": "a", "title": "x", "pubDate": today}]
    c = Mixed()
    assert _run(monkeypatch, conn, c, *items)["status"] == "ok"
    items.append({"guid": "b", "title": C, "pubDate": today})
    _rewind(conn, "blind", 7)
    st = _run(monkeypatch, conn, c, *items)
    assert st["status"] == "warn"
    assert "1 öğede CVE okunamadı" in st["message"] and "1 bülten yeniden okunamadı" in st["message"]
    st = _run(monkeypatch, conn, c, *items)                # 6 saat dolmadı: yalnızca okunamayan yeniden denenir
    assert st["status"] == "warn" and "1 bülten yeniden okunamadı" in st["message"]
    assert "CVE okunamadı" not in st["message"]


# --- Onarımın kanıtını değiştirdiği CERT-FR bildirimi ---

def test_repaired_certfr_bulletin_is_reread_once_silently(monkeypatch, conn):
    """Beslemeden düşmüş, 30 günden eski bildirimin gerçek PoC satırı geri kazanılır."""
    old = "https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-0001/"
    db.set_source_state(conn, "certfr", "ok")
    db.add_evidence(conn, C, "certfr", "active", old, f"T — “{HEADER}”", source_date="2026-01-10")
    recompute(conn, {C}, emit_events=False)
    conn.commit()
    _repair(conn)
    assert conn.in_transaction and _level(conn, C) == 0
    conn.commit()
    docs = {CERTFR_URL: _certfr_doc(), old: ConnectionError("x")}
    c, fetched = _certfr_site(monkeypatch, "2026-01-01", docs)
    assert c.run(conn)["status"] == "warn"                 # geçici hata: işaret kalır
    docs[old] = _certfr_doc(TABLE, ("2026-01-10", "Version initiale"), ("2026-01-20", "Ajout d'une preuve de concept"),
                            (db.now()[:10], "Correction de forme"))      # yeniden okuma işareti bugünkü: yine de PoC notu
    c.run(conn)
    row = conn.execute("SELECT kind, source_date, detail FROM evidence").fetchone()
    assert row[:2] == ("poc", "2026-01-20") and row[2].startswith("Vulnérabilité dans X — ")
    assert _level(conn, C) == 1 and _pending(conn) == []
    n = len(fetched)
    c.run(conn)
    assert len(fetched) == n                               # yalnızca bir kez


# --- MSRC (B8, K3) ---

def _msrc_doc(i, current=None, cves=()):
    month = f"2026-{i:02}"
    return {"ID": month, "InitialReleaseDate": f"{month}-10T08:00:00Z", "CvrfUrl": f"https://m/{month}",
            "CurrentReleaseDate": current or _ago(days=1)}, {"Vulnerability": [
                {"CVE": c, "Title": {"Value": "T"}, "Threats": [{"Type": 1, "Description": {"Value": f"Exploited:{x}"}}],
                 "RevisionHistory": revs} for c, x, revs in cves]}


def _msrc(monkeypatch, *docs):
    c, fetched, bodies = msrc.MsrcCollector(), [], {d["CvrfUrl"]: b for d, b in docs}
    monkeypatch.setattr(msrc.http, "get", lambda url, **kw: mock.Mock(json=lambda: {"value": [d for d, _ in docs]}))

    def fetch(url, **kw):
        fetched.append(url)
        if isinstance(bodies[url], Exception):
            raise bodies[url]
        return mock.Mock(json=lambda: bodies[url])
    monkeypatch.setattr(c, "fetch", fetch)
    return c, fetched


def test_msrc_bulk_update_all_processed(monkeypatch, conn):
    c, fetched = _msrc(monkeypatch, *(_msrc_doc(i, _ago(hours=i)) for i in range(1, 10)))
    c.run(conn)
    recent = {f"https://m/2026-0{i}" for i in (7, 8, 9)}
    assert len(fetched) == 6 and recent <= set(fetched)
    c.run(conn)
    assert len(set(fetched)) == 9 and len(fetched) == 12
    assert c.run(conn)["status"] == "ok" and set(fetched[12:]) == recent       # değişiklik yoksa yalnızca son 3 ay


def test_msrc_unchanged_old_documents_are_not_backfilled(monkeypatch, conn):
    c, fetched = _msrc(monkeypatch, *(_msrc_doc(i, _ago(days=60)) for i in range(1, 10)))
    c.run(conn)
    assert len(fetched) == 3


def test_msrc_unmodified_document_is_marked_read(monkeypatch, conn):
    """304 dönen belgeler işaretlenmezse her turda aynı yeri tutup diğerlerini bekletirdi."""
    c, fetched = _msrc(monkeypatch, *((d, msrc.NotModified("x")) for d, _ in (_msrc_doc(i) for i in range(1, 10))))
    c.run(conn)
    c.run(conn)
    assert len(set(fetched)) == 9


def test_msrc_failed_document_does_not_block_others(monkeypatch, conn):
    c, _ = _msrc(monkeypatch, (_msrc_doc(8)[0], ConnectionError("x")), _msrc_doc(9, cves=[(A, "Yes", [])]))
    assert c.run(conn)["status"] == "warn" and _level(conn) == 3


def test_msrc_failing_documents_do_not_starve_others(monkeypatch, conn):
    """Okunamayan belgeler sona kalır; hepsi okununca boş yerlerde yine denenirler."""
    docs = [_msrc_doc(i, _ago(hours=20 - i)) for i in range(1, 10)]
    broken = {"https://m/2026-04", "https://m/2026-05", "https://m/2026-06"}
    c, fetched = _msrc(monkeypatch, *((d, ConnectionError("x") if d["CvrfUrl"] in broken else b) for d, b in docs))
    for _ in range(3):
        n = len(fetched)
        assert c.run(conn)["status"] == "warn"
        assert len(fetched) - n <= 6
    assert len(set(fetched)) == 9
    assert all(fetched.count(u) == 2 for u in broken)      # 1. ve 3. turda
    c, fetched = _msrc(monkeypatch, *docs)
    c.run(conn)
    assert broken <= set(fetched)
    assert not conn.execute("SELECT 1 FROM feed_items WHERE item_key LIKE 'fail:%'").fetchone()


def test_msrc_many_failing_documents_take_turns(monkeypatch, conn):
    c, fetched = _msrc(monkeypatch, *((d, ConnectionError("x")) for d, _ in (_msrc_doc(i) for i in range(1, 13))))
    for _ in range(3):
        c.run(conn)
    assert len(set(fetched)) == 12


def test_msrc_evidence_kept_while_another_document_confirms(monkeypatch, conn):
    db.set_source_state(conn, "msrc", "ok")

    def run(**answers):                                    # yalnızca o tur değişen belgeler okunur
        docs = []
        for month, answer in answers.items():
            doc, body = _msrc_doc(int(month[1:]), cves=[(A, answer, [])])
            docs.append((doc, body))
        _msrc(monkeypatch, *docs)[0].run(conn)
        return _level(conn), [r[0][:12] for r in conn.execute("SELECT detail FROM evidence")]
    assert run(m8="Yes") == (3, ["MSRC 2026-08"])
    assert run(m9="Yes") == (3, ["MSRC 2026-08"])
    assert run(m8="No") == (3, ["MSRC 2026-09"])           # 9. ay bu tur okunmadı ama son sözü "Yes"
    assert run(m8="Yes") == (3, ["MSRC 2026-09"])
    assert run(m8="Yes", m9="No") == (3, ["MSRC 2026-08"])
    assert run(m8="No") == (0, [])
    assert not conn.execute("SELECT 1 FROM feed_items WHERE item_key LIKE 'yes:%'").fetchone()


def test_msrc_exploited_no_removes_evidence(monkeypatch, conn):
    b, other = "CVE-2026-0200", "CVE-2026-0300"
    db.set_source_state(conn, "msrc", "ok")
    for cve, detail in ((A, "MSRC 2026-09: T (Exploited:Yes)"), (b, "MSRC 2026-09: T (Exploited:Yes)"),
                        (other, "MSRC 2026-05: T (Exploited:Yes)")):
        db.add_evidence(conn, cve, "msrc", "active", f"https://msrc/{cve}", detail)
    db.add_evidence(conn, A, "trickest", "poc", "https://gh/x")
    recompute(conn, {A, b, other}, emit_events=False)
    c, _ = _msrc(monkeypatch, _msrc_doc(9, cves=[(A, "No", []), (other, "No", []), ("CVE-2026-0400", "No", [])]))
    c.run(conn)
    assert (_level(conn), _level(conn, b)) == (1, 3)       # belgede geçmeyene dokunulmaz, diğer kaynağın kanıtı kalır
    assert _level(conn, other) == 3                        # kanıtı başka ayın belgesinden
    assert _level(conn, "CVE-2026-0400") is None
    assert [tuple(r) for r in conn.execute("SELECT cve_id, kind, new_level, source, notified FROM events")] == [
        (A, "drop", 1, "msrc", 1)]


def test_msrc_backlog_is_silent_but_dated_note_is_not(monkeypatch, conn):
    """Hiç okunmamış eski belgedeki tarihsiz beyan yeni gelişme değildir; "Exploitation Detected" revizyonu yenidir."""
    b, today, old = "CVE-2026-0200", db.now()[:10], "2026-01-13"
    db.set_source_state(conn, "msrc", "ok")
    note = [{"Date": f"{today}T08:00:00", "Description": {"Value": "Exploitation Detected"}}]
    plain = [{"Date": f"{old}T08:00:00", "Description": {"Value": "Information published."}},
             {"Date": f"{today}T08:00:00", "Description": {"Value": "Updated links."}}]
    january = _msrc_doc(1, cves=[(A, "Yes", plain), (b, "Yes", note)])
    c, _ = _msrc(monkeypatch, january, *(_msrc_doc(i) for i in (7, 8, 9)))
    c.run(conn)
    assert _level(conn) == _level(conn, b) == 3 and _pending(conn) == [(b, 3)]
    assert dict(conn.execute("SELECT cve_id, source_date FROM evidence").fetchall()) == {A: old, b: today}


def test_msrc_flip_without_revision_is_dated_today(monkeypatch, conn):
    """Belgeyi "No" iken okuduk, revizyon eklenmeden "Yes" oldu: değişiklik iki okuma arasındadır."""
    db.set_source_state(conn, "msrc", "ok")
    revs = [{"Date": "2026-09-08T08:00:00", "Description": {"Value": "Information published."}}]
    _msrc(monkeypatch, _msrc_doc(9, cves=[(A, "No", revs)]))[0].run(conn)
    _msrc(monkeypatch, _msrc_doc(9, cves=[(A, "Yes", revs)]))[0].run(conn)
    assert conn.execute("SELECT source_date FROM evidence").fetchone()[0] == db.now()[:10]
    assert _pending(conn) == [(A, 3)]


OLD_REVISION = [{"Date": "2026-09-08T08:00:00", "Description": {"Value": "Information published."}}]


def test_msrc_document_read_by_previous_version_counts_as_read(monkeypatch, conn):
    """Önceki sürüm işaret yazmıyordu, yalnızca ETag'i sakladı: belge okunmuştu, yeni beyan iki okuma arasındadır."""
    db.set_source_state(conn, "msrc", "ok")
    conn.execute("INSERT INTO http_cache(url, etag) VALUES ('https://m/2026-09', 'x')")
    _msrc(monkeypatch, _msrc_doc(9, cves=[(A, "Yes", OLD_REVISION)]))[0].run(conn)
    assert conn.execute("SELECT source_date FROM evidence").fetchone()[0] == db.now()[:10] and _pending(conn) == [(A, 3)]


@pytest.mark.parametrize("read_first", [False, True])
def test_msrc_missing_document_is_not_counted_as_read(monkeypatch, conn, read_first):
    """404 veren belge her turda istenmez ama okunmuş da sayılmaz: sonra gelirse içindeki eski beyan bugünün değildir."""
    db.set_source_state(conn, "msrc", "ok")
    recent = [_msrc_doc(i) for i in (7, 8, 9)]
    january = lambda hours, body=None: (_msrc_doc(1, _ago(hours=hours))[0], body)
    if read_first:
        _msrc(monkeypatch, *recent, january(30, {"Vulnerability": []}))[0].run(conn)
    c, fetched = _msrc(monkeypatch, *recent, january(20, _http_error(404)))
    c.run(conn)
    c.run(conn)
    assert fetched.count("https://m/2026-01") == 1
    claim = _msrc_doc(1, cves=[(A, "Yes", OLD_REVISION)])[1]
    _msrc(monkeypatch, *recent, january(10, claim))[0].run(conn)
    day = conn.execute("SELECT source_date FROM evidence").fetchone()[0]
    assert (day, _pending(conn)) == ((db.now()[:10], [(A, 3)]) if read_first else ("2026-09-08", []))
    assert not conn.execute("SELECT 1 FROM feed_items WHERE item_key LIKE 'gone:%'").fetchone()


def test_msrc_unread_document_keeps_revision_date(monkeypatch, conn):
    db.set_source_state(conn, "msrc", "ok")
    revs = [{"Date": "2026-09-08T08:00:00", "Description": {"Value": "Information published."}}]
    _msrc(monkeypatch, _msrc_doc(9, cves=[(A, "Yes", revs)]))[0].run(conn)
    assert conn.execute("SELECT source_date FROM evidence").fetchone()[0] == "2026-09-08" and _pending(conn) == []


# --- Apple ve Android bülten listesi (B13) ---

def test_android_old_url_format():
    html = '<a href="/docs/security/bulletin/2025-12-01">x</a><a href="/docs/security/bulletin/2026/2026-01-01">y</a>'
    assert len(android.bulletin_links(html)) == 2
    assert android.bulletin_links(html, 1) == ["https://source.android.com/docs/security/bulletin/2026/2026-01-01"]


@pytest.mark.parametrize("ages,expected", [
    (list(range(40)) + [60] * 60, 40),      # 45 gün içindekiler
    ([1] * 10 + [100] * 60, 25),                                      # en az 25
    ([1] * 100, 80),                                                  # en çok 80
])
def test_apple_window_by_date(ages, expected):
    rows = "".join(f'<tr><td><a href="https://support.apple.com/en-us/{150000 + i}">iOS</a></td><td>'
                   f'{(datetime.now(timezone.utc) - timedelta(days=a)).strftime("%d %b %Y")}</td></tr>'
                   for i, a in enumerate(ages))
    assert len(apple.bulletin_links(f"<table>{rows}</table>")) == expected


def test_apple_undated_row_does_not_end_window():
    day = (datetime.now(timezone.utc) - timedelta(days=5)).strftime("%d %b %Y")
    dates = [day] * 30 + ["Coming soon"] + [day] * 9 + ["01 Jan 2020"] * 5
    rows = "".join(f'<tr><td><a href="https://support.apple.com/en-us/{150000 + i}">iOS</a></td><td>{d}</td></tr>'
                   for i, d in enumerate(dates))
    assert len(apple.bulletin_links(f"<table>{rows}</table>")) == 40


# --- Apple ve Android: yükseltmeden sonraki ilk tur ---

def _bulletins(monkeypatch, kind, pages):
    """pages: [(yayın günü, sayfa metni ya da hata)]; adresler sıraya göre sabittir."""
    if kind == "apple":
        url = "https://support.apple.com/en-us/15000{}".format
        rows = "".join(f'<tr><td><a href="{url(i)}">iOS</a></td><td>{datetime.fromisoformat(d).strftime("%d %b %Y")}</td></tr>'
                       for i, (d, _) in enumerate(pages))
        module, index = apple, f"<table>{rows}</table>"
        body = lambda d, t: f"Impact: {t} Description: x {A}"
    else:
        url = "https://source.android.com/docs/security/bulletin/2026/2026-0{}-01".format
        module, index = android, "".join(f'<a href="{url(i)[26:]}">x</a>' for i in range(len(pages)))
        body = lambda d, t: f"<p>Published {datetime.fromisoformat(d).strftime('%B %d, %Y')} | x.</p><p>{A}: {t}</p>"
    by_url = {url(i): (d, t) for i, (d, t) in enumerate(pages)}

    def get(u, **kw):
        if u == module.INDEX:
            return mock.Mock(content=index.encode())
        d, t = by_url[u]
        if isinstance(t, Exception):
            raise t
        return mock.Mock(content=body(d, t).encode())
    monkeypatch.setattr(module.http, "get", get)
    return {"apple": apple.AppleCollector, "android": android.AndroidCollector}[kind]()


NOTE = f"{A} may have been exploited in the wild."


@pytest.mark.parametrize("kind", ["apple", "android"])
def test_old_bulletin_is_silent_only_in_first_run_after_upgrade(monkeypatch, conn, kind):
    published = _ago(days=40)[:10]
    db.set_source_state(conn, kind, "ok")
    conn.commit()
    _bulletins(monkeypatch, kind, [(published, NOTE)]).run(conn)
    assert _level(conn) == 3 and _pending(conn) == []
    assert conn.execute("SELECT source_date FROM evidence").fetchone()[0] == published
    conn.execute("DELETE FROM evidence")
    recompute(conn, {A}, emit_events=False)
    _bulletins(monkeypatch, kind, [(published, NOTE)]).run(conn)      # ilk geçiş bitti: sonradan eklenen not yenidir
    assert _pending(conn) == [(A, 3)]
    assert conn.execute("SELECT source_date FROM evidence").fetchone()[0] == db.now()[:10]


@pytest.mark.parametrize("kind", ["apple", "android"])
def test_new_bulletin_in_first_run_after_upgrade_notifies(monkeypatch, conn, kind):
    """Kaynağın son başarılı turundan sonra yayımlanan bülteni eski sürüm okumuş olamaz."""
    db.set_source_state(conn, kind, "ok")
    _bulletins(monkeypatch, kind, [(db.now()[:10], NOTE)]).run(conn)
    assert _level(conn) == 3 and _pending(conn) == [(A, 3)]


@pytest.mark.parametrize("kind", ["apple", "android"])
def test_unread_old_bulletin_stays_silent_until_read(monkeypatch, conn, kind):
    published = _ago(days=40)[:10]
    db.set_source_state(conn, kind, "ok")
    _bulletins(monkeypatch, kind, [(published, ConnectionError("x")), (published, "x")]).run(conn)
    _bulletins(monkeypatch, kind, [(published, NOTE), (published, "x")]).run(conn)
    assert _level(conn) == 3 and _pending(conn) == []
    # Aynı turda okunabilmiş bülten için sessizlik bitti
    conn.execute("DELETE FROM evidence")
    recompute(conn, {A}, emit_events=False)
    _bulletins(monkeypatch, kind, [(published, "x"), (published, NOTE)]).run(conn)
    assert _pending(conn) == [(A, 3)]


@pytest.mark.parametrize("last_ok, pending", [("2026-02-05", [(A, 3)]), ("2026-03-05", [])])
def test_android_bulletin_failing_in_first_run_is_judged_by_month(monkeypatch, conn, last_ok, pending):
    """Adres yalnızca ayı verir ("2026-02-01"); bülten ayın 7'sinde çıkmış olabilir, eski sürüm onu okumamıştır."""
    db.set_source_state(conn, "android", "ok")
    conn.execute("UPDATE source_state SET last_ok = ?", (f"{last_ok}T00:00:00Z",))
    page = lambda t: [("2026-01-05", "x"), ("2026-01-05", "x"), ("2026-02-07", t)]        # üçüncü adres 2026-02-01
    _bulletins(monkeypatch, "android", page(ConnectionError("x"))).run(conn)
    _bulletins(monkeypatch, "android", page(NOTE)).run(conn)
    assert _level(conn) == 3 and _pending(conn) == pending


# --- Haber sayfaları (B11, K2) ---

NEWS_URL = "https://www.bleepingcomputer.com/news/security/x/"
ARTICLE = (f"<nav>CVE-2026-0009</nav><article><p>{C} is actively exploited in attacks.</p>"
           '<div class="cz-related-article-wrapp">CVE-2026-0008 is actively exploited.</div></article>')


def _news(monkeypatch, conn, pages, title="New flaw exploited in attacks", link=NEWS_URL,
          collector=feeds.BleepingComputerCollector, summary="A flaw [...]"):
    """pages: {url: gövde | yönlendirme adresi (tuple) | hata}. (kaynak durumu, istenen adresler)"""
    asked = []

    def get(url, **kw):
        asked.append(url)
        assert kw["max_bytes"] == feeds.http.ITEM_MAX_BYTES and kw["allow_redirects"] is False
        page = pages[url]
        if isinstance(page, Exception):
            raise page
        if isinstance(page, tuple):
            return mock.Mock(is_redirect=True, headers={"Location": page[0]})
        return mock.Mock(is_redirect=False, content=page.encode())
    monkeypatch.setattr(feeds.http, "get", get)
    st = _run(monkeypatch, conn, collector(), {"guid": "a", "link": link, "title": title, "description": summary})
    return st, asked


def test_news_page_read_when_title_matches(monkeypatch, conn):
    st, asked = _news(monkeypatch, conn, {NEWS_URL: ("/news/y/",), "https://www.bleepingcomputer.com/news/y/": ARTICLE})
    assert st["status"] == "ok" and len(asked) == 2
    assert [tuple(r) for r in conn.execute("SELECT cve_id, kind, confidence FROM evidence")] == [(C, "active", "low")]
    assert _level(conn, C) == 0


@pytest.mark.parametrize("kw", [
    {"title": "Company discloses data breach"}, {"summary": f"{C} is exploited in attacks."},
    {"collector": feeds.HackerNewsCollector}])
def test_news_page_not_read(monkeypatch, conn, kw):
    assert _news(monkeypatch, conn, {}, **kw)[1] == []


@pytest.mark.parametrize("link", [
    "https://evil.example/x", "http://www.bleepingcomputer.com/x", "https://bleepingcomputer.com.evil.example/x",
    "https://notbleepingcomputer.com/x", "https://bleepingcomputer.com@evil.example/x",
    "https://evil.example\\@bleepingcomputer.com/x", "https://bleepingcomputer.com:8443/x", "https://[x/", ""])
def test_news_page_only_from_own_domain(monkeypatch, conn, link):
    st, asked = _news(monkeypatch, conn, {}, link=link)
    assert asked == [] and "1 haber sayfası okunamadı" in st["message"]


@pytest.mark.parametrize("target", ["https://evil.example/x", "//evil.example/x", "http://www.bleepingcomputer.com/x"])
def test_news_redirect_to_other_site_is_not_followed(monkeypatch, conn, target):
    st, asked = _news(monkeypatch, conn, {NEWS_URL: (target,)})
    assert asked == [NEWS_URL] and st["status"] == "warn"


def _http_error(status):
    return requests.HTTPError(f"HTTP {status}", response=mock.Mock(status_code=status))


@pytest.mark.parametrize("error,retried", [
    (_http_error(403), False), (_http_error(503), True), (_http_error(429), True), (requests.Timeout("x"), True),
    (feeds.http.ResponseTooLarge("x"), False)])
def test_news_page_error(monkeypatch, conn, error, retried):
    """Site sayfayı vermiyorsa uyarı bir kez çıkar, öğe her turda yeniden istenmez; geçici hata yeniden denenir."""
    st, _ = _news(monkeypatch, conn, {NEWS_URL: error})
    assert st["status"] == "warn"
    st, asked = _news(monkeypatch, conn, {NEWS_URL: ARTICLE})
    assert bool(asked) is retried and st["status"] == "ok"


def test_removed_news_sources():
    from collectors import BY_NAME
    assert not {"therecord", "helpnetsecurity"} & set(BY_NAME)
    root = pathlib.Path(__file__).parent.parent / "web"
    for name in ("index.js", "nasil.js", "istatistik.js"):       # eski kanıtları görünmeye devam eder
        assert "therecord:" in (root / name).read_text() and "helpnetsecurity:" in (root / name).read_text()


def test_stored_text_claims_are_corrected_once(conn):
    """"Non, mais …" hücresi ve Rapid7'nin KEV kalıbı: yükseltmede silinir, gerçek beyanlar kalır, bildirim gitmez."""
    kev = "Agency's (CISA) list of known exploited vulnerabilities (KEV) , based on evidence of active exploitation."
    _seed(conn, C, "Exploitation | Non, mais une autre vulnérabilité est exploitée | CERT-FR")
    _seed(conn, "CVE-2026-0002", "Exploitation | 12 mai 2026 | CERT-FR")
    for cve, snippet, conf in (("CVE-2026-0003", kev, "low"), ("CVE-2026-0004", f"CVE-2026-0004 is on CISA {kev}", "low"),
                               ("CVE-2026-0005", "Rapid7 MDR detected exploitation of it.", "high"),
                               ("CVE-2026-0006", "Per Ivanti, it is actively exploited.", "low")):
        db.add_evidence(conn, cve, "rapid7", "active", "u", f"Başlık — “{snippet}”", confidence=conf)
    cves = {r[0] for r in conn.execute("SELECT cve_id FROM vulns")}
    recompute(conn, cves)
    conn.execute("DELETE FROM feed_items WHERE item_key = 'text-claims:1'")
    pending = "SELECT cve_id FROM events WHERE notified = 0"
    assert {r[0] for r in conn.execute(pending)} == {C, "CVE-2026-0002", "CVE-2026-0005"}
    for _ in range(2):                                    # yinelenmesi bir şey değiştirmez
        db._repair_text_claims(conn)
        assert {r[0] for r in conn.execute("SELECT cve_id FROM evidence")} == cves - {C, "CVE-2026-0003"}
        assert {r[0] for r in conn.execute(pending)} == {"CVE-2026-0002", "CVE-2026-0005"}
        assert [tuple(r) for r in conn.execute("SELECT cve_id, old_level, new_level FROM events WHERE kind = 'drop'")] == [(C, 3, 0)]
