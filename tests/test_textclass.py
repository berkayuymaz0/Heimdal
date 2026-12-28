import time

import pytest

from core.textclass import _SENT, classify, classify_per_cve, denial, strip_html


@pytest.mark.parametrize("text,kind", [
    ("Fortinet is aware of an instance of this vulnerability being exploited in the wild.", "active"),
    ("The Cisco PSIRT is aware of attempted exploitation of this vulnerability in the wild.", "active"),
    ("Palo Alto Networks is aware of an increasing number of attacks that leverage the exploitation of this "
     "vulnerability. Proof of concepts for this vulnerability have been publicly disclosed.", "active"),
    ("The Cisco PSIRT is aware that proof-of-concept exploit code is available for the vulnerability. "
     "The Cisco PSIRT is not aware of any malicious use of the vulnerability.", "poc"),
    ("Palo Alto Networks is not aware of any malicious exploitation of this issue.", None),
    ("The Cisco PSIRT is not aware of any public announcements or malicious use of the vulnerability.", None),
    ("Hackers exploit critical Fortinet flaw CVE-2026-1234 in zero-day attacks", "active"),
    ("Researchers release PoC exploit for critical Jenkins flaw CVE-2026-1111", "poc"),
    ("Microsoft fixes 60 flaws in December Patch Tuesday", None),
    ("Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation Detected", "active"),
    ("Publicly Disclosed:No;Exploited:No;Latest Software Release:Exploitation Less Likely", None),
    ("According to Six Apart Ltd., attacks exploiting this vulnerability have been observed.", "active"),
    ("JPCERT/CC has confirmed attacks exploiting the vulnerability in Japan.", "active"),
    ("No attacks exploiting this vulnerability have been observed so far.", None),
    ("A remote attacker could exploit this vulnerability to execute arbitrary OS commands.", None),
])
def test_classify(text, kind):
    assert classify(text)[0] == kind


# ---------------- iddia olmayan cümleler ----------------

NOT_CLAIMS = [
    "This vulnerability has never been exploited in the wild.",
    "None of these vulnerabilities have been exploited in the wild.",
    "Neither vulnerability has been exploited in the wild.",
    "It is unlikely that this has been exploited in the wild.",
    "Acme has not received any reports of this being exploited in the wild.",
    "We do not have any evidence that this was exploited.",
    "We haven't seen active exploitation.",
    "We aren't aware of active exploitation.",
    "The flaw cannot be actively exploited remotely.",
    "This bug was exploited at Pwn2Own Ireland.",
    "Cette vulnérabilité n'est pas activement exploitée.",
    "Aucun cas d'exploitation active n'est connu.",
    "L'éditeur n'a pas encore connaissance d'exploitation active.",
    "Le CERT-FR anticipe une exploitation active.",
    "There is no public PoC available.",
    "PoC code has not been published.",
]


@pytest.mark.parametrize("text", NOT_CLAIMS + [
    strip_html("It hasn&#8217;t been exploited in the wild."),
    # Zaman, çoğul, kısaltma ve araya giren zarf çeşitleri (düz ve kıvrık kesme işareti)
    "This issue was never exploited in the wild.",
    "None of CVE-2026-0001, CVE-2026-0002 and CVE-2026-0003 have been exploited in the wild.",
    "None of these issues are known to be actively exploited.",
    "Neither CVE-2026-0001 nor CVE-2026-0002 is being actively exploited.",
    "Acme hasn’t received any reports of active exploitation.",
    "Acme had not received any evidence that this was being exploited.",
    "We don’t have evidence of active exploitation.",
    "At this time, we do not currently have any indication of active exploitation.",
    "We have not yet seen active exploitation.",
    "We did not observe active exploitation.",
    "We weren’t aware of active exploitation at the time of release.",
    "This has not, to date, been exploited in the wild.",
    "The flaw is not currently being exploited in the wild.",
    "The flaw is not known to have been exploited in the wild.",
    "The flaw isn't being exploited in the wild.",
    "Active exploitation has not been confirmed.",
    "Active exploitation has never been observed.",
    "Exploits for CVE-2026-0001 and CVE-2026-0002 do not exist in the wild.",
    "These flaws can't be actively exploited remotely.",
    "Active exploitation is unlikely.",
    "The vendor anticipates active exploitation.",
    "Ces vulnérabilités ne sont pas activement exploitées.",
    "La vulnérabilité n’a pas encore été exploitée.",
    "La faille ne semble pas être activement exploitée.",
    "La vulnérabilité ne fait pas l'objet d'une exploitation active.",
    "Les éditeurs n'ont pas connaissance d'exploitation active.",
    "The proof-of-concept hasn't been publicly released.",
    "None of the issues that were fixed have been exploited in the wild.",
    "We have not identified any active exploitation.",
    "We have not been made aware of active exploitation.",
    "The vulnerability has yet to be exploited in the wild.",
    "Nobody has reported this being exploited in the wild.",
    "No customers have reported being exploited.",
    "No instances of active exploitation have been seen.",
    "We don't believe this was exploited in the wild.",
    "Active exploitation could not be confirmed.",
    "Without evidence of active exploitation, the score is low.",
    "L'éditeur indique ne pas avoir connaissance d'exploitation active.",
    "La vulnérabilité n'a, à ce jour, pas été activement exploitée.",
])
def test_not_a_claim(text):
    assert classify(text)[0] is None


CLAIMS = [
    "This flaw, which could allow RCE, is being actively exploited in the wild.",
    "It allows crafted requests.This vulnerability was found being exploited in the wild. If customer has logs, check them.",
    "Google is aware that exploits for CVE-2024-7971 and CVE-2024-7965 exist in the wild.",
    "Exploitation in the wild has been observed.",
    "Exploitation has been confirmed.",
    "Attackers are actively exploiting CVE-2026-1234.",
]


@pytest.mark.parametrize("text", CLAIMS + [
    "Google is aware that exploits for CVE-2026-0001, CVE-2026-0002, and CVE-2026-0003 exist in the wild.",
    "Exploitation of CVE-2026-0001 has already been detected.",
    "Exploitation was observed in October.",
    "Exploitation has already occurred.",
    "Threat actors are now exploiting this flaw.",
    "Hackers are exploiting the bug.",
    "None of the workarounds stop hackers; the bug is being exploited in the wild.",
    "Neither authentication nor user interaction is required, and it is being exploited in the wild.",
    "This flaw could allow RCE and is being exploited in the wild.",
    "The bug could allow RCE; Acme is aware of active exploitation.",
    "The bug could allow RCE, and active exploitation has been observed.",
    "To protect against this flaw, which has been exploited in the wild, install the update.",
    "This flaw is being exploited in the wild; check whether you are affected.",
    "The vulnerability hasn't been assigned a score and is being exploited in the wild.",
    # MSRC: "Exploitation Unlikely" değerlendirmesi "Exploited:Yes" beyanını susturmaz
    "Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation Unlikely",
])
def test_is_a_claim(text):
    assert classify(text)[0] == "active"


@pytest.mark.parametrize("text", [
    "If exploited in the wild, this could be severe.",
    "Apply updates to prevent active exploitation.",
    "allowing attackers exploiting another XSS vulnerability to obtain cookies",
    "Check your logs to see whether the flaw, which allows RCE, has been exploited in the wild.",
    # Virgül yalnızca bir listeyi ayırıyorsa varsayım sürer
    "This update helps protect against malware, ransomware, and zero-day attacks.",
    "Patching reduces the risk of data theft, downtime, or active exploitation.",
    "The flaw could be found, weaponized, and actively exploited.",
    "CISA urges users to protect against vulnerabilities that are actively exploited.",
    "Once details are public, exploitation has been observed within hours.",
    "Look for signs that exploitation has occurred.",
    "Once exploitation has occurred, rotate all credentials.",
])
def test_hypothetical_still_ignored(text):
    assert classify(text)[0] is None


@pytest.mark.parametrize("text", [
    "Exploitation has been demonstrated in our lab.",
    "Successful exploitation has been observed to require local access.",
    "Exploitation has been confirmed in our lab.",
    "In a laboratory setting, exploitation has been observed.",
    "Exploitation was confirmed in a test environment.",
    "Successful exploitation has been confirmed on version 1.2.",
    "Exploitation has been confirmed using a proof-of-concept.",
])
def test_lab_result_is_not_active(text):
    assert classify(text)[0] != "active"


# ---------------- ayrı yan cümleler: birinin reddi diğerinin iddiasını susturmaz ----------------

A, B = "CVE-2026-0001", "CVE-2026-0002"


@pytest.mark.parametrize("text", [
    f"While {A} has not been exploited, {B} is being actively exploited in the wild.",
    f"{B} is being actively exploited in the wild, while {A} has not been exploited.",
    f"{B} is being actively exploited in the wild but {A} has not been exploited.",
    f"We are not aware of attacks against {A}; however, {B} has been exploited in the wild.",
    f"{A} n'est pas exploitée, mais {B} est activement exploitée.",
])
def test_mixed_sentence_marks_only_the_claimed_cve(text):
    assert classify(text)[0] == "active"
    others = {f"CVE-2026-100{i}" for i in range(3)}
    for cves in ({A, B}, {A, B} | others):   # kısa ve uzun bülten dalı
        r = classify_per_cve(text, cves)
        assert r[B][0] == "active" and all(r[c][0] is None for c in cves - {B})
    d = classify_per_cve(text, {A, B}, fn=denial)
    assert d[A][0] == "denial" and d[B][0] is None


@pytest.mark.parametrize("text", [
    "A patch is not yet available, but the vulnerability is being actively exploited in the wild.",
    "A patch is not yet available and the vulnerability is being actively exploited in the wild.",
    "This bug was exploited at Pwn2Own and is now being exploited in the wild.",
    "No exploitation was known at release, but it is now being exploited in the wild.",
])
def test_unrelated_negation_keeps_the_claim(text):
    assert classify(text)[0] == "active"
    assert denial(text)[0] is None


@pytest.mark.parametrize("text", [
    "There is no evidence, however, that this has been exploited in the wild.",
    "We have no evidence, at this time, this has been exploited in the wild.",
    f"There is no evidence that {A} has been exploited, {B} has been exploited, or data was stolen, but patch now.",
    "We are not aware of attacks, malicious activity, or active exploitation, but recommend patching.",
    "We are not aware of exploitation, but similar vulnerabilities have been exploited by threat actors.",
    "We are not aware of exploitation, but it is possible that this has been exploited in the wild.",
    "Active exploitation, to date, has not been observed.",
    "None of the fixed bugs are being exploited, but one was exploited in the wild last year.",
    "This bug was exploited, together with two others, at Pwn2Own Ireland.",
])
def test_negation_covers_the_whole_sentence(text):
    assert classify(text)[0] is None


def test_mixed_sentence_without_cve_names():
    """Adsız iddia, reddedilen CVE'ye yazılmaz; zamir ise cümledeki CVE'yi gösterir."""
    r = classify_per_cve(f"While {A} has not been exploited, the second vulnerability is being exploited in the wild.", {A, B})
    assert r[A][0] is None and r[B][0] is None
    r = classify_per_cve(f"{A} was not exploited at release, but it is now being exploited in the wild.", {A, B})
    assert r[A][0] == "active" and r[B][0] is None
    # İddia bültende olmayan bir CVE'yi adıyla anıyorsa bültenin kendi CVE'sine yazılmaz
    r = classify_per_cve(f"While {A} has not been exploited, {B} is being exploited in the wild.", {A})
    assert r[A][0] is None
    r = classify_per_cve("No patch is available and fixes are not published, but these flaws are being actively exploited.", {A, B})
    assert r[A][0] == r[B][0] == "active"


def test_mixed_sentence_keeps_news_hedge():
    text = f"According to researchers, {A} has not been exploited, but {B} is being exploited in the wild."
    assert classify_per_cve(text, {A, B}, fn=lambda s: classify(s, hedge=True))[B][0] is None


# ---------------- resmî yalanlama ----------------

@pytest.mark.parametrize("text", [
    "This vulnerability has never been exploited in the wild.",
    "None of these vulnerabilities have been exploited in the wild.",
    "We haven’t seen active exploitation.",
    "Acme has not received any reports of this being exploited in the wild.",
    "Cette vulnérabilité n'est pas activement exploitée.",
])
def test_official_denial(text):
    assert denial(text)[0] == "denial"


@pytest.mark.parametrize("text", [
    "This bug was exploited at Pwn2Own Ireland.",
    "It is unlikely that this has been exploited in the wild.",
    "The flaw cannot be actively exploited remotely.",
    "Le CERT-FR anticipe une exploitation active.",
    "None of the workarounds prevent exploitation.",
    "Neither the firewall nor the IPS stops these attacks.",
    "The flaw used in the attacks hasn't been patched.",
    "Patches are not yet available for the flaw used in these attacks.",
    "There is no PoC, but attack complexity is low.",
])
def test_ordinary_sentence_is_not_a_denial(text):
    assert denial(text)[0] is None


# ---------------- cümle bölme, HTML, "bu zafiyet" ----------------

@pytest.mark.parametrize("text,n", [
    ("It allows RCE.This flaw is old.", 2),
    ("Fixed in 7.4.12 and 8.0.The older ones are not.", 2),
    ("Update to version 7.4.12 now", 1),
    ("See www.example.com and fortiguard.fortinet.com for details", 1),
    ("Built with ASP.NET and Node.js", 1),
    ("See https://example.com/a.This-page", 1),
])
def test_sentence_split(text, n):
    assert len(_SENT.split(text)) == n


def test_strip_html_decodes_entities():
    assert strip_html("<p>It&rsquo;s&nbsp;A &amp; B &eacute;</p>") == "It's A & B é"
    assert strip_html("hasn’t") == "hasn't"


def test_singular_reference_binds_to_previous_cve():
    a, b = "CVE-2026-88779", "CVE-2026-88771"
    r = classify_per_cve(f"Correctifs pour {b}. Nouvelle vulnérabilité {a}. La CISA indique que cette vulnérabilité"
                         " est activement exploitée.", {a, b})
    assert r[a][0] == "active" and r[b][0] is None
    r = classify_per_cve(f"Fixes {b}. {a} allows RCE. This critical flaw is being exploited in the wild.", {a, b}, 99)
    assert r[a][0] == "active" and r[b][0] is None
    # Önceki cümle tek CVE anmıyorsa ya da ifade çoğulsa eski davranış: hepsi
    for text in (f"Fixes {a} and {b}. This vulnerability is being exploited in the wild.",
                 f"Fixes {b}. Fixes {a}. These vulnerabilities are being exploited in the wild."):
        r = classify_per_cve(text, {a, b})
        assert r[a][0] == r[b][0] == "active"


# ---------------- süre: bültenler yüzlerce KB olabilir ----------------

@pytest.mark.parametrize("chunk", [
    "lorem ipsum dolor sit amet ",
    "could be exploited in the wild ",
    "none of these are not known to exploits for exploitation of ",
    "no known exploit code, ",
    "but this has not been exploited, ",
    "no exploitation, if exploitation has been observed in our lab, ",
    "not exploited" + " " * 5000,
])
def test_long_text_is_linear(chunk):
    text = chunk * (500_000 // len(chunk))
    start = time.perf_counter()
    classify(text), denial(text), classify_per_cve(text, {A, B})
    assert time.perf_counter() - start < 15


def test_long_sentence_with_many_cves_is_judged_once():
    cves = {f"CVE-2026-{i:04}" for i in range(150)}
    calls = []
    text = ", ".join(sorted(cves)) + " could be exploited in the wild"
    classify_per_cve(text, cves, fn=lambda s: calls.append(s) or classify(s))
    assert len(calls) == 1
