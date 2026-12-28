import itertools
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
    "There are no known cases where CVE-2025-1111 and this vulnerability were exploited.",
    "There is no evidence that the old flaw and this vulnerability have been exploited in the wild.",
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


# ---------------- denetim bulguları (2026-12-28) ----------------

DENIALS = [
    "There hasn't been any active exploitation of this issue.",
    "There hasn’t been any active exploitation of this issue.",
    "There haven't been any reports of active exploitation.",
    "There have not been any reports of active exploitation.",
    "There hasn't been any evidence of active exploitation.",
    "There has not been any active exploitation of this vulnerability.",
    "Active exploitation hasn't been confirmed.",
    "Active exploitation hasn't been reported to us.",
    "Active exploitation has not been publicly reported.",
    "In-the-wild exploitation hasn't yet been confirmed by the vendor.",
    "The vulnerability hasn't been publicly disclosed or actively exploited.",
    "The vulnerability has not been publicly disclosed or actively exploited.",
    "These issues haven't been publicly disclosed or exploited in the wild.",
    "It hasn't been subject to active exploitation.",
    "It hasn't been leveraged in zero-day attacks.",
    f"{A} hasn't been linked to active exploitation.",
    "There hasn't been any exploitation in the wild.",
    "Exploitation hasn't been reported.",
    "It hasn't been exploited in the wild.",
    "The flaw hasn’t been widely exploited in attacks.",
    "We haven't been notified of any active exploitation.",
    "JPCERT/CC has not confirmed attacks exploiting this vulnerability in Japan.",
    "JPCERT/CC has not confirmed any information on attacks exploiting this vulnerability.",
    "None were exploited in the wild.",
    "None has been exploited in the wild, according to Microsoft.",
    "Neither Acme nor its partners have seen active exploitation.",
    "Nor has it been exploited in the wild.",
    "Exploited in the wild: No",
    "La vulnérabilité n'a jamais été activement exploitée.",
    # Eski/başka bir açıkla karşılaştırma üreticinin yalanlamasını susturmaz
    "Last month's bug was exploited in the wild, but this vulnerability has not been exploited.",
    f"Last month's bug was exploited in the wild, but {A} has not been exploited.",
    "This is similar to CVE-2025-1111, which was exploited in the wild, but we are not aware of any exploitation of this issue.",
    f"CVE-2025-1111 was exploited in the wild in 2025, but there is no evidence that {A} has been exploited.",
]


@pytest.mark.parametrize("text", DENIALS)
def test_vendor_denial_is_never_active(text):
    assert classify(text)[0] is None
    assert denial(text)[0] == "denial"


def test_comparison_with_older_bug_gives_only_a_denial():
    text = f"Last month's bug was exploited in the wild, but {A} has not been exploited."
    assert classify_per_cve(text, {A, B})[A][0] is None
    d = classify_per_cve(text, {A, B}, fn=denial)
    assert d[A][0] == "denial" and d[B][0] is None


@pytest.mark.parametrize("text", [
    "Acme hasn't been able to confirm reports of active exploitation.",
    "The advisory hasn't been updated to reflect active exploitation.",
    "La vulnérabilité n'est plus activement exploitée.",
    "L'éditeur n'a pas confirmé que la vulnérabilité est activement exploitée.",
    "Si cette vulnérabilité est activement exploitée, un attaquant peut prendre le contrôle du système.",
    "Active Exploitation of this issue is unlikely as it would require active header injection, however the Traefik team "
    "addressed this issue nonetheless to prevent abuse in e.g.",                                          # CVE-2020-15129
    "Active exploitation of this issue is unlikely, as it requires that a removed header would lead to a privilege "
    "escalation, however, the Traefik team has addressed this issue to prevent any potential abuse.",     # CVE-2021-32813
    # Araştırma sonucu
    "Exploitation has been detected against unpatched servers.",
    "Exploitation has been confirmed by our team against a vulnerable version 12.1.",
    "Exploitation has been confirmed by Rapid7 researchers on default configurations.",
    "Our researchers reproduced the bug and exploitation was confirmed.",
    "Reliable exploitation was confirmed on FortiOS 7.4.2 during our research.",
    "Exploitation was confirmed by researchers who built a working exploit.",
    "Exploitation has been confirmed on a fully patched device by the researcher.",
    "Exploitation was confirmed on Windows 11 24H2.",
    "Exploitation of this vulnerability has been seen as difficult.",
    "Exploitation was confirmed by live test against the official Docker image.",                         # CVE-2026-48051
    "With this finding at least five ways of vulnerability exploitation have been observed, stably resulting in "
    "Cross-Site Scripting (XSS), Denial of Service (DoS), and Authentication Bypass attacks in almost every "
    "Django-Unicorn-based application.",                                                                  # CVE-2025-24370
    # Başka açıklar ve olasılık varsayımı bitirmez
    "The flaw could allow an attacker to gain access, and similar flaws have been exploited by ransomware.",
    "The flaw could allow RCE, and other bugs in the product have been exploited in the wild.",
    "Successful exploitation could allow code execution; previous vulnerabilities in this product have been exploited by "
    "ransomware.",
    "To reduce risk of compromise, assume the device has been exploited.",
    "It is possible attackers are already exploiting this flaw.",
    "Security teams should act as though attackers are already exploiting this.",
    "An attacker could chain bugs that were exploited in the wild with this one.",
    "This vulnerability could be combined with flaws which have been exploited in the wild previously.",
])
def test_undecidable_sentence_is_not_active(text):
    assert classify(text)[0] is None


@pytest.mark.parametrize("text", [
    "Exploitation of this vulnerability has been observed in the wild.",
    "Exploitation was observed in the wild against a 2.1.1 deployment.",
    "Exploitation evidence was observed by the Shadowserver Foundation on 2024-09-13 UTC.",
    "The flaw could allow RCE, and may have been exploited in the wild.",
    # Olumsuz taraf sömürüyle ilgili değil
    "The vulnerability is being actively exploited in the wild, though no public PoC exists.",
    "The vulnerability is under active attack, but there is no public PoC.",
    "The vulnerability is under active attack, and there is no public PoC.",
    "There is no PoC yet, but the vulnerability is being actively exploited in the wild.",
    "There is no public PoC, but attackers are actively exploiting the flaw.",
    "There is no known workaround, but the vulnerability is being actively exploited.",
    "There is no known workaround, and the vulnerability is being actively exploited.",
    "The vulnerability is being actively exploited, but there is no known workaround.",
    "The CERT/CC is currently unaware of a practical solution to this problem, but the vulnerability is being actively exploited.",
    "The vulnerability was exploited as a zero-day, but no reports of ransomware use exist.",
    "The vulnerability is being actively exploited in the wild, although there are no reports of data theft.",
    # Pwn2Own'dan söz etmek gerçek beyanı susturmaz
    "The bug, first shown at Pwn2Own, is now under active attack.",
    "The flaw reported through Pwn2Own has since been exploited in the wild.",
    "The exploit, demonstrated at Pwn2Own in October, is now being exploited in the wild.",
    "First demonstrated at Pwn2Own, the vulnerability has been exploited in the wild since November.",
])
def test_plain_claim_stays_active(text):
    assert classify(text)[0] == "active"
    assert denial(text)[0] is None


@pytest.mark.parametrize("text", [
    f"{A} could allow RCE, and {B} has been exploited in the wild.",
    f"{A} could allow an attacker to bypass authentication, while {B} is being actively exploited in the wild.",
    f"{A} could be used to gain access; {B} is being actively exploited.",
])
def test_claim_after_hypothesis_marks_only_its_own_cve(text):
    for cves in ({A, B}, {A, B, "CVE-2026-1001", "CVE-2026-1002"}):
        r = classify_per_cve(text, cves)
        assert r[B][0] == "active" and all(r[c][0] is None for c in cves - {B})


@pytest.mark.parametrize("text", [
    "It has no usages in the original packages in neither the 2.x nor 3.x branch and therefore the vulnerability in "
    "question can not be exploited when using the original database class.",                               # CVE-2025-25226
    "The vulnerability can't be exploited remotely, but local attackers have exploited it in attacks.",
])
def test_cannot_be_exploited_is_not_a_denial(text):
    assert denial(text)[0] is None


# ---------------- ikinci denetim turu ----------------

@pytest.mark.parametrize("text", [
    "This vulnerability has been exploited in the wild, but customer data has not been accessed in the attacks.",
    "Customer data has not been accessed in the attacks, but this vulnerability has been exploited in the wild.",
    "The vulnerability has been exploited in the wild, but details have not been shared about the attacks.",
    "The vulnerability has been exploited in the wild, but details haven't been shared about the attacks.",
    "The vulnerability is being actively exploited in the wild, but the attackers have not been linked to earlier attacks.",
    "A patch has not been released for this actively exploited zero-day.",
    "A fix has not been released for the zero-day exploited in the wild.",
    "Customers have not been impacted by the active exploitation of this vulnerability.",
    "Devices that have not been rebooted remain exposed to active exploitation.",
    "There is no public PoC and it is being actively exploited.",
    f"There is no public PoC and {A} is being actively exploited.",
    "The vulnerability is being actively exploited and there is no public PoC.",
])
def test_unrelated_not_been_keeps_the_claim(text):
    assert classify(text)[0] == "active"
    assert denial(text)[0] is None


@pytest.mark.parametrize("text", [
    "Technical details have not been published to prevent further exploitation.",
    "Additional details have not been disclosed to avoid further exploitation.",
    "Details of the vulnerability have not been disclosed due to ongoing exploitation.",
    "This product has not been affected by the exploited vulnerability.",
    "Customer environments have not been compromised in these attacks.",
])
def test_unrelated_not_been_is_not_a_denial(text):
    assert denial(text)[0] is None


@pytest.mark.parametrize("text", [
    # Araştırma sonucu
    "Successful exploitation was observed in version 1.2.3.",
    "Successful exploitation was observed on Ubuntu 22.04.",
    "Successful exploitation was observed with default settings.",
    "Exploitation has been observed on default configurations.",
    "Exploitation was observed against version 7.4.2.",
    "Exploitation of this issue was observed on x86-64 systems with ASLR disabled.",
    "Exploitation of this vulnerability has been observed only with physical access.",
    "Exploitation of this vulnerability was detected during an internal audit.",
    "Exploitation of this vulnerability was detected during a security assessment.",
    "Exploitation was detected by our static analysis tool.",
    # Başka ürünün açığı
    "The flaw could allow RCE, and the vulnerability in Citrix has been exploited in the wild.",
    f"{A} could allow RCE; the Citrix vulnerability has been exploited in the wild.",
    "The bug could allow RCE, and the flaw in WebKit has been exploited in the wild.",
    "Successful exploitation could allow code execution, and the vulnerabilities in the KEV catalog have been exploited by "
    "ransomware.",
    "There is no known workaround, but the SharePoint flaw has been exploited in the wild.",
    "There is no known workaround, but the bug in the Ivanti product has been exploited in the wild.",
    # Sömüren araştırmacı
    "The flaw could allow RCE; it was exploited by the reporter to gain root.",
    "The flaw could allow RCE, but it has been exploited only by researchers.",
    "The flaw could allow RCE; it has been exploited, but only by researchers.",
    "A remote attacker could gain access, and it has been exploited in the lab.",
    "The vulnerability could allow RCE, and this flaw was exploited by our red team.",
    "No PoC is available, but this vulnerability has been exploited by the reporter in a demo environment.",
])
def test_not_a_real_attack_on_this_flaw(text):
    assert classify(text)[0] != "active"
    assert all(r[0] != "active" for r in classify_per_cve(text, {A, B}).values())


@pytest.mark.parametrize("text", [
    "We are not aware of active exploitation of this vulnerability, but the SharePoint flaw is now being exploited in the wild.",
    "No active exploitation of this issue is known, but the flaw in Citrix is now being exploited in the wild.",
    "There is no evidence of active exploitation of this flaw, but the zero-day in Chrome is now being exploited in the wild.",
    "There is no evidence of exploitation, but it is now being exploited by researchers.",
])
def test_other_flaw_now_exploited_keeps_the_denial(text):
    assert classify(text)[0] is None
    assert denial(text)[0] == "denial"


# ---------------- üçüncü denetim turu ----------------

def _spellings(texts):
    """"not" içeren cümleler üç yazımla: has not / hasn't / hasn’t."""
    return [t.replace(" not been", n + " been") for t in texts for n in (" not", "n't", "n’t")]


@pytest.mark.parametrize("text", _spellings([
    "We have not been made aware of any active exploitation.",
    "Acme has not been made aware of any exploitation of this vulnerability.",
    "We have not been notified of any active exploitation of this vulnerability.",
    "We have not been informed of any active exploitation of this vulnerability.",
    "We have not been alerted to any active exploitation of this vulnerability.",
    "There have not been reports of active exploitation.",
    "There have not been confirmed reports of active exploitation.",
    "There has not been active exploitation of this vulnerability.",
    "There have not been known attacks exploiting this vulnerability.",
    "The issue has not been reported to be exploited in the wild.",
    "The vulnerability has not been publicly reported as being exploited.",
    "The vulnerability has not been confirmed as actively exploited.",
    "The vulnerability has not been observed in active exploitation.",
    "It has not been seen in attacks.",
    "The issue has not been observed in the wild.",
    "Active exploitation of this vulnerability has not been identified.",
]))
def test_not_been_denial_in_every_spelling(text):
    assert classify(text)[0] is None
    assert denial(text)[0] == "denial"


@pytest.mark.parametrize("text", _spellings([
    "We have not been able to identify any active exploitation of this vulnerability.",
    "The advisory has not been updated to reflect active exploitation.",
    "The vulnerability has not been widely exploited in the wild.",
]))
def test_not_been_is_not_active_in_every_spelling(text):
    assert classify(text)[0] is None


@pytest.mark.parametrize("text", _spellings([
    "This issue has not been fixed and is being actively exploited in the wild.",
    "This vulnerability has been exploited in the wild, but customer data has not been accessed in the attacks.",
    "The vulnerability has been exploited in the wild, but details have not been shared about the attacks.",
    "The vulnerability is being actively exploited in the wild, but the attackers have not been linked to earlier attacks.",
]))
def test_unrelated_not_been_keeps_the_claim_in_every_spelling(text):
    assert classify(text)[0] == "active"
    assert denial(text)[0] is None


@pytest.mark.parametrize("text", _spellings([
    "Technical details have not been published to prevent further exploitation.",
    "Details of the vulnerability have not been disclosed due to ongoing exploitation.",
    "This product has not been affected by the exploited vulnerability.",
    "Customer environments have not been compromised in these attacks.",
    "Customers have not been informed of the attacks yet.",
    "A patch has not been released for this actively exploited zero-day.",
    "Customers have not been impacted by the active exploitation of this vulnerability.",
]))
def test_unrelated_not_been_is_not_a_denial_in_every_spelling(text):
    assert denial(text)[0] is None


@pytest.mark.parametrize("text", [
    "Exploitation was confirmed on a host with an active session.",
    "Exploitation of this vulnerability has been confirmed when an active administrator session exists.",
    "Successful exploitation was observed when the plugin is active.",
    "Exploitation was confirmed on Active Directory domain controllers.",
    "Exploitation has been confirmed by Rapid7 on default configurations.",
    "Exploitation was confirmed by Bishop Fox on FortiOS 7.4.2.",
    "Exploitation was confirmed by Tenable on version 8.2.",
    "Exploitation was confirmed by Trend Micro ZDI.",
    "Exploitation was confirmed by Python script.",
    "Exploitation was observed by Metasploit.",
    "Successful exploitation was confirmed in a real-world configuration.",
    "Exploitation attempts were observed to crash the service.",
    "Exploitation has been observed by multiple vendors.",
    "Exploitation was confirmed on Windows 2022.",
])
def test_weak_attack_sign_is_not_active(text):
    assert classify(text)[0] is None


@pytest.mark.parametrize("text", [
    "Exploitation has been observed by GreyNoise starting December 3.",
    "Exploitation attempts have been observed since 12 December.",
    "Active exploitation was detected in October.",
    "Exploitation was detected by CERT-UA.",
    "Exploitation has been observed by Microsoft Threat Intelligence.",
    "Exploitation of this vulnerability was observed on 12 December 2026.",
    "Exploitation has been seen in real-world attacks.",
])
def test_attack_sign_is_active(text):
    assert classify(text)[0] == "active"


# Denetim sonrası elle yazılıp değerlendirilen çeşitlemeler
@pytest.mark.parametrize("text", [
    "There haven’t yet been any confirmed reports of in-the-wild exploitation.",
    "Active exploitation of these flaws hasn't been independently verified.",
    "There has not yet been any known exploitation in the wild.",
    "The bug hasn't been weaponized or used in attacks.",
    "These bugs had not been publicly known or exploited in the wild before today.",
    "Neither Acme nor CISA has observed active exploitation.",
    "None of the four bugs was exploited in the wild.",
    "Cisco has not confirmed any exploitation of this vulnerability.",
    "We have seen no active exploitation of this vulnerability.",
    "There has been no active exploitation.",
    "There have been no confirmed cases of active exploitation.",
    "The vendor hasn't been able to rule out active exploitation.",
    "Details of the attacks have not been disclosed.",
    "Active exploitation is not known at this time.",
    "To our knowledge, no one is actively exploiting this in the wild.",
    "Exploitation in the wild isn't known.",
    "The vendor said it was not actively exploited.",
    "Cette faille n'a jamais été exploitée.",
    "Ces failles n'ont pas été activement exploitées à ce jour.",
    "L'exploitation active n'a pas été confirmée.",
    "Exploitation was confirmed on versions 7.0 through 7.4.",
    "We tested the PoC and exploitation was confirmed.",
    "Exploitation has been confirmed with default settings.",
    "Exploitation was observed to fail on patched systems.",
    "Exploitation has been observed to be unreliable.",
    "During our analysis, exploitation was observed to crash the service.",
    "Successful exploitation was observed on ARM devices in our tests.",
    "Exploitation has been confirmed by the reporter.",
    "Active exploitation of this flaw remains highly unlikely.",
    "Widespread active exploitation is considered unlikely.",
    "Active exploitation is not expected.",
    "We consider active exploitation unlikely.",
    "The flaw could allow RCE, and a related bug was exploited by hackers.",
    "The flaw could allow RCE, and older issues have been exploited in the wild.",
    "An attacker could combine it with a sandbox escape that was exploited in the wild.",
    "This could be chained with CVE-2026-0002, which has been exploited in the wild.",
    "It is likely attackers are already exploiting this.",
    "Defenders should assume threat actors are now exploiting the bug.",
    "Attackers could gain access, and the product has been exploited by ransomware in the past.",
    "An earlier bug has been exploited in the wild, but this one has not been exploited.",
    "The 2024 flaw has been exploited in the wild, but we are not aware of exploitation of this issue.",
    "CVE-2025-1111 has been exploited in the wild, but we have no evidence of exploitation of this issue.",
    "CVE-2025-1111 is now being exploited in the wild, but we are not aware of exploitation of this issue.",
    "Although CVE-2026-0001 has not been exploited, CVE-2025-1111 was exploited in the wild last year.",
    "A blog claims the flaw is being exploited in the wild, but we have no evidence of this.",
    "Media coverage says it is being exploited in the wild, but there is no evidence of this.",
    "Some say it is being exploited in the wild, but we are not aware of any attacks.",
    "The bug was successfully exploited during Pwn2Own Berlin.",
    "The bug was exploited by Team X at Pwn2Own Automotive.",
    "At Pwn2Own, the flaw was exploited by a researcher.",
    "The flaw can't be exploited in the wild without credentials.",
    "This cannot be easily exploited.",
    "The bug could not be exploited in attacks against default installations.",
    "If you run version 7, your device was exploited in the wild.",
    "We have no reports, however, this was exploited in the wild according to a blog.",
    "Aucune exploitation n'est connue, mais une preuve de concept est disponible.",
    "We haven't been notified of any active exploitation.",
    "No active exploitation has been reported, but customers should patch now.",
    "A security firm says the flaw is being exploited in the wild, but we are not aware of any such activity.",
    "The flaw is being exploited in the wild on version 5, but version 7 has not been exploited.",
    "The flaw was exploited in the wild in 2023, but there are no known attacks today.",
    "A sister product is being exploited in the wild, but there is no known issue in this one.",
    "The Linux version is being exploited in the wild, but there are no reports for Windows.",
    "Log4Shell is being actively exploited, but there is no known impact on our products.",
    "CVE-2025-1111 is being exploited in the wild, but there is no known impact on Acme products.",
    "The flaw could allow RCE, and this class of bug has been exploited in the wild.",
    "The flaw could allow RCE, and such bugs are actively exploited.",
    "The flaw could allow RCE; vulnerabilities in VPN devices are being exploited by ransomware.",
    "The flaw could allow RCE, and Acme products have been exploited by hackers.",
    "An attacker would need credentials, but credentials are being exploited in the wild.",
    "The flaw is not exploitable, but attackers are exploiting weak passwords.",
    "No patch is available, but attackers are exploiting similar flaws.",
    "There is no known workaround, but VPN appliances are being actively exploited by ransomware groups.",
    "Attackers are exploiting human error.",
    "Exploitation was detected by our scanner in a demo.",
    "Exploitation has been observed in proof-of-concept form only.",
    "Exploitation was seen in a honeypot we set up for testing.",
    "There is no evidence of lateral movement or that this vulnerability is being actively exploited.",
    "There is no evidence of compromise, and this vulnerability is not being exploited in the wild.",
    "We are not aware of compromise, but the vulnerability is being exploited in our lab.",
    "Exploitation in the wild has been observed for similar flaws.",
    "Exploitation of similar flaws has been observed.",
    "Exploits for other bugs exist in the wild.",
    "Exploitation would be confirmed by a crash.",
    "Security researchers confirmed exploitation has been observed only under rare conditions.",
    "While exploitation has been confirmed, it needs physical access.",
    "Exploitation has been confirmed, requiring local access.",
])
def test_variation_is_not_active(text):
    assert classify(text)[0] != "active"


@pytest.mark.parametrize("text", [
    "Exploitation has been confirmed in the wild by CISA.",
    "Exploitation attempts have been observed since Monday.",
    "Real-world exploitation has been confirmed.",
    "The flaw could allow RCE and has been exploited in the wild since May.",
    "This bug, which would let attackers log in, was exploited in the wild.",
    "The issue could allow takeover, but Acme is aware of active exploitation.",
    "No patch exists, but attackers are exploiting the flaw.",
    "There are no mitigations, and the flaw is being actively exploited.",
    "The flaw is being actively exploited in the wild, but there is no patch.",
    "Technical details have not been disclosed, but the vulnerability is being actively exploited in the wild.",
    "The flaw is being exploited in the wild, but the attackers have not been identified.",
    "The flaw has not been patched and is being exploited in the wild.",
    "Devices that have not been upgraded are being actively exploited.",
    "The vulnerability is being actively exploited in the wild; no workaround is available.",
    "There is no evidence of data theft, but the vulnerability has been exploited in the wild.",
    "No customer data was accessed, but the vulnerability was exploited in the wild.",
    "A public exploit has not been released, but the flaw is under active attack.",
    "The bug was exploited at Pwn2Own, and it has since been exploited in the wild.",
    "Days after Pwn2Own, hackers are exploiting the bug.",
    "CVE-2026-0001 is being exploited in the wild.",
    "We have no patch yet, however, the bug is being exploited in the wild.",
    "Aucun correctif n'est disponible, mais la vulnérabilité est activement exploitée.",
    "Le correctif n'est pas disponible, mais cette faille est activement exploitée.",
    "Exploitation was detected in our honeypots.",
    "CISA has no further details, but the vulnerability has been exploited in ransomware attacks.",
    "While there is no patch, the vulnerability is being actively exploited in the wild.",
    "Although no patch is available, this vulnerability has been exploited in the wild.",
    "The flaw, which would allow root access, has been exploited by threat actors.",
    "The vulnerability has been fixed and was exploited in the wild.",
    "Because the vulnerability is being actively exploited, patch now.",
    "CISA added the flaw to KEV, meaning it is actively exploited.",
    "Users who have not updated yet are being actively exploited.",
    "The patch was not available when the flaw was first exploited in the wild.",
    "The number of victims has not been determined, but the vulnerability is being exploited in the wild.",
    "This vulnerability has been exploited in the wild, although exploitation requires credentials.",
    "We are aware of active exploitation, but only in limited attacks.",
    "The flaw could lead to RCE. It has been exploited in the wild.",
    "This vulnerability, which could let an attacker run code, has been exploited in limited attacks.",
    "Exploitation of CVE-2026-0001 has been seen since May.",
    "No authentication is required, and the vulnerability is being actively exploited in the wild.",
    "There is no evidence of lateral movement, however, this vulnerability is being actively exploited.",
])
def test_variation_is_active(text):
    assert classify(text)[0] == "active"
    assert denial(text)[0] is None


def _joined(left, right):
    """İki yan cümlenin her bağlaçla ve iki sırayla birleşimi."""
    for a, b, link in itertools.product(left, right, ("; ", ", but ", ", and ", ", although ", ", while ")):
        for text in (f"{a}{link}{b}.", f"{b}{link}{a}."):
            yield text[0].upper() + text[1:]


THIS_FLAW = ["the vulnerability is being actively exploited in the wild", "it has been exploited in the wild",
             "attackers are actively exploiting the flaw", "active exploitation has been observed"]
SOMETHING_ELSE = ["similar flaws have been exploited in the wild", "CVE-2025-1111 was exploited in the wild",
                  "VPN devices are being actively exploited", "last year's bug has been exploited in attacks",
                  "an older bug is now being exploited in the wild", "attackers are exploiting weak passwords"]


def test_clause_combinations():
    denied = ["we are not aware of any exploitation of this issue", "this vulnerability has not been exploited",
              "there hasn't been any active exploitation of this flaw", "there is no evidence of this"]
    hypothetical = ["the flaw could allow RCE", "an attacker could gain access", "this helps protect against malware"]
    unrelated = ["there is no public PoC", "there is no known workaround", "no patch is available",
                 "there are no reports of data theft"]
    wrong = [t for t in _joined(denied + hypothetical, SOMETHING_ELSE) if classify(t)[0] == "active"]
    wrong += [t for t in _joined(denied, ["the flaw is being exploited in the wild"]) if classify(t)[0] == "active"]
    wrong += [t for t in _joined(unrelated + hypothetical[:1], THIS_FLAW) if classify(t)[0] != "active"]
    assert not wrong


# ---------------- "not been": yalanlama yalnızca öznesi sömürü olunca ----------------

@pytest.mark.parametrize("text", _spellings([
    "There have not been any reports of this vulnerability being exploited in the wild.",
    f"There have not been any reports of {A} being exploited in the wild.",
    "There have not been any reports that this vulnerability has been exploited.",
    "There has not been any evidence that this vulnerability has been exploited in the wild.",
    "We have not been notified that this vulnerability has been exploited.",
    "There have not been verified reports of exploitation.",
    "There have not been publicly reported attacks.",
    "Active exploitation of this vulnerability has not been identified.",
    "Active exploitation has not been confirmed.",
    "Active exploitation has not been publicly reported.",
]))
def test_not_been_about_exploitation_is_a_denial(text):
    assert classify(text)[0] is None
    assert denial(text)[0] == "denial"


@pytest.mark.parametrize("text", _spellings([
    "This vulnerability is being actively exploited in the wild, but the threat actor behind the exploitation has not been"
    " identified.",
    "This vulnerability has been exploited in the wild, but the group behind the exploitation has not been identified.",
    "The vulnerability is being actively exploited; the source of the exploitation has not been identified.",
    "The vulnerability has been exploited in the wild, but the full scope of exploitation has not been identified.",
    "The vulnerability has been exploited in the wild, but the extent of exploitation has not been confirmed.",
    "Active exploitation has been confirmed, but victims of the exploitation have not been publicly identified.",
    "The threat actor behind the active exploitation of this vulnerability has not been identified.",
    # Kısıtlayan yan cümle kendi yan cümlesindeki iddiayı düşürmez
    "The vulnerability has been exploited in the wild, but it has not been widely exploited.",
    "The vulnerability has been exploited in the wild, but there have not been reports of widespread exploitation.",
    "This vulnerability is being actively exploited in the wild, but customers have not been notified of attacks.",
]))
def test_not_been_about_something_else_keeps_the_claim(text):
    assert classify(text)[0] == "active"
    assert denial(text)[0] is None


@pytest.mark.parametrize("text", _spellings(["The threat actor behind the exploitation has not been identified."]))
def test_unidentified_attacker_is_not_a_denial(text):
    assert classify(text)[0] is None
    assert denial(text)[0] is None


# Dördüncü tur sonrası elle yazılıp değerlendirilen üretici cümleleri
@pytest.mark.parametrize("text", _spellings([
    "There have not been any reports of exploitation of this vulnerability to date.",
    "There has not been any evidence to suggest that this flaw has been exploited in the wild.",
    "There have not been any indications that CVE-2026-0001 or CVE-2026-0002 has been exploited in the wild.",
    "At the time of publication, there have not been any reports of active exploitation.",
    "There have not been any reports of the vulnerability in FortiOS being actively exploited.",
    "As of December 28 active exploitation has not been confirmed.",
    "As of today, active exploitation of this vulnerability has not been reported.",
    "To date, attacks exploiting this vulnerability have not been reported.",
    "Zero-day attacks have not been reported.",
    "Reports of active exploitation have not been confirmed.",
    "Evidence of active exploitation has not been found.",
    "Evidence that this vulnerability has been exploited in the wild has not been found.",
    "Although a PoC is public, active exploitation has not been confirmed.",
    "A PoC has been released, but exploitation in the wild has not been confirmed.",
    "It has not been confirmed that this vulnerability has been exploited in the wild.",
    "Cisco PSIRT has not been notified of any active exploitation of this issue.",
    "The vendor has not been informed of any active exploitation.",
    "Palo Alto Networks has not been made aware that this vulnerability is being actively exploited.",
    "We have not been advised of any instances of this vulnerability being actively exploited.",
    "Active exploitation of CVE-2026-0001 and CVE-2026-0002 has not been confirmed.",
    "Active exploitation of the flaw by ransomware groups has not been confirmed.",
    "This vulnerability has not been exploited in the wild as far as we know.",
    "The issue has not been publicly disclosed or exploited in the wild.",
    "Active exploitation attempts have not been detected.",
    "These vulnerabilities have not been used in active attacks.",
    "Researchers say active exploitation has not been confirmed.",
    "CISA states that active exploitation has not been verified.",
    "There have not been any publicly confirmed cases of active exploitation at the time of writing.",
    "There have not been any reports of active exploitation from customers.",
    "There have not been any reports from customers of active exploitation.",
    "There have not been any known instances of this issue being actively exploited.",
    "There has not been any known active exploitation of these vulnerabilities in the wild.",
    "There have not been any reports of attackers actively exploiting this vulnerability in the wild.",
    "There have not been any reports of this being exploited in the wild.",
    "There have not been any reports of these being actively exploited.",
    "There has not been any indication of these issues being actively exploited in the wild.",
    "There has not been any public disclosure or active exploitation of this vulnerability.",
    "So far there have not been any reports of active exploitation.",
    "This issue was found internally and there have not been any reports of it being exploited in the wild.",
    "We have not been contacted about active exploitation of this vulnerability.",
    "Our team has not been alerted to any active exploitation.",
    "Juniper SIRT has not been made aware of any active exploitation of this vulnerability.",
    "The Acme security team has not been made aware of active exploitation of this vulnerability.",
    "Exploitation of this vulnerability in the wild has not been reported to Acme.",
    "In-the-wild exploitation of CVE-2026-0001 has not been reported.",
    "Currently, active exploitation in the wild has not been reported.",
    "Active exploitation of the vulnerability described in this advisory has not been reported.",
    "Active exploitation of this vulnerability, tracked as CVE-2026-0001, has not been confirmed.",
    "Active exploitation of these flaws has not been independently confirmed by Acme.",
    "According to the vendor, active exploitation has not been confirmed.",
    "Acme believes active exploitation has not been established.",
    "Public reporting indicates that active exploitation has not been observed.",
    "No PoC exists and active exploitation has not been reported.",
    "Active, in-the-wild exploitation has not been confirmed.",
    "Active exploitation (as of 12 December) has not been confirmed.",
    "Active exploitation or public disclosure of this flaw has not been reported.",
    "Attacks in the wild have not been confirmed.",
    "Active exploitation has not been publicly disclosed.",
    "The vulnerability has not been known to be exploited in the wild.",
    "The vulnerability has not been seen exploited in the wild.",
    "Confirmed active exploitation has not been documented.",
    "For CVE-2026-0001, active exploitation has not been confirmed.",
    "In our telemetry active exploitation has not been identified.",
    "For this vulnerability active exploitation has not been reported.",
    "The vulnerability has not been actively or publicly exploited.",
    "While active exploitation has not been confirmed, customers should patch immediately.",
    "Although there have not been any reports of this vulnerability being exploited, we recommend upgrading.",
    "There have not been any reports of attacks against this vulnerability.",
    "There have not been any reports of attacks exploiting CVE-2026-0001 in the wild.",
    "The Cisco PSIRT has not been made aware of any malicious use of the vulnerability.",
    "We have not been made aware of any malicious use of this vulnerability.",
    "We have not been made aware of any exploit attempts in the wild.",
    "Active exploitation attempts have not been reported.",
    "There have not been any reports of malicious activity exploiting this vulnerability in the wild.",
    "There have not been any reports of malicious use of this issue.",
    "We have not been made aware of any public announcements or malicious use of the vulnerability.",
    "Acme has not been made aware of any security breach or active exploitation.",
]))
def test_not_been_variation_is_denial(text):
    assert classify(text)[0] is None
    assert denial(text)[0] == "denial"


@pytest.mark.parametrize("text", _spellings([
    "The vulnerability is being actively exploited in the wild, but the attacks have not been attributed to any"
    " group.",
    "This vulnerability is being actively exploited in the wild, but the initial access vector has not been"
    " confirmed.",
    "The vulnerability has been exploited in the wild, but the number of systems affected by the exploitation has"
    " not been confirmed.",
    "The vulnerability has been exploited in the wild, but there have not been any reports of data theft.",
    "The vulnerability has been exploited in the wild, but there have not been any further attacks since the patch.",
    "The vulnerability has been exploited in the wild, but there have not been any attacks against our cloud"
    " customers.",
    "The vulnerability is being actively exploited in the wild; the motive for the exploitation has not been"
    " established.",
    "The vulnerability is being actively exploited in the wild, although a fix has not been released.",
    "This flaw is being exploited in the wild, but a CVSS score has not been assigned.",
    "The vulnerability is being actively exploited in the wild, but it has not been used in ransomware attacks.",
    "The vulnerability is being actively exploited in the wild, but it has not been added to the KEV catalog.",
    "The vulnerability has been exploited in the wild, but indicators of compromise have not been published.",
    "The vulnerability has been exploited in the wild and the identity of the attackers has not been confirmed.",
    "The vulnerability has been exploited in the wild, but the method of exploitation has not been publicly reported.",
    "The vulnerability has been exploited in the wild, but the date of first exploitation has not been established.",
    "While the group responsible for the attacks has not been identified, the vulnerability is being actively"
    " exploited in the wild.",
    "The attackers have not been identified, but this vulnerability is being actively exploited in the wild.",
    "The vulnerability has been exploited in the wild, but there has not been widespread exploitation.",
    "Systems that have not been updated are being actively exploited.",
    "The vulnerability is being actively exploited in the wild, and affected users have not been informed of the"
    " attacks.",
    "This vulnerability has been exploited in the wild, but the scope of the attacks has not been verified.",
    "The vulnerability has been exploited in the wild, but affected organizations have not been named.",
    "The flaw has been exploited in the wild, but customers have not been notified that this vulnerability has"
    " been exploited.",
    "The vulnerability is being actively exploited in the wild, but the exploitation timeline has not been confirmed.",
    "The vulnerability is being actively exploited in the wild, but attribution has not been confirmed.",
    "The vulnerability is being actively exploited in the wild, and the full impact has not been determined.",
    "The vulnerability has been exploited in the wild, but the attack vector has not been identified.",
    "The vulnerability has been exploited in the wild, but a link to earlier attacks has not been confirmed.",
    "The vulnerability has been exploited in the wild, but customer data has not been compromised.",
    "The vulnerability is being actively exploited in the wild, but a workaround has not been identified.",
    "The vulnerability is being actively exploited in the wild, but it has not been fixed in version 7.",
    "The payload delivered during active exploitation has not been identified.",
    "The vulnerability has been exploited in the wild, but it has not been linked to ransomware attacks.",
    "The vulnerability has been exploited in the wild, but there have not been any ransomware attacks.",
    "The vulnerability has been exploited in the wild, but there have not been any successful attacks on patched"
    " systems.",
    "The vulnerability has been exploited in the wild, but there have not been any reports of attacks on other"
    " products.",
    "The vulnerability has been exploited in the wild, but post-exploitation activity has not been identified.",
    "The vulnerability is being actively exploited in the wild, but it has not been listed as exploited by CISA.",
    "The vulnerability is being actively exploited in the wild, but the disclosure of the attacks has not been"
    " confirmed.",
    "The vulnerability is being actively exploited in the wild, but the users targeted in the attacks have not"
    " been identified.",
    "In the campaign, this vulnerability has been exploited in the wild, but the targets of the attacks have not"
    " been identified.",
    "Since May the vulnerability has been exploited in the wild, but the operators running the attacks have not"
    " been identified.",
    "Hackers are actively exploiting the flaw, but the first exploitation date has not been established.",
    "Active exploitation has been observed in the wild, but the attack chain has not been confirmed.",
    "The vulnerability has been exploited in the wild, but the root cause has not been identified.",
    "The vulnerability is being actively exploited in the wild; patches have not been released for version 5.",
    "CISA has confirmed active exploitation, but federal agencies have not been identified as victims.",
    "The vulnerability has been exploited in the wild, but there have not been any attacks against customers on"
    " version 8.",
    "The vulnerability has been exploited in the wild, but there have not been attacks on systems running Linux.",
    "There have not been any attacks against customers on version 8, but the vulnerability has been exploited in"
    " the wild.",
    "While the scope of the exploitation has not been confirmed, this vulnerability is being actively exploited in"
    " the wild.",
    "Although it has not been widely exploited, the vulnerability has been exploited in the wild.",
    "The vulnerability has been exploited in the wild, but customers have not been made aware of the attacks.",
    "The vulnerability has been exploited in the wild, but malicious activity on patched systems has not been the"
    " focus of the report.",
]))
def test_not_been_variation_is_active(text):
    assert classify(text)[0] == "active"
    assert denial(text)[0] is None


@pytest.mark.parametrize("text", _spellings([
    "There has not been a patch for the flaw used in the attacks.",
    "There have not been any reports of data theft in these attacks.",
    "The attacks have not been attributed to a known group.",
    "The malware used in the attacks has not been identified.",
    "Details concerning the exploitation have not been confirmed.",
    "The method used to achieve exploitation has not been identified.",
    "The impact of the exploitation has not been established.",
    "The number of victims of the attacks has not been confirmed.",
    "Indicators for the attacks have not been published.",
    "There have not been any further attacks since May.",
    "Exploit code has not been published.",
    "The tool used after exploitation has not been identified.",
    "There has not been any change to the attack surface.",
    "The product has not been evaluated for attacks.",
    "The users affected by the attacks have not been notified.",
    "In the attacks observed so far, customer data has not been identified as a target.",
]))
def test_not_been_variation_is_neither(text):
    assert classify(text)[0] is None
    assert denial(text)[0] is None


# ---------------- beşinci tur: sömürü özneyse yalanlama, kendi yan cümlesindeki iddia "not been"i yener ----------------

@pytest.mark.parametrize("text", _spellings([
    "The vulnerability has been publicly disclosed - active exploitation has not been reported.",
    "The vulnerability has been publicly disclosed – active exploitation has not been reported.",
    "The vulnerability has been publicly disclosed — active exploitation has not been reported.",
    "A public exploit is available (active exploitation has not been reported at this time).",
    "• Active exploitation of this vulnerability has not been confirmed.",
    "* Active exploitation of this vulnerability has not been confirmed.",
    "(Active exploitation of this vulnerability has not been confirmed.)",
    "“Active exploitation of this vulnerability has not been confirmed.”",
    "\"Active exploitation of this vulnerability has not been confirmed.\"",
    "As of the publication date of this advisory active exploitation has not been confirmed.",
    "Active exploitation has been reported but has not been confirmed.",
    "Active exploitation is suspected but has not been confirmed.",
    "Active exploitation is possible but has not been confirmed.",
    "Active exploitation is likely but has not been confirmed.",
    "Active exploitation is rumored but has not been confirmed.",
    "Active exploitation has been claimed but has not been confirmed.",
    "In-the-wild exploitation is suspected but has not been verified.",
    "Reports of active exploitation exist but have not been verified.",
    "Active exploitation associated with CVE-2026-1234 has not been confirmed.",
    "Active exploitation related to CVE-2026-1234 has not been confirmed.",
    "We have not been made aware of any exploits in the wild.",
    "We have not been made aware of any incidents involving active exploitation of this vulnerability.",
]))
def test_exploitation_not_been_confirmed_is_a_denial(text):
    assert classify(text)[0] is None
    assert denial(text)[0] == "denial"


@pytest.mark.parametrize("text", _spellings([
    "The vulnerability has been exploited in the wild, but widespread exploitation has not been reported.",
    "CVE-2026-1234 is being actively exploited, but widespread exploitation has not been confirmed.",
    "CVE-2026-1234 is being actively exploited, but widespread exploitation has not been identified.",
    "CVE-2026-1234 is being actively exploited, although mass exploitation has not been reported.",
    "CVE-2026-1234 is being actively exploited, but large-scale exploitation has not been reported.",
    "We are aware of active exploitation of this vulnerability, but widespread exploitation has not been reported.",
    "The vulnerability is being actively exploited in the wild, but exploitation by ransomware groups has not been"
    " confirmed.",
    "The vulnerability is being actively exploited in the wild, but we have not been notified of any attacks"
    " against our customers.",
    "The vulnerability is being actively exploited in the wild, but there has not been any exploitation of our"
    " cloud service.",
    "The vulnerability is being actively exploited in the wild, but further exploitation has not been reported.",
    "CVE-2026-1234 is being actively exploited in the wild, but widespread attacks have not been reported.",
    "CVE-2026-1234 is being actively exploited in the wild, but attacks at scale have not been reported.",
    "CVE-2026-1234 is being actively exploited in the wild, but successful attacks have not been confirmed.",
    "The vulnerability is being actively exploited in the wild, but we have not been contacted about attacks by"
    " customers.",
]))
def test_claim_in_its_own_clause_wins(text):
    assert classify(text)[0] == "active"
    assert denial(text)[0] is None


@pytest.mark.parametrize("text", _spellings([
    "This vulnerability has not been identified as being used in zero-day attacks.",
    "This vulnerability has not been identified in any active exploitation.",
]))
def test_flaw_not_identified_in_attacks_is_not_active(text):
    assert classify(text)[0] is None


@pytest.mark.parametrize("text", _spellings([f"While {A} has not been exploited, {B} is being exploited in the wild."]))
def test_claim_of_another_cve_stays_per_cve(text):
    assert classify_per_cve(text, {A, B})[B][0] == "active"
    assert classify_per_cve(text, {A, B})[A][0] is None
    assert classify_per_cve(text, {A, B}, fn=denial)[A][0] == "denial"


# Beşinci tur sonrası elle yazılıp değerlendirilen cümleler
@pytest.mark.parametrize("text", _spellings([
    "As of now active exploitation has not been confirmed.",
    "At the time of writing active exploitation has not been confirmed.",
    "According to CISA active exploitation has not been confirmed.",
    "Since disclosure active exploitation has not been observed.",
    "The vendor notes active exploitation has not been reported.",
    "The flaw is critical and active exploitation has not been reported.",
    "Status: active exploitation has not been confirmed.",
    "Active exploitation was suspected but has not been confirmed.",
    "Attacks are suspected but have not been confirmed.",
    "Active exploitation of CVE-2026-1234, the most severe issue, has not been confirmed.",
    "Active exploitation in the wild is possible, but has not been observed.",
    "Active exploitation tied to this flaw has not been confirmed.",
    "The PoC works, yet active exploitation has not been observed.",
    "1. Active exploitation has not been reported.",
    "[Update] Active exploitation has not been reported.",
    "Claims of active exploitation have not been verified.",
    "Exploits in the wild have not been reported.",
    "CVE-2026-1234 (CVSS 9.8) - active exploitation has not been reported.",
    "The vulnerability has not been identified as being exploited in the wild.",
    "We have not been made aware of any incidents of active exploitation.",
    "The vulnerability is critical, but there has not been any active exploitation of this vulnerability.",
]))
def test_subject_rule_variation_is_denial(text):
    assert classify(text)[0] is None
    assert denial(text)[0] == "denial"


@pytest.mark.parametrize("text", _spellings([
    "The vulnerability has been exploited in the wild - widespread exploitation has not been reported.",
    "The vulnerability has been exploited in the wild (widespread exploitation has not been reported).",
    "The vulnerability has been exploited in the wild, but it has not been exploited by ransomware groups.",
    "The vulnerability has been exploited in the wild and widespread exploitation has not been reported.",
    "The vulnerability has been exploited in the wild, but our cloud service has not been exploited.",
    "Although widespread exploitation has not been reported, this vulnerability is being actively exploited in the"
    " wild.",
    "While mass exploitation has not been observed, CVE-2026-1234 is being actively exploited in the wild.",
    "The vulnerability is being actively exploited in the wild, but attacks have not been observed in Europe.",
    "There is active exploitation in the wild and the attackers have not been identified.",
    "Active exploitation has been confirmed but has not been publicly attributed.",
    "Active exploitation has been confirmed but the attackers have not been identified.",
    "Acme is aware of active exploitation in the wild, the attackers have not been identified.",
    "Actors driving active exploitation have not been identified.",
    "The timeline of the active exploitation has not been confirmed.",
    "The extent of ongoing active exploitation has not been verified.",
    "Details about the active exploitation have not been disclosed.",
    "CVE-2026-1234 has been exploited in the wild; attribution of the attacks has not been confirmed.",
    "CVE-2026-1234 is under active exploitation and the actors have not been identified.",
    "The infrastructure used for active exploitation has not been identified.",
    "The vulnerability is being actively exploited in the wild, and exploitation of other products has not been"
    " confirmed.",
    "The vulnerability was exploited in the wild, but details of the attacks have not been disclosed.",
    "The vulnerability has been exploited in the wild, but there have not been any reports of ransomware groups"
    " exploiting it.",
]))
def test_subject_rule_variation_is_active(text):
    assert classify(text)[0] == "active"
    assert denial(text)[0] is None


@pytest.mark.parametrize("text", _spellings([
    "A similar bug is being actively exploited in the wild, but exploitation of this one has not been reported.",
    "Last month's bug was exploited in the wild, but widespread exploitation of this vulnerability has not been"
    " reported.",
    "In our lab the vulnerability has been exploited in the wild, but widespread attacks have not been reported.",
    "CVE-2025-1111 was exploited in the wild in 2025, but active exploitation of CVE-2026-0001 has not been reported.",
    "The flaw could be exploited in the wild, but active exploitation has not been reported.",
    "This vulnerability is being actively exploited in the wild, but this vulnerability has not been exploited.",
]))
def test_subject_rule_variation_is_not_active(text):
    assert classify(text)[0] is None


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
    start = time.thread_time()
    classify(text), denial(text), classify_per_cve(text, {A, B})
    assert time.thread_time() - start < 6     # işlemci süresi: aynı anda koşan testler sınırı aşırmasın


def test_long_sentence_with_many_cves_is_judged_once():
    cves = {f"CVE-2026-{i:04}" for i in range(150)}
    calls = []
    text = ", ".join(sorted(cves)) + " could be exploited in the wild"
    classify_per_cve(text, cves, fn=lambda s: calls.append(s) or classify(s))
    assert len(calls) == 1
