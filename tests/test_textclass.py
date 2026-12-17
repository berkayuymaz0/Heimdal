import pytest

from core.textclass import classify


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
