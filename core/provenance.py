"""Bağımsız kanıt grupları (VulnRadar'daki "independent evidence groups" fikrinden uyarlandı).

Aynı kurumdan veya aynı kayda dayanan kanıtlar tek grup sayılır: CISA KEV, CISA SSVC ve CIRCL'deki CISA KEV
kopyası "CISA"dır. Toplayıcı kaynaklar (VulnCheck KEV, CIRCL kataloğu, Project Zero ITW listesi) başka
kurumların beyanlarını derler; yalnızca başka grup yoksa sayılırlar, yoksa teyit sayısını şişirirlerdi.
Yalnızca yüksek güvenli aktif sömürü kanıtları sayılır.
"""
import re

SOURCE_GROUP = {
    "cisa_kev": "CISA", "cisa_ssvc": "CISA", "cisa_ics": "CISA",
    "euvd": "ENISA", "shadowserver": "Shadowserver",
    "msrc": "Microsoft", "chrome": "Google", "android": "Google", "apple": "Apple",
    "fortinet": "Fortinet", "cisco": "Cisco", "paloalto": "Palo Alto Networks", "ivanti": "Ivanti",
    "certcc": "CERT/CC", "jpcert": "JPCERT/CC", "certfr": "CERT-FR", "rapid7": "Rapid7",
    "cna_exploits": "CNA (CVE kaydı)",
    "vulncheck_kev": "VulnCheck", "zeroday_itw": "Google Project Zero",
}
AGGREGATORS = {"VulnCheck", "CIRCL", "Google Project Zero"}
# CIRCL kanıt açıklaması: "KEV kataloğu: CISA (CIRCL)"
_CIRCL_CATALOG = re.compile(r"KEV kataloğu:\s*([^()]+?)\s*\(CIRCL\)", re.I)
_CIRCL_NAMES = {"cisa": "CISA", "enisa": "ENISA", "shadowserver": "Shadowserver", "circl": "CIRCL"}
# Aktaran kaynağın kanıt metni CISA'nın kataloğuna dayanıyorsa ("added to CISA's KEV") kanıt CISA grubundadır
_CITES_CISA = re.compile(r"\bCISA\b|Known Exploited Vulnerabilities", re.I)
# Üretici adları -> grup (vendor kaynaklarının grup adlarıyla aynı yazım)
VENDOR_GROUPS = [
    (re.compile(r"\bMicrosoft\b", re.I), "Microsoft"), (re.compile(r"\bCisco\b", re.I), "Cisco"),
    (re.compile(r"\bFortinet\b", re.I), "Fortinet"), (re.compile(r"\bPalo Alto\b|\bpalo_alto\b", re.I), "Palo Alto Networks"),
    (re.compile(r"\bIvanti\b", re.I), "Ivanti"), (re.compile(r"\bGoogle\b|\bChrome\b|\bAndroid\b", re.I), "Google"),
    (re.compile(r"\bApple\b", re.I), "Apple"), (re.compile(r"\bJuniper\b", re.I), "Juniper"),
    (re.compile(r"\bCitrix\b|\bNetScaler\b", re.I), "Citrix"), (re.compile(r"\bF5\b", re.I), "F5"),
    (re.compile(r"\bVMware\b|\bBroadcom\b", re.I), "Broadcom"), (re.compile(r"\bSAP\b"), "SAP"),
    (re.compile(r"\bOracle\b", re.I), "Oracle"), (re.compile(r"\bAdobe\b", re.I), "Adobe"),
    (re.compile(r"\bAtlassian\b", re.I), "Atlassian"), (re.compile(r"\bSonicWall\b", re.I), "SonicWall"),
]
# CERT'ler ve araştırma blogları çoğunlukla üreticinin beyanını aktarır ("Cisco indique que…", "According to
# Microsoft…", "L'éditeur indique…"): bu kanıt üreticinin grubundadır, ayrı bir teyit değildir
_RELAY = re.compile(r"\b(?:indiquen?t?|a indiqué|selon|according to|per|states?|stated|confirm(?:s|ed)|report(?:s|ed)"
                    r"|has (?:become )?aware|ha(?:s|ve) (?:published|announced|disclosed)|déclare|a publié)\b", re.I)
_EDITOR = re.compile(r"\bl['’]éditeur\b|\bthe vendor\b", re.I)


def vendor_group(text: str | None) -> str | None:
    for rx, g in VENDOR_GROUPS:
        if rx.search(text or ""):
            return g
    return None


def _quote(detail: str | None) -> str:
    """Kanıt açıklamasındaki alıntı cümle ("başlık — “cümle”"); başlıktaki ürün adları aktarma sayılmaz."""
    d = detail or ""
    return d.split("“", 1)[1] if "“" in d else d


def group_of(source: str, detail: str | None, vendor: str | None = None) -> str:
    if source in ("circl", "circl_kev"):
        m = _CIRCL_CATALOG.search(detail or "")
        name = (m.group(1).strip() if m else "CIRCL")
        return _CIRCL_NAMES.get(name.lower(), name)
    if source in ("cisa_kev", "cisa_ssvc", "cisa_ics"):
        return "CISA"
    if source == "cna_exploits":
        # "cisco beyanı — …": CNA, üreticinin kendi PSIRT'idir (Cisco bülteniyle aynı kurum)
        cna = (detail or "").split(" beyanı", 1)[0]
        return vendor_group(cna) or vendor_group(vendor) or SOURCE_GROUP[source]
    if source in VENDOR_SOURCES or source == "rapid7":
        # Kurumun kendi beyanı/gözlemi: metinde CISA'nın veya başka bir üreticinin anılması onu aktarma yapmaz
        # (Rapid7'nin yalnızca aktardığı bilgi düşük güvenlidir, gruplara hiç girmez)
        return SOURCE_GROUP[source]
    if source not in AGGREGATOR_SOURCES and _CITES_CISA.search(detail or ""):
        return "CISA"
    if _RELAY.search(_quote(detail)):
        quoted = _quote(detail)
        g = vendor_group(quoted) or (vendor_group(vendor) if _EDITOR.search(quoted) else None)
        if g:
            return g
    return SOURCE_GROUP.get(source, source)


AGGREGATOR_SOURCES = {s for s, g in SOURCE_GROUP.items() if g in AGGREGATORS}
VENDOR_SOURCES = {"msrc", "chrome", "android", "apple", "fortinet", "cisco", "paloalto", "ivanti"}


def groups(rows, vendor: str | None = None) -> list[str]:
    """(source, detail) çiftlerinden bağımsız grup adları (sıralı).

    ENISA, CISA KEV verisini EUVD'ye otomatik aktarır (EUVD'deki sömürülenlerin ~%98'i KEV'de): CISA varken
    ENISA ayrı teyit sayılmaz."""
    found = {group_of(s, d, vendor) for s, d in rows}
    if "CISA" in found:
        found.discard("ENISA")
    independent = found - AGGREGATORS
    return sorted(independent or found)


def source_count(rows) -> int:
    """(source, detail) çiftlerindeki farklı kaynak sayısı. CIRCL'in aktardığı KEV kayıtlarında kurumlar sayılır: kurumun
    kendisi zaten varsa kopyası, CISA varken ENISA ve başka kurum varken CIRCL'in kendi kataloğu ayrı kaynak değildir."""
    own = {s for s, _ in rows if s != "circl_kev"}
    known = {group_of(s, d) for s, d in rows if s != "circl_kev"}
    copies = {group_of(s, d) for s, d in rows if s == "circl_kev"}
    if "CISA" in known | copies:
        known.add("ENISA")
    copies -= known
    return len(own) + len(copies - AGGREGATORS or copies)


def cve_groups(conn, cve: str) -> list[str]:
    rows = conn.execute("SELECT source, detail FROM evidence WHERE cve_id = ? AND kind = 'active'"
                        " AND confidence = 'high'", (cve,)).fetchall()
    v = conn.execute("SELECT vendor FROM vulns WHERE cve_id = ?", (cve,)).fetchone()
    return groups(((r[0], r[1]) for r in rows), v[0] if v else None)


def aggregator_basis(g: list[str]) -> str | None:
    """Aktif sömürü yalnızca derleyicilere (VulnCheck, CIRCL, Project Zero) dayanıyorsa onların adları, yoksa None.
    Derleyiciler başkasının raporunu toplar; kriterleri CISA'dan geniştir (VulnCheck: "kamuya açık olarak sömürüldüğü
    bildirilen" her açık). Seviye E3 kalır ama arayüz bunu ayırt eder ve Acil listesinde sona alır."""
    return ", ".join(g) if g and set(g) <= AGGREGATORS else None


def refresh_groups(conn, cve_ids=None) -> None:
    """vulns.e3_groups: aktif sömürü kanıtının bağımsız grup sayısı; vulns.e3_basis: yalnız derleyiciye dayanıyorsa
    derleyici adları (E3 değilse ikisi de NULL)."""
    if cve_ids is None:
        cve_ids = [r[0] for r in conn.execute("SELECT cve_id FROM vulns WHERE e_level = 3")]
        conn.execute("UPDATE vulns SET e3_groups = NULL, e3_basis = NULL WHERE e_level != 3"
                     " AND (e3_groups IS NOT NULL OR e3_basis IS NOT NULL)")
    for cve in set(cve_ids):
        g = cve_groups(conn, cve)
        conn.execute("UPDATE vulns SET e3_groups = ?, e3_basis = ? WHERE cve_id = ?",
                     (len(g) or None, aggregator_basis(g), cve))
