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
# Kanıt metni CISA'nın kataloğuna dayanıyorsa ("added to CISA's KEV") kanıt CISA grubundadır
_CITES_CISA = re.compile(r"\bCISA\b|Known Exploited Vulnerabilities", re.I)


def group_of(source: str, detail: str | None) -> str:
    if source == "circl":
        m = _CIRCL_CATALOG.search(detail or "")
        name = (m.group(1).strip() if m else "CIRCL")
        return _CIRCL_NAMES.get(name.lower(), name)
    if source in ("cisa_kev", "cisa_ssvc", "cisa_ics"):
        return "CISA"
    if source not in AGGREGATOR_SOURCES and _CITES_CISA.search(detail or ""):
        return "CISA"
    return SOURCE_GROUP.get(source, source)


AGGREGATOR_SOURCES = {s for s, g in SOURCE_GROUP.items() if g in AGGREGATORS}


def groups(rows) -> list[str]:
    """(source, detail) çiftlerinden bağımsız grup adları (sıralı)."""
    found = {group_of(s, d) for s, d in rows}
    independent = found - AGGREGATORS
    return sorted(independent or found)


def cve_groups(conn, cve: str) -> list[str]:
    rows = conn.execute("SELECT source, detail FROM evidence WHERE cve_id = ? AND kind = 'active'"
                        " AND confidence = 'high'", (cve,)).fetchall()
    return groups((r[0], r[1]) for r in rows)


def refresh_groups(conn, cve_ids=None) -> None:
    """vulns.e3_groups: aktif sömürü kanıtının bağımsız grup sayısı (E3 değilse NULL)."""
    if cve_ids is None:
        cve_ids = [r[0] for r in conn.execute("SELECT cve_id FROM vulns WHERE e_level = 3")]
        conn.execute("UPDATE vulns SET e3_groups = NULL WHERE e_level != 3 AND e3_groups IS NOT NULL")
    for cve in set(cve_ids):
        g = cve_groups(conn, cve)
        conn.execute("UPDATE vulns SET e3_groups = ? WHERE cve_id = ?", (len(g) or None, cve))
