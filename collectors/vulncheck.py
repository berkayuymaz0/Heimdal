"""VulnCheck KEV (ücretsiz community hesabı, VULNCHECK_API_TOKEN gerekir).

CISA KEV'den daha geniş: in-the-wild raporları -> E3, VulnCheck XDB exploit depoları -> E1.
Token yoksa kaynak 'disabled' görünür.
"""

from core import http, settings
from .base import CVE_RE, Collector, norm_cve

URL = "https://api.vulncheck.com/v3/index/vulncheck-kev"


class VulnCheckKevCollector(Collector):
    name = "vulncheck_kev"
    min_records = 5000   # mevcut kayıt sayısının ~yarısı; altı liste/biçim bozukluğu sayılır
    label = "VulnCheck KEV"
    interval_minutes = 60

    def disabled_reason(self):
        if not settings.get("VULNCHECK_API_TOKEN"):
            return "VulnCheck token girilmemiş (🔑 API anahtarları; ücretsiz hesap: vulncheck.com)"
        return None

    def collect(self):
        headers = {"Authorization": f"Bearer {settings.get('VULNCHECK_API_TOKEN')}", "Accept": "application/json"}
        # Cursor sayfalama: ilk istek start_cursor=true, sonrakiler cursor=<_meta.next_cursor>
        params, pages, seen_docs, total = {"limit": 1000, "start_cursor": "true"}, 0, 0, None
        while pages < 50:
            d = http.get(URL, headers=headers, params=params, timeout=120).json()
            meta = d.get("_meta") or {}
            total = meta.get("total_documents", total)
            data = d.get("data") or []
            seen_docs += len(data)
            for e in data:
                for cve in e.get("cve") or []:
                    if not CVE_RE.fullmatch(cve or ""):
                        continue
                    cve = norm_cve(cve)
                    yield {"cve": cve, "kind": "active",
                           "url": f"https://vulncheck.com/browse/cve/{cve}",
                           "detail": f"VulnCheck KEV ({(e.get('date_added') or 'tarih yok')[:10]})",
                           "source_date": e.get("date_added"), "undated": not e.get("date_added")}
                    for x in (e.get("vulncheck_xdb") or [])[:5]:
                        if x.get("xdb_url"):
                            yield {"cve": cve, "kind": "poc", "url": x["xdb_url"],
                                   "detail": f"VulnCheck XDB: {x.get('exploit_type') or 'exploit'}",
                                   "source_date": x.get("date_added"), "undated": not x.get("date_added")}
            pages += 1
            nxt = meta.get("next_cursor")
            if not data or not nxt or nxt == params.get("cursor"):
                break
            params = {"limit": 1000, "cursor": nxt}
        # Eksik liste ile snapshot temizliği yapılmasın: tüm katalog alınamadıysa hata ver
        if total and seen_docs < int(total):
            raise RuntimeError(f"VulnCheck KEV eksik alındı: {seen_docs}/{total} kayıt")
