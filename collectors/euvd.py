"""ENISA EUVD: exploited olarak işaretlenmiş zafiyetler -> E3."""
from core import http
from .base import CVE_RE, Collector, norm_cve

SEARCH = "https://euvdservices.enisa.europa.eu/api/search?exploited=true&size=100&page={page}"


class EuvdCollector(Collector):
    name = "euvd"
    label = "ENISA EUVD"
    interval_minutes = 30  # tam liste ~20 sayfa, API ETag desteklemiyor

    def collect(self):
        page, seen = 0, 0
        while page <= 100:
            d = http.get(SEARCH.format(page=page)).json()
            items = d.get("items") or []
            for it in items:
                for cve in CVE_RE.findall(it.get("aliases") or ""):
                    yield {
                        "cve": norm_cve(cve), "kind": "active",
                        "url": f"https://euvd.enisa.europa.eu/vulnerability/{it['id']}",
                        "detail": f"{it['id']} exploited since {it.get('exploitedSince') or '?'}",
                    }
            seen += len(items)
            page += 1
            if not items or seen >= d.get("total", 0):
                break
