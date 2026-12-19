"""ENISA EUVD: exploited olarak işaretlenmiş zafiyetler -> E3."""
from datetime import datetime

from core import http
from .base import CVE_RE, Collector, norm_cve

SEARCH = "https://euvdservices.enisa.europa.eu/api/search?exploited=true&size=100&page={page}"


def euvd_date(s: str | None) -> str | None:
    """EUVD'nin "Dec 16, 2026, 12:00:00 AM" biçimli tarihini 'YYYY-MM-DD'ye çevirir (ISO da kabul edilir)."""
    s = (s or "").strip()
    for fmt in ("%b %d, %Y, %I:%M:%S %p", "%b %d, %Y"):
        try:
            return datetime.strptime(s, fmt).strftime("%Y-%m-%d")
        except ValueError:
            pass
    return s[:10] if len(s) >= 10 and s[4:5] == "-" else None


class EuvdCollector(Collector):
    name = "euvd"
    min_records = 900   # mevcut kayıt sayısının ~yarısı; altı liste/biçim bozukluğu sayılır
    label = "ENISA EUVD"
    interval_minutes = 30  # tam liste ~20 sayfa, API ETag desteklemiyor

    def collect(self):
        page, seen, total = 0, 0, None
        while page <= 100:
            d = http.get(SEARCH.format(page=page)).json()
            total = d.get("total", total)
            items = d.get("items") or []
            for it in items:
                for cve in CVE_RE.findall(it.get("aliases") or ""):
                    yield {
                        "cve": norm_cve(cve), "kind": "active",
                        "url": f"https://euvd.enisa.europa.eu/vulnerability/{it['id']}",
                        "detail": f"{it['id']} exploited since {it.get('exploitedSince') or '?'}",
                        "source_date": euvd_date(it.get("exploitedSince")),
                    }
            seen += len(items)
            page += 1
            if not items or seen >= (total or 0):
                break
        # Eksik liste ile snapshot temizliği yapılmasın: tüm katalog alınamadıysa hata ver
        if total and seen < int(total):
            raise RuntimeError(f"EUVD eksik alındı: {seen}/{total} kayıt")
