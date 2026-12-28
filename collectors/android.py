"""Android Güvenlik Bülteni: "There are indications that CVE-… may be under limited, targeted exploitation" -> E3.

Bülten listesi asb-overview sayfasından okunur (adresler /docs/security/bulletin/YYYY/YYYY-MM-01; 2025 ve öncesinde
yıl klasörü yok: /docs/security/bulletin/YYYY-MM-01).
Not genellikle bültenin başında tek cümlede ve yalnızca ilgili CVE'leri sayar; bu yüzden yalnızca
sömürü cümlesinde geçen CVE'ler işaretlenir. Google notu sonradan güncelleyebildiği için son bültenler
her turda yeniden okunur.
"""
import re

from core import db, http
from core.textclass import _SENT, classify_per_cve, strip_html
from .base import CVE_RE, BulletinCollector, norm_cve

BASE = "https://source.android.com"
INDEX = f"{BASE}/docs/security/bulletin/asb-overview"
LINK = re.compile(r'href="(/docs/security/bulletin/(?:\d{4}/)?(\d{4}-\d{2}-01))"')
RECENT = 6
BACKFILL = 24   # ilk çalıştırmada son iki yıl


def bulletin_links(index_html: str, limit: int = RECENT) -> list[str]:
    months = {m.group(2): m.group(1) for m in LINK.finditer(index_html)}      # ay başına tek adres
    return [BASE + months[m] for m in sorted(months, reverse=True)[:limit]]


PUBLISHED = re.compile(r"\bPublished\s+([A-Z][a-z]+ \d{1,2}, \d{4})")


def published_date(page_html: str, url: str) -> str | None:
    """Bültenin ilk yayın tarihi ("Published December 7, 2026 | Updated …"); okunamazsa adresteki ay (YYYY-MM-01)."""
    from datetime import datetime
    m = PUBLISHED.search(strip_html(page_html))
    if m:
        try:
            return datetime.strptime(m.group(1), "%B %d, %Y").strftime("%Y-%m-%d")
        except ValueError:
            pass
    tail = url.rsplit("/", 1)[-1]
    return tail if db.norm_date(tail) else None


def parse_bulletin(page_html: str) -> dict[str, str]:
    """{cve: sömürü cümlesi}: yalnızca sömürü ifadesi geçen cümledeki (yan cümlelerine ayrılıyorsa o yan cümledeki) CVE'ler."""
    out = {}
    for sent in _SENT.split(strip_html(page_html)):
        cves = {norm_cve(c) for c in CVE_RE.findall(sent)}
        for cve, (kind, snippet) in classify_per_cve(sent, cves, max_page_level=len(cves)).items():
            if kind == "active":
                out.setdefault(cve, snippet)
    return out


class AndroidCollector(BulletinCollector):
    name = "android"
    label = "Android Güvenlik Bülteni"
    interval_minutes = 360

    def collect(self):
        index = http.get(INDEX, timeout=60).content.decode("utf-8", "replace")
        n = RECENT if db.source_has_run(self._conn, self.name) else BACKFILL
        links = bulletin_links(index, n)
        if not links:
            raise RuntimeError("bülten listesinde aylık bülten linki bulunamadı, biçim değişmiş olabilir")
        for url in links:
            month = url.rsplit("/", 1)[-1][:7]
            try:
                page = http.get(url, timeout=60, deadline=http.ITEM_DEADLINE).content.decode("utf-8", "replace")
            except Exception as e:
                # Yayın günü okunamadı, adresteki "01" gün değildir: ayın 7'sinde çıkan yeni bülten eski sayılmasın
                self.bulletin_failed(url, month, e)
                continue
            published = published_date(page, url)
            for cve, snippet in parse_bulletin(page).items():
                yield self.exploited(cve, url, published, f"Android bülteni {month} — “{snippet}”")
