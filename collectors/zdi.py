"""Zero Day Initiative yayımlanmış advisory'leri (yalnızca bağlam; seviyeyi değiştirmez).

ZDI, araştırmacıların bulup üreticiye bildirdiği zafiyetleri yayımlar. Başlığında "(0Day)" olanlar üretici
süresi içinde yama yayımlamadığı için yamasız açıklanmıştır: context(kind='zdi_0day'). Diğerleri kind='zdi'.
ZDI teknik ayrıntı yayımlar ama exploit kodu yayımlamaz; bu yüzden PoC kanıtı sayılmaz.
"""
from datetime import date, datetime, timezone

from core import db
from .base import CVE_RE, Collector, norm_cve
from .feeds import _rss_date, rss_items


def _today() -> date:
    return datetime.now(timezone.utc).date()


class ZdiCollector(Collector):
    name = "zdi"
    label = "Zero Day Initiative"
    evidence_sources = ()
    interval_minutes = 60
    snapshot = False
    feed_url = "https://www.zerodayinitiative.com/rss/published/"

    def collect(self):
        items = rss_items(self.fetch(self.feed_url).content)
        today = _today()
        if not items and today.month == 1:
            # Besleme yalnızca içinde bulunulan yılı verir: yılın ilk advisory'sine kadar boştur. Ocaktan sonra boşluk arızadır.
            items = rss_items(self.fetch(f"{self.feed_url}{today.year - 1}/").content)
        if not items:
            raise RuntimeError(f"beslemede öğe yok, biçim değişmiş olabilir: {self.feed_url}")
        self._rows = []
        for it in items:
            title = " ".join((it.get("title") or "").split())
            link = (it.get("link") or "").replace("http://", "https://", 1)
            cves = {norm_cve(c) for c in CVE_RE.findall(it.get("description") or "")}
            kind = "zdi_0day" if "(0day)" in title.lower() else "zdi"
            for cve in cves:
                self._rows.append((cve, kind, title[:240], link, _rss_date(it.get("pubDate"))))
        return iter(())

    def after_sync(self, conn, records):
        for cve, kind, title, link, date in getattr(self, "_rows", []):
            db.add_context(conn, cve, self.name, kind, title, link, date)
        self._rows = []
        return set()
