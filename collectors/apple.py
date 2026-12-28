"""Apple güvenlik güncellemeleri: "Apple is aware of a report that this issue may have been exploited" -> E3.

Liste sayfasından (support.apple.com/100100) son bültenlerin linkleri alınır. Her bülten "Impact:" ile
başlayan bloklardan oluşur; sömürü notu bloğun Impact cümlesindedir ve o bloğun CVE'leri için geçerlidir.
Apple notu sonradan da ekleyebildiği için son 45 günün bültenleri (25-80 arası) her turda yeniden okunur (kanıt tekrarlanmaz).
"""
import re
from datetime import datetime, timedelta, timezone

from core import db, http
from core.textclass import classify_per_cve, strip_html
from .base import CVE_RE, Collector, norm_cve

INDEX = "https://support.apple.com/en-us/100100"
ROW = re.compile(r"<tr>(.*?)</tr>", re.S)
LINK = re.compile(r'href="(https://support\.apple\.com/(?:en-us/)?\d{5,7})"')
RECENT = 25   # her turda okunan en az bülten sayısı
RECENT_DAYS = 45   # bu kadar günün bültenleri her turda okunur (yoğun haftada 25 bülten 7 günü kapsıyordu)
RECENT_MAX = 80
BACKFILL = 120   # ilk çalıştırmada (geçmiş sömürü notları için)


def release_date(s: str) -> str | None:
    """Dizindeki "14 Dec 2026" biçimli yayın tarihini 'YYYY-MM-DD'ye çevirir."""
    for fmt in ("%d %b %Y", "%d %B %Y", "%B %d, %Y", "%b %d, %Y"):
        try:
            return datetime.strptime(s.strip(), fmt).strftime("%Y-%m-%d")
        except ValueError:
            pass
    return None


def bulletin_links(index_html: str, limit: int = RECENT) -> list[tuple[str, str, str | None]]:
    """(url, bülten adı, yayın tarihi) — tablo sırasıyla (en yeni önce), CVE yayımlanmayan satırlar (linksiz) atlanır.
    İlk `limit` bülten ve en fazla RECENT_MAX'a kadar son RECENT_DAYS günün bültenleri; tarihi okunamayan satır da alınır."""
    since = str((datetime.now(timezone.utc) - timedelta(days=RECENT_DAYS)).date())
    out, seen = [], set()
    for row in ROW.findall(index_html):
        m = LINK.search(row)
        if not m or m.group(1).endswith("/100100") or m.group(1) in seen:
            continue
        seen.add(m.group(1))
        cells = [c for c in (strip_html(x) for x in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)) if c]
        released = release_date(cells[-1]) if cells else None
        if len(out) >= limit and (len(out) >= RECENT_MAX or (released and released < since)):
            break
        out.append((m.group(1), cells[0] if cells else "", released))
    return out


def parse_bulletin(page_html: str) -> dict[str, str]:
    """{cve: sömürü cümlesi} — yalnızca Impact bloğunda sömürü notu olan CVE'ler."""
    text = strip_html(page_html)
    out = {}
    blocks = re.split(r"\bImpact:\s*", text)[1:]
    for block in blocks:
        impact = re.split(r"\bDescription:\s*", block, maxsplit=1)[0]
        cves = {norm_cve(c) for c in CVE_RE.findall(block)}
        for cve, (kind, snippet) in classify_per_cve(impact, cves, max_page_level=len(cves)).items():
            if kind == "active":
                out.setdefault(cve, snippet)
    return out


class AppleCollector(Collector):
    name = "apple"
    label = "Apple güvenlik güncellemeleri"
    interval_minutes = 180
    snapshot = False

    def collect(self):
        index = http.get(INDEX, timeout=60).content.decode("utf-8", "replace")
        n = RECENT if db.source_has_run(self._conn, self.name) else BACKFILL
        links = bulletin_links(index, n)
        if not links:
            raise RuntimeError("güvenlik güncellemeleri sayfasında bülten linki bulunamadı, biçim değişmiş olabilir")
        for url, _, released in links:
            try:
                page = http.get(url, timeout=60).content.decode("utf-8", "replace")
            except Exception as e:
                self.item_failed(url, e)
                continue
            for cve, snippet in parse_bulletin(page).items():
                # Detayda bülten adı yok: aynı not iOS/macOS/tvOS… bültenlerinde tekrarlanır; çekmece aynı
                # kaynak + açıklamayı tek satırda (×N) gösterir, bülten adı linkte kalır
                yield {"cve": cve, "kind": "active", "url": url, "detail": f"Apple — “{snippet}”",
                       "source_date": self.claim_date(cve, url, released)}
