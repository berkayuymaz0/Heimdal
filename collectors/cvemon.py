"""Intruder cvemon: sosyal medyada gündemdeki CVE'ler (saatlik ilk 10, 0–100 "hype" puanı).

X (Twitter) okuma API'si ücretli olduğundan (2026'dan beri gönderi başına) ve Nitter kapatıldığından X'teki gündem
yalnızca dolaylı alınabiliyor: Intruder kendi yazısına göre X'i de izleyerek puanlıyor; hangi platformu hangi
ağırlıkla kullandığını açıklamıyor. Yalnızca gündem sinyalidir, E-level'ı etkilemez.

vulns.hype / hype_rank / hype_at: listede son görüldüğü puan, sırası ve zamanı (48 saat taze sayılır).
"""
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

from core import db
from .base import CVE_RE, Collector, norm_cve

URL = "https://cvemon.intruder.io/rss/cvetrends/latest"
NS = {"intruder": "https://cvemon.intruder.io/rss"}
STALE_HOURS = 48


def _ago(hours: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse(xml: bytes) -> list[dict]:
    items = []
    for it in ET.fromstring(xml).iter("item"):
        cve = (it.findtext("title") or "").strip()
        if not CVE_RE.fullmatch(cve):
            continue
        try:
            hype = int(it.findtext("intruder:hypeScore", namespaces=NS) or "")
            rank = int(it.findtext("intruder:rank", namespaces=NS) or "")
        except ValueError:
            continue
        items.append({"cve": norm_cve(cve), "hype": hype, "rank": rank,
                      "url": it.findtext("intruder:cveUrl", namespaces=NS) or it.findtext("link")})
    return items


class CvemonCollector(Collector):
    name = "cvemon"
    label = "Intruder cvemon (sosyal medya gündemi, X dahil)"
    interval_minutes = 60     # akış saatlik güncellenir
    evidence_sources = ()
    snapshot = False

    def collect(self):
        self._items = parse(self.fetch(URL, timeout=30).content)
        if not self._items:
            raise RuntimeError("cvemon akışında CVE bulunamadı (biçim değişmiş olabilir)")
        return iter(())

    def after_sync(self, conn, records):
        ts = db.now()
        for it in getattr(self, "_items", []):
            db.ensure_vuln(conn, it["cve"])
            conn.execute("UPDATE vulns SET hype = ?, hype_rank = ?, hype_at = ? WHERE cve_id = ?",
                         (it["hype"], it["rank"], ts, it["cve"]))
        # Listeden 48 saattir düşenlerin puanı silinir (bayat puan sıralamayı etkilemesin; hype_at iz olarak kalır)
        conn.execute("UPDATE vulns SET hype = NULL, hype_rank = NULL WHERE hype IS NOT NULL AND hype_at < ?",
                     (_ago(STALE_HOURS),))
        return set()

    def summary(self, new: int) -> str:
        return f"gündemde {len(getattr(self, '_items', []))} CVE"
