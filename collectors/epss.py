"""FIRST EPSS skorları (bağlam bilgisi; E-level'ı etkilemez).

Dosya günde bir yenilenir. Değişmediyse (304) yalnızca son okumadan sonra izlemeye giren, skoru dosyada olabilecek bir CVE
varsa yeniden indirilir. İşaret: feed_items 'scores:<skor tarihi>', seen_at dosyanın okunduğu an.
"""
import csv
import gzip
import logging
import re
from datetime import date, datetime, timezone

from core import db, http
from .base import Collector, http_get

log = logging.getLogger("heimdal")

URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
STALE_DAYS = 3
_SCORE_DATE = re.compile(r"^#.*\bscore_date:(\d{4}-\d{2}-\d{2})")


def parse_scores(content: bytes) -> tuple[str, dict[str, tuple[float, float]]]:
    """(skor tarihi ya da '', {cve: (skor, yüzdelik)})"""
    raw = gzip.decompress(content).decode()
    m = _SCORE_DATE.match(raw)
    lines = [l for l in raw.splitlines() if not l.startswith("#")]
    scores = {r["cve"]: (float(r["epss"]), float(r["percentile"])) for r in csv.DictReader(lines)}
    if not scores:
        raise RuntimeError("EPSS dosyasında skor yok, biçim değişmiş olabilir")
    return m[1] if m else "", scores


def date_warning(scored: str) -> str | None:
    """Skorların tarihi eskiyse (ya da okunamıyorsa) uyarı. Her turda bugüne göre hesaplanır: dosya değişmese de (304)
    eskiyince çıkar, yeni tarihli dosya gelince kalkar."""
    try:
        age = (datetime.now(timezone.utc).date() - date.fromisoformat(scored)).days
    except ValueError:
        return "dosyada skor tarihi okunamadı"
    return f"skorlar {scored} tarihli, {age} gündür yenilenmedi" if age > STALE_DAYS else None


class EpssCollector(Collector):
    name = "epss"
    label = "FIRST EPSS"
    interval_minutes = 60  # günde bir kez güncellenir
    evidence_sources = ()

    def _last_read(self, conn) -> tuple[str, str]:
        """(skor tarihi, okunduğu an); hiç okunmadıysa boş."""
        r = conn.execute("SELECT substr(item_key, 8), seen_at FROM feed_items WHERE source = ? AND item_key LIKE 'scores:%'",
                         (self.name,)).fetchone()
        return tuple(r) if r else ("", "")

    def _download(self, conn) -> bytes | None:
        """Dosya; değişmediyse ve skoru eksik yeni CVE yoksa None. Skor tarihinden sonra yayımlanan CVE dosyada olamaz."""
        try:
            return self.fetch(URL, timeout=180).content
        except http.NotModified:
            scored, read_at = self._last_read(conn)
            new = conn.execute("SELECT 1 FROM vulns WHERE epss IS NULL AND first_seen >= ?"
                               " AND (published IS NULL OR ? = '' OR substr(published, 1, 10) <= ?) LIMIT 1",
                               (read_at, scored, scored)).fetchone()
            return http_get(URL, timeout=180).content if new else None

    def run(self, conn):
        self._conn, self._pending, started = conn, {}, db.now()
        try:
            content = self._download(conn)
            scored, scores = parse_scores(content) if content is not None else (self._last_read(conn)[0], None)
        except Exception as e:
            log.exception("%s başarısız", self.name)
            db.set_source_state(conn, self.name, "error", message=str(e)[:500])
            conn.commit()
            return {"source": self.name, "status": "error", "error": str(e)}
        result, message = {"source": self.name}, "değişiklik yok"
        if scores is None:
            result["unchanged"] = True
        else:
            # Sadece takip ettiğimiz CVE'leri güncelle
            tracked = [r[0] for r in conn.execute("SELECT cve_id FROM vulns")]
            rows = [(*scores[c], c) for c in tracked if c in scores]
            conn.executemany("UPDATE vulns SET epss = ?, epss_pct = ? WHERE cve_id = ?", rows)
            conn.execute("DELETE FROM feed_items WHERE source = ? AND item_key LIKE 'scores:%'", (self.name,))
            conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES (?,?,?)",
                         (self.name, f"scores:{scored}", started))
            http.save_validators(conn, self._pending)
            result["records"], message = len(rows), f"{len(rows)} CVE güncellendi"
        warning = date_warning(scored)
        result["status"] = "warn" if warning else "ok"
        db.set_source_state(conn, self.name, result["status"], count=len(scores) if scores else None,
                            message=f"{message} · {warning}" if warning else message)
        conn.commit()
        return result
