"""FIRST EPSS skorları (bağlam bilgisi; E-level'ı etkilemez)."""
import csv
import gzip
import io
import logging

from core import db
from .base import Collector, http_get

log = logging.getLogger("heimdal")

URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


class EpssCollector(Collector):
    name = "epss"
    label = "FIRST EPSS"
    interval_minutes = 60  # günde bir kez güncellenir

    def run(self, conn):
        try:
            raw = gzip.decompress(http_get(URL, timeout=180).content).decode()
            lines = [l for l in raw.splitlines() if not l.startswith("#")]
            scores = {r["cve"]: (float(r["epss"]), float(r["percentile"])) for r in csv.DictReader(lines)}
        except Exception as e:
            log.exception("%s başarısız", self.name)
            db.set_source_state(conn, self.name, "error", message=str(e)[:500])
            conn.commit()
            return {"source": self.name, "status": "error", "error": str(e)}
        # Sadece takip ettiğimiz CVE'leri güncelle
        tracked = [r[0] for r in conn.execute("SELECT cve_id FROM vulns")]
        rows = [(*scores[c], c) for c in tracked if c in scores]
        conn.executemany("UPDATE vulns SET epss = ?, epss_pct = ? WHERE cve_id = ?", rows)
        db.set_source_state(conn, self.name, "ok", count=len(scores), message=f"{len(rows)} CVE güncellendi")
        conn.commit()
        return {"source": self.name, "status": "ok", "records": len(rows)}
