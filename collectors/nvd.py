"""NVD (NIST): CVE kaydında CVSS olmayan zafiyetlerin CVSS puanını ve vektörünü tamamlar.

Kanıt üretmez, seviyeyi etkilemez; yalnızca boş `cvss`/`cvss_vector` alanları doldurulur (CNA'nın verdiği
değer her zaman önceliklidir). İlk çalıştırmada tüm NVD (~225 sayfa) turlara bölünerek taranır: anahtarsız
~1 gün, anahtarla ~1 saat. Sonra yalnızca son değişen kayıtlar istenir. NVD_API_KEY isteğe bağlıdır.
"""
import time
from datetime import datetime, timedelta, timezone

from core import db, http, settings
from .base import Collector

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
MAX_RANGE_DAYS = 119          # NVD lastMod aralığı en fazla 120 gün
FMT = "%Y-%m-%dT%H:%M:%S.000Z"


def pick_cvss(metrics: dict) -> tuple[float | None, str | None]:
    """En yeni CVSS sürümü; aynı sürümde NVD'nin kendi (Primary) puanı önce."""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        rows = sorted(metrics.get(key) or [], key=lambda m: m.get("type") != "Primary")
        for m in rows:
            d = m.get("cvssData") or {}
            if d.get("baseScore") is not None:
                return float(d["baseScore"]), d.get("vectorString")
    return None, None


def fill_missing(conn, vulns: list[dict]) -> int:
    """Yalnızca izlenen ve CVSS'i boş kayıtları günceller (izlenmeyen CVE için satır açmaz)."""
    n = 0
    for v in vulns:
        cve = v.get("cve") or {}
        score, vector = pick_cvss(cve.get("metrics") or {})
        if score is None or not cve.get("id"):
            continue
        cur = conn.execute("UPDATE vulns SET cvss = ?, cvss_vector = COALESCE(cvss_vector, ?)"
                           " WHERE cve_id = ? AND cvss IS NULL", (score, vector, cve["id"].upper()))
        n += cur.rowcount
    return n


class NvdCollector(Collector):
    name = "nvd"
    label = "NVD (CVSS tamamlama)"
    interval_minutes = 120
    snapshot = False
    pages_per_run = 20            # anahtarsız tur ~2,5 dk (tarama döngüsünü uzun kilitlemesin); anahtarla 3 katı

    # İlerleme feed_items tablosunda tutulur: "cursor:<startIndex>" (ilk tarama), "since:<zaman>" (artımlı)
    def _state(self, conn, prefix: str) -> str | None:
        r = conn.execute("SELECT item_key FROM feed_items WHERE source=? AND item_key LIKE ?",
                         (self.name, prefix + ":%")).fetchone()
        return r[0].split(":", 1)[1] if r else None

    def _set_state(self, conn, prefix: str, value: str | None) -> None:
        conn.execute("DELETE FROM feed_items WHERE source=? AND item_key LIKE ?", (self.name, prefix + ":%"))
        if value is not None:
            conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES (?,?,?)",
                         (self.name, f"{prefix}:{value}", db.now()))

    def _get(self, params: dict) -> dict:
        key = settings.get("NVD_API_KEY")
        r = http.get(API, params=params, headers={"apiKey": key} if key else None, timeout=120)
        time.sleep(0.7 if key else 6.5)   # NVD: anahtarsız 5, anahtarla 50 istek / 30 sn
        return r.json()

    def run(self, conn):
        try:
            filled, note = self._run(conn)
        except Exception as e:
            conn.rollback()
            db.set_source_state(conn, self.name, "error", message=str(e)[:500])
            conn.commit()
            return {"source": self.name, "status": "error", "error": str(e)}
        db.set_source_state(conn, self.name, "ok", count=filled, message=f"{filled} CVSS tamamlandı · {note}")
        conn.commit()
        return {"source": self.name, "status": "ok", "records": filled}

    def _run(self, conn) -> tuple[int, str]:
        budget = self.pages_per_run * (3 if settings.get("NVD_API_KEY") else 1)
        filled = 0
        now = datetime.now(timezone.utc)
        since = self._state(conn, "since")
        if since is None:
            # İlk tarama: tüm NVD, sayfa sayfa; bitince artımlı moda geçilir
            start = int(self._state(conn, "cursor") or 0)
            if start == 0:
                self._set_state(conn, "started", now.strftime(FMT))
            total = None
            for _ in range(budget):
                d = self._get({"startIndex": start, "resultsPerPage": PAGE, "noRejected": ""})
                total = d.get("totalResults", 0)
                filled += fill_missing(conn, d.get("vulnerabilities") or [])
                start += PAGE
                self._set_state(conn, "cursor", str(start))
                conn.commit()
                if start >= total:
                    self._set_state(conn, "since", self._state(conn, "started"))
                    self._set_state(conn, "cursor", None)
                    self._set_state(conn, "started", None)
                    return filled, "ilk tarama tamamlandı"
            return filled, f"ilk tarama sürüyor: {min(start, total or start):,}/{total:,}".replace(",", ".")
        # Artımlı: son başarılı turdan bu yana değişenler (en fazla 119 günlük pencereler)
        frm = datetime.strptime(since, FMT).replace(tzinfo=timezone.utc) - timedelta(minutes=10)
        pages = 0
        while frm < now and pages < budget:
            to = min(now, frm + timedelta(days=MAX_RANGE_DAYS))
            start = 0
            while pages < budget:
                d = self._get({"lastModStartDate": frm.strftime(FMT), "lastModEndDate": to.strftime(FMT),
                               "startIndex": start, "resultsPerPage": PAGE, "noRejected": ""})
                pages += 1
                filled += fill_missing(conn, d.get("vulnerabilities") or [])
                start += PAGE
                if start >= d.get("totalResults", 0):
                    break
            else:
                break   # bütçe bitti; pencere yarım kaldı, bir sonraki tur aynı yerden devam eder
            self._set_state(conn, "since", to.strftime(FMT))
            conn.commit()
            frm = to
        return filled, "artımlı"
