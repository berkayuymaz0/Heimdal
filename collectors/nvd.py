"""NVD (NIST): CVE kaydında eksik olan CVSS puanı/vektörü ile vendor/ürün bilgisini tamamlar.

Kanıt üretmez, seviyeyi etkilemez, olay yazmaz. CVE kaydının verdiği değer her zaman önceliklidir: NVD yalnızca puanı
olmayan kaydı puanlar (cvss_source='nvd') ve sonradan yalnızca kendi verdiği puanı günceller; vendor/ürün yalnızca boş ya da
yer tutucuysa ("n/a") yazılır. Vendor/ürün NVD'nin CPE eşleşmesinden okunur (ör. cpe:2.3:a:apache:http_server ->
"apache" · "http server"); eski CVE kayıtlarının çoğunda CNA "n/a" yazar.

İlk çalıştırmada tüm NVD (~225 sayfa) turlara bölünerek taranır: anahtarsız ~1 gün, anahtarla birkaç saat. Sonra yalnızca son
değişen kayıtlar istenir. Taramadan sonra izlemeye giren eski CVE'ler bu listede görünmez; eksikleri tek tek sorulur
(turun en fazla yarısı, önce E3). NVD_API_KEY isteğe bağlıdır.
"""
import logging
import time
from datetime import datetime, timedelta, timezone

import requests

from core import db, http, settings
from .base import Collector

log = logging.getLogger("heimdal")

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
MAX_RANGE_DAYS = 119          # NVD lastMod aralığı en fazla 120 gün
OVERLAP = timedelta(minutes=10)
RETRY_DAYS = 30               # tek tek sorulup cevabı alınan CVE bu süre dolmadan yeniden sorulmaz
REFUSED_DAYS = 1              # NVD'nin reddettiği (4xx) ya da cevabı bozuk gelen CVE
MAX_FAILURES = 3              # tek CVE sorgularında art arda bu kadar bağlantı, sınır ya da sunucu hatası: tur biter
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


def pick_vendor(cve: dict) -> tuple[str | None, str | None]:
    """NVD yapılandırmasındaki ilk etkilenen (vulnerable) CPE'den (vendor, ürün)."""
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                parts = (m.get("criteria") or "").split(":")
                if not m.get("vulnerable") or len(parts) < 5 or parts[3] == "*":
                    continue
                vendor, product = (db.real_name(p.replace("\\", "").replace("_", " ")) for p in parts[3:5])
                if vendor:
                    return vendor, None if product == "*" else product
    return None, None


def fill_missing(conn, vulns: list[dict]) -> int:
    """Yalnızca izlenen kayıtların eksiklerini tamamlar (izlenmeyen CVE için satır açmaz). Değişen kayıt sayısı."""
    n = 0
    for v in vulns:
        cve = v.get("cve") or {}
        if not cve.get("id"):
            continue
        cid = cve["id"].upper()
        row = conn.execute("SELECT vendor, product, cvss, cvss_vector, cvss_source FROM vulns WHERE cve_id = ?", (cid,)).fetchone()
        if row is None:
            continue
        new = {**_vendor_fields(row, *pick_vendor(cve)), **_score_fields(row, cve.get("metrics"))}
        if any(row[k] != value for k, value in new.items()):
            conn.execute(f"UPDATE vulns SET {', '.join(f'{k} = ?' for k in new)} WHERE cve_id = ?", (*new.values(), cid))
            n += 1
    return n


def _score_fields(row, metrics: dict | None) -> dict:
    """Puan, vektör ve kaynak birlikte değişir; yalnızca puansız kayıtta ya da puanı NVD vermişse. NVD kendi puanını
    geri çektiyse (metrics boş) puan silinir."""
    if metrics is None or row["cvss"] is not None and row["cvss_source"] != "nvd":
        return {}
    score, vector = pick_cvss(metrics)
    if score is None and row["cvss"] is None:
        return {}
    return {"cvss": score, "cvss_vector": vector, "cvss_source": None if score is None else "nvd"}


def _vendor_fields(row, vendor: str | None, product: str | None) -> dict:
    """Vendor bilinmiyorsa çift bütün olarak NVD'den gelir (CNA'nın ürünü NVD'nin vendor'ıyla karışmaz); vendor aynıysa
    yalnızca eksik ürün tamamlanır."""
    old_vendor, old_product = db.real_name(row["vendor"]), db.real_name(row["product"])
    if not vendor or old_product and (old_vendor or not product):
        return {}
    if old_vendor:
        return {"product": product} if product and old_vendor.lower() == vendor.lower() else {}
    return {"vendor": vendor, "product": product}


def _time(s: str | None) -> datetime | None:
    try:
        return datetime.strptime(s or "", FMT).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _index(s: str | None) -> int | None:
    return int(s) if s and s.isascii() and s.isdigit() else None


def _ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _refused(e: Exception) -> bool:
    """Hata yalnızca bu CVE'nin mi (NVD cevap verdi ama reddetti ya da cevap bozuk)? Bağlantı hatası, hız sınırı (403,
    429) ve 5xx NVD'nin genel durumudur."""
    if isinstance(e, requests.HTTPError):
        status = getattr(e.response, "status_code", None) or 0
        return status not in (403, 429) and status < 500
    return isinstance(e, ValueError)


class NvdCollector(Collector):
    name = "nvd"
    label = "NVD (CVSS tamamlama)"
    interval_minutes = 120
    evidence_sources = ()
    snapshot = False
    slow = True
    pages_per_run = 20            # anahtarsız tur ~2,5 dk (tarama döngüsünü uzun kilitlemesin); anahtarla 3 katı

    # İlerleme feed_items tablosunda tutulur:
    #   cursor:<startIndex>, started:<zaman>   tam tarama ve (ilk taramada) başladığı an
    #   cursor-total:<toplam>                  tam taramanın son okunan toplamı
    #   since:<zaman>                          bu ana kadarki değişiklikler okundu
    #   window:<from>|<to>|<startIndex>        yarım kalan artımlı pencere ve okunacak sonraki kayıt
    #   window-total:<toplam>|<0/1>            pencerenin son okunan toplamı; büyüdüğü için başa dönüldü mü
    #   tried:<CVE>, refused:<CVE>             tek tek sorulup cevabı alınan ya da NVD'nin reddettiği CVE
    def _state(self, conn, prefix: str) -> str | None:
        r = conn.execute("SELECT item_key FROM feed_items WHERE source=? AND item_key LIKE ?",
                         (self.name, prefix + ":%")).fetchone()
        return r[0].split(":", 1)[1] if r else None

    def _set_state(self, conn, prefix: str, value: str | None) -> None:
        conn.execute("DELETE FROM feed_items WHERE source=? AND item_key LIKE ?", (self.name, prefix + ":%"))
        if value is not None:
            conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES (?,?,?)",
                         (self.name, f"{prefix}:{value}", db.now()))

    def _pause(self) -> None:
        time.sleep(0.7 if settings.get("NVD_API_KEY") else 6.5)   # NVD: anahtarsız 5, anahtarla 50 istek / 30 sn

    def _get(self, params: dict) -> tuple[int, list[dict]]:
        """(toplam, kayıtlar). Biçimi bozuk ya da eksik sayfa hatadır: okunmuş sayılırsa kayıtları atlanırdı."""
        key = settings.get("NVD_API_KEY")
        d = http.get(API, params=params, headers={"apiKey": key} if key else None, timeout=120).json()
        self._pause()
        total, vulns = (d.get("totalResults"), d.get("vulnerabilities")) if isinstance(d, dict) else (None, None)
        if not isinstance(total, int) or not isinstance(vulns, list) or not vulns and total > params.get("startIndex", 0):
            raise ValueError("NVD cevabı beklenen biçimde değil")
        return total, vulns

    def run(self, conn):
        try:
            filled, note, status = self._run(conn)
        except Exception as e:
            conn.rollback()
            log.exception("%s başarısız", self.name)
            db.set_source_state(conn, self.name, "error", message=str(e)[:500])
            conn.commit()
            return {"source": self.name, "status": "error", "error": str(e)}
        db.set_source_state(conn, self.name, status, count=filled, message=f"{filled} kayıt tamamlandı (CVSS/vendor) · {note}")
        conn.commit()
        return {"source": self.name, "status": status, "records": filled}

    def _run(self, conn) -> tuple[int, str, str]:
        budget = self.pages_per_run * (3 if settings.get("NVD_API_KEY") else 1)
        now = datetime.now(timezone.utc).replace(microsecond=0)
        since = _time(self._state(conn, "since"))
        if since and since > now + timedelta(days=1):
            since = None                    # bozuk ya da ileri tarihli durum: tam tarama hiçbir kaydı atlamaz
        if since is None or self._state(conn, "cursor") is not None:
            return *self._full_scan(conn, since, now, budget), "ok"
        half = budget // 2
        filled, used, done = self._changes(conn, since, now, budget - len(self._incomplete(conn, half)))
        found, asked, failed = self._single_queries(conn, min(half, budget - used))
        note = "artımlı" if done else "artımlı pencere sürüyor"
        if asked:
            note += f" · {asked} eksik CVE soruldu"
        if failed:
            note += f", {failed} sorgu cevaplanmadı"
        return filled + found, note, "warn" if failed and failed == asked else "ok"

    def _full_scan(self, conn, since: datetime | None, now: datetime, budget: int) -> tuple[int, str]:
        """İlk çalıştırma veya tek seferlik geri tarama (ör. vendor tamamlama için yeniden başlatıldı). Geri taramada
        artımlı mod ('since') korunur; tarama bitince yalnızca cursor silinir. Listeden kayıt çıkarsa (ör. reddedilen CVE)
        sonrakiler öne kayar: toplam ne kadar azaldıysa o kadar geriden sürülür."""
        label = "ilk tarama" if since is None else "geri tarama"
        start = _index(self._state(conn, "cursor")) or 0
        if since is None and (start == 0 or _time(self._state(conn, "started")) is None):
            start = 0                       # başladığı an bilinmiyorsa o günden beri değişenler de bilinemez
            self._set_state(conn, "started", now.strftime(FMT))
            conn.commit()
        known = _index(self._state(conn, "cursor-total"))
        filled = total = 0
        for _ in range(budget):
            total, vulns = self._get({"startIndex": start, "resultsPerPage": PAGE, "noRejected": ""})
            filled += fill_missing(conn, vulns)
            shifted = known is not None and total < known and start > 0
            start = max(0, start - (known - total)) if shifted else start + len(vulns)
            known = total
            self._set_state(conn, "cursor", str(start))
            self._set_state(conn, "cursor-total", str(total))
            if start >= total and not shifted:
                if since is None:
                    self._set_state(conn, "since", self._state(conn, "started"))
                    self._set_state(conn, "started", None)
                self._set_state(conn, "cursor", None)
                self._set_state(conn, "cursor-total", None)
                conn.commit()
                return filled, f"{label} tamamlandı"
            conn.commit()
        return filled, f"{label} sürüyor: {start:,}/{total:,}".replace(",", ".")

    def _open_window(self, conn, since: datetime, now: datetime) -> tuple[datetime, datetime, int, int | None, bool]:
        """Yarım kalan pencere; yoksa, bozuksa ya da 'since' ile arasında boşluk kalıyorsa 'since'ten yenisi."""
        parts = (self._state(conn, "window") or "").split("|")
        if len(parts) == 3:
            frm, to, start = _time(parts[0]), _time(parts[1]), _index(parts[2])
            if frm and to and start is not None and frm <= since <= to <= now and to - frm <= timedelta(days=120):
                total, _, restarted = (self._state(conn, "window-total") or "").partition("|")
                return frm, to, start, _index(total), restarted == "1"
        frm = since - OVERLAP
        return frm, min(now, frm + timedelta(days=MAX_RANGE_DAYS)), 0, None, False

    def _changes(self, conn, since: datetime, now: datetime, budget: int) -> tuple[int, int, bool]:
        """Artımlı: 'since'ten bu yana değişenler, en fazla 119 günlük pencerelerle. Her sayfa yeriyle birlikte
        kaydedilir; 'since' yalnızca pencerenin tamamı okununca ilerler. (tamamlanan, istek sayısı, bitti mi)

        Pencere okunurken liste kayabilir. Kayıt yeniden değişip pencereden çıkarsa toplam azalır ve sonrakiler öne kayar:
        o kadar geriden sürülür. Toplam artarsa yeni kayıt okunmuş sayfalara girmiş olabilir: pencere bir kez başa döner
        (toplamı kararsız bir sunucu pencereyi bitirilemez hâle getirmesin)."""
        filled = used = 0
        while since < now:
            frm, to, start, known, restarted = self._open_window(conn, since, now)
            while True:
                if used >= budget:
                    return filled, used, False
                total, vulns = self._get({"lastModStartDate": frm.strftime(FMT), "lastModEndDate": to.strftime(FMT),
                                          "startIndex": start, "resultsPerPage": PAGE, "noRejected": ""})
                used += 1
                filled += fill_missing(conn, vulns)
                if known is not None and total < known and start:
                    start = max(0, start - (known - total))
                elif known is not None and total > known and start and not restarted:
                    start, restarted = 0, True
                else:
                    start += len(vulns)
                    if start >= total:
                        break
                known = total
                self._set_state(conn, "window", f"{frm.strftime(FMT)}|{to.strftime(FMT)}|{start}")
                self._set_state(conn, "window-total", f"{total}|{int(restarted)}")
                conn.commit()
            since = to
            self._set_state(conn, "since", to.strftime(FMT))
            self._set_state(conn, "window", None)
            self._set_state(conn, "window-total", None)
            conn.commit()
        return filled, used, True

    def _incomplete(self, conn, limit: int) -> list[str]:
        """Vendor'ı ya da CVSS'i eksik olup son 30 günde sorulmamış (son bir günde reddedilmemiş) CVE'ler: önce yüksek
        seviye, sonra yeni eklenen."""
        names = sorted(db.PLACEHOLDERS)
        return [r[0] for r in conn.execute(
            f"SELECT cve_id FROM vulns WHERE (cvss IS NULL OR LOWER(TRIM(COALESCE(vendor, ''))) IN ({','.join('?' * len(names))}))"
            f" AND {db.LISTED}"
            " AND NOT EXISTS (SELECT 1 FROM feed_items WHERE source = ? AND item_key = 'tried:' || cve_id AND seen_at >= ?)"
            " AND NOT EXISTS (SELECT 1 FROM feed_items WHERE source = ? AND item_key = 'refused:' || cve_id AND seen_at >= ?)"
            " ORDER BY e_level DESC, first_seen DESC, cve_id DESC LIMIT ?",
            (*names, self.name, _ago(RETRY_DAYS), self.name, _ago(REFUSED_DAYS), limit))]

    def _mark(self, conn, mark: str, cve: str) -> None:
        conn.execute("INSERT OR REPLACE INTO feed_items(source, item_key, seen_at) VALUES (?,?,?)",
                     (self.name, f"{mark}:{cve}", db.now()))

    def _single_queries(self, conn, limit: int) -> tuple[int, int, int]:
        """Eksik CVE'leri tek tek sorar. Cevap alınan (boş da olsa) 30 gün, reddedilen bir gün sorulmaz ve diğerlerini
        durdurmaz; ulaşılamadığı için cevapsız kalan sonraki turda yeniden sorulur. Sunucu hatası (5xx) turu bitirirse art
        arda hata veren CVE'ler de bir gün bekletilir: hata o kayıtlara özgüyse her tur aynı CVE'lerde takılırdı.
        (tamamlanan, sorulan, cevaplanmayan)"""
        for mark, days in (("tried", RETRY_DAYS), ("refused", REFUSED_DAYS)):
            conn.execute("DELETE FROM feed_items WHERE source=? AND item_key LIKE ? AND seen_at < ?",
                         (self.name, mark + ":%", _ago(days)))
        conn.commit()
        cves = self._incomplete(conn, limit)
        filled = failed = in_a_row = 0
        broken: list[str] = []            # art arda hatalardan 5xx alanlar
        for cve in cves:
            try:
                _, vulns = self._get({"cveId": cve})
            except (requests.RequestException, ValueError) as e:
                failed += 1
                server_error = (getattr(getattr(e, "response", None), "status_code", None) or 0) >= 500
                if _refused(e):
                    in_a_row, broken = 0, []
                    self._mark(conn, "refused", cve)
                    conn.commit()
                else:
                    in_a_row += 1
                    if server_error:
                        broken.append(cve)
                    if in_a_row == MAX_FAILURES:
                        if server_error:
                            for c in broken:
                                self._mark(conn, "refused", c)
                            conn.commit()
                        raise
                log.warning("nvd: %s sorulamadı (%r)", cve, e)
                self._pause()
                continue
            in_a_row, broken = 0, []
            filled += fill_missing(conn, vulns)
            self._mark(conn, "tried", cve)
            conn.commit()
        return filled, len(cves), failed
