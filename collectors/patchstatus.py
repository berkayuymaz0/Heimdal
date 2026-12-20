"""Linux dağıtımlarında yama durumu: Red Hat (CSAF/VEX), Ubuntu ve Debian (OSV). Yalnızca bağlam; seviyeyi değiştirmez.

CVE başına istek gerektirdiği için yalnızca E2/E3 CVE'ler, turda en fazla `per_run` CVE ve CVE başına 7 günde bir
kontrol edilir (E3 ve son değişenler önce). Debian'ın toplu JSON'u ~100 MB olduğu için OSV kullanılır.

context(kind='patch_status', source=redhat|ubuntu|debian, value):
  fixed         dağıtımın etkilenen tüm paket/sürümlerinde düzeltme var
  partial       bazı paket/sürümlerde düzeltildi, bazılarında hâlâ bekliyor
  pending       dağıtım etkilendiğini kabul ediyor, düzeltme yok
  not_affected  dağıtım etkilenmiyor (yalnız Red Hat bildirir)
  no_record     dağıtımın bu CVE için kaydı yok
Red Hat'in workaround/mitigation açıklaması da context(kind='workaround') olarak yazılır.
"""
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from core import db, http
from .base import Collector

log = logging.getLogger("heimdal")
REDHAT = "https://security.access.redhat.com/data/csaf/v2/vex/{year}/{cve}.json"
OSV = "https://api.osv.dev/v1/vulns/{prefix}-{cve}"
PAGES = {"redhat": "https://access.redhat.com/security/cve/{cve}",
         "ubuntu": "https://ubuntu.com/security/{cve}",
         "debian": "https://security-tracker.debian.org/tracker/{cve}"}
RECHECK_DAYS = 7
# Red Hat'in büyük VEX dosyaları (ör. Log4j ~4 MB) için yeterli; daha büyüğü bozuk/yanlış yanıt sayılır
MAX_BYTES = 20_000_000
RETRY_DELAY = 2
SOURCES = {"redhat": "Red Hat", "ubuntu": "Ubuntu", "debian": "Debian"}
# Turda ~1.200 istek atılır; birkaç geçici hata (zaman aşımı, 5xx) olağandır. O CVE'ler kaydedilmediği için sonraki
# turda yeniden denenir; kaynak ancak hatalar bu oranı aşarsa (ör. bir dağıtım tamamen erişilemez) "uyarı"ya geçer.
WARN_RATIO = 0.05


class _NoRecord(Exception):
    pass


def _transient(e: Exception) -> bool:
    status = getattr(getattr(e, "response", None), "status_code", None)
    return status is None or status == 429 or status >= 500


def _get_json(url: str):
    """404 → _NoRecord. Geçici hatada (ağ, zaman aşımı, 429, 5xx) bir kez daha dener."""
    for attempt in (1, 2):
        try:
            return http.get(url, timeout=30, max_bytes=MAX_BYTES).json()
        except Exception as e:
            if getattr(getattr(e, "response", None), "status_code", None) == 404:
                raise _NoRecord() from None
            if attempt == 2 or not _transient(e):
                raise
            time.sleep(RETRY_DELAY)


def redhat_status(doc: dict) -> tuple[str, list[str], str | None]:
    """(durum, RHSA bağlantıları, geçici çözüm metni)."""
    vulns = doc.get("vulnerabilities") or [{}]
    st = vulns[0].get("product_status") or {}
    rem = vulns[0].get("remediations") or []
    errata = list(dict.fromkeys(r.get("url") for r in rem if r.get("category") == "vendor_fix" and r.get("url")))
    from .feeds import _GENERIC_MITIGATION
    workaround = next((" ".join((r.get("details") or "").split()) for r in rem
                       if r.get("category") in ("workaround", "mitigation") and r.get("details")
                       and not _GENERIC_MITIGATION.search(" ".join(r["details"].split()))), None)
    if st.get("fixed") and (st.get("known_affected") or st.get("under_investigation")):
        status = "partial"
    elif st.get("fixed"):
        status = "fixed"
    elif st.get("known_affected") or st.get("under_investigation"):
        status = "pending"
    elif st.get("known_not_affected"):
        status = "not_affected"
    else:
        status = "no_record"
    return status, errata, workaround


def osv_status(doc: dict) -> str:
    affected = doc.get("affected") or []
    if not affected:
        return "no_record"
    fixed = [any("fixed" in ev for r in a.get("ranges") or [] for ev in r.get("events") or []) for a in affected]
    return "fixed" if all(fixed) else "partial" if any(fixed) else "pending"


def check(cve: str) -> dict:
    """{kaynak: (durum, url, ek)} ; geçici hatada o kaynak sonuçta yer almaz."""
    out = {}
    year = cve.split("-")[1]
    try:
        status, errata, workaround = redhat_status(_get_json(REDHAT.format(year=year, cve=cve.lower())))
        out["redhat"] = (status, errata, workaround)
    except _NoRecord:
        out["redhat"] = ("no_record", [], None)
    except Exception as e:
        log.warning("patchstatus: %s Red Hat okunamadı (%s: %s)", cve, type(e).__name__, str(e)[:200])
    for src, prefix in (("ubuntu", "UBUNTU"), ("debian", "DEBIAN")):
        try:
            out[src] = (osv_status(_get_json(OSV.format(prefix=prefix, cve=cve))), [], None)
        except _NoRecord:
            out[src] = ("no_record", [], None)
        except Exception as e:
            log.warning("patchstatus: %s %s okunamadı (%s: %s)", cve, SOURCES[src], type(e).__name__, str(e)[:200])
    return out


class PatchStatusCollector(Collector):
    name = "patchstatus"
    label = "Linux yama durumu (Red Hat, Ubuntu, Debian)"
    interval_minutes = 60
    snapshot = False
    per_run = 400
    workers = 8

    def due(self, conn) -> list[str]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=RECHECK_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return [r[0] for r in conn.execute(
            f"SELECT v.cve_id FROM vulns v LEFT JOIN feed_items f ON f.source = 'patchstatus' AND f.item_key = v.cve_id"
            f" WHERE v.e_level >= 2 AND {db.NOT_REJECTED} AND COALESCE(v.record_status, 'ok') = 'ok'"
            f" AND (f.seen_at IS NULL OR f.seen_at < ?)"
            f" ORDER BY f.seen_at IS NOT NULL, v.e_level DESC, v.last_change DESC NULLS LAST, v.published DESC"
            f" LIMIT ?", (cutoff, self.per_run))]

    def collect(self):
        todo = self.due(self._conn)
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            self._results = list(zip(todo, pool.map(check, todo)))
        # Hiçbir dağıtımdan yanıt alınamadıysa ağ yok demektir. Tek bir dağıtım erişilemezse diğerlerinin
        # sonuçları yine yazılır (eksik CVE'ler kaydedilmez, sonraki turda yeniden denenir).
        if todo and not any(r for _, r in self._results):
            raise RuntimeError(f"{len(todo)} CVE'nin hiçbiri kontrol edilemedi (ağ hatası?)")
        missing = {s: sum(1 for _, r in self._results if s not in r) for s in SOURCES}
        failed = sum(1 for _, r in self._results if len(r) < len(SOURCES))
        self._checked = len(todo) - failed
        self._note = ""
        if failed:
            detail = ", ".join(f"{SOURCES[s]} {n}" for s, n in missing.items() if n)
            self._note = f" · {failed} CVE okunamadı ({detail}), sonraki turda yeniden denenecek"
            if failed > max(2, WARN_RATIO * len(todo)):
                self._item_errors += failed       # sistematik sorun: kaynak "uyarı" durumuna geçer
        return iter(())

    def summary(self, new: int) -> str:
        return f"{getattr(self, '_checked', 0)} CVE kontrol edildi"

    def after_sync(self, conn, records):
        ts = db.now()
        for cve, res in getattr(self, "_results", []):
            for src, (status, errata, workaround) in res.items():
                conn.execute("DELETE FROM context WHERE cve_id = ? AND source = ? AND kind = 'patch_status'", (cve, src))
                value = status + (f" · {len(errata)} RHSA" if errata else "")
                db.add_context(conn, cve, src, "patch_status", value, (errata[0] if errata else
                                                                       PAGES[src].format(cve=cve)))
                if workaround:
                    db.add_context(conn, cve, src, "workaround", workaround[:600], PAGES[src].format(cve=cve))
            if len(res) == 3:   # tüm kaynaklar okunduysa 7 gün sonra yeniden; eksikse sonraki turda tekrar
                conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('patchstatus', ?, ?)"
                             " ON CONFLICT(source, item_key) DO UPDATE SET seen_at = excluded.seen_at", (cve, ts))
        self._results = []
        return set()
