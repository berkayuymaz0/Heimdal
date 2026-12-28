"""CISA Vulnrichment arşivi: CVE kaydı Heimdal'a hiç uğramamış CVE'lerin SSVC kararları.

cvelist kaynağı yalnızca deltaLog'da değişen ve başka bir kaynaktan zaten bilinen CVE'lerin kaydını okur. CISA'nın
SSVC "poc"/"active" kararı verdiği ama başka hiçbir kaynakta geçmeyen eski CVE'ler (Aralık 2026 ölçümünde 36 bin)
böylece hiç girmez; kayıt bir gün güncellenirse tek tek "geç bulundu" olarak damlar. Bu kaynak CISA'nın tüm SSVC
arşivini (github.com/cisagov/vulnrichment, tam CVE kayıtları, ~120 MB tar.gz) haftada bir akış hâlinde tarar ve
eksik ya da farklı kararı cvelist'in yazma yoluyla kaydeder. Bellek sabit kalır: arşiv diske ya da belleğe
indirilmez, dosyalar tek tek okunur.

Arşiv yalnızca eksiği tamamlar, resmi kayıttaki kararı asla değiştirmez: arşiv bazen resmi kayıttan geridir
(CVE-2026-4123: kayıt "active", arşiv aynı dateUpdated ile hâlâ eski "none" kararında). Bu yüzden yalnızca
Heimdal'da SSVC kararı hiç olmayan CVE'lere poc/active kararı yazılır, ardından CVE'nin resmi kaydı cvelist'in
zenginleştirme kuyruğuna alınır (enriched_at boşaltılır): resmi kayıt açıkça başka bir karar veriyorsa o geçerli
olur; kayıtta SSVC hiç yoksa arşivdeki karar korunur.
"""
import io
import json
import logging
import tarfile

from core import db, http
from core.exploitability import recompute, refresh_speed
from .base import Collector
from .cvelist import SSVC_KIND, parse_record, store_parsed

log = logging.getLogger("heimdal")
ARCHIVE = "https://codeload.github.com/cisagov/vulnrichment/tar.gz/refs/heads/develop"
MAX_ARCHIVE_BYTES = 600 * 1024 * 1024   # sıkıştırılmış; bugün ~120 MB
DEADLINE = 1200                          # indirme ve okuma birlikte (sn); 1 MB/s hatta indirme ~2 dk
MAX_RECORD_BYTES = 2 * 1024 * 1024
MIN_RECORDS = 100_000                    # bugün ~250 bin kayıt; altı yarım arşiv sayılır


class _Capped(io.RawIOBase):
    """Akışı en fazla `limit` bayt okur (beklenmedik derecede büyük arşiv belleği/süreyi tüketmesin)."""

    def __init__(self, raw, limit: int):
        self.raw, self.left = raw, limit

    def readable(self):
        return True

    def readinto(self, b):
        data = self.raw.read(len(b))
        self.left -= len(data)
        if self.left < 0:
            raise http.ResponseTooLarge(f"{ARCHIVE}: {MAX_ARCHIVE_BYTES} bayt sınırı aşıldı")
        b[:len(data)] = data
        return len(data)


def records(stream):
    """tar.gz akışındaki CVE kayıtları (ayrıştırılmış; reddedilenler hariç)."""
    with tarfile.open(fileobj=io.BufferedReader(stream, 1 << 20), mode="r|gz") as tf:
        for m in tf:
            if not (m.isfile() and m.name.endswith(".json") and "/CVE-" in m.name) or m.size > MAX_RECORD_BYTES:
                continue
            try:
                p = parse_record(json.load(tf.extractfile(m)))
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
            if p:
                yield p


def wanted(p: dict, cur) -> bool:
    """Arşivdeki kayıt yazılmalı mı? cur: vulns satırı ya da None (Heimdal CVE'yi hiç tanımıyor).
    Yalnızca kanıt taşıyan (poc/active) ve Heimdal'da SSVC kararı olmayan CVE'ler."""
    return p.get("ssvc_exploitation") in SSVC_KIND and (cur is None or cur["ssvc_exploitation"] is None)


class VulnrichmentCollector(Collector):
    name = "vulnrichment"
    label = "CISA Vulnrichment (SSVC arşivi)"
    interval_minutes = 7 * 24 * 60
    evidence_sources = ()         # yazdığı SSVC kararları CVE Program satırında sayılır
    slow = True
    commit_every = 2000

    def run(self, conn):
        first_run = not db.source_has_run(conn, self.name)
        seen = written = events = 0
        pending: list[str] = []          # yazılmış ama seviyesi henüz hesaplanıp commit edilmemiş CVE'ler

        def commit():
            """Yazılanları seviyeleriyle birlikte kaydeder. İlk tarama geçmişi doldurur: bildirim yok. Sonrakilerde
            kanıt tarihi SSVC kararının tarihidir; eski kararlar "geç bulundu" olayı olur, bildirim göndermez."""
            nonlocal events
            events += recompute(conn, pending, emit_events=not first_run, source=self.name)
            refresh_speed(conn, pending)
            conn.commit()
            pending.clear()

        try:
            r = http.get(ARCHIVE, max_bytes=None, timeout=120, deadline=DEADLINE)
            try:
                for p in records(_Capped(r.raw, MAX_ARCHIVE_BYTES)):
                    seen += 1
                    cur = conn.execute("SELECT ssvc_exploitation FROM vulns WHERE cve_id = ?",
                                       (p["cve_id"],)).fetchone()
                    if not wanted(p, cur):
                        continue
                    pending.append(p["cve_id"])     # yazmadan önce: yarıda hata olursa da seviyesi hesaplanır
                    store_parsed(conn, p)
                    # Resmi kayıtla doğrulansın: cvelist kuyruğu enriched_at'i boş olanları okur
                    conn.execute("UPDATE vulns SET enriched_at = NULL, record_status = 'ok' WHERE cve_id = ?",
                                 (p["cve_id"],))
                    written += 1
                    if written % self.commit_every == 0:
                        commit()
            finally:
                r.close()
            if seen < MIN_RECORDS:
                raise RuntimeError(f"arşivde yalnızca {seen} kayıt var, yarım inmiş olabilir")
        except Exception as e:
            log.exception("%s başarısız", self.name)
            try:
                commit()    # yazılanlar doğru kayıtlardır; yarım tur sonraki haftayı beklemeden tekrar edilir
            except Exception:
                conn.rollback()
                log.exception("%s kısmi kayıt başarısız", self.name)
            db.set_source_state(conn, self.name, "error", message=str(e)[:500])
            conn.commit()
            return {"source": self.name, "status": "error", "error": str(e)}
        commit()
        msg = f"{seen} kayıt tarandı, {written} SSVC kararı eklendi/güncellendi"
        db.set_source_state(conn, self.name, "ok", count=written, message=msg)
        conn.commit()
        log.info("vulnrichment: %s, %d olay", msg, events)
        return {"source": self.name, "status": "ok", "records": written, "events": events}
