"""Veritabanı bakımı ve disk durumu.

Günde bir (tarama turu bittikten sonra, yedekle aynı yerde çağrılır):
  - seviyesi kanıtıyla uyuşmayan CVE'lerin sessizce onarılması,
  - PRAGMA optimize (sorgu planlayıcısının istatistikleri),
  - WAL dosyasının kesilmesi (uzun çalışan süreçte büyümesin),
  - bayat bakım anahtarlarının budanması (artık E2+ olmayan CVE'lerin eski yama-durumu işaretleri).
Haftada bir, yalnızca gerekiyorsa: boş sayfa oranı yüksekse ve diskte yer varsa VACUUM (dosyayı küçültür).

Son çalışma zamanları feed_items('heimdal', 'maintenance:daily' / 'maintenance:vacuum') içinde tutulur.
"""
import logging
import shutil
import time
from datetime import datetime, timedelta, timezone

from core import db

log = logging.getLogger("heimdal")
DAILY = timedelta(days=1)
WEEKLY = timedelta(days=7)
PATCHSTATUS_KEEP_DAYS = 60      # yama durumu 7 günde bir yenilenir; 60 günden eski işaret o CVE'nin artık izlenmediğini gösterir
VACUUM_FREE_RATIO = 0.15        # boş sayfalar dosyanın bu oranını aşarsa VACUUM değer
DISK_WARN_RATIO = 0.10          # boş disk bu oranın veya DISK_WARN_BYTES'ın altına inerse uyarı
DISK_WARN_BYTES = 1 << 30
DISK_CLEAR_FACTOR = 1.2         # uyarı, sınırların bu katı boşalınca kalkar: sınırda gidip gelen disk uyarıyı açıp kapamasın
_disk_low = False               # son ölçümde uyarı var mıydı


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _last(conn, key: str) -> datetime | None:
    row = conn.execute("SELECT seen_at FROM feed_items WHERE source = 'heimdal' AND item_key = ?", (key,)).fetchone()
    return datetime.strptime(row[0], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) if row else None


def _mark(conn, key: str, now: datetime) -> None:
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', ?, ?)"
                 " ON CONFLICT(source, item_key) DO UPDATE SET seen_at = excluded.seen_at", (key, _iso(now)))


def disk_status() -> dict:
    """Veri klasörünün disk durumu ve veritabanı/WAL boyutları (MB)."""
    global _disk_low
    total, _, free = shutil.disk_usage(db.DATA_DIR)
    factor = DISK_CLEAR_FACTOR if _disk_low else 1
    _disk_low = free < factor * DISK_WARN_BYTES or free < factor * DISK_WARN_RATIO * total
    size = lambda p: p.stat().st_size if p.exists() else 0
    wal = db.DB_PATH.with_name(db.DB_PATH.name + "-wal")
    return {"free_mb": round(free / 1e6), "total_mb": round(total / 1e6),
            "db_mb": round(size(db.DB_PATH) / 1e6, 1), "wal_mb": round(size(wal) / 1e6, 1),
            "low": _disk_low}


def free_ratio(conn) -> float:
    pages = conn.execute("PRAGMA page_count").fetchone()[0]
    return conn.execute("PRAGMA freelist_count").fetchone()[0] / pages if pages else 0.0


def run_if_due(conn, now: datetime | None = None) -> dict | None:
    """Zamanı geldiyse bakımı yapar; yapılanları döner (zamanı gelmediyse None)."""
    now = now or datetime.now(timezone.utc)
    last = _last(conn, "maintenance:daily")
    if last and now - last < DAILY:
        return None
    t0 = time.monotonic()
    done: dict = {}
    cutoff = _iso(now - timedelta(days=PATCHSTATUS_KEEP_DAYS))
    done["pruned"] = conn.execute("DELETE FROM feed_items WHERE source = 'patchstatus' AND seen_at < ?",
                                  (cutoff,)).rowcount
    # Exploit hızı ve ilk açıklama tarihleri: güven analizi (PoC şüpheli ilan edildi) ve CVE kaydı değişiklikleri gibi
    # her yolu tek tek izlemek yerine günde bir tümü yeniden hesaplanır (~1-2 sn)
    done["invalid_cves"] = db.purge_invalid_cves(conn)
    from core.exploitability import refresh_speed, repair_levels
    done["repaired_levels"] = len(repair_levels(conn))
    refresh_speed(conn)
    _mark(conn, "maintenance:daily", now)
    conn.commit()
    last_vacuum = _last(conn, "maintenance:vacuum")
    ratio = free_ratio(conn)
    done["free_ratio"] = round(ratio, 3)
    if (not last_vacuum or now - last_vacuum >= WEEKLY) and ratio > VACUUM_FREE_RATIO:
        need = db.DB_PATH.stat().st_size * 2      # VACUUM geçici olarak dosyanın bir kopyasını yazar
        if shutil.disk_usage(db.DATA_DIR).free > need:
            conn.execute("VACUUM")
            done["vacuum"] = True
        else:
            log.warning("bakım: VACUUM atlandı, diskte yer yok (%d MB gerekli)", need // 1_000_000)
        _mark(conn, "maintenance:vacuum", now)
        conn.commit()
    conn.execute("PRAGMA optimize")
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    done["seconds"] = round(time.monotonic() - t0, 1)
    log.info("bakım: %s", done)
    return done
