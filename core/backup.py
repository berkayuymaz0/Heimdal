"""Günlük veritabanı yedeği.

SQLite online backup API'si ile tutarlı bir kopya alınır (tarama yazarken de güvenli), gzip'lenir ve
DATA_DIR/backups/heimdal-YYYYMMDD.db.gz olarak saklanır. Son KEEP yedek tutulur. Dosya izinleri 600'dür
(yedek, API anahtarlarını da içerebilir).

Geri yükleme yalnızca tarama motoru kapalıyken yapılır; mevcut veritabanı önce yanına kopyalanır.
"""
import gzip
import logging
import os
import shutil
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

from core import db

log = logging.getLogger("heimdal")
KEEP = int(os.environ.get("HEIMDAL_BACKUP_KEEP", "7"))
INTERVAL_SECONDS = 24 * 3600


def backup_dir() -> Path:
    return Path(db.DB_PATH).parent / "backups"


def list_backups() -> list[Path]:
    d = backup_dir()
    return sorted(d.glob("heimdal-*.db.gz")) if d.exists() else []


def last_backup() -> Path | None:
    b = list_backups()
    return b[-1] if b else None


def last_backup_age() -> float | None:
    b = last_backup()
    return time.time() - b.stat().st_mtime if b else None


def verify(conn: sqlite3.Connection) -> str:
    """Yedeğin bütünlüğü: 'ok' ya da SQLite'ın hata metni."""
    return conn.execute("PRAGMA quick_check").fetchone()[0]


def make_backup(now: datetime | None = None) -> Path:
    """Yedek alır, eskileri temizler, yedeğin yolunu döner."""
    now = now or datetime.now(timezone.utc)
    d = backup_dir()
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    final = d / f"heimdal-{now:%Y%m%d}.db.gz"
    raw = d / f".tmp-{os.getpid()}.db"
    gz_tmp = d / f".tmp-{os.getpid()}.db.gz"
    try:
        src = db.connect()
        dst = sqlite3.connect(raw)
        try:
            src.backup(dst, pages=4096, sleep=0.01)   # parça parça: taramanın yazmasını uzun süre engellemez
            # Bozuk yedek sağlam eskilerin yerine geçmesin (aşağıdaki rotasyon onları silerdi): hemen doğrula
            check = verify(dst)
        finally:
            dst.close()
            src.close()
        if check != "ok":
            raise RuntimeError(f"yedek doğrulanamadı (quick_check: {check[:200]}); eski yedekler korundu")
        with open(raw, "rb") as fi, gzip.open(gz_tmp, "wb", compresslevel=6) as fo:
            shutil.copyfileobj(fi, fo, 1 << 20)
        os.chmod(gz_tmp, 0o600)
        os.replace(gz_tmp, final)
    finally:
        for f in (raw, gz_tmp):
            if f.exists():
                f.unlink()
    for old in list_backups()[:-KEEP]:
        old.unlink()
    log.info("yedek alındı: %s (%.1f MB)", final.name, final.stat().st_size / 1e6)
    return final


def backup_if_due() -> Path | None:
    age = last_backup_age()
    if age is None or age >= INTERVAL_SECONDS:
        return make_backup()
    return None


def restore(path: Path | str) -> Path:
    """Yedeği geri yükler. Mevcut veritabanı heimdal.db.before-restore-<zaman> olarak saklanır.
    Tarama motoru ve API kapalıyken çalıştırılmalıdır."""
    path = Path(path)
    target = Path(db.DB_PATH)
    tmp = target.with_name(target.name + ".restore-tmp")
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rb") as fi, open(tmp, "wb") as fo:
        shutil.copyfileobj(fi, fo, 1 << 20)
    check = sqlite3.connect(tmp)
    try:
        if check.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise RuntimeError("yedek dosyası bozuk (integrity_check başarısız)")
    finally:
        check.close()
    saved = None
    if target.exists():
        saved = target.with_name(f"{target.name}.before-restore-{datetime.now():%Y%m%d%H%M%S}")
        shutil.copy2(target, saved)
        os.chmod(saved, 0o600)
    for suffix in ("-wal", "-shm"):
        f = target.with_name(target.name + suffix)
        if f.exists():
            f.unlink()
    os.replace(tmp, target)
    os.chmod(target, 0o600)
    db._initialized.discard(str(target.resolve()))
    log.info("geri yüklendi: %s (önceki veritabanı: %s)", path, saved)
    return target
