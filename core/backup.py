"""Günlük veritabanı yedeği ve geri yükleme.

SQLite online backup API'si ile tutarlı bir kopya alınır (tarama yazarken de güvenli), gzip'lenir ve
DATA_DIR/backups/heimdal-YYYYMMDD.db.gz olarak saklanır. Web Push anahtarı yanına heimdal-YYYYMMDD.vapid.pem adıyla
konur: o olmadan taşınan kurulumda bütün push abonelikleri ölürdü. Son KEEP yedek (anahtarlarıyla) tutulur. Dosya izinleri
baştan 600'dür (yedek, API anahtarlarını da içerebilir).

Geri yükleme yalnızca Heimdal kapalıyken yapılır (core.scanner.in_use_lock). Yedek önce ayrı bir dosyada denetlenir ve göçleri
uygulanır, mevcut veritabanının tam kopyası alınır, sonra dosya tek adımda değiştirilir: hangi adımda kesilirse kesilsin yerinde
ya eski ya yeni veritabanı durur.
"""
import contextlib
import gzip
import json
import logging
import os
import shutil
import sqlite3
import time
import zlib
from datetime import datetime, timezone
from pathlib import Path

from core import db, settings
from core.scanner import SILENT_AFTER, SILENT_ROUND, ScanLock, in_use_lock

log = logging.getLogger("heimdal")
KEEP = int(os.environ.get("HEIMDAL_BACKUP_KEEP", "7"))     # en az 1 (max(1, KEEP))
KEEP_SAFETY = 2                # geri yüklemeden önceki veritabanının saklanan kopyası
INTERVAL_SECONDS = 24 * 3600
BACKUP_WAIT = 300              # süren başka bir yedekleme bu kadar beklenir (sn)
LOCK_WAIT = 10                 # başka bir sürecin kilitlediği veritabanı bu kadar beklenir (sn)
IN_USE = "veritabanını başka bir süreç kullanıyor; onu kapatıp yeniden deneyin"
DB_SUFFIX, KEY_SUFFIX = ".db.gz", ".vapid.pem"
SIDE_FILES = ("-wal", "-shm", "-journal")
HEIMDAL_TABLES = {"vulns", "evidence", "events", "source_state", "feed_items"}


def backup_dir() -> Path:
    return Path(db.DB_PATH).parent / "backups"


def list_backups() -> list[Path]:
    d = backup_dir()
    return sorted(d.glob("heimdal-*" + DB_SUFFIX)) if d.exists() else []


def last_backup() -> Path | None:
    b = list_backups()
    return b[-1] if b else None


def last_backup_age() -> float | None:
    b = last_backup()
    return time.time() - b.stat().st_mtime if b else None


def verify(conn: sqlite3.Connection) -> str:
    """Yedeğin bütünlüğü: 'ok' ya da SQLite'ın hata metni."""
    return conn.execute("PRAGMA quick_check").fetchone()[0]


def key_backup(path: Path) -> Path:
    """Veritabanı yedeğinin yanındaki VAPID anahtarı."""
    return path.with_name(path.name.removesuffix(DB_SUFFIX) + KEY_SUFFIX)


def _vapid_path() -> Path:
    from core import notifier       # geç içe aktarma: push kütüphaneleri yalnızca burada gerekir
    return notifier.KEY_PATH


def _with_suffix(path: Path, suffix: str) -> Path:
    return path.with_name(path.name + suffix)


def _sync(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def make_backup(now: datetime | None = None) -> Path:
    """Yedek alır, eskileri temizler, yedeğin yolunu döner."""
    now = now or datetime.now(timezone.utc)
    d = backup_dir()
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    final = d / f"heimdal-{now:%Y%m%d}{DB_SUFFIX}"
    raw = d / f".tmp-{os.getpid()}.db"
    gz_tmp = d / f".tmp-{os.getpid()}.db.gz"
    lock = ScanLock("backup.lock")
    if not lock.acquire(wait=BACKUP_WAIT):
        raise RuntimeError("başka bir yedekleme sürüyor")
    try:
        if lock.held:       # başka yedekleme yok: kalan geçici dosyalar yarıda kesilenlerindir
            for f in (*d.glob(".tmp-*"), *d.glob(".heimdal-*.tmp")):
                f.unlink(missing_ok=True)
        try:
            db.open_private(raw).close()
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
            with open(raw, "rb") as fi, db.open_private(gz_tmp) as out:
                with gzip.GzipFile(filename="", fileobj=out, mode="wb", compresslevel=6) as fo:
                    shutil.copyfileobj(fi, fo, 1 << 20)
                out.flush()
                os.fsync(out.fileno())      # rotasyon eskileri silmeden önce yenisi diske inmiş olsun
            _backup_key(final)
            os.replace(gz_tmp, final)
            _follow_restored(final)
        finally:
            for f in (raw, *(_with_suffix(raw, s) for s in SIDE_FILES), gz_tmp):
                f.unlink(missing_ok=True)
        _rotate()
    finally:
        lock.release()
    log.info("yedek alındı: %s (%.1f MB)", final.name, final.stat().st_size / 1e6)
    return final


def _backup_key(final: Path) -> None:
    """Anahtar yoksa (push hiç kullanılmadı) bir şey yazılmaz. Okunamıyorsa veritabanı yine yedeklenir."""
    try:
        db.write_private(key_backup(final), _vapid_path().read_bytes())
    except FileNotFoundError:
        pass
    except OSError as e:
        log.warning("VAPID anahtarı yedeklenemedi (%s)", type(e).__name__)


def _rotate() -> None:
    for old in list_backups()[:-max(1, KEEP)]:
        old.unlink()
    for key in backup_dir().glob("heimdal-*" + KEY_SUFFIX):       # yedeği silinmiş anahtar da kalmasın
        if not key.with_name(key.name.removesuffix(KEY_SUFFIX) + DB_SUFFIX).exists():
            key.unlink()


def backup_if_due() -> Path | None:
    age = last_backup_age()
    if age is None or age >= INTERVAL_SECONDS:
        return make_backup()
    return None


# ---------------- Geri yükleme ----------------

def restore(path: Path | str, once: bool = False) -> Path | None:
    """Yedeği geri yükler; veritabanının yolunu döner. Önceki veritabanı heimdal.db.before-restore-<zaman> olarak saklanır.

    once: aynı dosya (adı ve boyutu) daha önce once ile geri yüklendiyse hiçbir şey yapmaz, None döner; başlatma komutunda kalırsa
    her yeniden başlatmada yeni veriyi ezmez. Yapılamıyorsa hata verir ve mevcut veritabanına dokunmaz; veritabanı değiştikten sonraki
    aksaklıklar (eski kopyaların silinmesi, işaret dosyası) yalnızca günlüğe yazılır."""
    path, target = Path(path), Path(db.DB_PATH)
    if once and _marker_proves(path, target):
        log.info("%s daha önce geri yüklenmiş, atlandı", path.name)
        return None
    target.parent.mkdir(parents=True, exist_ok=True)
    _check_owner(target.parent)
    if target.is_symlink():         # bağlantının yerine değil, gösterdiği dosyanın yerine yazılır
        target = target.resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        _check_owner(target.parent)
    if once and _matches(mark := _last_restored(target), path, target):
        log.info("%s daha önce geri yüklenmiş, atlandı", path.name)
        _write_marker(mark)         # yazılamamış ya da silinmiş işaret dosyası
        return None
    if not path.is_file():
        raise RuntimeError(f"yedek dosyası bulunamadı: {path}")
    if target.exists() and path.samefile(target):
        raise RuntimeError("yedek olarak çalışan veritabanının kendisi verildi")
    with _heimdal_stopped():
        # Elle geri yükleme, başlatma komutunda kalmış --restore-once'ın "yüklendi" bilgisini unutturmaz
        mark = _mark_of(path) if once else _last_restored(target)
        saved = _replace_database(path, target, mark)
        if once:
            _write_marker(mark)
    log.info("geri yüklendi: %s (önceki veritabanı: %s)", path, saved)
    return target


def _check_owner(folder: Path) -> None:
    """Başka kullanıcıyla (ör. root) yazılan veritabanını servis kullanıcısı açamazdı."""
    if not hasattr(os, "geteuid"):
        return
    owner = folder.stat().st_uid
    if os.geteuid() != owner:
        import pwd
        try:
            name = pwd.getpwuid(owner).pw_name
        except KeyError:
            name = f"#{owner}"
        raise RuntimeError(f"{folder} klasörünün sahibi {name}; komutu o kullanıcıyla çalıştırın: sudo -u {name} …")


@contextlib.contextmanager
def _heimdal_stopped():
    """Geri yükleme boyunca başka hiçbir Heimdal süreci (sunucu, scheduler.py) çalışmaz ve başlayamaz."""
    locks = [in_use_lock(exclusive=True), ScanLock()]
    try:
        if not all(lock.acquire() for lock in locks):
            raise RuntimeError("Heimdal çalışıyor. Önce durdurun (yerelde uvicorn/scheduler.py'yi kapatın, sunucuda: "
                               "sudo systemctl stop heimdal), geri yükledikten sonra yeniden başlatın. Hiçbir şey değiştirilmedi")
        yield
    finally:
        for lock in locks:
            lock.release()


def _replace_database(path: Path, target: Path, mark: dict) -> Path | None:
    """Önceki veritabanının kopyasını döner (yoksa None)."""
    new, copying = _with_suffix(target, ".restore-tmp"), _with_suffix(target, ".safety-tmp")

    def remove_temporary():
        for f in (new, copying):
            for suffix in ("", *SIDE_FILES):
                _with_suffix(f, suffix).unlink(missing_ok=True)
    remove_temporary()              # yarıda kesilmiş bir geri yüklemeden kalmış olabilir
    saved, sound, replaced = None, False, False
    try:
        _unpack(path, new)
        _prepare(new, mark)
        if target.exists():
            saved, sound = _safety_copy(target, copying)
        _restore_key(path)
        _drop_side_files(target, sound)
        os.replace(new, target)
        replaced = True
    except BaseException:
        if saved and not replaced:
            _undo(target, saved)
        raise
    finally:
        with contextlib.suppress(OSError):
            remove_temporary()
    db._initialized.discard(str(target.resolve()))
    settings.invalidate()
    with contextlib.suppress(OSError):      # klasörü diske yazdıramayan dosya sistemi
        _sync(target.parent)
    try:
        _prune_safety_copies(target, saved, path)
    except OSError as e:
        log.warning("eski güvenlik kopyaları silinemedi (%s)", e)
    return saved


def _unpack(path: Path, new: Path) -> None:
    packed = path.suffix == ".gz"
    try:
        with (gzip.open if packed else open)(path, "rb") as fi, db.open_private(new) as fo:
            shutil.copyfileobj(fi, fo, 1 << 20)
    except (EOFError, zlib.error, gzip.BadGzipFile) as e:
        raise RuntimeError(f"yedek dosyası bozuk ya da yarım: {path.name}") from e
    wal = _with_suffix(path, "-wal")
    if not packed and wal.exists():      # bozuk veritabanının güvenlik kopyası: son yazılar yanındaki dosyadadır
        _copy_private(wal, _with_suffix(new, "-wal"))


def _prepare(new: Path, mark: dict) -> None:
    """Dosyanın sağlam bir Heimdal veritabanı olduğunu denetler ve göçleri uygular (eski sürümün yedeği açılamıyorsa burada
    anlaşılsın), ilk turu sessiz yapan işareti ve --restore-once kaydını koyar ve dosyayı tek başına (WAL'sız) bırakır."""
    try:
        conn = sqlite3.connect(new)
        try:
            check = conn.execute("PRAGMA integrity_check").fetchone()[0]
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        finally:
            conn.close()
    except sqlite3.DatabaseError as e:
        raise RuntimeError(f"yedek dosyası bozuk ya da SQLite veritabanı değil ({e})") from e
    if check != "ok":
        raise RuntimeError(f"yedek dosyası bozuk (integrity_check: {check[:200]})")
    if not HEIMDAL_TABLES <= tables:
        raise RuntimeError("yedek dosyası bir Heimdal veritabanı değil")
    key = str(new.resolve())
    db._initialized.discard(key)
    conn = db.connect(new)
    try:
        conn.execute("DELETE FROM feed_items WHERE source = 'heimdal' AND item_key LIKE ?", (SILENT_AFTER + "%",))
        conn.execute("INSERT OR REPLACE INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', ?, ?)",
                     (SILENT_ROUND, db.now()))
        _write_record(conn, mark)
        conn.commit()
        if conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0] != "delete":
            raise RuntimeError("yedek hazırlanamadı (WAL kapatılamadı)")
    finally:
        conn.close()
        db._initialized.discard(key)
    _sync(new)


def _copy_private(src: Path, dst: Path) -> None:
    with open(src, "rb") as fi, db.open_private(dst) as fo:
        shutil.copyfileobj(fi, fo, 1 << 20)
        fo.flush()
        os.fsync(fo.fileno())


def _code(e: sqlite3.Error) -> int:
    return getattr(e, "sqlite_errorcode", 0) & 0xFF


def _is_locked(e: sqlite3.Error) -> bool:
    return _code(e) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)


def _copy_database(src: sqlite3.Connection, dst: sqlite3.Connection) -> None:
    """backup() kilitli veritabanını sınırsız bekler: LOCK_WAIT sonunda hata verir."""
    deadline = time.monotonic() + LOCK_WAIT

    def check(status, remaining, total):
        if status in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED) and time.monotonic() >= deadline:
            raise RuntimeError(IN_USE)
    src.backup(dst, progress=check)


def _safety_copy(target: Path, copying: Path) -> tuple[Path, bool]:
    """Mevcut veritabanının WAL'daki son yazıları da içeren kopyası ve veritabanının sağlam olup olmadığı. Veritabanı bozuksa ana dosya ve -wal olduğu gibi
    kopyalanır (<kopya> ve <kopya>-wal: SQLite ikisini birlikte açar)."""
    saved = _with_suffix(target, f".before-restore-{datetime.now():%Y%m%d%H%M%S%f}")
    db.open_private(copying).close()
    try:
        src, dst = sqlite3.connect(target, timeout=min(5, LOCK_WAIT)), sqlite3.connect(copying)
        try:
            # Bozuk çıkarsa -wal aşağıda kopyalanacak: kapanışta silinmesin
            src.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)
            _copy_database(src, dst)
            sound = verify(dst) == "ok"
        finally:
            dst.close()
            src.close()
    except sqlite3.DatabaseError as e:
        if _is_locked(e):
            raise RuntimeError(IN_USE) from e
        if _code(e) == sqlite3.SQLITE_FULL:
            raise       # bozuk değil: disk dolu
        sound = False
    if sound:
        _sync(copying)
    else:
        log.warning("mevcut veritabanı bozuk, olduğu gibi kopyalanıyor")
        for suffix in SIDE_FILES:
            _with_suffix(copying, suffix).unlink(missing_ok=True)
        wal = _with_suffix(target, "-wal")
        _copy_private(target, copying)
        if wal.exists():
            _copy_private(wal, _with_suffix(copying, "-wal"))
            os.replace(_with_suffix(copying, "-wal"), _with_suffix(saved, "-wal"))
    os.replace(copying, saved)
    return saved, sound


def _drop_side_files(target: Path, sound: bool) -> None:
    """Eski veritabanının -wal dosyası yenisinin yanında kalırsa SQLite onu yeni dosyaya uygular ve bozar. Silmeden önce içeriği
    ana dosyaya işlenir: tam bu anda kesilirse eski veritabanı eksiksizdir. Bozuk veritabanında işlenemez; tam hâli kopyadadır."""
    if sound:
        conn = sqlite3.connect(target, timeout=LOCK_WAIT)
        try:
            busy = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]
        finally:
            conn.close()
        if busy:
            raise RuntimeError(IN_USE)
    for suffix in SIDE_FILES:
        _with_suffix(target, suffix).unlink(missing_ok=True)


def _undo(target: Path, saved: Path) -> None:
    """Veritabanı değişmedi: yeni kopya gereksizdir (yinelenen başarısız denemeler eski kopyaları elemesin)."""
    wal, saved_wal = _with_suffix(target, "-wal"), _with_suffix(saved, "-wal")
    if saved_wal.exists() and not wal.exists():
        _copy_private(saved_wal, wal)
    saved.unlink()
    saved_wal.unlink(missing_ok=True)


def _prune_safety_copies(target: Path, saved: Path | None, source: Path) -> None:
    """En yeni KEEP_SAFETY kopya kalır; az önce alınan (saat geri alınmış olsa da) ve geri yüklenen kopya silinmez."""
    copies = set(target.parent.glob(target.name + ".before-restore-*"))
    others = sorted(f for f in copies if f != saved and not f.name.endswith(SIDE_FILES))
    keep = {saved, *others[-(KEEP_SAFETY - (saved is not None)):]}
    for f in copies:
        main = next((f.with_name(f.name.removesuffix(s)) for s in SIDE_FILES if f.name.endswith(s)), f)
        if main not in keep and main.resolve() != source.resolve():
            f.unlink(missing_ok=True)


def _restore_key(path: Path) -> None:
    """Yedeğin yanındaki VAPID anahtarını, yalnızca burada anahtar yoksa yerine koyar."""
    backup, key = key_backup(path), _vapid_path()
    if key.exists() or not backup.exists():
        return
    from py_vapid import Vapid
    data = backup.read_bytes()
    try:
        Vapid.from_pem(data)
    except Exception as e:          # hata metni yazılmaz: gizli değer içerebilir
        log.warning("yedekteki VAPID anahtarı okunamadı (%s), geri konmadı", type(e).__name__)
        return
    db.write_private(key, data)
    log.info("VAPID anahtarı yedekten geri kondu")


# -- --restore-once işareti: {"file", "size", "at"}. İki yerdedir: DATA_DIR/.restored (veritabanı açılmadan okunur) ve veritabanının
# kendi içinde (feed_items). İkincisi veritabanıyla aynı anda yerine geçer: dosya yazılamasa da yedek ikinci kez yüklenip arada
# yazılanları ezmez --
RECORD = "restored:"


def _marker() -> Path:
    return Path(db.DB_PATH).parent / ".restored"


def _parse_mark(text: str) -> dict:
    try:
        mark = json.loads(text)
    except ValueError:
        return {}
    return mark if isinstance(mark, dict) else {}


def _read_marker() -> dict:
    try:
        return _parse_mark(_marker().read_text())
    except (OSError, ValueError):
        return {}


def _read_record(target: Path) -> dict:
    """Veritabanındaki kayıt; yoksa ya da veritabanı bozuksa boş. Kilitliyse kaydın olup olmadığı bilinmez: RuntimeError."""
    if not target.exists():
        return {}
    try:
        with contextlib.closing(sqlite3.connect(target, timeout=LOCK_WAIT)) as conn:
            conn.setconfig(sqlite3.SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, True)      # bozuk veritabanının -wal'ı kopyalanana kadar dursun
            row = conn.execute("SELECT item_key FROM feed_items WHERE source = 'heimdal' AND item_key LIKE ?", (RECORD + "%",)).fetchone()
    except sqlite3.DatabaseError as e:
        if _is_locked(e):
            raise RuntimeError(IN_USE) from e
        return {}                       # bozuk veritabanı: geri yükleme zaten bunun için
    return _parse_mark(row[0].removeprefix(RECORD)) if row else {}


def _last_restored(target: Path) -> dict:
    """Son geri yüklemenin kaydı: işaret dosyası ile veritabanındakinden yeni olanı, eşitse veritabanındaki. İşaret dosyası ne
    yazılabildiyse ne silinebildiyse önceki geri yüklemeyi gösterir."""
    marker, record = _read_marker(), _read_record(target)
    return record if record and str(record.get("at") or "") >= str(marker.get("at") or "") else marker


def _marker_proves(path: Path, target: Path) -> bool:
    """İşaret dosyası bu yedeğin yüklendiğini söylüyor ve veritabanındaki daha yeni bir kayıt bunu çürütmüyor mu? Veritabanı
    kilitliyse işaret yeter: geri yüklemeyi atlamak veri kaybettirmez."""
    if not _matches(_read_marker(), path, target):
        return False
    try:
        return _matches(_last_restored(target), path, target)
    except RuntimeError:
        return True


def _write_record(conn, mark: dict) -> None:
    conn.execute("DELETE FROM feed_items WHERE source = 'heimdal' AND item_key LIKE ?", (RECORD + "%",))
    if mark:
        conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', ?, ?)", (RECORD + json.dumps(mark), db.now()))


def _write_marker(mark: dict) -> None:
    try:
        db.write_private(_marker(), json.dumps(mark).encode())
    except OSError as e:
        log.warning("%s yazılamadı (%s); geri yükleme kaydı veritabanında", _marker(), e)
        with contextlib.suppress(OSError):      # önceki geri yüklemenin işareti yanıltmasın
            _marker().unlink(missing_ok=True)


def _mark_of(path: Path) -> dict:
    return {"file": path.name, "size": path.stat().st_size, "at": db.now()}


def _matches(mark: dict, path: Path, target: Path) -> bool:
    """Dosya bu arada rotasyonla silinmişse adı yeter: komut kaldığı için sunucu açılamaz hâle gelmesin. Veritabanı silinmişse
    ezilecek veri yoktur, eldeki yedek yeniden yüklenir."""
    if mark.get("file") != path.name:
        return False
    return not path.exists() or target.exists() and mark.get("size") == path.stat().st_size


def _follow_restored(final: Path) -> None:
    """Geri yüklenen dosyanın üzerine aynı adla yeni yedek yazıldı (aynı gün --backup-now): yeni boyutuyla yine "geri yüklenmiş"
    sayılır, yoksa sonraki yeniden başlatma onu geri yükleyip arada yazılanları silerdi."""
    try:
        last = _last_restored(Path(db.DB_PATH))
    except RuntimeError as e:           # yedek alındı, bu yüzden başarısız sayılmaz
        log.warning("geri yükleme kaydı okunamadı (%s)", e)
        last = _read_marker()
    if last.get("file") != final.name:
        return
    mark = _mark_of(final)
    _write_marker(mark)
    try:
        with contextlib.closing(db.connect()) as conn:
            _write_record(conn, mark)
            conn.commit()
    except sqlite3.Error as e:
        log.warning("geri yükleme kaydı güncellenemedi (%s)", e)
