"""Yedek ve geri yükleme: hiçbir adımda kullanılabilir veritabanı kaybolmaz; süreçler arası kilit; geri yüklemeden sonraki sessiz tur."""
import gzip
import json
import os
import sqlite3
import stat
import subprocess
import sys
import textwrap
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import scheduler
from collectors.base import Collector
from core import backup, db, notifier, scanner as scanner_mod, settings, telegram
from core.scanner import Scanner
from py_vapid import Vapid

ROOT = Path(__file__).resolve().parent.parent
CVES = [f"CVE-2026-{n:04}" for n in range(1, 10)]


@pytest.fixture
def home(tmp_path, monkeypatch):
    """Veri klasörü: içinde CVES[0] olan veritabanı ve onun yedeği; sonra CVES[1] eklenmiş."""
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "heimdal.db")
    monkeypatch.setattr(notifier, "KEY_PATH", tmp_path / "vapid_private.pem")
    settings.invalidate()
    add(CVES[0])
    yield tmp_path
    settings.invalidate()


def add(cve):
    conn = db.connect()
    db.ensure_vuln(conn, cve)
    conn.commit()
    conn.close()


def cves(path=None):
    conn = sqlite3.connect(path or db.DB_PATH)
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        return {r[0] for r in conn.execute("SELECT cve_id FROM vulns")}
    finally:
        conn.close()


def copies(home):
    return sorted(f for f in home.glob("heimdal.db.before-restore-*") if not f.name.endswith(("-wal", "-shm")))


def leftovers(home):
    return [f.name for f in home.rglob("*") if "tmp" in f.name]


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def markers():
    conn = db.connect()
    try:
        return {r[0] for r in conn.execute("SELECT item_key FROM feed_items WHERE source='heimdal' AND item_key LIKE 'silent-%'")}
    finally:
        conn.close()


# ---------------- Yedek ----------------

def test_backup_includes_vapid_key(home, monkeypatch):
    monkeypatch.setattr(backup, "KEEP", 2)
    old = os.umask(0)
    try:
        notifier.public_key()
        made = [backup.make_backup(datetime(2026, 12, d, tzinfo=timezone.utc)) for d in (1, 2, 3)]
    finally:
        os.umask(old)
    key = home / "backups" / "heimdal-20261203.vapid.pem"
    assert key.read_bytes() == notifier.KEY_PATH.read_bytes()
    assert {mode(f) for f in (key, notifier.KEY_PATH, made[-1])} == {0o600}
    assert sorted(f.name for f in key.parent.iterdir()) == [
        "heimdal-20261202.db.gz", "heimdal-20261202.vapid.pem", "heimdal-20261203.db.gz", "heimdal-20261203.vapid.pem"]


def test_secret_files_are_private_from_creation(home, monkeypatch):
    """Dosya daha açıldığı anda 600: sonradan chmod edilene kadar okunabilir olduğu bir an yok."""
    seen, real = [], os.open

    def spy(path, flags, mode=0o777, **kw):
        if flags & os.O_CREAT and not str(path).endswith(".lock"):
            seen.append((Path(path).name, mode))
        return real(path, flags, mode, **kw)
    monkeypatch.setattr(os, "open", spy)
    notifier.public_key()
    saved = backup.make_backup()
    backup.restore(saved)
    assert len(seen) >= 6 and {m for _, m in seen} == {0o600}


def test_backup_without_key_or_with_unreadable_key(home, monkeypatch, caplog):
    assert not backup.key_backup(backup.make_backup()).exists()         # push hiç kullanılmamış
    notifier.KEY_PATH.mkdir()                                            # okunamıyor: veritabanı yine yedeklenir
    assert backup.make_backup().exists() and "VAPID" in caplog.text


def test_backup_cleans_orphan_tmp(home):
    d = home / "backups"
    d.mkdir()
    for name in (".tmp-999.db", ".tmp-999.db.gz", ".tmp-999.db-journal", ".heimdal-20261201.vapid.pem.tmp"):
        (d / name).write_bytes(b"x")
    (d / "heimdal-20261101.vapid.pem").write_bytes(b"x")                  # yedeği silinmiş anahtar
    made = backup.make_backup()
    assert [f.name for f in d.iterdir()] == [made.name]


def test_running_backup_is_not_disturbed(home, monkeypatch):
    monkeypatch.setattr(backup, "BACKUP_WAIT", 0)
    d = home / "backups"
    d.mkdir()
    (d / ".tmp-999.db").write_bytes(b"x")
    other = scanner_mod.ScanLock("backup.lock")
    assert other.acquire()
    with pytest.raises(RuntimeError, match="yedekleme sürüyor"):
        backup.make_backup()
    assert (d / ".tmp-999.db").exists()
    other.release()
    backup.make_backup()


@pytest.mark.parametrize("keep", [0, -3])
def test_backup_keep_zero(home, monkeypatch, keep):
    monkeypatch.setattr(backup, "KEEP", keep)
    for day in (1, 2, 3):
        backup.make_backup(datetime(2026, 12, day, tzinfo=timezone.utc))
    assert [b.name for b in backup.list_backups()] == ["heimdal-20261203.db.gz"]


# ---------------- Geri yükleme ----------------

def test_restore_safety_copy_includes_wal(home):
    saved = backup.make_backup()
    conn = db.connect()                                                 # açık bağlantı: WAL ana dosyaya işlenmez
    conn.execute("PRAGMA wal_autocheckpoint=0")
    db.ensure_vuln(conn, CVES[1])
    conn.commit()
    backup.restore(saved)
    conn.close()
    assert cves() == {CVES[0]}
    assert cves(copies(home)[0]) == {CVES[0], CVES[1]} and mode(copies(home)[0]) == 0o600
    assert mode(db.DB_PATH) == 0o600 and leftovers(home) == []


def test_restored_safety_copy_brings_everything_back(home):
    saved = backup.make_backup()
    add(CVES[1])
    backup.restore(saved)
    backup.restore(copies(home)[0])
    assert cves() == {CVES[0], CVES[1]}


@pytest.mark.parametrize("damage", ["header", "middle", "truncated"])
def test_corrupt_database_is_copied_with_its_wal(home, damage):
    saved = backup.make_backup()
    for i in range(300):
        add(f"CVE-2026-{5000 + i}")
    conn = db.connect()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    db.ensure_vuln(conn, CVES[1])
    conn.commit()
    data, wal = bytearray(db.DB_PATH.read_bytes()), Path(f"{db.DB_PATH}-wal").read_bytes()
    conn.close()
    if damage == "truncated":
        del data[len(data) // 3:]
    else:
        at = 0 if damage == "header" else 4096
        data[at:at + 8192] = b"\xff" * 8192
    db.DB_PATH.write_bytes(data)
    Path(f"{db.DB_PATH}-wal").write_bytes(wal)
    backup.restore(saved)
    copy = copies(home)[0]
    assert copy.read_bytes() == bytes(data) and Path(f"{copy}-wal").read_bytes() == wal
    assert cves() == {CVES[0]} and leftovers(home) == []


def test_restore_keeps_two_safety_copies(home, monkeypatch):
    saved = backup.make_backup()
    (home / "heimdal.db.before-restore-20990101000000").write_bytes(b"saat geri alinmis")
    (home / "heimdal.db.before-restore-20200101000000").write_bytes(b"eski")
    (home / "heimdal.db.before-restore-20200101000000-wal").write_bytes(b"eski")
    (home / "heimdal.db.before-restore-20190101000000-wal").write_bytes(b"yarim")
    add(CVES[1])
    backup.restore(saved)
    left = {f.name for f in home.glob("*.before-restore-*")}
    assert len(left) == 2 and "heimdal.db.before-restore-20990101000000" in left
    assert cves(next(f for f in copies(home) if "2099" not in f.name)) == {CVES[0], CVES[1]}     # az önceki kopya durur
    for f in copies(home):
        f.unlink()
    for n in range(2, 6):                                               # aynı saniyede de her kopya ayrı dosyadır
        add(CVES[n])
        backup.restore(saved)
    assert len(copies(home)) == 2 and cves(copies(home)[-1]) == {CVES[0], CVES[5]}


def test_restore_refuses_when_owner_differs(home, monkeypatch):
    saved = backup.make_backup()
    add(CVES[1])
    before = {f: f.stat().st_mtime_ns for f in home.rglob("*") if f.is_file()}
    monkeypatch.setattr(os, "geteuid", lambda: home.stat().st_uid + 1)
    with pytest.raises(RuntimeError, match="sudo -u"):
        backup.restore(saved)
    assert {f: f.stat().st_mtime_ns for f in home.rglob("*") if f.is_file()} == before


def _gz(path, data):
    path.write_bytes(gzip.compress(data))
    return path


def test_unusable_backup_changes_nothing(home, tmp_path):
    good = backup.make_backup()
    add(CVES[1])
    other = tmp_path / "baska.db"
    conn = sqlite3.connect(other)
    conn.execute("CREATE TABLE notlar(x)")
    conn.commit()
    conn.close()
    half = tmp_path / "yarim.db.gz"
    half.write_bytes(good.read_bytes()[:-2000])
    page = bytearray(gzip.decompress(good.read_bytes()))
    page[4096:8192] = b"\xff" * 4096
    for bad, why in [(other, "Heimdal veritabanı değil"), (half, "bozuk"), (_gz(tmp_path / "bos.db.gz", b""), "Heimdal"),
                     (_gz(tmp_path / "metin.db.gz", b"merhaba" * 999), "bozuk"), (_gz(tmp_path / "sayfa.db.gz", bytes(page)), "bozuk"),
                     (tmp_path / "yok.db.gz", "bulunamadı"), (db.DB_PATH, "kendisi")]:
        with pytest.raises(RuntimeError, match=why):
            backup.restore(bad)
        assert cves() == {CVES[0], CVES[1]} and copies(home) == [] and leftovers(home) == [], bad.name


def test_backup_that_cannot_be_migrated_is_refused(home, monkeypatch):
    saved = backup.make_backup()
    add(CVES[1])

    def broken(conn):
        raise sqlite3.OperationalError("göç başarısız")
    monkeypatch.setattr(db, "_apply_migrations", broken)
    with pytest.raises(sqlite3.OperationalError):
        backup.restore(saved)
    monkeypatch.undo()
    monkeypatch.setattr(db, "DB_PATH", home / "heimdal.db")
    assert cves() == {CVES[0], CVES[1]}


def test_restore_into_empty_folder(home, monkeypatch, tmp_path):
    notifier.public_key()
    saved, key = backup.make_backup(), notifier.KEY_PATH.read_bytes()
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "yeni" / "heimdal.db")
    monkeypatch.setattr(notifier, "KEY_PATH", tmp_path / "yeni" / "vapid_private.pem")
    assert backup.restore(saved) == db.DB_PATH
    assert cves() == {CVES[0]} and copies(tmp_path / "yeni") == []
    assert notifier.KEY_PATH.read_bytes() == key and mode(notifier.KEY_PATH) == 0o600


def test_existing_vapid_key_is_not_overwritten(home, caplog):
    notifier.public_key()
    saved = backup.make_backup()
    notifier.KEY_PATH.unlink()
    notifier.public_key()                                               # yeni anahtar
    mine = notifier.KEY_PATH.read_bytes()
    backup.restore(saved)
    assert notifier.KEY_PATH.read_bytes() == mine
    notifier.KEY_PATH.unlink()
    backup.key_backup(saved).write_bytes(b"-----BEGIN PRIVATE KEY-----\nGIZLI\n")
    with caplog.at_level("DEBUG"):
        backup.restore(saved)
    assert not notifier.KEY_PATH.exists() and "GIZLI" not in caplog.text and cves() == {CVES[0]}


STEPS = ["_unpack", "_prepare", "_safety_copy", "_restore_key", "_drop_side_files", "replace"]


@pytest.mark.parametrize("step,when", [(s, w) for s in STEPS for w in ("before", "after") if (s, w) != ("replace", "after")])
def test_failed_restore_leaves_old_database(home, monkeypatch, step, when):
    saved = backup.make_backup()
    add(CVES[1])
    old = home / "heimdal.db.before-restore-20200101000000"
    old.write_bytes(b"onceki kopya")
    if step == "replace":
        real = os.replace

        def fail(src, dst):
            if Path(dst) == db.DB_PATH:
                raise OSError("disk hatası")
            real(src, dst)
        monkeypatch.setattr(os, "replace", fail)
    else:
        real = getattr(backup, step)

        def fail(*a):
            if when == "after":
                real(*a)
            raise OSError("disk hatası")
        monkeypatch.setattr(backup, step, fail)
    with pytest.raises(OSError, match="disk hatası"):
        backup.restore(saved, once=True)
    assert cves() == {CVES[0], CVES[1]} and leftovers(home) == [] and not (home / ".restored").exists()
    assert old in copies(home)
    if (step, when) != ("_safety_copy", "after"):
        assert copies(home) == [old]


def test_failed_replace_puts_corrupt_wal_back(home, monkeypatch):
    saved, wal = backup.make_backup(), Path(f"{db.DB_PATH}-wal")
    db.DB_PATH.write_bytes(b"bozuk" * 999)
    wal.write_bytes(b"son yazilar")
    real = os.replace

    def fail(src, dst):
        if Path(dst) == db.DB_PATH:
            raise OSError("disk hatası")
        real(src, dst)
    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError):
        backup.restore(saved)
    assert db.DB_PATH.read_bytes() == b"bozuk" * 999 and wal.read_bytes() == b"son yazilar" and copies(home) == []


KILL = textwrap.dedent("""
    import os, sys
    from core import backup
    path, step, when = sys.argv[1:]
    owner, name = (os, "replace") if step == "replace" else (backup, step)
    real = getattr(owner, name)
    def die(*a, **k):
        if step == "replace" and not str(a[1]).endswith("heimdal.db"):
            return real(*a, **k)
        if when == "after":
            real(*a, **k)
        os._exit(9)
    setattr(owner, name, die)
    backup.restore(path, once=True)
""")


def _env(home):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HEIMDAL_", "RAILWAY_"))}
    # Vekil kapalı bir porta bakar: hata olsa da ağa çıkılmaz
    return env | {"HEIMDAL_DATA_DIR": str(home), "PYTHONPATH": str(ROOT), "HTTPS_PROXY": "http://127.0.0.1:9",
                  "HTTP_PROXY": "http://127.0.0.1:9"}


@pytest.mark.parametrize("step", [*STEPS, "_write_marker"])
def test_killed_restore_always_leaves_a_usable_database(home, step):
    saved = backup.make_backup()
    conn = db.connect()                                                 # son yazı yalnızca WAL'da
    conn.execute("PRAGMA wal_autocheckpoint=0")
    db.ensure_vuln(conn, CVES[1])
    conn.commit()
    for when in ("before", "after"):
        r = subprocess.run([sys.executable, "-c", KILL, str(saved), step, when], env=_env(home), capture_output=True, text=True)
        assert r.returncode == 9, r.stderr
        replaced = step == "_write_marker" or (step, when) == ("replace", "after")
        assert cves() == ({CVES[0]} if replaced else {CVES[0], CVES[1]})
        assert any(cves(c) == {CVES[0], CVES[1]} for c in copies(home)) or not replaced
    conn.close()
    done = backup.restore(saved, once=True)                             # sonraki deneme tamamlar; değiştiyse yinelemez
    assert (done is None) == (step in ("replace", "_write_marker")) and cves() == {CVES[0]} and leftovers(home) == []
    assert len(copies(home)) <= 2 and any(cves(c) == {CVES[0], CVES[1]} for c in copies(home))


def test_restore_once_is_idempotent(home):
    saved = backup.make_backup()
    assert backup.restore(saved, once=True) == db.DB_PATH
    mark = json.loads((home / ".restored").read_text())
    assert (mark["file"], mark["size"]) == (saved.name, saved.stat().st_size)
    add(CVES[1])
    assert backup.restore(saved, once=True) is None and cves() == {CVES[0], CVES[1]}
    backup.make_backup()                                                # aynı gün, aynı ad, başka içerik
    add(CVES[2])
    assert backup.restore(saved, once=True) is None and CVES[2] in cves()
    saved.unlink()                                                      # rotasyon sildi: başlatma komutu yine çalışır
    assert backup.restore(saved, once=True) is None and CVES[2] in cves()


def test_restore_once_accepts_another_file(home):
    saved = backup.make_backup(datetime(2026, 12, 1, tzinfo=timezone.utc))
    add(CVES[1])
    newer = backup.make_backup(datetime(2026, 12, 2, tzinfo=timezone.utc))
    backup.restore(saved, once=True)
    assert backup.restore(newer, once=True) == db.DB_PATH and cves() == {CVES[0], CVES[1]}


@pytest.mark.parametrize("command", ["--restore", "--restore-once"])
def test_restoring_the_older_safety_copy_keeps_it(home, command, capsys):
    saved = backup.make_backup()
    for n in (1, 2):                                                    # kopyalar: {0, 1} ve {0, 2}
        add(CVES[n])
        backup.restore(saved)
    older, newer = copies(home)
    wal = Path(f"{older}-wal")
    wal.write_bytes(b"")
    add(CVES[3])
    assert scheduler.main([command, str(older)]) == 0, capsys.readouterr().err
    assert cves() == {CVES[0], CVES[1]} and older.exists() and wal.exists()
    assert len(copies(home)) == 3 and cves(copies(home)[-1]) == {CVES[0], CVES[3]}
    add(CVES[4])
    if command == "--restore-once":
        assert scheduler.main([command, str(older)]) == 0 and CVES[4] in cves()     # sonraki açılış


def _deny(monkeypatch, name):
    def fail(*a, **k):
        raise OSError("disk hatası")
    monkeypatch.setattr(*name, fail)


def test_failure_after_replace_does_not_fail_the_command(home, monkeypatch, caplog):
    """İşaret dosyası yazılamasa da "bu yedek yüklendi" bilgisi yeni veritabanının içindedir: ikinci kez yüklenmez."""
    first = backup.make_backup(datetime(2026, 12, 1, tzinfo=timezone.utc))
    backup.restore(first, once=True)
    add(CVES[1])
    saved = backup.make_backup(datetime(2026, 12, 2, tzinfo=timezone.utc))
    real = db.write_private
    with monkeypatch.context() as m:
        m.setattr(db, "write_private", lambda path, data: 1 / 0 if path.name != ".restored" else _raise_os())
        _deny(m, (backup, "_prune_safety_copies"))
        assert scheduler.main(["--restore-once", str(saved)]) == 0
        assert caplog.text.count("disk hatası") == 2 and not (home / ".restored").exists()
        add(CVES[2])
        assert backup.restore(saved, once=True) is None                 # işaret hâlâ yazılamıyor
    assert db.write_private is real and backup.restore(saved, once=True) is None and CVES[2] in cves()
    assert json.loads((home / ".restored").read_text())["file"] == saved.name       # ilk fırsatta yazılır
    assert backup.restore(first, once=True) == db.DB_PATH               # başka dosya yine yüklenir


def _raise_os():
    raise OSError("disk hatası")


def test_restored_record_survives_other_restores_and_backups(home):
    other = backup.make_backup(datetime(2026, 12, 1, tzinfo=timezone.utc))
    saved = backup.make_backup()
    backup.restore(saved, once=True)
    (home / ".restored").unlink()
    add(CVES[1])
    backup.make_backup()                                                # aynı gün, aynı ad, başka boyut
    (home / ".restored").unlink(missing_ok=True)
    assert backup.restore(saved, once=True) is None and CVES[1] in cves()
    (home / ".restored").unlink()
    backup.restore(other)                                               # başlatma komutunda saved duruyor
    add(CVES[2])
    assert backup.restore(saved, once=True) is None and cves() == {CVES[0], CVES[2]}


@pytest.mark.parametrize("once", [False, True])
def test_stale_marker_file_does_not_beat_a_newer_record(home, monkeypatch, once):
    """`.restored` ne yazılabildi ne silinebildi: eski dosyayı gösterir. Son geri yükleme veritabanındaki kayıttır."""
    first = backup.make_backup(datetime(2026, 12, 1, tzinfo=timezone.utc))
    add(CVES[1])
    second = backup.make_backup(datetime(2026, 12, 2, tzinfo=timezone.utc))
    backup.restore(first, once=True)
    stale = (home / ".restored").read_text()
    monkeypatch.setattr(db, "now", lambda: "2099-01-01T00:00:00Z")
    backup.restore(second, once=True)
    (home / ".restored").write_text(stale)
    add(CVES[2])
    if once:                                                            # eski dosya "zaten yüklü" sayılmaz
        assert backup.restore(first, once=True) == db.DB_PATH and cves() == {CVES[0]}
    else:                                                               # elle yükleme son kaydı taşır, eskisini değil
        backup.restore(first)
        (home / ".restored").write_text(stale)
        assert backup.restore(second, once=True) is None and cves() == {CVES[0]}
        assert json.loads((home / ".restored").read_text())["file"] == second.name


LOCKED = textwrap.dedent("""
    import sqlite3, sys
    from core import backup, db
    backup.LOCK_WAIT = 0.5
    def lock(path):
        conn = sqlite3.connect(path, isolation_level=None)
        conn.execute("PRAGMA locking_mode=EXCLUSIVE")
        conn.execute("BEGIN EXCLUSIVE")
        return conn
    real = backup._safety_copy
    def lock_then_copy(target, copying):
        holder = lock(target)
        try:
            return real(target, copying)
        finally:
            holder.close()
    path, command, when = sys.argv[1:]
    if when == "copy":                # kayıt okunduktan sonra
        backup._safety_copy = lock_then_copy
    else:
        holder = lock(db.DB_PATH)
    try:
        print("sonuç", backup.restore(path, once=command == "once"))
    except RuntimeError as e:
        print(e)
""")


def _restore_locked(home, saved, command, when="start"):
    return subprocess.run([sys.executable, "-c", LOCKED, str(saved), command, when], env=_env(home), capture_output=True,
                          text=True, timeout=20).stdout


def test_locked_database_is_not_a_missing_record(home):
    saved = backup.make_backup()
    backup.restore(saved, once=True)
    add(CVES[1])
    before = copies(home)
    assert "sonuç None" in _restore_locked(home, saved, "once")         # işaret dosyası yeter: atlamak veri kaybettirmez
    (home / ".restored").unlink()
    for command in ("once", "manual"):
        assert "başka bir süreç" in _restore_locked(home, saved, command)
    assert cves() == {CVES[0], CVES[1]} and leftovers(home) == [] and copies(home) == before
    assert backup.restore(saved, once=True) is None


def test_safety_copy_does_not_wait_forever_for_a_lock(home):
    saved = backup.make_backup()
    add(CVES[1])
    assert "başka bir süreç" in _restore_locked(home, saved, "manual", when="copy")
    assert cves() == {CVES[0], CVES[1]} and leftovers(home) == [] and copies(home) == []


def test_locked_record_does_not_fail_a_backup(home, monkeypatch, caplog):
    def fail(target):
        raise RuntimeError(backup.IN_USE)
    monkeypatch.setattr(backup, "_read_record", fail)
    assert backup.make_backup().exists() and "geri yükleme kaydı okunamadı" in caplog.text


def test_deleted_database_is_restored_again(home):
    saved = backup.make_backup()
    backup.restore(saved, once=True)
    db.DB_PATH.unlink()
    assert backup.restore(saved, once=True) == db.DB_PATH and cves() == {CVES[0]}


def test_already_restored_needs_no_owner(home, monkeypatch):
    saved = backup.make_backup()
    backup.restore(saved, once=True)
    monkeypatch.setattr(os, "geteuid", lambda: home.stat().st_uid + 1)
    assert backup.restore(saved, once=True) is None


def test_symlinked_database_target_is_restored(home, tmp_path):
    saved = backup.make_backup()
    add(CVES[1])
    disk = tmp_path / "disk"
    disk.mkdir()
    os.replace(db.DB_PATH, disk / "asil.db")
    db.DB_PATH.symlink_to(disk / "asil.db")
    backup.restore(saved)
    assert db.DB_PATH.is_symlink() and cves(disk / "asil.db") == cves() == {CVES[0]}
    assert [cves(f) for f in disk.glob("asil.db.before-restore-*")] == [{CVES[0], CVES[1]}]


# ---------------- Süreçler arası kilit ----------------

HOLD = textwrap.dedent("""
    import sys, time
    from core import scanner
    lock = scanner.in_use_lock() if sys.argv[1] == "in-use" else scanner.ScanLock()
    assert lock.held or lock.acquire()
    print("tamam", flush=True)
    time.sleep(60)
""")


@pytest.fixture
def other_process(home):
    started = []

    def start(what):
        p = subprocess.Popen([sys.executable, "-c", HOLD, what], env=_env(home), stdout=subprocess.PIPE, text=True)
        started.append(p)
        assert p.stdout.readline() == "tamam\n"
        return p
    yield start
    for p in started:
        p.kill()
        p.wait()
        p.stdout.close()


class Fresh(Collector):
    """Her turda sıradaki CVE'ye aktif sömürü kanıtı verir."""
    name, label, snapshot, interval_minutes = "fresh", "Fresh", False, 0
    down = False

    def __init__(self, numbers):
        self.numbers = iter(numbers)

    def collect(self):
        if self.down:
            raise ConnectionError("ağ yok")
        yield {"cve": CVES[next(self.numbers)], "kind": "active", "url": "https://x/1", "source_date": db.now()[:10]}


def test_second_process_cannot_scan(home, other_process, monkeypatch, capsys):
    holder, s = other_process("scan"), Scanner([Fresh([1])])
    assert s.scan(force=True) is None and s.generation == 0 and not s.running
    monkeypatch.setattr(scheduler, "ALL", [])
    assert scheduler.main(["--once"]) == 1
    assert "tarıyor" in capsys.readouterr().err
    cli = subprocess.run([sys.executable, str(ROOT / "scheduler.py"), "--once", "--only", "cisa_kev"], env=_env(home),
                         capture_output=True, text=True)
    assert cli.returncode == 1 and "tarıyor" in cli.stderr and "Traceback" not in cli.stderr
    holder.kill()                                                       # ölen süreç kilidi bırakır
    holder.wait()
    assert s.scan(force=True)[0]["status"] == "ok"


def test_skipped_round_is_not_success(home, monkeypatch):
    s = Scanner([])
    s.consecutive_failures, s._force = 2, True
    monkeypatch.setattr(s, "scan", lambda **kw: None)
    monkeypatch.setattr(s, "_maybe_backup", lambda: None)
    monkeypatch.setattr(s, "_maybe_maintain", lambda: None)
    monkeypatch.setattr(s._wake, "wait", lambda t: s._stop.set())
    s.loop()
    assert s.consecutive_failures == 2 and s._force                     # kesinti bitmiş sayılmaz, elle tarama unutulmaz


def test_restore_refused_while_running(home, other_process, capsys):
    saved = backup.make_backup()
    add(CVES[1])
    for what in ("in-use", "scan"):
        p = other_process(what)
        assert scheduler.main(["--restore", str(saved)]) == 1
        err = capsys.readouterr().err
        assert "durdurun" in err and "systemctl stop heimdal" in err and cves() == {CVES[0], CVES[1]}
        assert scheduler.main(["--backup-now"]) == 0                    # yedek almak serbest
        p.kill()
        p.wait()
    assert scheduler.main(["--restore", str(saved)]) == 0


def test_nothing_starts_during_restore(home, capsys):
    lock = scanner_mod.in_use_lock(exclusive=True)
    assert lock.acquire()
    for args in (["--once"], ["--backup-now"], []):
        assert scheduler.main(args) == 1 and "geri yükleme sürüyor" in capsys.readouterr().err
    with pytest.raises(RuntimeError):
        scanner_mod.in_use_lock(wait=0.1)
    lock.release()
    a, b = scanner_mod.in_use_lock(), scanner_mod.in_use_lock()         # sunucu ve komut satırı yan yana çalışır
    assert a.held and b.held


def test_api_holds_the_lock(home, monkeypatch):
    pytest.importorskip("httpx2")
    from fastapi.testclient import TestClient
    from tests.test_public_mode import _load
    monkeypatch.setattr(db, "DB_PATH", home / "heimdal.db")
    m = _load(monkeypatch, home, HEIMDAL_PUBLIC="0")
    monkeypatch.setattr(db, "DB_PATH", home / "heimdal.db")
    saved = backup.make_backup()
    with TestClient(m.app) as c:
        with pytest.raises(RuntimeError, match="durdurun"):
            backup.restore(saved)
        assert c.get("/api/health").status_code == 200
        backup.make_backup()


def test_without_fcntl_works_as_before(home, monkeypatch, caplog):
    monkeypatch.setattr(scanner_mod, "fcntl", None)
    monkeypatch.setattr(scanner_mod.ScanLock, "_unsupported_logged", False)
    saved = backup.make_backup()
    assert Scanner([Fresh([1])]).scan(force=True) is not None
    assert backup.restore(saved) and caplog.text.count("dosya kilidi kullanılamıyor") == 1


@pytest.mark.parametrize("args,work", [([], "loop"), (["--once"], "scan")])
def test_scheduler_starts_watchdog(home, monkeypatch, args, work):
    calls = []
    monkeypatch.setattr(Scanner, "start_watchdog", lambda self: calls.append("watchdog"))
    monkeypatch.setattr(Scanner, work, lambda self, **kw: calls.append(work) or [])
    assert scheduler.main(args) == 0 and calls == ["watchdog", work]


@pytest.mark.parametrize("error", [PermissionError(13, "izin yok"), OSError(9, "EBADF")])
def test_unusable_lock_file_does_not_stop_scanning(home, monkeypatch, caplog, error):
    def acquire(self, wait=0):
        raise error
    monkeypatch.setattr(scanner_mod.ScanLock, "acquire", acquire)
    monkeypatch.setattr(scanner_mod.ScanLock, "_unsupported_logged", False)
    s = Scanner([Fresh([1, 2])])
    assert [s.scan(force=True)[0]["status"] for _ in range(2)] == ["ok", "ok"]
    assert caplog.text.count("dosya kilidi kullanılamıyor") == 1
    with pytest.raises(OSError):
        backup.restore(backup_file(home))                               # geri yükleme kilitsiz yapılmaz


def backup_file(home):
    f = home / "x.db"
    conn = sqlite3.connect(f)
    db.connect().backup(conn)
    conn.close()
    return f


# ---------------- Sessiz ilk tur ----------------

@pytest.fixture
def sent(monkeypatch):
    """Telegram'a verilen CVE'ler; gerçek gönderim yok."""
    out = []
    monkeypatch.setattr(telegram, "queue_events", lambda events, conn: out.extend(e["cve_id"] for e in events) or 0)
    monkeypatch.setattr(telegram, "flush", lambda conn: 0)
    return out


def notified(cve):
    conn = db.connect()
    try:
        return [r[0] for r in conn.execute("SELECT notified FROM events WHERE cve_id = ? AND kind = 'level'", (cve,))]
    finally:
        conn.close()


def pending(cve, **ago):
    conn = db.connect()
    db.ensure_vuln(conn, cve)
    at = (datetime.now(timezone.utc) - timedelta(**ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute("INSERT INTO events(cve_id, old_level, new_level, at) VALUES (?, 0, 3, ?)", (cve, at))
    conn.commit()
    conn.close()


def seen_before(*names):
    """Kaynak daha önce çalışmış: kendi ilk çalıştırma sessizliği karışmasın."""
    conn = db.connect()
    for name in names:
        db.set_source_state(conn, name, "ok")
    conn.commit()
    conn.close()


def test_first_round_after_restore_is_silent(home, sent, monkeypatch):
    seen_before("fresh")
    backup.restore(backup.make_backup())
    assert markers() == {"silent-round"}
    s = Scanner([Fresh([1, 2])])
    s.scan(force=True)
    assert notified(CVES[1]) == [1] and sent == [] and markers() == set()
    monkeypatch.setattr(s, "_dispatch", lambda conn: {"status": "ok"})
    s.scan(force=True)
    assert notified(CVES[2]) == [0]


def test_silence_covers_every_dispatch_but_not_pending_events(home, sent):
    """Yavaş kaynaktan önceki gönderim de sessizdir. Yedekte bekleyen taze bildirim gider, bayat olan gitmez."""
    class Slow(Fresh):
        name, slow = "slow", True
    seen_before("fresh", "slow")
    pending(CVES[6], seconds=0)
    pending(CVES[7], hours=30)
    backup.restore(backup.make_backup())
    Scanner([Fresh([1]), Slow([2]), Fresh([3])]).scan(force=True)
    assert sent == [CVES[6]]
    assert [notified(CVES[n]) for n in (1, 2, 3, 6, 7)] == [[1]] * 5 and markers() == set()


def test_silent_round_reads_sources_that_are_not_due(home, sent):
    """Yedekten sonra bildirdiği olayı sırası sonra gelen kaynak ikinci turda yeniden bildirmesin."""
    class Hourly(Fresh):
        name, interval_minutes = "hourly", 60
    seen_before("fresh", "hourly")
    backup.restore(backup.make_backup())
    s = Scanner([Fresh([1, 3]), Hourly([2])])
    s.scan()
    assert notified(CVES[2]) == [1] and sent == [] and markers() == set()
    s.scan()                                                            # sonrası olağan: yalnızca sırası gelen
    assert sent == [CVES[3]]


def test_killed_round_does_not_end_silence(home, sent, monkeypatch):
    seen_before("fresh")
    backup.restore(backup.make_backup())
    s = Scanner([Fresh([1])])
    monkeypatch.setattr(s, "_unmark", lambda *a: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        s.scan(force=True)
    assert notified(CVES[1]) == [0] and "silent-round" in markers()     # olay yazıldı, tur kesildi
    Scanner([Fresh([2])]).scan(force=True)
    assert sent == [] and notified(CVES[1]) == notified(CVES[2]) == [1] and markers() == set()


def test_outage_and_partial_scan_do_not_use_up_silence(home, sent):
    class Off(Fresh):
        name = "off"

        def disabled_reason(self):
            return "token yok"
    seen_before("fresh")
    backup.restore(backup.make_backup())
    c = Fresh([1, 2, 3])
    c.down = True
    Scanner([c, Off([])]).scan(force=True)
    assert "silent-round" in markers()
    c.down = False
    Scanner([c], partial=True).scan(force=True)
    Scanner([]).scan(force=True)                                        # sırası gelen kaynak yok
    assert "silent-round" in markers() and sent == []
    Scanner([c]).scan(force=True)
    assert markers() == set() and sent == []
    Scanner([c]).scan(force=True)
    assert sent == [CVES[3]]


def test_vapid_key_roundtrip_is_same_identity(home):
    public = notifier.public_key()
    saved = backup.make_backup()
    notifier.KEY_PATH.unlink()
    backup.restore(saved)
    assert notifier.public_key() == public and Vapid.from_file(str(notifier.KEY_PATH))
