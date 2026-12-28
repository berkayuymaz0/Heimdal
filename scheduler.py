"""Komut satırından tarama (API sunucusu zaten 5 dakikada bir otomatik tarar).

  python scheduler.py --once              tüm kaynakları bir kez çalıştır
  python scheduler.py --once --only cisa_kev nuclei
  python scheduler.py                     API'siz sürekli tarama (HEIMDAL_SCAN_INTERVAL sn, varsayılan 300)
  python scheduler.py --backup-now        veritabanı yedeği al (data/backups/); sunucu açıkken de çalışır
  python scheduler.py --restore DOSYA     yedeği geri yükle (sunucu kapalıyken)
  python scheduler.py --restore-once DOSYA   aynısı, ama aynı dosyayı ikinci kez geri yüklemez (başlatma komutu için)

Aynı anda tek süreç tarar: sunucu o anda tarıyorsa --once çalışmaz, 1 koduyla çıkar.
"""
import argparse
import logging
import sqlite3
import sys

from collectors import ALL, BY_NAME
from core.scanner import Scanner, in_use_lock


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--only", nargs="*", choices=list(BY_NAME), metavar="KAYNAK",
                    help="kaynak adları: " + ", ".join(BY_NAME))
    ap.add_argument("--enrich-limit", type=int, help="cvelist zenginleştirme üst sınırı")
    job = ap.add_mutually_exclusive_group()
    job.add_argument("--backup-now", action="store_true", help="hemen veritabanı yedeği al")
    job.add_argument("--restore", metavar="DOSYA", help="yedeği geri yükle (sunucu kapalıyken!)")
    job.add_argument("--restore-once", metavar="DOSYA",
                     help="yedeği geri yükle; aynı dosya daha önce böyle geri yüklendiyse bir şey yapma")
    a = ap.parse_args(argv)
    try:
        if a.restore or a.restore_once:
            from core import backup
            done = backup.restore(a.restore or a.restore_once, once=bool(a.restore_once))
            print(f"geri yüklendi: {done}" if done else "bu yedek daha önce geri yüklenmiş, atlandı")
            return 0
        in_use = in_use_lock()      # iş bitene kadar tutulur: bu sırada geri yükleme yapılamaz
    except (RuntimeError, OSError, sqlite3.Error) as e:
        return _fail(e)
    try:
        return _backup_now() if a.backup_now else _scan(a)
    finally:
        in_use.release()


def _fail(why) -> int:
    print(f"hata: {why}", file=sys.stderr)
    return 1


def _backup_now() -> int:
    from core import backup
    try:
        print("yedek:", backup.make_backup())
    except (RuntimeError, OSError, sqlite3.Error) as e:
        return _fail(e)
    return 0


def _scan(a: argparse.Namespace) -> int:
    if a.enrich_limit is not None:
        BY_NAME["cvelist"].enrich_limit = a.enrich_limit
    s = Scanner([BY_NAME[n] for n in a.only] if a.only else ALL, partial=bool(a.only))
    s.start_watchdog()      # takılan komut scan.lock'u sonsuza dek tutmasın
    if a.once:
        results = s.scan(force=True, trigger="cli")
        if results is None:
            return _fail("başka bir Heimdal süreci şu anda tarıyor; bitmesini bekleyin ya da onu durdurup yeniden deneyin")
        for r in results:
            print(r)
        return 0
    s.loop()
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    raise SystemExit(main())
