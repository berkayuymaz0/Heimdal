"""Komut satırından tarama (API sunucusu zaten 5 dakikada bir otomatik tarar).

  python scheduler.py --once              tüm kaynakları bir kez çalıştır
  python scheduler.py --once --only cisa_kev nuclei
  python scheduler.py                     API'siz sürekli tarama (HEIMDAL_SCAN_INTERVAL sn, varsayılan 300)
  python scheduler.py --backup-now        veritabanı yedeği al (data/backups/)
  python scheduler.py --restore DOSYA     yedeği geri yükle (sunucu kapalıyken)
"""
import argparse
import logging

from collectors import ALL, BY_NAME
from core.scanner import Scanner

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--only", nargs="*", choices=list(BY_NAME), metavar="KAYNAK",
                    help="kaynak adları: " + ", ".join(BY_NAME))
    ap.add_argument("--enrich-limit", type=int, help="cvelist zenginleştirme üst sınırı")
    ap.add_argument("--backup-now", action="store_true", help="hemen veritabanı yedeği al")
    ap.add_argument("--restore", metavar="DOSYA", help="yedeği geri yükle (sunucu kapalıyken!)")
    a = ap.parse_args()
    if a.backup_now or a.restore:
        from core import backup
        if a.restore:
            print("geri yüklendi:", backup.restore(a.restore))
        else:
            print("yedek:", backup.make_backup())
        raise SystemExit(0)
    collectors = [BY_NAME[n] for n in a.only] if a.only else ALL
    if a.enrich_limit is not None:
        BY_NAME["cvelist"].enrich_limit = a.enrich_limit
    s = Scanner(collectors)
    if a.once:
        for r in s.scan(force=True, trigger="cli") or []:
            print(r)
    else:
        s.loop()
