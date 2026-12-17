"""Komut satırından tarama ve statik site üretimi.

  python scheduler.py --due --export site     süresi dolan kaynakları tara, siteyi site/ klasörüne yaz (GitHub Actions)
  python scheduler.py --once                  tüm kaynakları aralıklarını beklemeden bir kez çalıştır
  python scheduler.py --once --only cisa_kev nuclei
  python scheduler.py --export site           taramadan yalnızca siteyi üret
  python scheduler.py                         sürekli tarama (HEIMDAL_SCAN_INTERVAL sn, varsayılan 300)

Siteyi yerelde görmek için: python -m http.server -d site 8000
"""
import argparse
import logging
import time
from datetime import datetime, timezone

from collectors import ALL, BY_NAME
from core import db
from core.scanner import Scanner

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true", help="tüm kaynakları bir kez çalıştır")
    ap.add_argument("--due", action="store_true", help="yalnızca süresi dolan kaynakları bir kez çalıştır")
    ap.add_argument("--export", metavar="KLASÖR", help="statik siteyi bu klasöre yaz")
    ap.add_argument("--only", nargs="*", choices=list(BY_NAME), metavar="KAYNAK",
                    help="kaynak adları: " + ", ".join(BY_NAME))
    ap.add_argument("--enrich-limit", type=int, help="cvelist zenginleştirme üst sınırı")
    a = ap.parse_args()
    collectors = [BY_NAME[n] for n in a.only] if a.only else ALL
    if a.enrich_limit is not None:
        BY_NAME["cvelist"].enrich_limit = a.enrich_limit
    s = Scanner(collectors)
    scan_info = None
    if a.once or a.due:
        started = time.time()
        results = s.scan(force=a.once, trigger="cli") or []
        for r in results:
            print(r)
        scan_info = {"started": _iso(started), "finished": _iso(time.time()),
                     "ran": [r.get("source") for r in results],
                     "errors": [r.get("source") for r in results if r.get("status") == "error"]}
    if a.export:
        from core.export import export
        print(export(a.export, ALL, scan_info))
        conn = db.connect()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")   # önbelleğe tek dosya olarak kaydedilsin
        conn.close()
    if not (a.once or a.due or a.export):
        s.loop()
