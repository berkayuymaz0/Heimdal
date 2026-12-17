"""Tarama motoru: her SCAN_INTERVAL saniyede (varsayılan 300 = 5 dk) bir tarama döngüsü.

Bir döngüde her kaynak kendi `interval_minutes` süresi dolmuşsa çalışır. Değişmeyen büyük
dosyalar ETag sayesinde indirilmez. Manuel tarama (`force=True`) tüm kaynakları hemen çalıştırır.
Döngü bitince yeni seviye yükselmeleri için Web Push bildirimleri gönderilir.
"""
import logging
import os
import threading
import time
from datetime import datetime, timezone

from core import db

log = logging.getLogger("heimdal")
SCAN_INTERVAL = int(os.environ.get("HEIMDAL_SCAN_INTERVAL", "300"))


def _iso(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ts else None


class Scanner:
    def __init__(self, collectors, interval: int = SCAN_INTERVAL):
        self.collectors = collectors
        self.interval = interval
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._force = False
        self._stop = threading.Event()
        self.running = False
        self.current: str | None = None
        self.last_started: float | None = None
        self.last_finished: float | None = None
        self.next_at: float | None = None
        self.last_results: list[dict] = []
        self.last_trigger: str | None = None

    # -- durum --
    def status(self) -> dict:
        return {
            "running": self.running, "current": self.current, "trigger": self.last_trigger,
            "last_started": _iso(self.last_started), "last_finished": _iso(self.last_finished),
            "next_at": _iso(self.next_at), "interval_seconds": self.interval,
            "results": self.last_results,
        }

    def _due(self, conn, c) -> bool:
        r = conn.execute("SELECT last_run FROM source_state WHERE source = ?", (c.name,)).fetchone()
        if not r or not r["last_run"]:
            return True
        last = datetime.strptime(r["last_run"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        return time.time() - last >= c.interval_minutes * 60 - 5

    # -- tarama --
    def scan(self, force: bool = False, trigger: str = "otomatik") -> list[dict] | None:
        if not self._lock.acquire(blocking=False):
            return None  # zaten çalışıyor
        try:
            self.running, self.last_trigger = True, trigger
            self.last_started = time.time()
            results = []
            conn = db.connect()
            try:
                for c in self.collectors:
                    if not force and not self._due(conn, c):
                        continue
                    self.current = c.label
                    try:
                        results.append(c.run(conn))
                    except Exception as e:  # bir kaynak tüm döngüyü durdurmasın
                        log.exception("%s beklenmeyen hata", c.name)
                        results.append({"source": c.name, "status": "error", "error": str(e)})
                self.current = "bildirimler"
                try:
                    from core import notifier
                    results.append({"source": "push", **notifier.dispatch(conn)})
                except Exception as e:
                    log.exception("bildirim gönderimi başarısız")
                    results.append({"source": "push", "status": "error", "error": str(e)})
            finally:
                conn.close()
            self.last_results = results
            return results
        finally:
            self.running, self.current = False, None
            self.last_finished = time.time()
            self._lock.release()

    def trigger(self) -> bool:
        """Manuel tarama ister; zaten çalışıyorsa False."""
        if self.running:
            return False
        self._force = True
        self._wake.set()
        return True

    def loop(self):
        while not self._stop.is_set():
            force, self._force = self._force, False
            self.scan(force=force, trigger="manuel" if force else "otomatik")
            self.next_at = time.time() + self.interval
            self._wake.wait(self.interval)
            self._wake.clear()

    def start(self):
        threading.Thread(target=self.loop, name="heimdal-scanner", daemon=True).start()

    def stop(self):
        self._stop.set()
        self._wake.set()
