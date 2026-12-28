"""Tarama motoru: her SCAN_INTERVAL saniyede (varsayılan 300 = 5 dk) bir tarama döngüsü.

Bir döngüde her kaynak kendi `interval_minutes` süresi dolmuşsa çalışır. Değişmeyen büyük
dosyalar ETag sayesinde indirilmez. Manuel tarama (`force=True`) tüm kaynakları hemen çalıştırır.

Bildirimler (Web Push, Telegram) yavaş kaynaklardan önce ve tur bitince gönderilir; arada yalnızca yeni bir aktif sömürü
(E3) varsa. Çalışan kaynak veritabanında işaretlenir: süreç o kaynakta takılıp yeniden başlarsa o kaynak bir kez en sona
alınır, diğerleri ve bildirimler onu beklemez.
"""
import logging
import os
import threading
import time
from datetime import datetime, timezone

from core import db

log = logging.getLogger("heimdal")
SCAN_INTERVAL = int(os.environ.get("HEIMDAL_SCAN_INTERVAL", "300"))
STALL_SECONDS = int(os.environ.get("HEIMDAL_STALL_MINUTES", "60")) * 60       # sağlık: tarama takıldı sayılır
WATCHDOG_SECONDS = int(os.environ.get("HEIMDAL_WATCHDOG_MINUTES", "90")) * 60  # süreç kapatılıp yeniden başlatılır
MAX_BACKOFF = 1800
MIN_WAIT = 30                  # tur, tarama aralığından uzun sürse de sonrakinden önce bu kadar beklenir (sn)
MARK_KEEP_DAYS = 1             # çalışmayacak bir kaynağın 'running:' işareti bu kadar gün sonra silinir
ERROR_RETRY_MINUTES = 60
UPKEEP_RETRY_SECONDS = 3600    # başarısız yedek ve bakım en sık bu aralıkla yeniden denenir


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
        self.last_error: str | None = None
        self.last_error_at: float | None = None
        self.consecutive_failures = 0
        self.thread: threading.Thread | None = None
        self.backup_error: str | None = None
        self.maintenance_error: str | None = None
        self._backup_retry_at = self._maintenance_retry_at = 0.0     # time.monotonic()
        self._ran: dict[str, tuple[float, float]] = {}     # kaynak -> (çalıştığı turun başı, bittiği an)
        self._retry_errors = False   # kesinti yeni bitti: hatalı kaynaklar sıralarını beklemeden denenir
        self.generation = 0          # her tamamlanan taramada artar (API önbelleği bunu anahtar olarak kullanır)

    # -- durum --
    def status(self) -> dict:
        return {
            "running": self.running, "current": self.current, "trigger": self.last_trigger,
            "last_started": _iso(self.last_started), "last_finished": _iso(self.last_finished),
            "next_at": _iso(self.next_at), "interval_seconds": self.interval,
            "results": self.last_results, "last_error": self.last_error, "last_error_at": _iso(self.last_error_at),
            "consecutive_failures": self.consecutive_failures,
            "thread_alive": bool(self.thread and self.thread.is_alive()),
        }

    def running_seconds(self) -> float:
        return time.time() - self.last_started if self.running and self.last_started else 0.0

    def health(self, detail: bool = True) -> tuple[bool, list[str]]:
        """(sağlıklı mı, sorunlar). Arka plan motoru kapalıysa (HEIMDAL_SCANNER=0) yalnızca API kontrol edilir."""
        problems = [text for _, text in self.issues(detail)]
        return not problems, problems

    def issues(self, detail: bool = True) -> list[tuple[str, str]]:
        """Motorun sorunları: (değişmeyen anahtar, metin).
        detail=False: herkese açık yanıt için, ham hata metni olmadan (metin günlüğe zaten yazıldı)."""
        out = []
        if self.thread is not None and not self.thread.is_alive() and not self._stop.is_set():
            out.append(("scan_dead", "tarama iş parçacığı durmuş"))
        if self.running_seconds() > STALL_SECONDS:
            out.append(("scan_stalled", f"tarama {int(self.running_seconds() // 60)} dakikadır sürüyor"))
        if self.consecutive_failures >= 3:
            out.append(("scan_failures", f"art arda {self.consecutive_failures} tarama başarısız"
                        + (f": {self.last_error}" if detail else "")))
        return out

    def _due(self, conn, c) -> bool:
        r = conn.execute("SELECT last_run, status FROM source_state WHERE source = ?", (c.name,)).fetchone()
        if not r or not r["last_run"]:
            return True
        last = datetime.strptime(r["last_run"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        # Aralık, kaynağın bittiği andan değil çalıştığı turun başından sayılır (turlar da öyle zamanlanır): yoksa turun
        # sonunda biten 5 dakikalık kaynak bir sonraki turda "zamanı gelmedi" diye atlanırdı
        round_start, finished = self._ran.get(c.name, (last, 0))
        if last <= finished:
            last = min(last, round_start)
        if r["status"] == "error" and self._retry_errors:
            return True
        # Hata alan seyrek kaynak (haftalık arşiv, 12 saatlik liste) bir sonraki periyodu beklemeden saatte bir denenir
        interval = min(c.interval_minutes, ERROR_RETRY_MINUTES) if r["status"] == "error" else c.interval_minutes
        return time.time() - last >= interval * 60 - 5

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
                from core import notifier
                notifier.start_round()
                due = [c for c in self.collectors if force or self._due(conn, c)]
                self._retry_errors = False
                due, interrupted = self._order(conn, due)
                sent = []            # bu turdaki gönderimlerin sonuçları
                for c in due:
                    # Takılabilecek kaynaktan önce bekleyen bildirimler gider; sonrakilerden önce yalnızca E3 varsa
                    if (c.slow or c.name in interrupted) and (not sent or self._urgent_pending(conn)):
                        self._prepare_dispatch(conn)
                        sent.append(self._dispatch(conn))
                    self.current = c.label
                    self._mark_running(conn, c)
                    try:
                        results.append(c.run(conn))
                    except Exception as e:  # bir kaynak tüm döngüyü durdurmasın
                        log.exception("%s beklenmeyen hata", c.name)
                        self._record_failure(conn, c, e)
                        results.append({"source": c.name, "status": "error", "error": str(e)})
                    self._ran[c.name] = self.last_started, time.time()
                    self._unmark(conn, c)
                self._track_first_errors(conn)
                notifier.last_dispatch()
                sent.append(self._dispatch(conn))
                results.append({"source": "push", **self._total(sent)})
            finally:
                try:
                    notifier.finish_round(conn)
                except Exception:       # yalnızca başarısız gönderim sayacı eksik kalır
                    conn.rollback()
                    log.exception("push gönderim sayaçları yazılamadı")
                conn.close()
            self.last_results = results
            return results
        finally:
            self.running, self.current = False, None
            self.last_finished = time.time()
            self.generation += 1
            self._lock.release()

    @staticmethod
    def round_failed(results: list[dict] | None) -> bool:
        """Çalışan kaynakların hepsi hata mı verdi (ör. ağ yok)? Kapalı kaynak ve ağdan hiç yanıt almadan biten ("idle": sorulacak
        bir şeyi yoktu) sayılmaz: ağın çalıştığını göstermezler. 304 ("unchanged") başarıdır."""
        ran = [r for r in results or [] if r["source"] != "push" and r["status"] != "disabled" and not r.get("idle")]
        return bool(ran) and all(r["status"] == "error" for r in ran)

    # -- tur içindeki gönderimler --
    def _dispatch(self, conn) -> dict:
        from core import notifier
        self.current = "bildirimler"
        try:
            return notifier.dispatch(conn)
        except Exception as e:
            conn.rollback()
            log.exception("bildirim gönderimi başarısız")
            return {"status": "error", "error": str(e)}

    @staticmethod
    def _total(sent: list[dict]) -> dict:
        """Turdaki gönderimlerin toplamı; biri hata verdiyse hata."""
        out = {**sent[-1], **next((s for s in sent if s["status"] == "error"), {})}
        for key in ("events", "stale", "sent", "telegram"):
            if any(key in s for s in sent):
                out[key] = sum(s.get(key, 0) for s in sent)
        return out

    def _prepare_dispatch(self, conn) -> None:
        self.current = "bildirimler"
        for c in self.collectors:
            try:
                c.before_dispatch(conn)
            except Exception:       # metin eksik kalır, bildirim yine gider
                conn.rollback()
                log.exception("%s: bildirimler için hazırlık yapılamadı", c.name)

    @staticmethod
    def _urgent_pending(conn) -> bool:
        return conn.execute("SELECT 1 FROM events WHERE notified = 0 AND new_level = 3 LIMIT 1").fetchone() is not None

    # -- çalışan kaynağın işareti: feed_items('heimdal', 'running:<kaynak>') --
    def _order(self, conn, due: list) -> tuple[list, set[str]]:
        """(çalışma sırası, önceki süreçte yarıda kalan kaynaklar). Yarıda kalanlar en sona alınır, aralarında en son
        kesilen en sondadır. İşaretleri kaynak bu kez bitince silinir; bu tur çalışmayacakların eski işareti burada."""
        marks = {r[0].removeprefix("running:"): r[1] for r in conn.execute(
            "SELECT item_key, seen_at FROM feed_items WHERE source = 'heimdal' AND item_key LIKE 'running:%'")}
        interrupted = {c.name for c in due if c.name in marks}
        if interrupted:
            log.warning("önceki tur şu kaynaklarda kesilmiş, en sona alındı: %s", ", ".join(sorted(interrupted)))
        old = _iso(time.time() - MARK_KEEP_DAYS * 86400)
        self._write_marks(conn, "DELETE FROM feed_items WHERE source = 'heimdal' AND item_key = ?",
                          [(f"running:{name}",) for name, at in marks.items() if name not in interrupted and at < old])
        return sorted(due, key=lambda c: marks.get(c.name, "")), interrupted

    def _mark_running(self, conn, c) -> None:
        self._write_marks(conn, "INSERT OR REPLACE INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', ?, ?)",
                          [(f"running:{c.name}", db.now())])

    def _unmark(self, conn, c) -> None:
        self._write_marks(conn, "DELETE FROM feed_items WHERE source = 'heimdal' AND item_key = ?", [(f"running:{c.name}",)])

    @staticmethod
    def _write_marks(conn, sql: str, rows: list[tuple]) -> None:
        if not rows:
            return
        try:
            conn.executemany(sql, rows)
            conn.commit()
        except Exception:  # yalnızca sıralama bilgisi: kaynak yine çalışsın
            conn.rollback()
            log.exception("çalışan kaynak işareti yazılamadı")

    def _record_failure(self, conn, c, e: Exception) -> None:
        """run()'ı ezen kaynağın yarım yazdıklarını geri alır ve hatayı kaynak durumuna kaydeder."""
        try:
            conn.rollback()
            db.set_source_state(conn, c.name, "error", message=str(e)[:500])
            conn.commit()
        except Exception:  # durum yazılamasa da diğer kaynaklar, temiz bir bağlantıyla çalışsın
            conn.rollback()
            log.exception("%s: hata durumu kaydedilemedi", c.name)

    def _track_first_errors(self, conn) -> None:
        """Hiç başarılı olmamış kaynağın ilk hata zamanını saklar (sağlık uyarısı bir gün sonra çıkar); kaynak
        çalışınca ya da kapatılınca siler."""
        try:
            conn.execute("INSERT OR IGNORE INTO feed_items(source, item_key, seen_at) SELECT 'heimdal', 'first_error:' || source, ?"
                         " FROM source_state WHERE status = 'error' AND last_ok IS NULL", (db.now(),))
            conn.execute("DELETE FROM feed_items WHERE source = 'heimdal' AND item_key IN (SELECT 'first_error:' || source"
                         " FROM source_state WHERE status = 'disabled' OR last_ok IS NOT NULL)")
            conn.commit()
        except Exception:  # yalnızca uyarı gecikir; bildirimler yine gitsin
            conn.rollback()
            log.exception("kaynakların ilk hata zamanı kaydedilemedi")

    def trigger(self) -> bool:
        """Manuel tarama ister; zaten çalışıyorsa False."""
        if self.running:
            return False
        self._force = True
        self._wake.set()
        return True

    def _repair_levels(self) -> None:
        """Açılışta bir kez: önceki süreç tur ortasında kesildiyse seviyeler kanıtla eşitlenir."""
        from core import exploitability
        try:
            conn = db.connect()
            try:
                exploitability.repair_levels(conn)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        except Exception:  # onarılamasa da tarama başlasın; günlük bakım yeniden dener
            log.exception("açılışta seviye onarımı yapılamadı")

    def loop(self):
        self._repair_levels()
        while not self._stop.is_set():
            force, self._force = self._force, False
            started = time.monotonic()
            try:
                res = self.scan(force=force, trigger="manuel" if force else "otomatik")
                if self.round_failed(res):
                    raise RuntimeError("tüm kaynaklar hata verdi: " + next(
                        r.get("error") or "" for r in res if r["status"] == "error")[:200])
                self._retry_errors = self.consecutive_failures > 0
                self.consecutive_failures = 0
                self._maybe_backup()
                self._maybe_maintain()
            except Exception as e:  # iş parçacığı asla ölmesin (ör. veritabanı kilitli, disk dolu)
                log.exception("tarama turu başarısız")
                self.consecutive_failures += 1
                self.last_error, self.last_error_at = f"{type(e).__name__}: {e}"[:500], time.time()
            # Art arda hatalarda aralık uzar: 5, 10, 20, en fazla 30 dk. Tur başlangıcından sayılır: uzun tur sonrakini geciktirmez
            period = min(MAX_BACKOFF, self.interval * 2 ** max(0, self.consecutive_failures - 1))
            wait = max(MIN_WAIT, period - (time.monotonic() - started))
            self.next_at = time.time() + wait
            self._wake.wait(wait)
            self._wake.clear()

    def _maybe_backup(self):
        """Günlük yedek; hatası taramayı durdurmaz, sağlık bilgisinde görünür ve saatte bir yeniden denenir."""
        from core import backup
        if time.monotonic() < self._backup_retry_at:
            return
        try:
            backup.backup_if_due()
            self.backup_error = None
        except Exception as e:
            log.exception("yedek alınamadı")
            self.backup_error = f"{type(e).__name__}: {e}"[:300]
            self._backup_retry_at = time.monotonic() + UPKEEP_RETRY_SECONDS

    def _maybe_maintain(self):
        """Günlük veritabanı bakımı (core/maintenance.py); hatası taramayı durdurmaz, sağlık bilgisinde görünür."""
        from core import maintenance
        if time.monotonic() < self._maintenance_retry_at:
            return
        try:
            conn = db.connect()
            try:
                # None: zamanı gelmedi. Bakım yarıda kaldıysa (ör. VACUUM) hata, sonraki bakım bitene kadar geçerlidir
                if maintenance.run_if_due(conn) is not None:
                    self.maintenance_error = None
            finally:
                conn.close()
        except Exception as e:
            log.exception("veritabanı bakımı yapılamadı")
            self.maintenance_error = f"{type(e).__name__}: {e}"[:300]
            self._maintenance_retry_at = time.monotonic() + UPKEEP_RETRY_SECONDS

    def _watchdog(self, exit_fn=os._exit, check_every: float = 60):
        """Bir tarama WATCHDOG_SECONDS'u aşarsa süreci kapatır; Railway (restartPolicyType: ALWAYS) yeniden başlatır.
        Kesilen kaynak sonraki turda en sona alınır (_order).
        Python iş parçacıkları dışarıdan durdurulamadığı için takılan bir isteği kurtarmanın tek güvenli yolu budur."""
        while not self._stop.wait(check_every):
            if self.running_seconds() > WATCHDOG_SECONDS:
                log.critical("tarama %d dakikadır sürüyor, süreç yeniden başlatılıyor", self.running_seconds() // 60)
                logging.shutdown()
                exit_fn(1)
                return

    def start(self, watchdog: bool = True):
        self.thread = threading.Thread(target=self.loop, name="heimdal-scanner", daemon=True)
        self.thread.start()
        if watchdog:
            threading.Thread(target=self._watchdog, name="heimdal-watchdog", daemon=True).start()

    def stop(self):
        self._stop.set()
        self._wake.set()
