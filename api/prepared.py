"""İstatistik sayfasının yanıtı istek beklemeden hazırlanır: yavaş bir sunucuda sorgular 5 saniyeyi bulur.

Her taramadan sonra sayfadaki dönemler arka planda yeniden hesaplanır; yenisi bitene kadar önceki sunulur. Hazır yanıt
yoksa (açılışın ilk saniyeleri, sayfada olmayan bir dönem, duran iş parçacığı) istek her zamanki gibi hesaplanır."""
import logging
import threading
import time
from datetime import datetime, timezone

log = logging.getLogger("heimdal.prepared")
PERIODS = (30, 90, 180, 365)     # web/istatistik.html'deki dönem düğmeleri
CHECK_SECONDS = 2
REFRESH_SECONDS = 600            # uzun süren tarama sırasında da bu aralıkla yenilenir
MAX_AGE = 1800                   # bundan eski yanıt sunulmaz


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


class PreparedSeries:
    def __init__(self, build, generation):
        """build(dönemler) -> {dönem: yanıt gövdesi}; generation() -> biten tarama sayısı."""
        self.build, self.generation = build, generation
        self._ready: tuple[str, float, int, dict[str, bytes]] | None = None    # (UTC günü, an, tarama, gövdeler)

    def get(self, days: str | None) -> bytes | None:
        """Hazır yanıt ya da None. Dönem UTC günleriyle sayılır: dünün yanıtı bugün sunulmaz."""
        ready = self._ready
        if ready is None or ready[0] != _today() or time.monotonic() - ready[1] > MAX_AGE:
            return None
        return ready[3].get("90" if days is None else days)

    def refresh(self) -> bool:
        """Gerekiyorsa yeniden hazırlar; hazırladıysa True."""
        day, generation, ready = _today(), self.generation(), self._ready
        if ready and (ready[0], ready[2]) == (day, generation) and time.monotonic() - ready[1] < REFRESH_SECONDS:
            return False
        bodies = self.build(PERIODS)
        self._ready = (day, time.monotonic(), generation, {str(d): body for d, body in bodies.items()})
        return True

    def start(self, stop: threading.Event) -> threading.Thread:
        t = threading.Thread(target=self._loop, args=(stop,), name="heimdal-prepared", daemon=True)
        t.start()
        return t

    def _loop(self, stop: threading.Event) -> None:
        wait = 0
        while not stop.wait(wait):
            wait = CHECK_SECONDS
            try:
                self.refresh()
            except Exception:
                log.exception("istatistik yanıtı hazırlanamadı")
                wait = 60
