"""Telegram durum mesajı: sistem belirli aralıkla (varsayılan 15 dk) kendini kontrol eder ve gruba yazar.

- Her şey yolundaysa sessiz mesaj (telefon titremez): "✅ Heimdal aktif …". Bu mesajların kesilmesi
  sürecin/sunucunun durduğunu gösterir (süreç ölünce kendi ölümünü bildiremez).
- Sorun çıktığında veya sorun listesi değiştiğinde sesli uyarı, düzelince sesli "düzeldi" mesajı.
- Süreç başlarken bir kez "başlatıldı" mesajı (deploy veya watchdog yeniden başlatması görünür olsun).
Sorunlar /api/health ile aynıdır: tarama motoru arızası ve bayat kaynaklar.
"""
import html
import logging
import threading
from datetime import datetime, timedelta, timezone

from core import db, settings, telegram

log = logging.getLogger("heimdal")
TR = timezone(timedelta(hours=3))   # Türkiye saati (yaz saati uygulaması yok)
STATUS_TR = {"ok": "çalışıyor", "warn": "uyarı", "error": "hata", "disabled": "kapalı"}


def interval_minutes() -> int:
    try:
        return max(0, int(settings.get("TELEGRAM_HEARTBEAT_MINUTES") or 15))
    except ValueError:
        return 15


def _hhmm(iso: str | None) -> str:
    if not iso:
        return "–"
    try:
        dt = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone(TR)
    except ValueError:
        return iso
    return dt.strftime("%H:%M") if dt.date() == datetime.now(TR).date() else dt.strftime("%d.%m %H:%M")


def source_counts() -> dict[str, int]:
    conn = db.connect()
    try:
        out: dict[str, int] = {}
        for r in conn.execute("SELECT status, COUNT(*) FROM source_state GROUP BY status"):
            out[r[0]] = r[1]
        return out
    finally:
        conn.close()


def compose(state: dict, counts: dict[str, int], prev_issues: tuple | None) -> tuple[str | None, bool, tuple]:
    """(mesaj, sessiz mi, sorun anahtarı). prev_issues: önceki turun sorun anahtarı (None: ilk tur)."""
    problems, warnings = list(state.get("problems") or []), list(state.get("warnings") or [])
    issues = tuple(problems + warnings)
    srcs = " · ".join(f"{n} {STATUS_TR.get(s, s)}" for s, n in sorted(counts.items(), key=lambda x: -x[1]))
    tail = f"🕒 Son tarama: <b>{_hhmm(state.get('last_finished'))}</b>" + (f"\n📡 Kaynaklar: {srcs}" if srcs else "")
    if issues:
        body = "\n".join(f"• {html.escape(x)}" for x in issues[:10])
        # Sorun listesi değiştiyse sesli, aynı sorun sürüyorsa sessiz hatırlatma
        head = "⚠️ <b>Heimdal: sorun var</b>" if issues != prev_issues else "⚠️ <b>Heimdal: sorun sürüyor</b>"
        return f"{head}\n<blockquote>{body}</blockquote>\n{tail}", issues == prev_issues, issues
    if prev_issues:
        return f"✅ <b>Heimdal: sorun giderildi</b>\nSistem yeniden normal çalışıyor.\n{tail}", False, issues
    return f"✅ <b>Heimdal aktif</b>\n{tail}", True, issues


def start(health_fn, stop: threading.Event) -> threading.Thread:
    t = threading.Thread(target=loop, args=(health_fn, stop), name="heimdal-heartbeat", daemon=True)
    t.start()
    return t


def loop(health_fn, stop: threading.Event, first_wait: float = 60) -> None:
    prev: tuple | None = None
    announced = False
    # İlk kontrol açılıştan 1 dk sonra: tarama motoru ayağa kalksın
    wait = first_wait
    while not stop.wait(wait):
        mins = interval_minutes()
        wait = max(mins, 1) * 60
        if not telegram.configured() or mins == 0:
            continue
        try:
            if not announced:
                res = telegram.send_text("🔄 Heimdal başlatıldı (deploy veya yeniden başlatma)", silent=True)
                if not res.ok:
                    log.warning("telegram başlatıldı mesajı gönderilemedi: %s", res.reason)
                announced = True
            state = health_fn()
            text, silent, prev = compose(state, source_counts(), prev)
            if text:
                res = telegram.send_text(text, silent=silent)
                if not res.ok:
                    log.warning("telegram durum mesajı gönderilemedi: %s", res.reason)
        except Exception:
            log.exception("durum kontrolü başarısız")
