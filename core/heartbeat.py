"""Telegram durum mesajı: sistem belirli aralıkla (varsayılan 15 dk) kendini kontrol eder ve gruba yazar.

- Her şey yolundaysa sessiz mesaj (telefon titremez): "✅ Heimdal aktif …". Bu mesajların kesilmesi
  sürecin/sunucunun durduğunu gösterir (süreç ölünce kendi ölümünü bildiremez).
- Yeni bir sorun çıktığında sesli uyarı, hepsi düzelince sesli "giderildi" mesajı. Süren sorun (metnindeki sayı
  değişse de), bildirilmiş tam kesinti sürerken kaynakların bayatlaması ve sorunların bir kısmının düzelmesi sessizdir.
- Süreç başlarken bir kez "başlatıldı" mesajı (deploy veya watchdog yeniden başlatması görünür olsun).
Sorunlar /api/health ile aynıdır (issues): veritabanı, tarama motoru, bayat veya hiç çalışmamış kaynak, yedek, bakım,
disk. Yalnızca Telegram'ın kendi gönderim hatası gruba yazılmaz.
"""
import html
import logging
import re
import threading
from datetime import datetime, timedelta, timezone

from core import db, settings, telegram

log = logging.getLogger("heimdal")
TR = timezone(timedelta(hours=3))   # Türkiye saati (yaz saati uygulaması yok)
STATUS_TR = {"ok": "çalışıyor", "warn": "uyarı", "error": "hata", "disabled": "kapalı"}
MAX_ISSUES = 10     # mesajda yazılan sorun sayısı
_SECRET = re.compile(r"\d{6,}:[\w-]{30,}|(?<=Bearer )[^\s'\"]+")      # Telegram bot token'ı, Authorization başlığı


def _setting(key: str) -> str | None:
    """Ayar; veritabanı okunamıyorsa ortam değişkeni (veritabanı arızası da bildirilebilsin)."""
    try:
        return settings.get(key)
    except Exception:
        return settings.from_env(key)


def interval_minutes() -> int:
    try:
        return max(0, int(_setting("TELEGRAM_HEARTBEAT_MINUTES") or 15))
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
    """Duruma göre kaynak sayısı; veritabanı okunamıyorsa boş (sorunun kendisi health_state'ten gelir)."""
    try:
        conn = db.connect()
        try:
            return {r[0]: r[1] for r in conn.execute("SELECT status, COUNT(*) FROM source_state GROUP BY status")}
        finally:
            conn.close()
    except Exception as e:
        log.warning("durum mesajı: kaynak sayıları okunamadı (%r)", e)
        return {}


def _issue_line(text: str) -> str:
    """Hata metni sorunun nedenini söyler; içine karışmış olabilecek anahtar gizlenir, uzun metin kısaltılır."""
    text = _SECRET.sub("•••", text)
    return "• " + html.escape(text if len(text) <= 300 else text[:299] + "…")


def compose(state: dict, counts: dict[str, int], prev: frozenset | None) -> tuple[str, bool, frozenset]:
    """(mesaj, sessiz mi, sorun anahtarları). prev: gruba en son bildirilen sorunların anahtarları (None: henüz yok).
    Yeni bir sorun ve hepsinin düzelmesi seslidir; süren sorun ve bir kısmının düzelmesi sessiz."""
    prev = prev or frozenset()
    # Telegram'ın kendi hatası gruba yazılmaz: ulaşmıyorsa görünmez, ulaşıyorsa geçmiştir (/api/health'te kalır)
    issues = [i for i in state.get("issues") or [] if i["key"] != "telegram"]
    keys = frozenset(i["key"] for i in issues)
    srcs = " · ".join(f"{n} {STATUS_TR.get(s, s)}" for s, n in sorted(counts.items(), key=lambda x: -x[1]))
    tail = f"🕒 Son tarama: <b>{_hhmm(state.get('last_finished'))}</b>" + (f"\n📡 Kaynaklar: {srcs}" if srcs else "")
    if issues:
        # Tam kesinti bildirildikten sonra kaynakların tek tek bayatlaması onun sonucudur, yeni sorun değildir
        new = {k for k in keys - prev if "scan_failures" not in prev or not k.startswith(("stale:", "never_ok:"))}
        issues.sort(key=lambda i: i["key"] not in new)          # yeni sorun uzun listede kesilmesin
        body = "\n".join(_issue_line(i["text"]) for i in issues[:MAX_ISSUES])
        if len(issues) > MAX_ISSUES:
            body += f"\n… ve {len(issues) - MAX_ISSUES} sorun daha"
        if "db" in keys:    # kaynakların durumu okunamadı: bildirilmiş olanlar unutulmasın
            keys |= {k for k in prev if k.startswith(("stale:", "never_ok:"))}
        head = "⚠️ <b>Heimdal: sorun var</b>" if new else "⚠️ <b>Heimdal: sorun sürüyor</b>"
        return f"{head}\n<blockquote>{body}</blockquote>\n{tail}", not new, keys
    if prev:
        return f"✅ <b>Heimdal: sorun giderildi</b>\nSistem yeniden normal çalışıyor.\n{tail}", False, keys
    return f"✅ <b>Heimdal aktif</b>\n{tail}", True, keys


def start(health_fn, stop: threading.Event) -> threading.Thread:
    t = threading.Thread(target=loop, args=(health_fn, stop), name="heimdal-heartbeat", daemon=True)
    t.start()
    return t


def loop(health_fn, stop: threading.Event, first_wait: float = 60) -> None:
    # Bildirilen sorunlar bellektedir: yeniden başlatmadan sonra süren sorun bir kez daha sesli bildirilir
    prev: frozenset | None = None
    announced = False
    # İlk kontrol açılıştan 1 dk sonra: tarama motoru ayağa kalksın
    wait = first_wait
    while not stop.wait(wait):
        wait = 15 * 60
        try:
            mins = interval_minutes()
            wait = max(mins, 1) * 60
            to = {"token": _setting("TELEGRAM_BOT_TOKEN"), "chat_id": _setting("TELEGRAM_CHAT_ID")}
            if not all(to.values()) or mins == 0:
                continue
            if not announced:
                res = telegram.send_text("🔄 Heimdal başlatıldı (deploy veya yeniden başlatma)", silent=True, **to)
                if not res.ok:
                    log.warning("telegram başlatıldı mesajı gönderilemedi: %s", res.reason)
                announced = True
            text, silent, keys = compose(health_fn(), source_counts(), prev)
            res = telegram.send_text(text, silent=silent, **to)
            if res.ok:
                prev = keys         # gitmeyen mesaj bildirilmiş sayılmaz
            else:
                log.warning("telegram durum mesajı gönderilemedi: %s", res.reason)
        except Exception:
            log.exception("durum kontrolü başarısız")
