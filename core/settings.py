"""API anahtarları ve ayarlar: arayüzden girilir, veritabanında saklanır.

Öncelik: arayüzden girilen değer > ortam değişkeni. Herkese açık modda tersi: orada ayar paneli yoktur, veritabanında
kalmış eski bir değer (ör. yerelden taşınan yedek) sunucuya verilen değeri gizlice ezmemeli. Gizli değerler API'den hiçbir zaman tam
olarak döndürülmez, yalnızca maskeli hali gösterilir.
"""
import logging
import os
import re
import threading

from core import db

log = logging.getLogger("heimdal")

# anahtar -> tanım
SPECS = {
    "GITHUB_TOKEN": {
        "label": "GitHub token",
        "secret": True,
        "help": "PoC güven analizi için. GitHub API sınırı saatte 60'tan 5000 isteğe çıkar; token yoksa saatte ~15 depo incelenir. "
                "github.com → Settings → Developer settings → Fine-grained token (yalnızca 'Public repositories' okuma yeterli).",
        "pattern": r"^(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})$",
        "url": "https://github.com/settings/personal-access-tokens/new",
    },
    "VULNCHECK_API_TOKEN": {
        "label": "VulnCheck API token",
        "secret": True,
        "help": "VulnCheck KEV kaynağını açar (CISA KEV'den geniş in-the-wild listesi + XDB exploit depoları). "
                "Ücretsiz community hesabı yeterli.",
        "pattern": r"^[A-Za-z0-9_\-.]{16,}$",
        "url": "https://vulncheck.com/register",
    },
    "NVD_API_KEY": {
        "label": "NVD API anahtarı",
        "secret": True,
        "help": "İsteğe bağlı. NVD'den eksik CVSS puanını ve üretici/ürün bilgisini tamamlamayı hızlandırır (ilk tam tarama anahtarsız ~1 gün, anahtarla birkaç saat). "
                "Ücretsiz: e-posta ile istenir.",
        "pattern": r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
        "url": "https://nvd.nist.gov/developers/request-an-api-key",
    },
    "TELEGRAM_BOT_TOKEN": {
        "label": "Telegram bot token",
        "secret": True,
        "help": "Bildirimleri bir Telegram grubuna/kanalına da gönderir. Telegram'da @BotFather → /newbot ile bot oluştur, "
                "verdiği token'ı buraya gir, botu gruba ekle. Grup kimliği de gerekir.",
        "pattern": r"^\d{6,12}:[A-Za-z0-9_-]{30,}$",
        "url": "https://t.me/BotFather",
    },
    "TELEGRAM_CHAT_ID": {
        "label": "Telegram grup kimliği",
        "secret": False,
        "help": "Grup için eksi ile başlayan sayı (ör. -1001234567890), herkese açık kanal için @kanaladi. "
                "Bot komutları yalnızca grupta ve sayısal kimlikle çalışır; kanala yalnızca bildirim gider. "
                "Kimliği öğrenmek için botu gruba ekleyip grupta bir mesaj yaz, sonra "
                "https://api.telegram.org/bot<TOKEN>/getUpdates adresindeki chat.id değerine bak. "
                "'Test et' gruba deneme mesajı gönderir.",
        "pattern": r"^(-?\d{5,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$",
    },
    "TELEGRAM_MIN_LEVEL": {
        "label": "Telegram bildirim eşiği",
        "secret": False,
        "help": "Gruba gönderilecek en düşük seviye: 3 = yalnız E3 (aktif sömürü), 2 = E2 ve üstü, 1 = E1 ve üstü.",
        "pattern": r"^[123]$",
        "default": "2",
    },
    "TELEGRAM_TRENDING": {
        "label": "Telegram gündem bildirimi",
        "secret": False,
        "help": "1 = sosyal medyada son 24 saatte ani artış gösteren (gündemdeki) zafiyetleri de gruba gönder, 0 = gönderme.",
        "pattern": r"^[01]$",
        "default": "1",
    },
    "TELEGRAM_HEARTBEAT_MINUTES": {
        "label": "Telegram durum mesajı aralığı (dk)",
        "secret": False,
        "help": "Gruba bu aralıkla sessiz bir 'aktif' mesajı yazılır; sorun çıkınca ve düzelince aralık beklenmeden "
                "(en geç 15 dakikada) sesli mesaj gönderilir. Mesajların kesilmesi sistemin durduğunu gösterir. 0 = kapalı.",
        "pattern": r"^(0|[5-9]|[1-9]\d{1,3})$",
        "default": "60",
    },
    "HEIMDAL_PUBLIC_URL": {
        "label": "Sitenin genel adresi",
        "secret": False,
        "help": "İsteğe bağlı. Telegram mesajlarındaki CVE bağlantıları için (ör. https://heimdal.example.com). "
                "Railway'de boş bırakılırsa Railway'in verdiği alan adı kullanılır.",
        "pattern": r"^https?://[^\s/]+(/\S*)?$",
    },
    "HEIMDAL_VAPID_SUB": {
        "label": "Bildirim iletişim adresi (VAPID)",
        "secret": False,
        "help": "Web Push servislerine bildirilen iletişim adresi. Apple bildirimleri için geçerli bir adres gerekir. "
                "Biçim: mailto:ad@alan.com veya https://…",
        "pattern": r"^(mailto:[^@\s]+@[^@\s]+\.[^@\s]+|https://\S+)$",
        "default": "mailto:heimdal@example.com",
    },
}

_cache: dict[str, str | None] = {}
_overridden: set[str] = set()     # ortam değişkeninin ezdiği, günlüğe yazılmış ayarlar
_PUBLIC_ON = ("1", "true", "yes", "on")
_public_warned = False            # tanınmayan HEIMDAL_PUBLIC günlüğe yazıldı
_lock = threading.Lock()


def public_mode() -> bool:
    """Herkese açık mod (HEIMDAL_PUBLIC). Railway'de açıktır, yalnızca 0 kapatır; başka yerde kapalıdır, yalnızca 1
    (ya da true, yes, on) açar.
    Boş ya da tanınmayan değer bunu değiştirmez: Railway'de bir yazım hatası yönetim uçlarını dışarıya açmasın."""
    global _public_warned
    railway = bool(os.environ.get("RAILWAY_ENVIRONMENT") or os.environ.get("RAILWAY_ENVIRONMENT_NAME"))
    v = re.sub(r"""^[\s"']+|[\s"']+$""", "", os.environ.get("HEIMDAL_PUBLIC") or "").lower()
    public = v != "0" if railway else v in _PUBLIC_ON
    if v not in ("", "0", *_PUBLIC_ON) and not _public_warned:
        _public_warned = True           # değer yazılmaz: yanlış yere yapıştırılmış bir anahtar olabilir
        log.warning("HEIMDAL_PUBLIC değeri tanınmadı (1 ya da 0 olmalı): herkese açık mod %s", "açık" if public else "kapalı")
    return public


def _load() -> dict[str, str]:
    conn = db.connect()
    try:
        return {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM settings")}
    finally:
        conn.close()


def _stored(key: str) -> str | None:
    with _lock:
        if not _cache:
            _cache.update({k: None for k in SPECS} | _load())     # okuma hata verirse önbellek boş kalır
        return _cache.get(key)


def invalidate() -> None:
    with _lock:
        _cache.clear()
        _overridden.clear()


def _env(key: str) -> str | None:
    # Railway/.env değerlerinde kalan boşluk veya tırnak (ör. "-100123 ") isteği bozmasın
    return (os.environ.get(key) or "").strip().strip('"').strip("'") or None


def from_env(key: str) -> str | None:
    """Ortam değişkeni, yoksa varsayılan; veritabanına bakmaz."""
    return _env(key) or SPECS.get(key, {}).get("default")


def _log_override(key: str, env: str) -> None:
    """Veritabanındaki farklı değerin kullanılmadığını bir kez yazar: ayarın adı, değeri değil."""
    if key in _overridden:
        return
    try:
        stored = _stored(key)
    except Exception:       # veritabanı okunamıyor: ortam değeri yine geçerli
        return
    _overridden.add(key)
    if stored and stored != env:
        log.warning("%s: ortam değişkeni kullanılıyor, veritabanındaki farklı değer yok sayıldı (herkese açık mod)", key)


def get(key: str) -> str | None:
    """Geçerli değer: arayüz > ortam değişkeni > varsayılan. Herkese açık modda ortam değişkeni > veritabanı > varsayılan."""
    if public_mode() and (env := _env(key)):
        _log_override(key, env)
        return env
    return _stored(key) or from_env(key)


def source(key: str) -> str | None:
    env = _env(key)
    if env and public_mode():
        return "env"
    if _stored(key):
        return "ui"
    if env:
        return "env"
    return "default" if SPECS.get(key, {}).get("default") else None


def mask(value: str | None, secret: bool) -> str | None:
    if not value:
        return None
    if not secret:
        return value
    if len(value) <= 10:
        return "•" * len(value)
    return f"{value[:4]}…{value[-4:]}"


def validate(key: str, value: str) -> str:
    if key not in SPECS:
        raise KeyError(key)
    value = (value or "").strip()
    if not value:
        raise ValueError("Değer boş olamaz")
    if len(value) > 500:
        raise ValueError("Değer çok uzun")
    if not re.match(SPECS[key]["pattern"], value):
        raise ValueError(f"{SPECS[key]['label']} biçimi geçersiz görünüyor")
    return value


def set_value(key: str, value: str) -> None:
    value = validate(key, value)
    conn = db.connect()
    try:
        conn.execute("INSERT INTO settings(key, value, updated_at) VALUES (?,?,?)"
                     " ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                     (key, value, db.now()))
        conn.commit()
    finally:
        conn.close()
    db.restrict_permissions()
    invalidate()


def delete(key: str) -> None:
    if key not in SPECS:
        raise KeyError(key)
    conn = db.connect()
    try:
        conn.execute("DELETE FROM settings WHERE key = ?", (key,))
        conn.commit()
    finally:
        conn.close()
    invalidate()


def describe() -> list[dict]:
    conn = db.connect()
    try:
        updated = {r["key"]: r["updated_at"] for r in conn.execute("SELECT key, updated_at FROM settings")}
    finally:
        conn.close()
    out = []
    for key, spec in SPECS.items():
        val = get(key)
        out.append({
            "key": key, "label": spec["label"], "help": spec["help"], "secret": spec["secret"],
            "url": spec.get("url"), "source": source(key), "is_set": source(key) in ("ui", "env"),
            "masked": mask(val, spec["secret"]), "updated_at": updated.get(key),
        })
    return out
