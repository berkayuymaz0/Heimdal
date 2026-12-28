"""Sistem durumu: /api/sources, /api/scan (durum), /api/health. health_state Telegram durum mesajında da kullanılır.
Herkese açık modda ham hata metinleri yanıta girmez (error_text); ayrıntı sunucu günlüğündedir."""
import logging
import os
from datetime import datetime, timezone

from fastapi import APIRouter, Request

from collectors import ALL
from core import db, maintenance, telegram

from . import SafeJSONResponse, error_text

log = logging.getLogger("heimdal")
router = APIRouter()


STALE_FACTOR, STALE_MIN_HOURS = 3, 3
NEVER_OK_HOURS = 24         # hiç başarılı olmamış kaynak, ilk hatasından bu kadar sonra uyarı verir
BACKUP_OLD_HOURS = 48       # yedek günlüktür; bundan eskiyse uyarı


def _hours_since(iso: str, now: datetime) -> float:
    return (now - datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)).total_seconds() / 3600


def stale_hours(st: dict | None, interval_minutes: int, now: datetime | None = None) -> float | None:
    """Kaynağın son başarılı çalışmasından bu yana geçen saat; periyodunun 3 katını (en az 3 saat) aşmadıysa None.
    Devre dışı (token yok) ve hiç başarılı olmamış kaynaklar bayat sayılmaz (onlar zaten hata/devre dışı görünür)."""
    if not st or st.get("status") == "disabled" or not st.get("last_ok"):
        return None
    now = now or datetime.now(timezone.utc)
    hours = _hours_since(st["last_ok"], now)
    return hours if hours > max(STALE_FACTOR * interval_minutes / 60, STALE_MIN_HOURS) else None


@router.get("/api/sources")
def sources(request: Request):
    conn = db.connect()
    state = {r["source"]: dict(r) for r in conn.execute("SELECT * FROM source_state")}
    for st in state.values():
        if st["status"] == "error":      # diğer durumların mesajını Heimdal yazar, istisna metni değildir
            st["message"] = error_text(st["message"], request.app.state.public)
    # "count" son turdaki kayıt sayısıdır (RSS/CIRCL için yalnızca yeni olanlar); toplam kanıt ayrıca verilir
    totals = {r[0]: r[1] for r in conn.execute("SELECT source, COUNT(*) FROM evidence GROUP BY source")}
    conn.close()
    return [{"source": c.name, "label": c.label, "interval_minutes": c.interval_minutes, "confidence": c.confidence,
             # Başka adla yazılan kanıtlar (CISA SSVC, CNA beyanı, Shadowserver) onları okuyan kaynakta sayılır; kanıt
             # yazmayan kaynakta sayı yoktur (null)
             "evidence_total": sum(totals.get(s, 0) for s in c.evidence_sources) if c.evidence_sources else None,
             "stale_hours": (lambda h: round(h, 1) if h else None)(stale_hours(state.get(c.name), c.interval_minutes)),
             **{k: v for k, v in state.get(c.name, {}).items() if k not in ("source", "warning")}}
            for c in ALL]


def _last_ok_from_db() -> str | None:
    conn = db.connect()
    try:
        return conn.execute("SELECT MAX(last_ok) FROM source_state").fetchone()[0]
    finally:
        conn.close()


@router.get("/api/scan")
def scan_status(request: Request):
    s = request.app.state.scanner.status()
    if not s["last_finished"]:
        # Yeniden başlatmadan sonra bellekte bilgi yok: veritabanındaki son başarılı çalıştırmayı göster
        s["last_finished"] = _last_ok_from_db()
        s["from_db"] = True
    public = request.app.state.public
    s["last_error"] = error_text(s["last_error"], public)
    s["results"] = [r | {"error": error_text(r["error"], public)} if "error" in r else r for r in s["results"]]
    return s


def _last_backup_info() -> dict | None:
    from core import backup
    b = backup.last_backup()
    if not b:
        return None
    st = b.stat()
    return {"file": b.name, "at": datetime.fromtimestamp(st.st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "mb": round(st.st_size / 1e6, 1)}


def _source_issues(state: dict[str, dict], first_errors: dict[str, str]) -> list[tuple[str, str]]:
    """Bayat ve hiç başarılı olmamış kaynaklar. Kapalı ya da yapılandırılmamış kaynak uyarı vermez."""
    now, out = datetime.now(timezone.utc), []
    for c in ALL:
        st = state.get(c.name)
        if h := stale_hours(st, c.interval_minutes, now):
            issue = (f"stale:{c.name}", f"{c.label} {int(h)} saattir güncellenemedi")
        elif (st and st["status"] == "error" and not st["last_ok"] and c.name in first_errors
              and (h := _hours_since(first_errors[c.name], now)) >= NEVER_OK_HOURS):
            issue = (f"never_ok:{c.name}", f"{c.label} hiç başarılı olmadı, {int(h)} saattir hata veriyor")
        else:
            continue
        if not c.disabled_reason():      # az önce kapatıldıysa source_state bir sonraki turda güncellenir
            out.append(issue)
    return out


def _backup_issue(error: str | None, public: bool, settling: bool = False) -> list[tuple[str, str]]:
    from core import backup
    age = backup.last_backup_age()
    old = f"son yedek {int(age // 3600)} saat önce alındı" if age is not None and age > BACKUP_OLD_HOURS * 3600 else ""
    if error:
        return [("backup", f"Yedek alınamadı: {error_text(error, public)}" + (f" ({old})" if old else ""))]
    return [("backup", f"Yedek eski: {old}")] if old and not settling else []


def health_state(scanner, public: bool = False) -> dict:
    """Sağlık durumu (/api/health ve Telegram durum mesajı ortak kullanır). problems: gerçek arıza; warnings: bayat kaynak,
    yedek, bakım, disk, Telegram. issues: ikisi birlikte, değişmeyen anahtarlarıyla (metindeki sayı değişse de sorun aynıdır).
    public: yanıt herkese açık; ham hata metinleri gizlenir (Telegram mesajı sahibine gider, ayrıntılı kalır)."""
    problems: list[tuple[str, str]] = []
    # Uyarılar 503 vermez: Railway bu ucu deploy sağlık kontrolü olarak kullanıyor, 503 deploy'u düşürür
    warnings: list[tuple[str, str]] = []
    state, first_errors = {}, {}
    try:
        conn = db.connect()
        try:
            state = {r["source"]: dict(r) for r in conn.execute("SELECT * FROM source_state")}
            first_errors = {r[0].split(":", 1)[1]: r[1] for r in conn.execute(
                "SELECT item_key, seen_at FROM feed_items WHERE source = 'heimdal' AND item_key LIKE 'first_error:%'")}
        finally:
            conn.close()
    except Exception as e:
        log.warning("sağlık: veritabanı okunamadı (%r)", e)
        problems.append(("db", f"veritabanı: {type(e).__name__}"))
    engine = os.environ.get("HEIMDAL_SCANNER", "1") != "0"
    settling = scanner.settling()       # açılıştan sonraki ilk tur bitmeden eski yedek ve never_ok uyarısı verilmez
    if engine:
        problems += scanner.issues(detail=not public)
    try:
        warnings += _source_issues(state, {} if settling else first_errors)     # ilk hatası bilinmeyen "never_ok" olmaz
    except Exception:
        log.exception("sağlık: kaynak durumları değerlendirilemedi")
    try:
        if telegram.last_error and telegram.configured():
            warnings.append(("telegram", f"Telegram gönderilemiyor: {error_text(telegram.last_error, public)}"))
    except Exception:       # ayarlar okunamıyor: veritabanı sorunu yukarıda bildirildi
        pass
    try:
        disk = maintenance.disk_status()
        if disk["low"]:
            warnings.append(("disk_low", f"Diskte az yer kaldı: {disk['free_mb']} MB boş / {disk['total_mb']} MB"))
    except OSError:
        disk = None
    try:
        last_backup = _last_backup_info()
        warnings += _backup_issue(scanner.backup_error, public, settling)
    except OSError as e:
        log.warning("sağlık: yedek klasörü okunamadı (%r)", e)
        last_backup = None
        warnings.append(("backup", f"Yedek klasörü okunamadı: {type(e).__name__}"))
    if scanner.maintenance_error:
        warnings.append(("maintenance", f"Veritabanı bakımı yapılamadı: {error_text(scanner.maintenance_error, public)}"))
    st = scanner.status()
    last_ok = max((s["last_ok"] for s in state.values() if s["last_ok"]), default=None)
    return {"ok": not problems, "problems": [t for _, t in problems], "warnings": [t for _, t in warnings],
            "issues": [{"key": k, "text": t} for k, t in problems + warnings], "scanner": engine, "running": st["running"],
            "running_minutes": round(scanner.running_seconds() / 60, 1), "last_finished": st["last_finished"] or last_ok,
            "consecutive_failures": st["consecutive_failures"], "last_error": error_text(st["last_error"], public),
            "last_backup": last_backup, "backup_error": error_text(scanner.backup_error, public), "disk": disk}


@router.get("/api/health")
def health(request: Request):
    """Sağlık: API ve veritabanı yanıt veriyor mu, tarama motoru çalışıyor mu. Sorun varsa 503."""
    body = health_state(request.app.state.scanner, request.app.state.public)
    return SafeJSONResponse(body, 200 if body["ok"] else 503)
