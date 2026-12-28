"""Sistem durumu: /api/sources, /api/scan (durum), /api/health. health_state Telegram durum mesajında da kullanılır.
Herkese açık modda ham hata metinleri yanıta girmez (error_text); ayrıntı sunucu günlüğündedir."""
import logging
import os
from datetime import datetime, timezone

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from collectors import ALL
from core import db, maintenance, telegram

from . import error_text

log = logging.getLogger("heimdal")
router = APIRouter()


STALE_FACTOR, STALE_MIN_HOURS = 3, 3


def stale_hours(st: dict | None, interval_minutes: int, now: datetime | None = None) -> float | None:
    """Kaynağın son başarılı çalışmasından bu yana geçen saat; periyodunun 3 katını (en az 3 saat) aşmadıysa None.
    Devre dışı (token yok) ve hiç başarılı olmamış kaynaklar bayat sayılmaz (onlar zaten hata/devre dışı görünür)."""
    if not st or st.get("status") == "disabled" or not st.get("last_ok"):
        return None
    now = now or datetime.now(timezone.utc)
    last = datetime.strptime(st["last_ok"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    hours = (now - last).total_seconds() / 3600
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
    return [{"source": c.name, "label": c.label, "interval_minutes": c.interval_minutes,
             "confidence": c.confidence, "evidence_total": totals.get(c.name, 0),
             "stale_hours": (lambda h: round(h, 1) if h else None)(stale_hours(state.get(c.name), c.interval_minutes)),
             **{k: v for k, v in state.get(c.name, {}).items() if k != "source"}}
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


def health_state(scanner, public: bool = False) -> dict:
    """Sağlık durumu (/api/health ve Telegram durum mesajı ortak kullanır). problems: gerçek arıza; warnings: bayat kaynak.
    public: yanıt herkese açık; ham hata metinleri gizlenir (Telegram mesajı sahibine gider, ayrıntılı kalır)."""
    problems = []
    try:
        last_ok = _last_ok_from_db()
    except Exception as e:
        log.warning("sağlık: veritabanı okunamadı (%r)", e)
        return {"ok": False, "problems": [f"veritabanı: {type(e).__name__}"], "warnings": []}
    engine = os.environ.get("HEIMDAL_SCANNER", "1") != "0"
    if engine:
        _, problems = scanner.health(detail=not public)
    st = scanner.status()
    # Bayat kaynaklar uyarıdır, sorun değil: Railway bu ucu deploy sağlık kontrolü olarak kullanıyor, 503 deploy'u düşürür
    warnings = []
    try:
        conn = db.connect()
        try:
            state = {r["source"]: dict(r) for r in conn.execute("SELECT * FROM source_state")}
        finally:
            conn.close()
        for c in ALL:
            h = stale_hours(state.get(c.name), c.interval_minutes)
            if h:
                warnings.append(f"{c.label} {int(h)} saattir güncellenemedi")
    except Exception:
        pass
    if telegram.configured() and telegram.last_error:
        warnings.append(f"Telegram gönderilemiyor: {error_text(telegram.last_error, public)}")
    try:
        disk = maintenance.disk_status()
        if disk["low"]:
            warnings.append(f"Diskte az yer kaldı: {disk['free_mb']} MB boş / {disk['total_mb']} MB")
    except OSError:
        disk = None
    body = {"ok": not problems, "problems": problems, "warnings": warnings, "scanner": engine, "running": st["running"],
            "running_minutes": round(scanner.running_seconds() / 60, 1), "last_finished": st["last_finished"] or last_ok,
            "consecutive_failures": st["consecutive_failures"], "last_error": error_text(st["last_error"], public),
            "last_backup": _last_backup_info(), "backup_error": error_text(scanner.backup_error, public), "disk": disk}
    return body


@router.get("/api/health")
def health(request: Request):
    """Sağlık: API ve veritabanı yanıt veriyor mu, tarama motoru çalışıyor mu. Sorun varsa 503."""
    body = health_state(request.app.state.scanner, request.app.state.public)
    return JSONResponse(body, 200 if body["ok"] else 503)
