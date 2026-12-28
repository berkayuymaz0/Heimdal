"""Yalnızca yerel (herkese açık olmayan) kurulumda tanımlanan yönetim uçları: API anahtarları ve elle tarama.
Herkese açık modda bu router hiç eklenmez (api/app.py)."""
import ipaddress
import os
from urllib.parse import urlsplit

import requests
from fastapi import APIRouter, Body, HTTPException, Request
from fastapi.responses import JSONResponse

from core import settings, telegram

router = APIRouter()


LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
# Ters vekillerin eklediği başlıklar; bu makinedeki tarayıcı bunları göndermez
PROXY_HEADERS = ("x-real-ip", "x-forwarded-for", "forwarded", "via")


def _hostname(netloc: str) -> str:
    """'localhost:8000' / '[::1]:8000' → 'localhost' / '::1'."""
    try:
        return (urlsplit("//" + netloc).hostname or "").lower()
    except ValueError:
        return ""


def _require_local(request: Request) -> None:
    """Anahtar uç noktaları yalnızca bu makineden kullanılabilir (sunucu ağa açılsa bile).

    Bağlantının loopback olması yetmez: DNS rebinding ile localhost'a çözülen bir saldırgan sayfası da loopback'ten
    bağlanır ama Host başlığı kendi alan adıdır. Aynı makinedeki bir reverse proxy de dış istekleri loopback'ten getirir.
    Bu yüzden Host yerel bir ad olmalı ve tarayıcı Origin gönderdiyse o da yerel olmalı (siteler arası istek değil).
    Host'u yerel adla değiştiren vekil (nginx varsayılanı) buna da takılmaz: vekil başlığı taşıyan istek reddedilir.
    Hiç başlık eklemeyen vekil ayırt edilemez; bu yüzden vekil arkasında HEIMDAL_PUBLIC=1 şarttır (README).
    """
    msg = "Bu işlem yalnızca sunucunun çalıştığı makineden (http://localhost) yapılabilir"
    host = request.client.host if request.client else ""
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if not loopback or _hostname(request.headers.get("host", "")) not in LOCAL_HOSTS:
        raise HTTPException(403, msg)
    if any(h in request.headers for h in PROXY_HEADERS):
        raise HTTPException(403, msg)
    origin = request.headers.get("origin")
    if origin and _hostname(urlsplit(origin).netloc) not in LOCAL_HOSTS:
        raise HTTPException(403, msg)


def _spec(key: str) -> dict:
    if key not in settings.SPECS:
        raise HTTPException(404, "Bilinmeyen ayar")
    return settings.SPECS[key]


def _after_change(key: str) -> None:
    if key in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"):
        telegram.settings_changed()


@router.get("/api/settings")
def settings_list(request: Request):
    _require_local(request)
    return settings.describe()


@router.put("/api/settings/{key}")
def settings_set(key: str, request: Request, value: str = Body(..., embed=True)):
    _require_local(request)
    _spec(key)
    try:
        settings.set_value(key, value)
    except ValueError as e:
        raise HTTPException(400, str(e))
    _after_change(key)
    return next(s for s in settings.describe() if s["key"] == key)


@router.delete("/api/settings/{key}")
def settings_delete(key: str, request: Request):
    _require_local(request)
    _spec(key)
    settings.delete(key)
    _after_change(key)
    return next(s for s in settings.describe() if s["key"] == key)


@router.post("/api/settings/{key}/test")
def settings_test(key: str, request: Request, value: str | None = Body(None, embed=True)):
    """Girilen (veya kayıtlı) değeri ilgili servise karşı dener; değeri kaydetmez."""
    _require_local(request)
    _spec(key)
    val = (value or "").strip() or settings.get(key)
    if not val:
        raise HTTPException(400, "Denenecek değer yok")
    try:
        if key == "GITHUB_TOKEN":
            r = requests.get("https://api.github.com/rate_limit", timeout=15,
                             headers={"Authorization": f"Bearer {val}", "Accept": "application/vnd.github+json"})
            if r.status_code == 401:
                return {"ok": False, "message": "GitHub token'ı reddetti (geçersiz veya süresi dolmuş)"}
            r.raise_for_status()
            core = r.json()["resources"]["core"]
            return {"ok": core["limit"] > 60,
                    "message": f"Geçerli: saatlik limit {core['limit']}, kalan {core['remaining']}"}
        if key == "VULNCHECK_API_TOKEN":
            r = requests.get("https://api.vulncheck.com/v3/index/vulncheck-kev", params={"limit": 1}, timeout=20,
                             headers={"Authorization": f"Bearer {val}", "Accept": "application/json"})
            if r.status_code in (401, 403):
                return {"ok": False, "message": f"VulnCheck token'ı reddetti ({r.status_code})"}
            r.raise_for_status()
            return {"ok": True, "message": "Geçerli: VulnCheck KEV erişimi var"}
        if key == "NVD_API_KEY":
            settings.validate(key, val)
            r = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"resultsPerPage": 1},
                             timeout=30, headers={"apiKey": val})
            if r.status_code in (401, 403, 404):
                return {"ok": False, "message": f"NVD anahtarı reddetti ({r.status_code})"}
            r.raise_for_status()
            return {"ok": True, "message": "Geçerli: NVD erişimi var"}
        if key == "TELEGRAM_BOT_TOKEN":
            settings.validate(key, val)
            r = requests.get(f"https://api.telegram.org/bot{val}/getMe", timeout=15)
            if r.status_code in (401, 404):
                return {"ok": False, "message": "Telegram token'ı reddetti"}
            r.raise_for_status()
            return {"ok": True, "message": f"Geçerli: bot @{r.json()['result'].get('username')}"}
        if key == "TELEGRAM_CHAT_ID":
            settings.validate(key, val)
            if not settings.get("TELEGRAM_BOT_TOKEN"):
                return {"ok": False, "message": "Önce Telegram bot token'ını kaydet"}
            res = telegram.send_text("✅ Heimdal bağlantı denemesi: bildirimler bu sohbete gelecek.", chat_id=val)
            return {"ok": res.ok, "message": "Deneme mesajı gönderildi" if res.ok else f"Gönderilemedi: {res.reason}"}
        settings.validate(key, val)
        return {"ok": True, "message": "Biçim geçerli"}
    except ValueError as e:
        return {"ok": False, "message": str(e)}
    except requests.RequestException as e:
        return {"ok": False, "message": f"Servise ulaşılamadı: {type(e).__name__}"}


@router.post("/api/scan")
def scan_now(request: Request):
    _require_local(request)
    scanner = request.app.state.scanner
    if os.environ.get("HEIMDAL_SCANNER", "1") == "0":
        raise HTTPException(503, "Tarama motoru kapalı (HEIMDAL_SCANNER=0)")
    if not scanner.trigger():
        return JSONResponse({"started": False, "message": "Tarama zaten sürüyor", **scanner.status()}, 409)
    return {"started": True}
