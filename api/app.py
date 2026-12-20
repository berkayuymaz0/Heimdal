"""Heimdal API, tarama motoru ve statik arayüz.

  .venv/bin/uvicorn api.app:app --port 8000

Tek süreç (tek worker) olarak çalıştırın: tarama motoru bu süreçte arka plan iş parçacığıdır.
HEIMDAL_SCANNER=0 ile motor kapatılabilir (ör. ayrı `scheduler.py` çalıştırılıyorsa).

Herkese açık mod (HEIMDAL_PUBLIC=1; Railway'de varsayılan olarak açık):
  - API anahtarı yönetimi uç noktaları hiç tanımlanmaz (anahtarlar ortam değişkeniyle verilir),
  - elle tarama başlatma kapalıdır (otomatik tarama sürer),
  - /docs, /redoc ve /openapi.json kapalıdır,
  - push aboneliği sayısı sınırlanır, test bildirimi abonelik başına dakikada bire düşürülür.

Bu modül yalnızca uygulamayı kurar (middleware, router'lar, statik dosyalar); uç noktalar api/routes/ altındadır.
Uygulama durumu `app.state` üzerinden paylaşılır: `public` (herkese açık mod) ve `scanner` (tarama motoru).
"""
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from collectors import ALL
from core import heartbeat, telegram_bot
from core.scanner import Scanner

from .guard import RateLimiter, ResponseCache, client_ip
from .routes import admin, push, stats, system, vulns
# Testlerin ve dış modüllerin kullandığı adlar (eski tek dosyalı yapıyla uyum)
from .routes.admin import _require_local  # noqa: F401
from .routes.stats import _merge_vendors  # noqa: F401
from .routes.system import stale_hours  # noqa: F401
from .routes.vulns import fixed_versions  # noqa: F401

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
WEB = Path(__file__).resolve().parent.parent / "web"
scanner = Scanner(ALL)


def health_state() -> dict:
    """Bu uygulamanın tarama motoruyla sağlık durumu (heartbeat ve Telegram /status için)."""
    return system.health_state(scanner)


@asynccontextmanager
async def lifespan(_app):
    if os.environ.get("HEIMDAL_SCANNER", "1") != "0":
        scanner.start()
        heartbeat.start(health_state, scanner._stop)
        telegram_bot.start(health_state, scanner._stop)
    yield
    scanner.stop()


def _public_mode() -> bool:
    v = os.environ.get("HEIMDAL_PUBLIC")
    if v is not None:
        return v.strip().lower() in ("1", "true", "yes", "on")
    return bool(os.environ.get("RAILWAY_ENVIRONMENT") or os.environ.get("RAILWAY_ENVIRONMENT_NAME"))


PUBLIC = _public_mode()

if PUBLIC:
    app = FastAPI(title="Heimdal", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
else:
    app = FastAPI(title="Heimdal", lifespan=lifespan)
app.state.public = PUBLIC
app.state.scanner = scanner


# ---------------- Hız sınırı ve önbellek ----------------
limiter = RateLimiter(int(os.environ.get("HEIMDAL_RATE_LIMIT", "120")), window=60)
cache = ResponseCache(ttl=60, max_items=500)
CACHED_PATHS = {"/api/vulns", "/api/stats", "/api/stats/series", "/api/facets/vendors", "/api/sources"}


@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.url.path
    if path.startswith("/api/") and path != "/api/health" and limiter.limit:
        ok, remaining, retry = limiter.hit(client_ip(request, trust_proxy=PUBLIC))
        if not ok:
            return JSONResponse({"detail": "Çok sık istek; birkaç saniye sonra tekrar deneyin"}, 429,
                                headers={"Retry-After": str(retry), "X-RateLimit-Remaining": "0"})
    else:
        remaining = None
    cacheable = request.method == "GET" and (path in CACHED_PATHS or path.startswith("/api/vulns/"))
    key = (path, request.url.query, scanner.generation)
    if cacheable:
        hit = cache.get(key)
        if hit is not None:
            resp = Response(content=hit, media_type="application/json", headers={"X-Cache": "HIT"})
        else:
            resp = await call_next(request)
            if resp.status_code == 200:
                body = b"".join([chunk async for chunk in resp.body_iterator])
                cache.put(key, body)
                resp = Response(content=body, status_code=200, media_type="application/json",
                                headers={"X-Cache": "MISS"})
    else:
        resp = await call_next(request)
    if remaining is not None:
        resp.headers["X-RateLimit-Remaining"] = str(remaining)
    return resp


# ---------------- Güvenlik başlıkları ----------------
# CSP: yalnızca kendi kaynaklarımız. Sayfalarda satır içi <script> yoktur (JS ayrı dosyalarda); satır içi style
# öznitelikleri kullanıldığı için style-src 'unsafe-inline'.
CONTENT_SECURITY_POLICY = "; ".join([
    "default-src 'self'", "script-src 'self'", "style-src 'self' 'unsafe-inline'", "img-src 'self' data:",
    "connect-src 'self'", "worker-src 'self'", "manifest-src 'self'", "object-src 'none'", "base-uri 'none'",
    "form-action 'self'", "frame-ancestors 'none'",
])
SECURITY_HEADERS = {"X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin", "X-Frame-Options": "DENY"}
# Sayfa, JS ve CSS her açılışta ETag ile yeniden doğrulanır: deploy sonrası yeni HTML eski JS ile karışmaz
REVALIDATE = (".html", ".js", ".css")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        resp.headers.setdefault(k, v)
    path = request.url.path
    if not path.startswith("/api/"):
        resp.headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        if path == "/" or path.endswith(REVALIDATE):
            resp.headers.setdefault("Cache-Control", "no-cache")
    return resp


# ---------------- Uç noktalar ----------------
for module in (stats, vulns, system, push):
    app.include_router(module.router)
if not PUBLIC:
    app.include_router(admin.router)


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    """Sayfadaki <link rel="icon"> etiketine bakmadan /favicon.ico isteyen tarayıcılar için aynı göz ikonu."""
    return FileResponse(WEB / "favicon.svg", media_type="image/svg+xml")


app.mount("/", StaticFiles(directory=WEB, html=True), name="web")
