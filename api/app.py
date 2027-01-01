"""Heimdal API, tarama motoru ve statik arayüz.

  .venv/bin/uvicorn api.app:app --port 8000

Tek süreç (tek worker) olarak çalıştırın: tarama motoru bu süreçte arka plan iş parçacığıdır.
HEIMDAL_SCANNER=0 ile motor kapatılabilir (ör. ayrı `scheduler.py` çalıştırılıyorsa).

Herkese açık mod (HEIMDAL_PUBLIC=1; Railway'de varsayılan olarak açık):
  - API anahtarı yönetimi uç noktaları hiç tanımlanmaz (anahtarlar ortam değişkeniyle verilir),
  - elle tarama başlatma kapalıdır (otomatik tarama sürer),
  - ham hata metinleri yanıtlara yazılmaz (sunucu günlüğündedir),
  - push aboneliği sayısı sınırlanır, test bildirimi abonelik başına dakikada bire düşürülür.

/docs, /redoc ve /openapi.json hiçbir modda yoktur (sayfaları kendi CSP'mizle çalışmaz).
/api/ altındaki istek gövdeleri her iki modda da MAX_BODY ile sınırlıdır (aşınca 413).

Bu modül yalnızca uygulamayı kurar (middleware, router'lar, statik dosyalar); uç noktalar api/routes/ altındadır.
Uygulama durumu `app.state` üzerinden paylaşılır: `public` (herkese açık mod) ve `scanner` (tarama motoru).
"""
import hashlib
import logging
import os
from contextlib import asynccontextmanager
from html import escape
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from collectors import ALL
from core import heartbeat, settings, telegram, telegram_bot
from core.scanner import Scanner, in_use_lock

from .guard import RateLimiter, ResponseCache, client_ip, rate_key
from . import filters
from .prepared import PreparedSeries
from .routes import SafeJSONResponse, admin, push, stats, system, vulns
# Testlerin ve dış modüllerin kullandığı adlar (eski tek dosyalı yapıyla uyum)
from .routes.admin import _require_local  # noqa: F401
from .routes.stats import _merge_vendors  # noqa: F401
from .routes.system import stale_hours  # noqa: F401
from .routes.vulns import fixed_versions  # noqa: F401

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
RESTORE_WAIT = 60     # açılışta süren geri yükleme bu kadar beklenir (sn); sonra süreç hata verip çıkar
WEB = Path(__file__).resolve().parent.parent / "web"
scanner = Scanner(ALL)


def health_state() -> dict:
    """Bu uygulamanın tarama motoruyla sağlık durumu (heartbeat ve Telegram /status için)."""
    return system.health_state(scanner)


@asynccontextmanager
async def lifespan(_app):
    # Sunucu açıkken geri yükleme yapılamaz. Bırakılmaz: tarama iş parçacığı süreç kapanana kadar yazabilir
    _app.state.in_use = in_use_lock(wait=RESTORE_WAIT)
    if os.environ.get("HEIMDAL_SCANNER", "1") != "0":
        scanner.start()
        heartbeat.start(health_state, scanner._stop)
        telegram_bot.start(health_state, scanner._stop)
        prepared.start(scanner._stop)
    yield
    scanner.stop()


PUBLIC = settings.public_mode()

app = FastAPI(title="Heimdal", lifespan=lifespan, default_response_class=SafeJSONResponse, docs_url=None, redoc_url=None, openapi_url=None)
app.state.public = PUBLIC
app.state.scanner = scanner


# ---------------- Hız sınırı ve önbellek ----------------
limiter = RateLimiter(int(os.environ.get("HEIMDAL_RATE_LIMIT", "120")), window=60)
cache = ResponseCache(ttl=60, max_items=500)
prepared = PreparedSeries(lambda periods: {d: SafeJSONResponse(body).body for d, body in stats.build_series(periods).items()},
                          lambda: scanner.generation)
# Önbelleğe alınan uçlar ve sonucu değiştiren parametreleri (/api/vulns/{cve} de alınır, parametresi yoktur)
CACHED_PARAMS = {"/api/vulns": filters.PARAMS | {"limit", "offset"}, "/api/stats": set(), "/api/stats/series": {"days"},
                 "/api/facets/vendors": {"q", "limit"}, "/api/sources": set()}


def cache_key(request: Request) -> bytes:
    """Yalnızca bilinen parametrelerden, sıralı: uydurma parametre veya sıra değişikliği önbelleği delemez.
    Özeti saklanır; uzun bir parametre değeri bayt sınırının dışında bellek tutmasın."""
    path, given = request.url.path, request.query_params
    params = [(k, given[k]) for k in sorted(CACHED_PARAMS.get(path, ())) if k in given]
    return hashlib.sha256(ascii((path, params, scanner.generation)).encode()).digest()


@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.url.path
    if path.startswith("/api/") and path != "/api/health" and limiter.limit:
        ok, remaining, retry = limiter.hit(rate_key(client_ip(request, trust_proxy=PUBLIC)))
        if not ok:
            return JSONResponse({"detail": "Çok sık istek; birkaç saniye sonra tekrar deneyin"}, 429,
                                headers={"Retry-After": str(retry), "X-RateLimit-Remaining": "0"})
    else:
        remaining = None
    cacheable = request.method == "GET" and (path in CACHED_PARAMS or path.startswith("/api/vulns/"))
    if cacheable:
        key = cache_key(request)
        hit = cache.get(key)
        if hit is None and path == "/api/stats/series":
            hit = prepared.get(request.query_params.get("days"))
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


# ---------------- İstek gövdesi sınırı ----------------
MAX_BODY = 16 * 1024


class _BodyTooLarge(Exception):
    pass


class BodyLimit:
    """/api/ altında MAX_BODY'yi aşan gövdeye 413 döner. Gövdeyi biriktirmez, yalnızca geçen baytları sayar;
    Content-Length sınırı aşıyorsa gövde hiç okunmaz. Yanıt başladıysa artık karışmaz."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope["path"].startswith("/api/"):
            return await self.app(scope, receive, send)
        reject = JSONResponse({"detail": "İstek çok büyük"}, 413)
        try:
            declared = int(dict(scope["headers"]).get(b"content-length", 0))
        except ValueError:
            declared = 0   # bozuk başlık: gövde zaten sayılıyor
        if declared > MAX_BODY:
            return await reject(scope, receive, send)
        size, started, too_large = 0, False, False

        async def counted_receive():
            nonlocal size, too_large
            message = await receive()
            if message["type"] == "http.request" and not started:
                size += len(message.get("body", b""))
                if size > MAX_BODY:
                    too_large = True
                    raise _BodyTooLarge
            return message

        async def guarded_send(message):
            nonlocal started
            if too_large:
                return   # uygulamanın kesilen gövdeye verdiği yanıtın yerine 413 gider
            started = True
            await send(message)

        try:
            await self.app(scope, counted_receive, guarded_send)
        except Exception:
            if not too_large:
                raise
        if too_large:
            await reject(scope, receive, send)


app.add_middleware(BodyLimit)   # guard'ın dışında: önbellekten dönen yanıtlar da sınıra tabidir


def _query_error(e: dict) -> str:
    name, limits = e["loc"][-1], e.get("ctx", {})
    if e["type"] == "greater_than_equal":
        return f"{name} en az {limits['ge']} olmalı"
    if e["type"] == "less_than_equal":
        return f"{name} en çok {limits['le']} olabilir"
    return f"{name} bir tam sayı olmalı" if e["type"].startswith("int_") else f"{name} geçersiz"


@app.exception_handler(RequestValidationError)
async def validation_error(_request: Request, exc: RequestValidationError):
    """Hatalı girdi yanıtta yinelenmez: NaN veya yarım Unicode karakteri JSON'a yazılamaz, 422 yerine 500 dönerdi.
    Sorgu parametresindeki sayı hatası (limit, offset, days), api/filters.py'deki gibi Türkçe tek metindir."""
    query = [_query_error(e) for e in exc.errors() if e["loc"][0] == "query"]
    if query and len(query) == len(exc.errors()):
        return JSONResponse({"detail": "; ".join(query)}, 422)
    return JSONResponse({"detail": [{k: e[k] for k in ("type", "loc", "msg")} for e in exc.errors()]}, 422)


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


# Sayfalar. Paylaşım önizlemesini hazırlayan siteler ve uygulamalar resmin tam adresini ister; alan adı kuruluma göre değiştiği
# için HTML'de göreli yazılır, adres biliniyorsa (HEIMDAL_PUBLIC_URL) burada tamamlanır.
SHARE_IMAGE = 'content="/paylasim.png"'


def page(request: Request):
    name = request.url.path.lstrip("/") or "index.html"
    site = telegram.site_url()
    html = (WEB / name).read_text("utf-8")
    if site:
        html = html.replace(SHARE_IMAGE, f'content="{escape(site)}/paylasim.png"')
    etag = f'"{hashlib.sha256(html.encode()).hexdigest()[:32]}"'
    known = [t.strip().removeprefix("W/") for t in request.headers.get("if-none-match", "").split(",")]
    if etag in known:
        return Response(status_code=304, headers={"ETag": etag})
    return HTMLResponse(html, headers={"ETag": etag})


for path in ("/", "/index.html", "/istatistik.html", "/nasil.html"):
    app.add_api_route(path, page, methods=["GET", "HEAD"], include_in_schema=False)

app.mount("/", StaticFiles(directory=WEB, html=True), name="web")
