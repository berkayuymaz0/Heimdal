"""Heimdal API, tarama motoru ve statik arayüz.

  .venv/bin/uvicorn api.app:app --port 8000

Tek süreç (tek worker) olarak çalıştırın: tarama motoru bu süreçte arka plan iş parçacığıdır.
HEIMDAL_SCANNER=0 ile motor kapatılabilir (ör. ayrı `scheduler.py` çalıştırılıyorsa).

Herkese açık mod (HEIMDAL_PUBLIC=1; Railway'de varsayılan olarak açık):
  - API anahtarı yönetimi uç noktaları hiç tanımlanmaz (anahtarlar ortam değişkeniyle verilir),
  - elle tarama başlatma kapalıdır (otomatik tarama sürer),
  - /docs, /redoc ve /openapi.json kapalıdır,
  - push aboneliği sayısı sınırlanır, test bildirimi abonelik başına dakikada bire düşürülür.
"""
import base64
import hashlib
import json
import logging
import os
import re
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

import ipaddress

import requests
from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from collectors import ALL
from core import db, exposure, heartbeat, notifier, poctrust, settings, telegram, telegram_bot
from core.exploitability import CONFLICT_SQL, LEVEL_LABEL
from core.provenance import cve_groups
from core.scanner import Scanner

from . import filters
from .guard import RateLimiter, ResponseCache, client_ip

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
WEB = Path(__file__).resolve().parent.parent / "web"
scanner = Scanner(ALL)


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
MAX_PUBLIC_SUBSCRIPTIONS = int(os.environ.get("HEIMDAL_MAX_SUBSCRIPTIONS", "2000"))
_last_test: dict[str, float] = {}

if PUBLIC:
    app = FastAPI(title="Heimdal", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
else:
    app = FastAPI(title="Heimdal", lifespan=lifespan)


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
# CSP: yalnızca kendi kaynaklarımız. Sayfalardaki inline <script> blokları sha256 hash'leriyle izinlidir (dosya
# değişirse hash yeniden hesaplanır); inline style öznitelikleri kullanıldığı için style-src 'unsafe-inline'.
_INLINE_SCRIPT = re.compile(r"<script>(.*?)</script>", re.S)
_csp_cache: dict = {"key": None, "value": ""}


def _script_hashes() -> list[str]:
    hashes = []
    for f in sorted(WEB.glob("*.html")):
        for body in _INLINE_SCRIPT.findall(f.read_text("utf-8")):
            digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode()
            hashes.append(f"'sha256-{digest}'")
    return sorted(set(hashes))


def content_security_policy() -> str:
    key = tuple((f.name, f.stat().st_mtime_ns) for f in sorted(WEB.glob("*.html")))
    if _csp_cache["key"] != key:
        _csp_cache["value"] = "; ".join([
            "default-src 'self'", f"script-src 'self' {' '.join(_script_hashes())}".strip(),
            "style-src 'self' 'unsafe-inline'", "img-src 'self' data:", "connect-src 'self'", "worker-src 'self'",
            "manifest-src 'self'", "object-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'",
        ])
        _csp_cache["key"] = key
    return _csp_cache["value"]


SECURITY_HEADERS = {"X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin", "X-Frame-Options": "DENY"}


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        resp.headers.setdefault(k, v)
    if not request.url.path.startswith("/api/"):
        resp.headers.setdefault("Content-Security-Policy", content_security_policy())
    return resp


@app.get("/api/config")
def config():
    """Arayüzün hangi özellikleri göstereceğini belirler."""
    return {"public": PUBLIC, "manual_scan": not PUBLIC and os.environ.get("HEIMDAL_SCANNER", "1") != "0",
            "settings": not PUBLIC, "cwe_types": {k: label for k, (label, _) in filters.CWE_TYPES.items()}}


def _since(hours: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


@app.get("/api/stats")
def stats():
    conn = db.connect()
    since = _since(24)
    levels = {r[0]: r[1] for r in conn.execute(f"SELECT e_level, COUNT(*) FROM vulns WHERE {db.NOT_REJECTED} GROUP BY e_level")}
    ev24 = {r[0]: r[1] for r in conn.execute(
        "SELECT new_level, COUNT(DISTINCT cve_id) FROM events WHERE at >= ? AND kind = 'level' GROUP BY new_level",
        (since,))}
    trending = conn.execute(f"SELECT COUNT(*) FROM vulns WHERE trending_at >= ? AND {db.NOT_REJECTED}", (_since(48),)).fetchone()[0]
    poc = {r[0]: r[1] for r in conn.execute("SELECT verdict, COUNT(*) FROM poc_repos GROUP BY verdict")}
    pub24 = conn.execute(
        f"SELECT COUNT(*) FROM vulns WHERE published >= ? AND e_level >= 1 AND {db.NOT_REJECTED}", (since,)).fetchone()[0]
    ransomware = conn.execute(f"SELECT COUNT(*) FROM vulns WHERE ransomware = 1 AND {db.NOT_REJECTED}").fetchone()[0]
    conn.close()
    return {
        "levels": {str(k): levels.get(k, 0) for k in range(4)},
        "events_24h": {str(k): ev24.get(k, 0) for k in range(1, 4)},
        "published_exploitable_24h": pub24,
        "ransomware": ransomware,
        "trending_48h": trending,
        "poc_repos": poc,
        "total": sum(levels.values()),
    }


SPEED_BUCKETS = [("yayından önce", None, -1), ("0–7 gün", 0, 7), ("8–30 gün", 8, 30), ("31–90 gün", 31, 90),
                 ("91–365 gün", 91, 365), ("1 yıldan fazla", 366, None)]


def _speed_buckets(conn, col: str) -> list[dict]:
    """Yayından ilk kanıta geçen gün sayısının dağılımı. 0-day: kanıt yayından önce."""
    expr = f"CAST(julianday({col}) - julianday(substr(published, 1, 10)) AS INTEGER)"
    rows = conn.execute(f"SELECT {expr} d FROM vulns WHERE {col} IS NOT NULL AND published IS NOT NULL"
                        " AND COALESCE(record_status, '') NOT IN ('missing', 'rejected')").fetchall()
    out = []
    for label, lo, hi in SPEED_BUCKETS:
        n = sum(1 for (d,) in rows if (lo is None or d >= lo) and (hi is None or d <= hi))
        out.append({"label": label, "count": n})
    return out


VENDOR_PLACEHOLDERS = {"n/a", "na", "unknown", "-", "none", "unspecified", "not specified"}
VENDOR_SUFFIX = re.compile(r"[,\s]+(?:corporation|corp\.?|inc\.?|incorporated|ltd\.?|llc|co\.?|gmbh|software foundation)$", re.I)


def _merge_vendors(rows) -> list[dict]:
    """Aynı vendor'ın yazım farklarını birleştirir ("Microsoft Corporation" = "Microsoft"); yer tutucuları atar.
    Radar bağlantısı için en çok kaydı olan yazım (vendor) döner."""
    groups: dict[str, dict] = {}
    for vendor, n in rows:
        v = vendor.strip()
        if v.lower() in VENDOR_PLACEHOLDERS:
            continue
        key = VENDOR_SUFFIX.sub("", v).strip().lower()
        g = groups.setdefault(key, {"vendor": v, "count": 0, "best": 0})
        g["count"] += n
        if n > g["best"]:
            g["vendor"], g["best"] = v, n
    return [{"vendor": g["vendor"], "count": g["count"]}
            for g in sorted(groups.values(), key=lambda g: -g["count"])]


@app.get("/api/stats/series")
def stats_series(days: int = Query(90, ge=7, le=365)):
    """İstatistik sayfası verisi."""
    conn = db.connect()
    since = _since(days * 24)
    try:
        ups = conn.execute(
            "SELECT substr(at, 1, 10) d, new_level, COUNT(DISTINCT cve_id) FROM events WHERE kind = 'level'"
            f" AND at >= ? AND cve_id NOT IN (SELECT cve_id FROM vulns WHERE record_status = 'rejected')"
            " GROUP BY d, new_level", (since,)).fetchall()
        kev = conn.execute(f"SELECT kev_date, COUNT(*) FROM vulns WHERE kev_date >= ? AND {db.NOT_REJECTED} GROUP BY kev_date",
                           (since[:10],)).fetchall()
        vendor_rows = conn.execute(
            f"SELECT vendor, COUNT(*) n FROM vulns WHERE e_level = 3 AND vendor IS NOT NULL AND vendor != '' AND {db.NOT_REJECTED}"
            " GROUP BY vendor").fetchall()
        src = conn.execute(
            "SELECT source, kind, COUNT(DISTINCT cve_id) FROM evidence WHERE confidence = 'high'"
            " GROUP BY source, kind").fetchall()
        # Tek başına belirleyici: o CVE'nin bu seviyedeki tek yüksek güvenli kaynağı
        sole = conn.execute(
            "SELECT source, COUNT(*) FROM (SELECT e.cve_id, MIN(e.source) source FROM evidence e"
            " JOIN vulns v ON v.cve_id = e.cve_id AND v.e_level = 3 AND COALESCE(v.record_status, '') != 'rejected'"
            " WHERE e.confidence = 'high' AND e.kind = 'active' GROUP BY e.cve_id"
            " HAVING COUNT(DISTINCT e.source) = 1) GROUP BY source").fetchall()
        trending = conn.execute(
            f"SELECT cve_id, e_level, title, vendor, product, seen_24h, seen_7d FROM vulns WHERE seen_7d > 0 AND {db.NOT_REJECTED}"
            " ORDER BY seen_7d DESC, seen_24h DESC LIMIT 10").fetchall()
        speed = {"poc": _speed_buckets(conn, "first_poc_at"), "active": _speed_buckets(conn, "first_active_at")}
        conflicts = conn.execute(
            f"SELECT v.cve_id, v.e_level, v.title, v.vendor, v.product,"
            f" (SELECT c.source FROM context c WHERE c.cve_id = v.cve_id AND c.kind IN ('denial', 'correction')"
            f"  ORDER BY c.kind = 'correction' DESC, COALESCE(c.source_date, c.seen_at) DESC LIMIT 1) AS denied_by,"
            f" (SELECT c.kind FROM context c WHERE c.cve_id = v.cve_id AND c.kind IN ('denial', 'correction')"
            f"  ORDER BY c.kind = 'correction' DESC, COALESCE(c.source_date, c.seen_at) DESC LIMIT 1) AS denial_kind"
            f" FROM vulns v WHERE {db.NOT_REJECTED} AND {CONFLICT_SQL}"
            f" ORDER BY v.last_change DESC NULLS LAST, v.published DESC LIMIT 200").fetchall()
    finally:
        conn.close()
    sources: dict[str, dict] = {}
    for source, kind, n in src:
        sources.setdefault(source, {"source": source, "active": 0, "weaponized": 0, "poc": 0, "sole_active": 0})
        sources[source][kind] = n
    for source, n in sole:
        sources.setdefault(source, {"source": source, "active": 0, "weaponized": 0, "poc": 0, "sole_active": 0})
        sources[source]["sole_active"] = n
    daily: dict[str, dict] = {}
    for d, lvl, n in ups:
        daily.setdefault(d, {"date": d, "1": 0, "2": 0, "3": 0, "kev": 0})[str(lvl)] = n
    for d, n in kev:
        daily.setdefault(d, {"date": d, "1": 0, "2": 0, "3": 0, "kev": 0})["kev"] = n
    return {
        "days": days, "since": since[:10],
        "daily": sorted(daily.values(), key=lambda x: x["date"]),
        "vendors": _merge_vendors(vendor_rows)[:15],
        "sources": sorted(sources.values(), key=lambda x: -(x["active"] + x["weaponized"] + x["poc"])),
        "speed": speed,
        "trending": [dict(r) for r in trending],
        "conflicts": {"count": len(conflicts), "items": [dict(r) for r in conflicts[:20]]},
    }


def _evidence(s: str | None) -> tuple[dict[str, int], dict[str, str]]:
    """'kaynak:sayı:3active,…' -> ({kaynak: sayı}, {kaynak: tür}); tür active | weaponized | poc | low."""
    counts, kinds = {}, {}
    for p in (s or "").split(","):
        if p.count(":") >= 2:
            src, n, k = p.rsplit(":", 2)
            counts[src], kinds[src] = int(n), k[1:]
    return counts, kinds


def _pairs(s: str | None) -> dict[str, int]:
    return {k: int(n) for k, n in (p.rsplit(":", 1) for p in (s or "").split(",") if p)}


@app.get("/api/vulns")
def vulns(request: Request, limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)):
    """Filtreler için bkz. api/filters.py. Yanıtta seviye facet'leri ve uygulanan filtre özeti de döner."""
    try:
        f = filters.parse(dict(request.query_params))
    except ValueError as e:
        raise HTTPException(422, str(e))
    where, args, applied = filters.build(f)
    w = " AND ".join(where)
    fw, fargs, _ = filters.build(f, include_levels=False)
    conn = db.connect()
    total = conn.execute(f"SELECT COUNT(*) FROM vulns v WHERE {w}", args).fetchone()[0]
    facets = {str(k): 0 for k in range(4)}
    facets.update({str(r[0]): r[1] for r in conn.execute(
        f"SELECT v.e_level, COUNT(*) FROM vulns v WHERE {' AND '.join(fw)} GROUP BY v.e_level", fargs)})
    rows = conn.execute(
        f"""SELECT v.cve_id, v.title, v.vendor, v.product, v.cvss, v.cvss_vector, v.epss, v.epss_pct, v.published,
                   v.e_level, v.e_changed_at, v.kev_date, v.ransomware, v.ssvc_exploitation, v.ssvc_automatable,
                   v.seen_24h, v.seen_7d, v.trending_at, v.record_status, v.kev_due, v.first_poc_at, v.first_weapon_at, v.first_active_at,
                   {filters.LAST_CHANGE} AS last_change, {exposure.EXPOSURE_SQL} AS exposure,
                   v.cwe, v.e3_groups, v.e3_basis, {CONFLICT_SQL} AS conflict,
                   EXISTS (SELECT 1 FROM context c WHERE c.cve_id = v.cve_id AND c.kind = 'zdi_0day') AS zdi_0day,
                   (SELECT GROUP_CONCAT(source || ':' || n || ':' || k) FROM
                       (SELECT source, COUNT(*) n,
                               -- Rozet rengi: kaynağın bu CVE'deki en güçlü yüksek güvenli kanıt türü; yalnız düşük güvenliyse 'low'
                               COALESCE(MAX(CASE WHEN confidence = 'high' THEN
                                   CASE kind WHEN 'active' THEN '3active' WHEN 'weaponized' THEN '2weaponized'
                                             ELSE '1poc' END END), '0low') k
                        FROM evidence e WHERE e.cve_id = v.cve_id GROUP BY source)) AS ev,
                   (SELECT GROUP_CONCAT(verdict || ':' || n) FROM
                       (SELECT verdict, COUNT(*) n FROM poc_repos p WHERE p.cve_id = v.cve_id GROUP BY verdict)) AS pt
            FROM vulns v WHERE {w} ORDER BY {filters.SORTS[f.sort]} LIMIT ? OFFSET ?""",
        [*args, limit, offset],
    ).fetchall()
    conn.close()
    items = []
    for r in rows:
        d = dict(r)
        d["evidence"], d["evidence_kind"] = _evidence(d.pop("ev"))
        d["poc_trust"] = _pairs(d.pop("pt"))
        d["trending"] = bool(d["trending_at"] and d["trending_at"] >= _since(filters.TRENDING_HOURS))
        d["level_label"] = LEVEL_LABEL[d["e_level"]]
        d["conflict"], d["zdi_0day"] = bool(d["conflict"]), bool(d["zdi_0day"])
        d["cwe_type"] = filters.cwe_type(d["cwe"])
        items.append(d)
    return {"total": total, "items": items, "facets": {"levels": facets}, "applied": applied,
            "levels": list(f.levels), "sort": f.sort}


@app.get("/api/facets/vendors")
def vendor_facets(q: str = "", limit: int = Query(20, ge=1, le=100)):
    """Vendor otomatik tamamlama: en çok exploitable (E1+) kaydı olan vendor'lar."""
    conn = db.connect()
    rows = conn.execute(
        f"SELECT vendor, COUNT(*) n FROM vulns WHERE vendor IS NOT NULL AND vendor != '' AND e_level >= 1 AND {db.NOT_REJECTED}"
        " AND lower(vendor) NOT IN ('n/a', 'unknown', 'na', '-')"   # CNA'ların yer tutucuları öneri değildir
        " AND vendor LIKE ? GROUP BY lower(vendor) ORDER BY n DESC LIMIT ?", (f"%{q.strip()}%", limit)).fetchall()
    conn.close()
    return [{"vendor": r["vendor"], "count": r["n"]} for r in rows]


_COMMIT = re.compile(r"^[0-9a-f]{12,40}$", re.I)


def fixed_versions(affected: list[dict]) -> list[dict]:
    """CVE kaydındaki sürüm aralıklarından düzeltildiği sürümler: affected + lessThan -> lessThan,
    unaffected + version (0 değil) -> version, changes[].at (unaffected). Git commit kimlikleri atlanır."""
    out = []
    for a in affected:
        try:
            versions = json.loads(a.get("versions") or "[]")
        except ValueError:
            continue
        fixed: list[str] = []
        for v in versions if isinstance(versions, list) else []:
            if not isinstance(v, dict) or v.get("versionType") == "git":
                continue
            cands = []
            if v.get("status") == "affected" and v.get("lessThan") not in (None, "", "*"):
                cands.append(str(v["lessThan"]))
            if v.get("status") == "unaffected" and v.get("version") not in (None, "", "0", "*") and not v.get("lessThan"):
                cands.append(str(v["version"]))
            cands += [str(c["at"]) for c in v.get("changes") or [] if isinstance(c, dict)
                      and c.get("status") == "unaffected" and c.get("at")]
            # Joker ("6.0.*") ve birleşik değerler (".NET: 2.0… AND 4.8…") tek bir düzeltilmiş sürüm değildir
            fixed += [c for c in cands if len(c) <= 40 and not _COMMIT.match(c)
                      and not re.search(r"\*|\bAND\b|&|\s", c)]
        fixed = list(dict.fromkeys(fixed))[:8]
        if fixed:
            out.append({"vendor": a.get("vendor"), "product": a.get("product"), "versions": fixed})
    return out[:6]


@app.get("/api/vulns/{cve_id}")
def vuln_detail(cve_id: str):
    conn = db.connect()
    cve_id = cve_id.upper()
    v = conn.execute("SELECT * FROM vulns WHERE cve_id = ?", (cve_id,)).fetchone()
    if not v:
        conn.close()
        raise HTTPException(404, "CVE bulunamadı")
    ev = conn.execute("SELECT source, kind, url, detail, confidence, first_seen FROM evidence WHERE cve_id = ?"
                      " ORDER BY CASE kind WHEN 'active' THEN 0 WHEN 'weaponized' THEN 1 ELSE 2 END, source",
                      (cve_id,)).fetchall()
    aff = conn.execute("SELECT vendor, product, versions, cpes FROM affected WHERE cve_id = ?", (cve_id,)).fetchall()
    events = conn.execute("SELECT old_level, new_level, at, kind, source FROM events WHERE cve_id = ? ORDER BY at",
                          (cve_id,)).fetchall()
    repos = conn.execute("SELECT url, stars, forks, repo_created, owner_created, verdict, score, reasons,"
                         " analyzed_at, error FROM poc_repos WHERE cve_id = ? OR url IN (SELECT url FROM evidence"
                         " WHERE cve_id = ?) ORDER BY CASE verdict WHEN 'guvenilir' THEN 0 WHEN 'belirsiz' THEN 1"
                         " WHEN 'supheli' THEN 2 ELSE 3 END, stars DESC", (cve_id, cve_id)).fetchall()
    sightings = {r[0]: r[1] for r in conn.execute(
        "SELECT type, COUNT(*) FROM sightings WHERE cve_id = ? GROUP BY type", (cve_id,))}
    recent_seen = conn.execute(
        "SELECT source, ts FROM sightings WHERE cve_id = ? AND type = 'seen' AND source LIKE 'http%'"
        " ORDER BY ts DESC LIMIT 10", (cve_id,)).fetchall()
    context = conn.execute("SELECT source, kind, value, url, source_date, seen_at FROM context WHERE cve_id = ?"
                           " ORDER BY kind, COALESCE(source_date, substr(seen_at, 1, 10)) DESC", (cve_id,)).fetchall()
    groups = cve_groups(conn, cve_id)
    conflict = conn.execute(f"SELECT {CONFLICT_SQL} FROM vulns v WHERE v.cve_id = ?", (cve_id,)).fetchone()[0]
    # Güven analizi henüz yapılmamış PoC depoları: kullanıcı kodu çalıştırmadan önce uyarılsın
    roots = {e["url"]: poctrust.repo_root(e["url"]) for e in ev if e["source"] in ("poc_github", "trickest", "circl")
             and poctrust.is_poc_repo_url(e["url"], from_poc_list=e["source"] != "circl")}
    analyzed = {r[0] for r in conn.execute(
        f"SELECT url FROM poc_repos WHERE analyzed_at IS NOT NULL AND url IN ({','.join('?' * len(roots))})",
        list(set(roots.values())))} if roots else set()
    conn.close()
    d = dict(v)
    d["level_label"] = LEVEL_LABEL[d["e_level"]]
    d["evidence"] = [dict(e) for e in ev]
    for e in d["evidence"]:
        if e["url"] in roots:
            e["unanalyzed"] = roots[e["url"]] not in analyzed
    d["affected"] = [dict(a) for a in aff]
    d["events"] = [dict(e) for e in events]
    d["poc_repos"] = [dict(r) | {"reasons": json.loads(r["reasons"] or "[]")} for r in repos]
    d["sightings"] = {"counts": sightings, "recent_seen": [dict(r) for r in recent_seen]}
    d["context"] = [dict(c) for c in context]
    d["independent_groups"] = groups if d["e_level"] == 3 else []
    d["conflict"] = bool(conflict)
    d["cwe_type"] = filters.cwe_type(d.get("cwe"))
    d["cwe_type_label"] = filters.CWE_TYPES[d["cwe_type"]][0] if d["cwe_type"] else None
    d["fixed_versions"] = fixed_versions(d["affected"])
    d["exposure"], d["exposure_reason"] = exposure.classify(
        d.get("cvss_vector"), d.get("ssvc_automatable"), any(e["source"] == "shadowserver" for e in d["evidence"]))
    return d


@app.get("/api/events")
def events(limit: int = Query(50, ge=1, le=500)):
    conn = db.connect()
    rows = conn.execute(
        "SELECT ev.id, ev.cve_id, ev.kind, ev.source, ev.old_level, ev.new_level, ev.at, ev.notified,"
        " v.title, v.vendor, v.product"
        " FROM events ev JOIN vulns v USING (cve_id) ORDER BY ev.id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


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


@app.get("/api/sources")
def sources():
    conn = db.connect()
    state = {r["source"]: dict(r) for r in conn.execute("SELECT * FROM source_state")}
    # "count" son turdaki kayıt sayısıdır (RSS/CIRCL için yalnızca yeni olanlar); toplam kanıt ayrıca verilir
    totals = {r[0]: r[1] for r in conn.execute("SELECT source, COUNT(*) FROM evidence GROUP BY source")}
    conn.close()
    return [{"source": c.name, "label": c.label, "interval_minutes": c.interval_minutes,
             "confidence": c.confidence, "evidence_total": totals.get(c.name, 0),
             "stale_hours": (lambda h: round(h, 1) if h else None)(stale_hours(state.get(c.name), c.interval_minutes)),
             **{k: v for k, v in state.get(c.name, {}).items() if k != "source"}}
            for c in ALL]


# ---------------- Tarama ----------------

def _last_ok_from_db() -> str | None:
    conn = db.connect()
    try:
        return conn.execute("SELECT MAX(last_ok) FROM source_state").fetchone()[0]
    finally:
        conn.close()


@app.get("/api/scan")
def scan_status():
    s = scanner.status()
    if not s["last_finished"]:
        # Yeniden başlatmadan sonra bellekte bilgi yok: veritabanındaki son başarılı çalıştırmayı göster
        s["last_finished"] = _last_ok_from_db()
        s["from_db"] = True
    return s


def _last_backup_info() -> dict | None:
    from core import backup
    b = backup.last_backup()
    if not b:
        return None
    st = b.stat()
    return {"file": b.name, "at": datetime.fromtimestamp(st.st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "mb": round(st.st_size / 1e6, 1)}


def health_state() -> dict:
    """Sağlık durumu (/api/health ve Telegram durum mesajı ortak kullanır). problems: gerçek arıza; warnings: bayat kaynak."""
    problems = []
    try:
        last_ok = _last_ok_from_db()
    except Exception as e:
        return {"ok": False, "problems": [f"veritabanı: {type(e).__name__}"], "warnings": []}
    engine = os.environ.get("HEIMDAL_SCANNER", "1") != "0"
    if engine:
        _, problems = scanner.health()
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
        warnings.append(f"Telegram gönderilemiyor: {telegram.last_error}")
    body = {"ok": not problems, "problems": problems, "warnings": warnings, "scanner": engine, "running": st["running"],
            "running_minutes": round(scanner.running_seconds() / 60, 1), "last_finished": st["last_finished"] or last_ok,
            "consecutive_failures": st["consecutive_failures"], "last_error": st["last_error"],
            "last_backup": _last_backup_info(), "backup_error": scanner.backup_error}
    return body


@app.get("/api/health")
def health():
    """Sağlık: API ve veritabanı yanıt veriyor mu, tarama motoru çalışıyor mu. Sorun varsa 503."""
    body = health_state()
    return JSONResponse(body, 200 if body["ok"] else 503)


def scan_now(request: Request):
    _require_local(request)
    if os.environ.get("HEIMDAL_SCANNER", "1") == "0":
        raise HTTPException(503, "Tarama motoru kapalı (HEIMDAL_SCANNER=0)")
    if not scanner.trigger():
        return JSONResponse({"started": False, "message": "Tarama zaten sürüyor", **scanner.status()}, 409)
    return {"started": True}


if not PUBLIC:
    app.post("/api/scan")(scan_now)


# ---------------- API anahtarları ----------------

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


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
    """
    msg = "Bu işlem yalnızca sunucunun çalıştığı makineden (http://localhost) yapılabilir"
    host = request.client.host if request.client else ""
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if not loopback or _hostname(request.headers.get("host", "")) not in LOCAL_HOSTS:
        raise HTTPException(403, msg)
    origin = request.headers.get("origin")
    if origin and _hostname(urlsplit(origin).netloc) not in LOCAL_HOSTS:
        raise HTTPException(403, msg)


def _spec(key: str) -> dict:
    if key not in settings.SPECS:
        raise HTTPException(404, "Bilinmeyen ayar")
    return settings.SPECS[key]


def settings_list(request: Request):
    _require_local(request)
    return settings.describe()


def settings_set(key: str, request: Request, value: str = Body(..., embed=True)):
    _require_local(request)
    _spec(key)
    try:
        settings.set_value(key, value)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return next(s for s in settings.describe() if s["key"] == key)


def settings_delete(key: str, request: Request):
    _require_local(request)
    _spec(key)
    settings.delete(key)
    return next(s for s in settings.describe() if s["key"] == key)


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
            ok, why = telegram.send_text("✅ Heimdal bağlantı denemesi: bildirimler bu sohbete gelecek.", chat_id=val)
            return {"ok": ok, "message": "Deneme mesajı gönderildi" if ok else f"Gönderilemedi: {why}"}
        settings.validate(key, val)
        return {"ok": True, "message": "Biçim geçerli"}
    except ValueError as e:
        return {"ok": False, "message": str(e)}
    except requests.RequestException as e:
        return {"ok": False, "message": f"Servise ulaşılamadı: {type(e).__name__}"}


if not PUBLIC:
    app.get("/api/settings")(settings_list)
    app.put("/api/settings/{key}")(settings_set)
    app.delete("/api/settings/{key}")(settings_delete)
    app.post("/api/settings/{key}/test")(settings_test)


# ---------------- Web Push ----------------

@app.get("/api/push/key")
def push_key():
    return {"publicKey": notifier.public_key()}


@app.post("/api/push/subscribe")
def push_subscribe(subscription: dict = Body(...), min_level: int = Body(3, ge=1, le=3),
                   notify_trending: bool = Body(False)):
    conn = db.connect()
    try:
        if PUBLIC:
            endpoint = subscription.get("endpoint") if isinstance(subscription, dict) else None
            known = conn.execute("SELECT 1 FROM push_subscriptions WHERE endpoint = ?", (endpoint,)).fetchone()
            total = conn.execute("SELECT COUNT(*) FROM push_subscriptions").fetchone()[0]
            if not known and total >= MAX_PUBLIC_SUBSCRIPTIONS:
                raise HTTPException(503, "Abonelik kapasitesi dolu")
        notifier.subscribe(conn, subscription, min_level, notify_trending)
    except ValueError as e:
        raise HTTPException(400, str(e))
    finally:
        conn.close()
    return {"ok": True}


@app.post("/api/push/unsubscribe")
def push_unsubscribe(endpoint: str = Body(..., embed=True)):
    conn = db.connect()
    notifier.unsubscribe(conn, endpoint)
    conn.close()
    return {"ok": True}


@app.post("/api/push/test")
def push_test(endpoint: str = Body(..., embed=True)):
    if PUBLIC:
        import time
        now = time.monotonic()
        if now - _last_test.get(endpoint, -1e9) < 60:
            raise HTTPException(429, "Test bildirimi en fazla dakikada bir gönderilebilir")
        if len(_last_test) > 10000:
            _last_test.clear()
        _last_test[endpoint] = now
    conn = db.connect()
    row = conn.execute("SELECT * FROM push_subscriptions WHERE endpoint = ?", (endpoint,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(404, "Abonelik bulunamadı")
    ok = notifier.send(conn, row, {"title": "Heimdal test bildirimi",
                                   "body": "Bildirimler çalışıyor. Sekme kapalıyken de gelecek.",
                                   "tag": "heimdal-test", "url": "/"})
    conn.commit()
    conn.close()
    if not ok:
        raise HTTPException(502, "Push servisi bildirimi reddetti; sunucu logunu kontrol edin")
    return {"ok": True}


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    """Sayfadaki <link rel="icon"> etiketine bakmadan /favicon.ico isteyen tarayıcılar için aynı göz ikonu."""
    return FileResponse(WEB / "favicon.svg", media_type="image/svg+xml")


app.mount("/", StaticFiles(directory=WEB, html=True), name="web")
