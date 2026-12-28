"""Genel durum ve istatistik uçları: /api/config, /api/stats, /api/stats/series."""
import os
import re
import statistics

from fastapi import APIRouter, Query, Request

from core import db
from core.exploitability import CONFLICT_SQL

from .. import filters
from . import iso_since

router = APIRouter()


@router.get("/api/config")
def config(request: Request):
    """Arayüzün hangi özellikleri göstereceğini belirler."""
    public = request.app.state.public
    return {"public": public, "manual_scan": not public and os.environ.get("HEIMDAL_SCANNER", "1") != "0",
            "settings": not public, "cwe_types": {k: label for k, (label, _) in filters.CWE_TYPES.items()}}


@router.get("/api/stats")
def stats():
    """Sayaç kartları. Kart tıklanınca açılan listeyle aynı kayıtları sayar (db.LISTED)."""
    conn = db.connect()
    since = iso_since(24)
    levels = {r[0]: r[1] for r in conn.execute(f"SELECT e_level, COUNT(*) FROM vulns WHERE {db.LISTED} GROUP BY e_level")}
    ev24 = {r[0]: r[1] for r in conn.execute(
        "SELECT new_level, COUNT(DISTINCT cve_id) FROM events WHERE at >= ? AND kind = 'level' AND notified != 2 GROUP BY new_level",
        (since,))}
    trending = conn.execute(f"SELECT COUNT(*) FROM vulns WHERE (trending_at >= ? OR hype_at >= ?) AND {db.LISTED}",
        (iso_since(48), iso_since(48))).fetchone()[0]
    poc = {r[0]: r[1] for r in conn.execute("SELECT verdict, COUNT(*) FROM poc_repos WHERE verdict IS NOT NULL"
                                         " GROUP BY verdict")}
    pub24 = conn.execute(
        f"SELECT COUNT(*) FROM vulns WHERE published >= ? AND e_level >= 1 AND {db.LISTED}", (since,)).fetchone()[0]
    ransomware = conn.execute(f"SELECT COUNT(*) FROM vulns WHERE ransomware = 1 AND {db.LISTED}").fetchone()[0]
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


SPEED_BUCKETS = [("açıklamadan önce", None, -1), ("0–7 gün", 0, 7), ("8–30 gün", 8, 30), ("31–90 gün", 31, 90),
                 ("91–365 gün", 91, 365), ("1 yıldan fazla", 366, None)]


def _speed_buckets(conn, col: str) -> list[dict]:
    """İlk kamuya açıklamadan ilk kanıta geçen gün sayısının dağılımı. 0-day: kanıt açıklamadan önce."""
    expr = f"CAST(julianday({col}) - julianday(COALESCE(disclosed_at, substr(published, 1, 10))) AS INTEGER)"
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


# CISA'nın kendi kayıtları ve KEV'i aktaran kaynaklar "önce" sayılmaz (EUVD, KEV verisini otomatik aktarır)
# CISA'nın kendi kayıtları (KEV, SSVC kararı, ICS bildirimi ve CIRCL'deki CISA KEV kopyası) "KEV'den önce" sayılmaz.
# Başka kaynakların KEV kopyaları ayrıca elenmez: kopya, kaynağından önce tarihli olamaz. ENISA bazen KEV'den önce
# listeler (EUVD'nin "exploited since" tarihi sonradan KEV gününe kayabilir; ilk görülen tarih saklanır).
NOT_CISA = ("NOT (e.source IN ('cisa_kev', 'cisa_ssvc', 'cisa_ics')"
            " OR (e.source IN ('circl', 'circl_kev') AND e.detail LIKE 'KEV kataloğu: CISA %'))")


def kev_lead(conn, since_date: str) -> dict:
    """Dönemde KEV'e eklenenlerden kaçında CISA dışı bir kaynağın aktif sömürü kanıtı KEV'den önce vardı.
    Tarih kaynağın kendi tarihidir (yoksa Heimdal'ın ilk görmesi); Heimdal'ın o kaynağı okuduğu an değildir."""
    rows = conn.execute(
        f"""SELECT v.cve_id, v.title, v.vendor, v.kev_date, f.first_date, f.source,
                   CAST(julianday(v.kev_date) - julianday(f.first_date) AS INTEGER) AS days
            FROM vulns v JOIN (
                SELECT cve_id, source, first_date FROM (
                    SELECT e.cve_id, e.source, COALESCE(e.source_date, substr(e.first_seen, 1, 10)) AS first_date,
                           ROW_NUMBER() OVER (PARTITION BY e.cve_id
                                              ORDER BY COALESCE(e.source_date, substr(e.first_seen, 1, 10)), e.source) rn
                    FROM evidence e
                    WHERE e.kind = 'active' AND e.confidence = 'high' AND {NOT_CISA})
                WHERE rn = 1) f ON f.cve_id = v.cve_id
            WHERE v.kev_date >= ? AND {db.NOT_REJECTED.replace('record_status', 'v.record_status')}
              AND f.first_date < v.kev_date""", (since_date,)).fetchall()
    total = conn.execute(f"SELECT COUNT(*) FROM vulns WHERE kev_date >= ? AND {db.NOT_REJECTED}",
                         (since_date,)).fetchone()[0]
    days = sorted(r["days"] for r in rows)
    by_source: dict[str, int] = {}
    for r in rows:
        by_source[r["source"]] = by_source.get(r["source"], 0) + 1
    return {"total": total, "earlier": len(rows),
            "median_days": round(statistics.median(days)) if days else None,
            "by_source": [{"source": s, "n": n} for s, n in sorted(by_source.items(), key=lambda x: -x[1])],
            # En son KEV'e eklenenler (en büyük fark değil: KEV 2021'de kurulurken eklenen eski açıklar yıllar gösterir)
            "items": [dict(r) for r in sorted(rows, key=lambda r: (r["kev_date"], r["days"]), reverse=True)[:10]]}


@router.get("/api/stats/series")
def stats_series(days: int = Query(90, ge=7, le=365)):
    """İstatistik sayfası verisi."""
    conn = db.connect()
    since = iso_since(days * 24)
    try:
        ups = conn.execute(
            "SELECT substr(at, 1, 10) d, new_level, COUNT(DISTINCT cve_id) FROM events WHERE kind = 'level'"
            f" AND notified != 2 AND at >= ? AND cve_id NOT IN (SELECT cve_id FROM vulns WHERE record_status = 'rejected')"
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
        lead = kev_lead(conn, since[:10])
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
        "kev_lead": lead,
        "trending": [dict(r) for r in trending],
        "conflicts": {"count": len(conflicts), "items": [dict(r) for r in conflicts[:20]]},
    }
