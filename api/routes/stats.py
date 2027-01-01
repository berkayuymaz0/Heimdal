"""Genel durum ve istatistik uçları: /api/config, /api/stats, /api/stats/series."""
import os
import statistics

from collections import Counter

from fastapi import APIRouter, Query, Request

from core import db
from core.exploitability import CONFLICT_SQL, RISE_SQL, conflict_statement, raised_since
from core.provenance import groups
from core.vendors import vendor_key

from .. import filters
from . import iso_since

router = APIRouter()


@router.get("/api/config")
def config(request: Request):
    """Arayüzün hangi özellikleri göstereceğini belirler."""
    public = request.app.state.public
    return {"public": public, "manual_scan": not public and os.environ.get("HEIMDAL_SCANNER", "1") != "0",
            "settings": not public, "cwe_types": {k: label for k, (label, _) in filters.CWE_TYPES.items()}}


def listed_count(conn, **params) -> int:
    """/api/vulns'un aynı parametrelerle döndüğü toplam: listeye bağlanan sayılar o listenin süzgeciyle sayılır."""
    f = filters.parse(params)
    # Bütün seviyeler isteniyorsa seviye koşulu hiçbir şeyi elemez, yalnızca seçici indekslerin kullanılmasını önler
    where, args, _ = filters.build(f, include_levels=set(f.levels) != set(filters.ALL_LEVELS))
    return conn.execute(f"SELECT COUNT(*) FROM vulns v WHERE {' AND '.join(where)}", args).fetchone()[0]


ALL_LEVELS = "3,2,1,0"


@router.get("/api/stats")
def stats():
    """Sayaç kartları. Bağlantısı olan her sayı, açtığı listenin toplamıdır (web/index.js, CARD_ACTIONS). Süreler
    kayan penceredir: şu andan geriye 24 (gündem: 48) saat.
    events_24h: son 24 saatte yükselip o seviyeyi koruyan CVE'ler (raised_since; günlük özetle aynı sayı).
    raised_24h: son yükselmesi son 24 saatte olan CVE'ler. Dönem içinde düşüp yeniden yükselen CVE bunda vardır ama
    dönemin başındaki seviyesini aşmadıysa events_24h'te yoktur; bu yüzden toplamları birkaç kayıt farklı olabilir."""
    conn = db.connect()
    try:
        conn.execute("BEGIN")      # bütün sayılar aynı andan okunur
        levels = {r[0]: r[1] for r in conn.execute(f"SELECT e_level, COUNT(*) FROM vulns WHERE {db.LISTED} GROUP BY e_level")}
        risen = Counter(raised_since(conn, iso_since(24)).values())
        poc = {r[0]: r[1] for r in conn.execute("SELECT verdict, COUNT(*) FROM poc_repos WHERE verdict IS NOT NULL"
                                             " GROUP BY verdict")}
        return {
            "levels": {str(k): levels.get(k, 0) for k in range(4)},
            "events_24h": {str(k): risen[k] for k in range(1, 4)},
            "raised_24h": listed_count(conn, levels="3,2,1", date_field="change", days="1"),
            "published_exploitable_24h": listed_count(conn, date_field="published", days="1"),
            "ransomware": listed_count(conn, levels=ALL_LEVELS, ransomware="1"),
            "trending_48h": listed_count(conn, levels=ALL_LEVELS, trending="1"),
            "poc_repos": poc,
            "poc_suspicious_cves": listed_count(conn, levels=ALL_LEVELS, poc="suspicious"),
            "total": sum(levels.values()),
        }
    finally:
        conn.close()


SPEED_BUCKETS = [("0–7 gün", 0, 7), ("8–30 gün", 8, 30), ("31–90 gün", 31, 90), ("91–365 gün", 91, 365),
                 ("1 yıldan fazla", 366, None)]


def _speed_buckets(conn, col: str, before: str, published_since: str = "") -> list[dict]:
    """İlk kamuya açıklamadan ilk kanıta geçen gün sayısının dağılımı. before: kanıtı açıklamadan önce olanların
    (ilk kova) adı. published_since: yalnızca bu günden beri yayımlanan CVE'ler."""
    expr = f"CAST(julianday({col}) - julianday(COALESCE(disclosed_at, substr(published, 1, 10))) AS INTEGER)"
    rows = conn.execute(f"SELECT {expr} d FROM vulns WHERE {col} IS NOT NULL AND published >= ? AND {db.LISTED}",
                        (published_since,)).fetchall()
    out = []
    for label, lo, hi in [(before, None, -1), *SPEED_BUCKETS]:
        n = sum(1 for (d,) in rows if (lo is None or d >= lo) and (hi is None or d <= hi))
        out.append({"label": label, "count": n, "before": lo is None})
    return out


def _single_group_e3(conn) -> dict:
    """Aktif sömürü kanıtı tek bir kuruma dayanan E3'ler ("Tek kuruma dayanan E3" süzgeci) ve o kurumlar
    (core/provenance.py; ör. CIRCL'in aktardığı CISA KEV kaydı CISA'dır)."""
    single = f"v.e_level = 3 AND v.e3_groups = 1 AND {db.LISTED}"
    # Yalnız toplayıcıya dayananların kurumu e3_basis'te saklıdır; ötekilerinki kanıtlarından bulunur
    by_group = Counter(dict(conn.execute(
        f"SELECT v.e3_basis, COUNT(*) FROM vulns v WHERE {single} AND v.e3_basis IS NOT NULL GROUP BY v.e3_basis").fetchall()))
    evidence: dict[tuple, list] = {}
    for cve, vendor, source, detail in conn.execute(
            f"SELECT v.cve_id, v.vendor, e.source, e.detail FROM vulns v JOIN evidence e ON e.cve_id = v.cve_id"
            f" AND e.kind = 'active' AND e.confidence = 'high' WHERE {single} AND v.e3_basis IS NULL"):
        evidence.setdefault((cve, vendor), []).append((source, detail))
    by_group.update(" + ".join(groups(rows, vendor)) for (_, vendor), rows in evidence.items())
    return {"total": listed_count(conn, levels="3", single_source="1"),
            "by_group": [{"group": g, "n": n} for g, n in sorted(by_group.items(), key=lambda x: (-x[1], x[0]))]}


def _merge_vendors(rows) -> list[dict]:
    """Aynı vendor'ın yazım farklarını birleştirir ("Microsoft Corporation" = "Microsoft"); yer tutucuları atar.
    Radar bağlantısı için en çok kaydı olan yazım (vendor) döner."""
    groups: dict[str, dict] = {}
    for vendor, n in rows:
        v, key = vendor.strip(), vendor_key(vendor)
        if key is None:
            continue
        g = groups.setdefault(key, {"vendor": v, "count": 0, "best": 0})
        g["count"] += n
        if n > g["best"]:
            g["vendor"], g["best"] = v, n
    return [{"vendor": g["vendor"], "count": g["count"]}
            for g in sorted(groups.values(), key=lambda g: -g["count"])]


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
            WHERE v.kev_date >= ? AND {db.LISTED}
              AND f.first_date < v.kev_date""", (since_date,)).fetchall()
    total = conn.execute(f"SELECT COUNT(*) FROM vulns WHERE kev_date >= ? AND {db.LISTED}",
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
    return build_series([days])[days]


def build_series(periods) -> dict[int, dict]:
    """İstatistik sayfası verisi, istenen her dönem (gün) için. Döneme bağlı olmayan sorgular bir kez çalışır.
    Dönem UTC günleriyledir: since gününün başından şu ana kadar (son gün yarımdır).
    Listede görünmeyen CVE'ler (geri çekilmiş, kaydı olmayan) hiçbir sayıya girmez.
    events_since: Heimdal'ın kayda başladığı gün (ilk olay ya da ilk görülen CVE, hangisi önceyse); öncesinde yükselme sayısı sıfır değil, bilinmiyordur."""
    conn = db.connect()
    try:
        conn.execute("BEGIN")      # bütün sayılar aynı andan okunur
        common = _common_series(conn)
        return {days: _period_series(conn, days, common) for days in periods}
    finally:
        conn.close()


def _common_series(conn) -> dict:
    """Seçilen dönemden bağımsız bölümler."""
    # İlk tarama olay yazmaz: kayıt, ilk olaydan önce ilk CVE'nin görülmesiyle başlamıştır
    started = min(filter(None, (conn.execute("SELECT MIN(at) FROM events").fetchone()[0],
                                conn.execute("SELECT MIN(first_seen) FROM vulns").fetchone()[0])), default=None)
    vendor_rows = conn.execute(
        # Bağlantının açtığı listeyle aynı kayıtlar sayılır (db.LISTED)
        f"SELECT vendor, COUNT(*) n FROM vulns WHERE e_level = 3 AND vendor_key IS NOT NULL AND {db.LISTED}"
        " GROUP BY vendor").fetchall()
    sources: dict[str, dict] = {}
    for source, kind, n in conn.execute(
            "SELECT source, kind, COUNT(DISTINCT cve_id) FROM evidence WHERE confidence = 'high'"
            f" AND cve_id NOT IN (SELECT cve_id FROM vulns WHERE NOT ({db.LISTED})) GROUP BY source, kind"):
        sources.setdefault(source, {"source": source, "active": 0, "weaponized": 0, "poc": 0})[kind] = n
    fresh = iso_since(filters.TRENDING_HOURS)
    trending = conn.execute(
        "SELECT cve_id, e_level, title, vendor, product, seen_24h, seen_7d,"
        " COALESCE(trending_at >= ?, 0) OR COALESCE(hype_at >= ?, 0) AS trending"
        f" FROM vulns WHERE seen_7d > 0 AND {db.LISTED} ORDER BY seen_7d DESC, seen_24h DESC LIMIT 10",
        (fresh, fresh)).fetchall()
    conflicts = []
    for r in conn.execute(
            f"SELECT v.cve_id, v.e_level, v.title, v.vendor, v.product FROM vulns v WHERE {db.LISTED} AND {CONFLICT_SQL}"
            f" ORDER BY v.last_change DESC NULLS LAST, v.published DESC LIMIT 20").fetchall():
        denial = conflict_statement(conn, r["cve_id"])
        conflicts.append(dict(r) | {"denied_by": denial["source"], "denial_kind": denial["kind"]})
    return {
        "events_since": started and started[:10],
        "vendors": _merge_vendors(vendor_rows)[:15],
        "sources": sorted(sources.values(), key=lambda x: -(x["active"] + x["weaponized"] + x["poc"])),
        "single_group_e3": _single_group_e3(conn),
        "speed_active": _speed_buckets(conn, "first_active_at", "açıklamadan önce (0-day)"),
        "trending": [dict(r) | {"trending": bool(r["trending"])} for r in trending],
        "conflicts": {"count": listed_count(conn, levels=ALL_LEVELS, conflict="1"), "items": conflicts},
    }


def _period_series(conn, days: int, common: dict) -> dict:
    since = iso_since(days * 24)[:10]
    daily: dict[str, dict] = {}
    for d, lvl, n in conn.execute(
            "SELECT substr(e.at, 1, 10) d, e.new_level, COUNT(DISTINCT e.cve_id) FROM events e JOIN vulns v USING (cve_id)"
            f" WHERE {RISE_SQL} AND e.at >= ? AND {db.LISTED} GROUP BY d, e.new_level", (since,)):
        daily.setdefault(d, {"date": d, "1": 0, "2": 0, "3": 0, "kev": 0})[str(lvl)] = n
    for d, n in conn.execute(f"SELECT kev_date, COUNT(*) FROM vulns WHERE kev_date >= ? AND {db.LISTED} GROUP BY kev_date",
                             (since,)):
        daily.setdefault(d, {"date": d, "1": 0, "2": 0, "3": 0, "kev": 0})["kev"] = n
    return {
        "days": days, "since": since, "events_since": common["events_since"],
        "daily": sorted(daily.values(), key=lambda x: x["date"]),
        "vendors": common["vendors"],
        "sources": common["sources"],
        "single_group_e3": common["single_group_e3"],
        "speed": {"active": common["speed_active"],
                  # Eski kayıtlarda CVE numarası çoğu zaman exploit'ten sonra verilmiştir: yalnızca dönemde yayımlananlar
                  "poc_recent": _speed_buckets(conn, "first_poc_at", "CVE kaydından önce", since)},
        "kev_lead": kev_lead(conn, since),
        "trending": common["trending"],
        "conflicts": common["conflicts"],
    }
