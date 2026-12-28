"""Zafiyet listesi ve detayı: /api/vulns, /api/vulns/{cve_id}, /api/facets/vendors, /api/events."""
import json

from fastapi import APIRouter, HTTPException, Query, Request

from core import db, exposure, poctrust
from core.exploitability import CONFLICT_SQL, LEVEL_LABEL, last_rises, official_statements
from core.fixed_versions import fixed_versions
from core.provenance import cve_groups
from core.vendor_search import similar_vendors, vendor_counts
from core.vendors import vendor_key

from .. import filters
from . import error_text, iso_since

router = APIRouter()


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


NEWS_SOURCES = filters.LOW_ONLY_SOURCES - {"rapid7"}


def _low_reason(e, suspicious: set[str]) -> str:
    """Düşük güvenli kanıtın seviyeyi neden belirlemediği. suspicious: şüpheli/kaldırılmış depoların adresleri."""
    if e["source"] in NEWS_SOURCES:
        return "haber kaynağı"
    if e["kind"] == "poc" and (e["source"] in ("poc_github", "trickest") or poctrust.repo_root(e["url"]) in suspicious):
        return "şüpheli/kaldırılmış PoC deposu"      # depo listelerinin kanıtını yalnızca güven analizi düşürür
    if e["source"] == "circl" and not (e["detail"] or "").startswith("KEV kataloğu:"):
        return "topluluk bildirimi"
    # Rapid7'nin aktardığı haber; CIRCL'in aktardığı ticari/topluluk KEV katalogu ya da doğrulanmamış katalog kaydı
    return "başkasından aktarım"


# Exploit-DB'nin E2 → E1 göçünün (core/db.py, _demote_exploitdb) düşüşü: kanıt kaldırılmadı, türü değişti. Aynı kaynağın gerçek
# düşüşlerinden iki şeyle ayrılır: olay göç işaretiyle aynı anda (en çok birkaç dakika önce) yazılmıştır ve göçün
# "doğrulanmış" notuyla PoC'ye çevirdiği kanıt o andan önce vardır. `e`: events
RECLASSIFIED_SQL = """(e.kind = 'drop' AND e.source = 'exploitdb' AND e.old_level = 2 AND e.new_level = 1
    AND EXISTS (SELECT 1 FROM feed_items f WHERE f.source = 'heimdal' AND f.item_key = 'edb-poc:1'
                AND julianday(f.seen_at) - julianday(e.at) BETWEEN 0 AND 0.01)
    AND EXISTS (SELECT 1 FROM evidence x WHERE x.cve_id = e.cve_id AND x.source = 'exploitdb' AND x.kind = 'poc'
                AND x.detail LIKE '% · doğrulanmış' AND x.first_seen <= e.at))"""

def _exact_note(conn, cve_id: str) -> str | None:
    """Tam CVE araması boş döndü: kayıt geri çekilmiş ("rejected"), diğer filtrelere takılmış ("filtered") ya da yok (None)."""
    r = conn.execute("SELECT record_status, title FROM vulns WHERE cve_id = ?", (cve_id,)).fetchone()
    return r and ("rejected" if "rejected" in (r["record_status"], (r["title"] or "").lower()) else "filtered")


@router.get("/api/vulns")
def vulns(request: Request, limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0, le=1_000_000)):
    """Filtreler için bkz. api/filters.py. Yanıtta seviye facet'leri ve uygulanan filtre özeti de döner.
    levels: gerçekten uygulanan seviyeler (tam CVE aramasında hepsi). note: tam CVE araması neden boş (_exact_note).
    suggestions: üretici adı hiçbir kayıtla eşleşmediyse benzer adlar. Kayıtlarda old_level/new_level: last_change
    tarihli yükselmenin seviyeleri (yükselme yoksa null)."""
    try:
        f = filters.parse(dict(request.query_params))
    except ValueError as e:
        raise HTTPException(422, str(e))
    where, args, applied = filters.build(f)
    w = " AND ".join(where)
    fw, fargs, _ = filters.build(f, include_levels=False)
    conn = db.connect()
    conn.execute("BEGIN")      # sayılar ve satırlar aynı andan okunur
    facets = {str(k): 0 for k in range(4)}
    if f.q and not f.exact:
        # Metin araması bütün tabloyu okur: eşleşenler bir kez bulunur, seviye sayıları ve sayfa onlardan çıkarılır.
        # Satırlar Python'a alınmaz (on binlerce olabilir): GIL yüzünden aynı anda gelen aramalar birbirini beklerdi
        found = conn.execute("SELECT v.e_level, COUNT(*), json_group_array(v.rowid) FROM vulns v"
                             f" WHERE {' AND '.join(fw)} GROUP BY v.e_level", fargs).fetchall()
        facets.update({str(lv): n for lv, n, _ in found})
        args = [ids for lv, _, ids in found if lv in f.effective_levels]
        w = f"v.rowid IN ({' UNION ALL '.join(['SELECT value FROM json_each(?)'] * len(args))})"
    else:
        facets.update({str(r[0]): r[1] for r in conn.execute(
            f"SELECT v.e_level, COUNT(*) FROM vulns v WHERE {' AND '.join(fw)} GROUP BY v.e_level", fargs)})
    total = sum(facets[str(lv)] for lv in f.effective_levels)
    fresh = iso_since(filters.TRENDING_HOURS)
    rows = conn.execute(
        f"""SELECT v.cve_id, v.title, v.vendor, v.product, v.cvss, v.cvss_vector, v.epss, v.epss_pct, v.published,
                   v.e_level, v.e_changed_at, v.kev_date, v.ransomware, v.ssvc_exploitation, v.ssvc_automatable,
                   v.seen_24h, v.seen_7d, v.trending_at, v.record_status, v.kev_due, v.first_poc_at, v.first_weapon_at, v.first_active_at, v.disclosed_at,
                   {filters.LAST_CHANGE} AS last_change, {exposure.EXPOSURE_SQL} AS exposure,
                   v.cwe, v.e3_groups, v.e3_basis, v.hype, v.hype_rank, v.hype_at, {CONFLICT_SQL} AS conflict, {filters.TRENDING_SQL} AS trending,
                   EXISTS (SELECT 1 FROM context c WHERE c.cve_id = v.cve_id AND c.kind = 'zdi_0day') AS zdi_0day,
                   (SELECT GROUP_CONCAT(source || ':' || n || ':' || k) FROM
                       (SELECT source, COUNT(*) n,
                               -- Rozet rengi: kaynağın bu CVE'deki en güçlü yüksek güvenli kanıt türü; yalnız düşük güvenliyse 'low'
                               COALESCE(MAX(CASE WHEN confidence = 'high' THEN
                                   CASE kind WHEN 'active' THEN '3active' WHEN 'weaponized' THEN '2weaponized'
                                             ELSE '1poc' END END), '0low') k
                        FROM evidence e WHERE e.cve_id = v.cve_id GROUP BY source)) AS ev,
                   (SELECT GROUP_CONCAT(verdict || ':' || n) FROM
                       (SELECT verdict, COUNT(*) n FROM poc_repos p WHERE p.cve_id = v.cve_id
                        OR p.url IN (SELECT e.url FROM evidence e WHERE e.cve_id = v.cve_id) GROUP BY verdict)) AS pt
            FROM vulns v WHERE {w} ORDER BY {filters.SORTS[f.sort]} LIMIT ? OFFSET ?""",
        [fresh, fresh, *args, limit, offset],
    ).fetchall()
    rises = last_rises(conn, [r["cve_id"] for r in rows])
    note = _exact_note(conn, f.exact) if f.exact and not total else None
    unknown = f.vendor and not total and not conn.execute("SELECT 1 FROM vulns WHERE vendor_key = ?",
                                                          (vendor_key(f.vendor),)).fetchone()
    suggestions = similar_vendors(conn, f.vendor) if unknown else []
    conn.close()
    items = []
    for r in rows:
        d = dict(r)
        d["evidence"], d["evidence_kind"] = _evidence(d.pop("ev"))
        d["poc_trust"] = _pairs(d.pop("pt"))
        if not (d["hype_at"] and d["hype_at"] >= fresh):      # cvemon puanı yalnızca son 48 saatte listelendiyse
            d["hype"] = d["hype_rank"] = None
        d["old_level"], d["new_level"] = rises.get(d["cve_id"], (None, None))
        d["level_label"] = LEVEL_LABEL[d["e_level"]]
        d["conflict"], d["zdi_0day"], d["trending"] = bool(d["conflict"]), bool(d["zdi_0day"]), bool(d["trending"])
        d["cwe_type"] = filters.cwe_type(d["cwe"])
        items.append(d)
    return {"total": total, "items": items, "facets": {"levels": facets}, "applied": applied,
            "levels": list(f.effective_levels), "sort": f.sort, "note": note, "suggestions": suggestions}


@router.get("/api/facets/vendors")
def vendor_facets(q: str = "", limit: int = Query(20, ge=1, le=100)):
    """Vendor otomatik tamamlama: en çok exploitable (E1+) kaydı olan vendor'lar."""
    try:
        q = filters.text("q", q) or ""
    except ValueError as e:
        raise HTTPException(422, str(e))
    conn = db.connect()
    found = vendor_counts(conn, q, limit)
    conn.close()
    return found


@router.get("/api/vulns/{cve_id}")
def vuln_detail(cve_id: str, request: Request):
    """Kaydın tamamı. Düşük güvenli kanıtlarda low_reason (_low_reason) vardır, yüksek güvenlilerde yoktur.
    context: önce resmî beyanlar, mesajdaki sırayla (official_statements; contradicts: çelişkiyi doğuran), sonra ötekiler.
    Olaylarda reclassified: düşüş, Exploit-DB kaydının türü değiştiği için (RECLASSIFIED_SQL)."""
    conn = db.connect()
    cve_id = cve_id.upper()
    v = conn.execute("SELECT * FROM vulns WHERE cve_id = ?", (cve_id,)).fetchone()
    if not v:
        conn.close()
        raise HTTPException(404, "CVE bulunamadı")
    ev = conn.execute("SELECT source, kind, url, detail, confidence, first_seen, source_date FROM evidence WHERE cve_id = ?"
                      " ORDER BY CASE kind WHEN 'active' THEN 0 WHEN 'weaponized' THEN 1 ELSE 2 END, source",
                      (cve_id,)).fetchall()
    aff = conn.execute("SELECT vendor, product, versions, cpes FROM affected WHERE cve_id = ?", (cve_id,)).fetchall()
    events = conn.execute(f"SELECT old_level, new_level, at, kind, source, {RECLASSIFIED_SQL} AS reclassified FROM events e"
                          " WHERE cve_id = ? ORDER BY at, id", (cve_id,)).fetchall()
    # PoC deposuna giden kanıt (kök ya da klasör bağlantısı) -> deponun adresi
    roots = {e["url"]: poctrust.repo_root(e["url"]) for e in ev if e["source"] in ("poc_github", "trickest", "circl")
             and poctrust.is_poc_repo_url(e["url"], from_poc_list=e["source"] != "circl")}
    # Hiç analiz edilememiş depo (kararı yok) burada değil, kanıt satırında "henüz analiz yapılmadı" diye görünür
    repos = conn.execute("SELECT url, stars, forks, repo_created, owner_created, verdict, score, reasons,"
                         " analyzed_at, error FROM poc_repos WHERE verdict IS NOT NULL AND (cve_id = ? OR url IN"
                         " (SELECT value FROM json_each(?))) ORDER BY CASE verdict WHEN 'guvenilir' THEN 0 WHEN 'belirsiz' THEN 1"
                         " WHEN 'supheli' THEN 2 ELSE 3 END, stars DESC",
                         (cve_id, json.dumps([e["url"] for e in ev] + list(roots.values())))).fetchall()
    sightings = {r[0]: r[1] for r in conn.execute(
        "SELECT type, COUNT(*) FROM sightings WHERE cve_id = ? GROUP BY type", (cve_id,))}
    # Önce kişilerin paylaşımları; otomatik hesaplar (CVE botları, yayın siteleri) sona ve ayrıca sayılır
    recent_seen = conn.execute(
        "SELECT source, ts, author IN (SELECT author FROM auto_authors) AS automated FROM sightings"
        " WHERE cve_id = ? AND type = 'seen' AND source LIKE 'http%' ORDER BY automated, ts DESC LIMIT 10",
        (cve_id,)).fetchall()
    seen_auto_7d = conn.execute(
        "SELECT COUNT(*) FROM sightings WHERE cve_id = ? AND type = 'seen' AND ts >= ?"
        " AND author IN (SELECT author FROM auto_authors)", (cve_id, iso_since(7 * 24))).fetchone()[0]
    context = conn.execute("SELECT source, kind, value, url, source_date, seen_at FROM context WHERE cve_id = ?"
                           " AND kind NOT IN ('denial', 'correction')"
                           " ORDER BY kind, COALESCE(source_date, substr(seen_at, 1, 10)) DESC", (cve_id,)).fetchall()
    statements = official_statements(conn, cve_id)
    groups = cve_groups(conn, cve_id)
    fresh = iso_since(filters.TRENDING_HOURS)
    conflict, trending = conn.execute(f"SELECT {CONFLICT_SQL}, {filters.TRENDING_SQL} FROM vulns v WHERE v.cve_id = ?",
                                      (fresh, fresh, cve_id)).fetchone()
    suspicious = {r[0] for r in conn.execute(
        "SELECT url FROM poc_repos WHERE verdict IN (?, ?) AND url IN (SELECT value FROM json_each(?))",
        (poctrust.SUPHELI, poctrust.KALDIRILMIS,
         json.dumps([poctrust.repo_root(e["url"]) for e in ev if e["confidence"] != "high" and e["kind"] == "poc"])))}
    # Güven analizi henüz yapılmamış PoC depoları: kullanıcı kodu çalıştırmadan önce uyarılsın. Yeniden analiz sırasındaki
    # deponun (analyzed_at boş) önceki kararı geçerlidir
    uniq = list(set(roots.values()))      # iki kanıt aynı deponun iki yazımı olabilir
    analyzed = {r[0] for r in conn.execute(
        f"SELECT url FROM poc_repos WHERE verdict IS NOT NULL AND url IN ({','.join('?' * len(uniq))})", uniq)}
    conn.close()
    d = dict(v)
    d["level_label"] = LEVEL_LABEL[d["e_level"]]
    d["evidence"] = [dict(e) for e in ev]
    for e in d["evidence"]:
        if e["url"] in roots:
            e["unanalyzed"] = roots[e["url"]] not in analyzed
        if e["confidence"] != "high":
            e["low_reason"] = _low_reason(e, suspicious)
    d["affected"] = [dict(a) for a in aff]
    d["events"] = [dict(e) | {"reclassified": bool(e["reclassified"])} for e in events]
    d["poc_repos"] = [dict(r) | {"reasons": json.loads(r["reasons"] or "[]"),
                                 "error": error_text(r["error"], request.app.state.public)} for r in repos]
    d["sightings"] = {"counts": sightings, "recent_seen": [dict(r) | {"automated": bool(r["automated"])}
                                                           for r in recent_seen], "auto_7d": seen_auto_7d}
    d["context"] = [{k: c[k] for k in c.keys() if k != "speaks"} | {"contradicts": bool(c["contradicts"])}
                    for c in statements] + [dict(c) for c in context]
    d["independent_groups"] = groups if d["e_level"] == 3 else []
    d["conflict"], d["trending"] = bool(conflict), bool(trending)
    d["cwe_type"] = filters.cwe_type(d.get("cwe"))
    d["cwe_type_label"] = filters.CWE_TYPES[d["cwe_type"]][0] if d["cwe_type"] else None
    d["fixed_versions"] = fixed_versions(d["affected"], d["description"])
    d["exposure"], d["exposure_reason"] = exposure.classify(
        d.get("cvss_vector"), d.get("ssvc_automatable"), any(e["source"] == "shadowserver" for e in d["evidence"]))
    return d


@router.get("/api/events")
def events(limit: int = Query(50, ge=1, le=500)):
    conn = db.connect()
    rows = conn.execute(
        "SELECT ev.id, ev.cve_id, ev.kind, ev.source, ev.old_level, ev.new_level, ev.at, ev.notified,"
        " v.title, v.vendor, v.product"
        " FROM events ev JOIN vulns v USING (cve_id) ORDER BY ev.id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]
