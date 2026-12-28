"""Zafiyet listesi ve detayı: /api/vulns, /api/vulns/{cve_id}, /api/facets/vendors, /api/events."""
import json
import re
from collections import Counter
from itertools import zip_longest
from typing import NamedTuple

from fastapi import APIRouter, HTTPException, Query, Request

from core import db, exposure, poctrust
from core.exploitability import CONFLICT_SQL, LEVEL_LABEL
from core.provenance import cve_groups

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


@router.get("/api/vulns")
def vulns(request: Request, limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0, le=1_000_000)):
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
                   v.seen_24h, v.seen_7d, v.trending_at, v.record_status, v.kev_due, v.first_poc_at, v.first_weapon_at, v.first_active_at, v.disclosed_at,
                   {filters.LAST_CHANGE} AS last_change, {exposure.EXPOSURE_SQL} AS exposure,
                   v.cwe, v.e3_groups, v.e3_basis, v.hype, v.hype_rank, v.hype_at, {CONFLICT_SQL} AS conflict,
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
        [*args, limit, offset],
    ).fetchall()
    conn.close()
    items = []
    for r in rows:
        d = dict(r)
        d["evidence"], d["evidence_kind"] = _evidence(d.pop("ev"))
        d["poc_trust"] = _pairs(d.pop("pt"))
        fresh = iso_since(filters.TRENDING_HOURS)
        d["trending"] = bool(d["trending_at"] and d["trending_at"] >= fresh)
        if not (d["hype_at"] and d["hype_at"] >= fresh):      # cvemon puanı yalnızca son 48 saatte listelendiyse
            d["hype"] = d["hype_rank"] = None
        d["level_label"] = LEVEL_LABEL[d["e_level"]]
        d["conflict"], d["zdi_0day"] = bool(d["conflict"]), bool(d["zdi_0day"])
        d["cwe_type"] = filters.cwe_type(d["cwe"])
        items.append(d)
    return {"total": total, "items": items, "facets": {"levels": facets}, "applied": applied,
            "levels": list(f.levels), "sort": f.sort}


@router.get("/api/facets/vendors")
def vendor_facets(q: str = "", limit: int = Query(20, ge=1, le=100)):
    """Vendor otomatik tamamlama: en çok exploitable (E1+) kaydı olan vendor'lar."""
    try:
        q = filters.text("q", q) or ""
    except ValueError as e:
        raise HTTPException(422, str(e))
    conn = db.connect()
    rows = conn.execute(
        f"SELECT vendor, COUNT(*) n FROM vulns WHERE vendor IS NOT NULL AND vendor != '' AND e_level >= 1 AND {db.NOT_REJECTED}"
        " AND lower(vendor) NOT IN ('n/a', 'unknown', 'na', '-')"   # CNA'ların yer tutucuları öneri değildir
        r" AND vendor LIKE ? ESCAPE '\' GROUP BY lower(vendor) ORDER BY n DESC LIMIT ?", (filters.like(q), limit)).fetchall()
    conn.close()
    return [{"vendor": r["vendor"], "count": r["n"]} for r in rows]


MAX_VERSIONS, MAX_PRODUCTS, MAX_RANGES, MAX_VERSION_LEN, MAX_NAME_LEN = 8, 6, 200, 40, 200
# Sayıyla (ya da "v2.9", "R81.20", "r54p0" gibi tek harfle) başlayan sürüm + isteğe bağlı ek ("-rc1", "R3-S5", "_1", ".Final")
_VERSION = re.compile(r"[vr]?(\d+(?:\.\d+)*)(?:(\.[*x])|(\.?[a-z][\w.+~()-]*|[-_+~(][\w.+~()-]*))?", re.I | re.A)
_COMMIT = re.compile(r"(?=.*[a-f])[0-9a-f]{7,40}|\d{12,40}", re.I | re.A)
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}|\d{2}-\d{2}-\d{4}", re.A)
_PRERELEASE = re.compile(r"(?<![a-z])(?:(?:rc|cr|alpha|beta|dev|pre|prerelease|preview|snapshot|nightly|canary|milestone|test)"
                         r"(?![a-z])|[abm]\d)|^-0$")


class _Version(NamedTuple):
    release: tuple[str, ...]
    suffix: tuple[str, ...] = ()
    wildcard: bool = False      # "6.0.*": 6.0 dalının sonu


class _Range(NamedTuple):
    """Etkilenen aralık. start None: başı bilinmiyor/en baştan; end None: sonu bilinmiyor/açık."""
    row: int
    start: _Version | None
    label: str | None           # başlangıcın kayıttaki yazılışı
    end: _Version | None
    inclusive: bool
    fix: str | None = None      # kaydın düzeltme diye adlandırdığı sürüm (end ile aynı)
    single: bool = False


def _text(x) -> str | None:
    if type(x) is int:                          # ondalık sayı alınmaz: 2.10 okunurken 2.1 olmuştur
        x = str(x)
    return x.strip() if isinstance(x, str) else None


def _version(s: str | None) -> _Version | None:
    if not s or len(s) > MAX_VERSION_LEN or _COMMIT.fullmatch(s) or _DATE.fullmatch(s) or not (m := _VERSION.fullmatch(s)):
        return None
    suffix = (m[3] or "").lower()
    if re.match(r"\.?x(\W|$)", suffix):         # "77.2X.0": sürüm değil, kalıp
        return None
    return _Version(tuple(m[1].split(".")), tuple(re.findall(r"\d+|[a-z]+|.", suffix)), bool(m[2]))


def _compare(a: _Version, b: _Version) -> int | None:
    """-1, 0, 1; güvenle söylenemiyorsa None (1.2.3 ile 1.2.3-rc1, 10.2.4 ile 10.2.4-h16, 5.06 ile 5.1). a joker olamaz."""
    def number(x: str, y: str) -> int | None:
        i, j = int(x), int(y)
        padded = i and j and x != y and "0" in (x[0], y[0]) and (i == j or len(x) != len(y))    # ondalık da olabilir
        return None if padded else (i > j) - (i < j)
    for i, (x, y) in enumerate(zip_longest(a.release, b.release, fillvalue="0")):
        if b.wildcard and i >= len(b.release):
            return -1
        if c := number(x, y):
            return c
        if c is None:
            return None
    if b.wildcard:
        return -1
    for x, y in zip(a.suffix, b.suffix):
        if x != y:
            c = number(x, y) if x.isdigit() and y.isdigit() else None
            if c != 0:
                return c
    return 0 if len(a.suffix) == len(b.suffix) else None


def _above(v: _Version, r: _Range) -> bool:
    """v kesin olarak aralığın bittiği yerde ya da sonrasında."""
    return r.end is not None and _compare(v, r.end) in ((1,) if r.inclusive else (0, 1))


def _below(v: _Version, r: _Range) -> bool:
    return r.start is not None and _compare(v, r.start) == -1


def _disagree(a: _Range, b: _Range) -> bool:
    """Çakışan iki aralık farklı yerde bitiyor (ya da ayrı oldukları, aynı yerde bittikleri söylenemiyor)."""
    if a.start and _above(a.start, b) or b.start and _above(b.start, a):
        return False
    return not (a.end and b.end and not b.end.wildcard and a.inclusive == b.inclusive and _compare(a.end, b.end) == 0)


def _fix(s: str | None) -> _Version | None:
    """Düzeltme olarak gösterilebilecek sürüm: okunabilen, joker, ön sürüm ya da sıfır olmayan."""
    v = _version(s)
    return v if v and not v.wildcard and any(map(int, v.release)) and not _PRERELEASE.search("".join(v.suffix)) else None


def _range(row: int, e: dict) -> _Range:
    label = _text(e.get("version"))
    start = _version(label)
    bounds = [k for k in ("lessThan", "lessThanOrEqual") if e.get(k) is not None]
    changes = e.get("changes") or []
    if e.get("status") != "affected":           # "unknown" ya da biçimsiz: düzeltme vermez, içine düşen aday elenir
        if len(bounds) != 1 and (bounds or changes):
            return _Range(row, None, None, None, True)
        changes = []
    end, inclusive, fix, single = None, False, None, False
    if len(bounds) == 1:
        text = _text(e[bounds[0]])
        end, inclusive = _version(text), bounds[0] == "lessThanOrEqual"
        fix = None if inclusive or e.get("status") != "affected" else text
    elif not bounds and not changes:
        end, inclusive, single = start, True, True
    # Birden çok "unaffected" değişikliği ara sürümlerin yamalarıdır (PAN-OS 10.2.8-h3): aralık ancak en büyüğünde biter
    at = [_text(c.get("at")) if isinstance(c, dict) and c.get("status") == "unaffected" else None
          for c in changes] if isinstance(changes, list) else []
    known = [(v, t) for t in at if (v := _version(t)) and not v.wildcard]
    if at and len(known) == len(at):
        top = next(((v, t) for v, t in known if all(_compare(v, w) in (0, 1) for w, _ in known)), None)
        if top and (end is None or not inclusive or _compare(top[0], end) == 1):
            (end, fix), inclusive = top, False
    if start and end and not single and (order := _compare(start, end)) in (0, 1):
        if order == 1 and int(start.release[0]) == int(end.release[0]):
            return _Range(row, None, None, None, True)      # kayıt kendisiyle çelişiyor
        if order == 1 or not inclusive:
            # "Office 2019" 19.0.0 -> 16.0.10417: başlangıç ürün adıdır. Chrome ve WPScan ise "X öncesi"ni X -> X yazar
            start = None
    if start is None or not any(map(int, start.release)):
        start = label = None
    elif start.wildcard:
        start, label = start._replace(wildcard=False), label[:-2]
    return _Range(row, start, label, end, inclusive, fix if fix and _fix(fix) else None, single)


def _branch_builds(entries: list[dict]) -> list[tuple[str, str]] | None:
    """NetScaler: "version" dal (14.1), "lessThan" o dalın yapı numarasıdır (43.56); ikisi aynı dizide sıralanmaz.
    Tür "patch" ise ya da tür yazılmamışken aralıklar iç içeyse (CVE şemasında aralıklar çakışamaz) böyle okunur."""
    out, types = [], set()
    for e in entries:
        label, end = _text(e.get("version")), _text(e.get("lessThan"))
        if e.get("status") != "affected" or e.get("changes") or e.get("lessThanOrEqual") is not None or not label or not end:
            return None
        m, n = re.match(r"\d+", label, re.A), re.match(r"\d+", end, re.A)
        if len(label) > MAX_VERSION_LEN or not m or not int(m[0]) or n and int(n[0]) == int(m[0]):
            return None
        types.add((_text(e.get("versionType")) or "").lower())
        out.append((label, end))
    if types == {""}:
        if not all(re.fullmatch(r"\d+\.\d+", x, re.A) for p in out for x in p):
            return None
        v = [(_version(x), _version(y)) for x, y in out]
        if not any(_compare(a[0], b[0]) == -1 and _compare(b[1], a[1]) == -1 for a in v for b in v):
            return None
    elif types != {"patch"}:
        return None
    return out


def _ordered_fixes(rows: list[list[dict]]) -> list[tuple[str | None, str]]:
    ranges, unaffected = [], []
    for i, entries in enumerate(rows):
        for e in entries:
            if e.get("status") == "unaffected" and not e.get("changes"):
                unaffected.append((i, e))
            else:
                ranges.append(_range(i, e))
    ranges = list(dict.fromkeys(ranges))
    if any(r.start is None and r.end is None for r in ranges):
        return []
    # Platform/paket adı saklanmıyor: ayrı satırların çakışan aralıkları farklı bitiyorsa hangisinin kime ait olduğu bilinmez
    spans = [r for r in ranges if not r.single]
    if any(r.row < o.row and (r.fix or o.fix) and _disagree(r, o) for r in spans for o in spans):
        return []

    # Linux düzeltmeleri dal dal "5.10.200 … 5.10.*" diye yazar; oradaki lessThan (5.4.295 -> 5.5) yalnızca dalın sonudur
    by_branch = any((_text(e.get("lessThanOrEqual")) or "").endswith(".*") for _, e in unaffected)
    found: list[tuple[_Version, str, _Range, bool]] = [
        (_fix(r.fix), r.fix, r, False) for r in ranges if r.fix and not by_branch]
    named = [v for v, *_ in found]
    labelled: list[tuple[_Version, str, str | None]] = []           # dalı kayıtta yazan (Linux: 5.10.200 … 5.10.*)
    later = []
    for i, e in unaffected:
        text, bounds = _text(e.get("version")), [_text(e[k]) for k in ("lessThan", "lessThanOrEqual") if e.get(k) is not None]
        v, own = _fix(text), [r for r in ranges if r.row == i]
        end = _version(bounds[0]) if len(bounds) == 1 else None
        # Mozilla yalnızca "162 ve sonrası (<= *) etkilenmiyor" yazar. Red Hat'in "lessThan: *" girdisi ürünün değil, adı
        # saklanmayan bir paketin sürümüdür; sınırı olmayan tek "unaffected" ise düzeltme olmayabilir
        from_here = not own and e.get("lessThanOrEqual") is not None and (end and end.wildcard or bounds == ["*"])
        # Dalı yazılı girdinin etkilenen aralığı başka satırda olabilir (Linux: 6.6.18 -> 6.6.51 ile 6.6.51 … 6.6.*)
        if not v or not (from_here or any(_above(v, r) for r in (ranges if end and end.wildcard else own))):
            continue                            # etkilenen bir sürümden sonra gelmiyorsa düzeltme değildir
        if end and end.wildcard:
            if v.release[:len(end.release)] == end.release:
                labelled.append((v, text, bounds[0][:-2]))
        else:
            later.append((v, text, i, own))
    for v, text, i, own in later:
        if not own or by_branch:
            labelled.append((v, text, None))
            continue
        # Kendisinden önce başka düzeltmesi olmayan aralıklar bu sürümde düzelmiştir
        nearer = named + [w for w, _, j, _ in later if j == i and _compare(w, v) == -1]
        open_ = [r for r in own if _above(v, r) and not any(_above(w, r) and _compare(w, v) == -1 for w in nearer)]
        for r in open_:
            found.append((v, text, r, len(open_) > 1))

    # Aynı düzeltmeye varan aralıklar birleşir; dal, zincirin en baştaki aralığıdır ([2.0, 3.0) + [3.0, 3.4) -> 2.0)
    merged: dict[str, tuple[_Version, _Range, bool]] = {}
    for v, text, r, joined in found:
        if any(not _above(v, o) and not _below(v, o) for o in ranges):
            continue                            # hâlâ etkilenen bir aralığın içinde ya da karşılaştırılamıyor
        while r.start and (prev := next((o for o in ranges if (o.start is None or _compare(o.start, r.start) == -1)
                                         and (o.end is None or _compare(r.start, o.end) in (-1, 0))), None)):
            r, joined = prev, True
        if text in merged:
            _, old, was = merged[text]
            joined = joined or was
            if old.start is None or r.start and _compare(old.start, r.start) in (-1, 0):
                r = old
        merged[text] = (v, r, joined)
    fixes = [(v, text, r.label) for text, (v, r, _) in merged.items()]
    labelled = list(dict.fromkeys(labelled))
    per_label = Counter(label for *_, label in labelled)        # aynı dal için iki farklı sürüm: hangisi olduğu bilinmiyor
    fixes += [f for f in labelled if per_label[f[2]] == 1
              and not any(not _above(f[0], o) and not _below(f[0], o) for o in ranges)]
    out = []
    for v, text, label in fixes:
        above = [o for o in ranges if not _above(v, o)]
        if not above and len(fixes) == 1 and text in merged and merged[text][2]:
            label = None
        elif above and label is None:           # dalsız yazılan sürüm "bundan sonrası güvenli" demektir; üstte etkilenen var
            low = next((o for o in above if all(_compare(o.start, p.start) in (-1, 0) for p in above)), None)
            if low is None:
                continue
            label = f"{low.label} öncesi"
        out.append((label, text))
    return out


def _product_fixes(rows: list[list[dict]]) -> list[tuple[str | None, str]]:
    rows = [r for r in rows if r]
    size = sum(1 + (len(e["changes"]) if isinstance(e.get("changes"), list) else 0) for r in rows for e in r)
    if not rows or size > MAX_RANGES:           # yarım okunan kayıt, etkilenen bir aralığı gözden kaçırır
        return []
    builds = [_branch_builds(r) for r in rows]
    if not any(builds):
        return _ordered_fixes(rows)
    if not all(builds):
        return []
    pairs = list(dict.fromkeys(p for b in builds for p in b))
    labels = Counter(label for label, _ in pairs)
    return [(label, end) for label, end in pairs if labels[label] == 1 and _fix(end)]


def fixed_versions(affected: list[dict]) -> dict:
    """CVE kaydındaki sürüm aralıklarından, ürün başına dal dal düzeltildiği sürümler. Düzeltme sayılanlar: lessThan,
    changes[].at (unaffected) ve etkilenen bir sürümden sonra gelen "unaffected" girdisi. lessThanOrEqual düzeltmeyi
    söylemez, yalnızca sınırdır; git commit'leri atlanır. Aynı üretici/ürünün bütün satırları birlikte değerlendirilir:
    herhangi birinde hâlâ etkilenen ya da karşılaştırılamayan sürüm gösterilmez."""
    products: dict[tuple[str | None, str | None], list[list[dict]]] = {}
    for a in affected or []:
        if not isinstance(a, dict):
            continue
        try:
            versions = json.loads(a.get("versions") or "[]")
        except (TypeError, ValueError, RecursionError):
            versions = [{}]                     # okunamayan satır: ürünün etkilenen sürümleri bilinmiyor
        key = tuple((t := _text(a.get(k))) and t[:MAX_NAME_LEN] for k in ("vendor", "product"))
        products.setdefault(key, []).append(
            [v if isinstance(v, dict) else {} for v in (versions if isinstance(versions, list) else [{}])
             if not (isinstance(v, dict) and v.get("versionType") == "git")])
    items = []
    for (vendor, product), rows in products.items():
        if fixes := _product_fixes(rows):
            items.append({"vendor": vendor, "product": product, "more": max(0, len(fixes) - MAX_VERSIONS),
                          "versions": [{"branch": b, "fixed": f} for b, f in fixes[:MAX_VERSIONS]]})
    return {"items": items[:MAX_PRODUCTS], "more_products": max(0, len(items) - MAX_PRODUCTS)}


@router.get("/api/vulns/{cve_id}")
def vuln_detail(cve_id: str, request: Request):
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
    events = conn.execute("SELECT old_level, new_level, at, kind, source FROM events WHERE cve_id = ? ORDER BY at",
                          (cve_id,)).fetchall()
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
                           " ORDER BY kind, COALESCE(source_date, substr(seen_at, 1, 10)) DESC", (cve_id,)).fetchall()
    groups = cve_groups(conn, cve_id)
    conflict = conn.execute(f"SELECT {CONFLICT_SQL} FROM vulns v WHERE v.cve_id = ?", (cve_id,)).fetchone()[0]
    # Güven analizi henüz yapılmamış PoC depoları: kullanıcı kodu çalıştırmadan önce uyarılsın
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
    d["poc_repos"] = [dict(r) | {"reasons": json.loads(r["reasons"] or "[]"),
                                 "error": error_text(r["error"], request.app.state.public)} for r in repos]
    d["sightings"] = {"counts": sightings, "recent_seen": [dict(r) | {"automated": bool(r["automated"])}
                                                           for r in recent_seen], "auto_7d": seen_auto_7d}
    d["context"] = [dict(c) for c in context]
    d["independent_groups"] = groups if d["e_level"] == 3 else []
    d["conflict"] = bool(conflict)
    d["cwe_type"] = filters.cwe_type(d.get("cwe"))
    d["cwe_type_label"] = filters.CWE_TYPES[d["cwe_type"]][0] if d["cwe_type"] else None
    d["fixed_versions"] = fixed_versions(d["affected"])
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
