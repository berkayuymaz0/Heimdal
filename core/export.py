"""Veritabanını GitHub Pages'te yayınlanacak statik bir siteye dönüştürür.

Çıktı (out_dir):
  index.html, nasil.html, data.js     web/ klasörünün kopyası
  data/meta.json                      tarama zamanı, istatistikler, kaynak durumu, son olaylar (küçük; sayfa bunu yoklar)
  data/index.json                     tüm CVE'lerin liste satırları (filtreleme tarayıcıda yapılır)
  data/cve/NNN.json                   CVE detayları; CVE numarasının son 3 hanesine göre 1000 parça

Gizli bilgi yazılmaz: settings tablosu, http_cache ve push abonelikleri dışa aktarılmaz.
"""
import hashlib
import json
import os
import shutil
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from core import db
from core.exploitability import LEVEL_LABEL

WEB = Path(__file__).resolve().parent.parent / "web"
TITLE_MAX = 160
AFFECTED_MAX = 25
VERSIONS_MAX = 2000
RECENT_EVENTS = 300
SHARDS = 1000

VERDICTS = ["guvenilir", "belirsiz", "supheli", "kaldirilmis"]
# index.json satır sütunları (data.js aynı sırayı kullanır). Kaynak adları `sources` listesindeki
# sıra numarasıyla yazılır: evidence = [kaynak, adet, kaynak, adet, ...], filter_sources = [kaynak, ...],
# poc_trust = VERDICTS sırasıyla adetler.
COLUMNS = ["cve_id", "title", "vendor", "product", "cvss", "remote_noauth", "epss", "epss_pct", "published",
           "e_level", "kev_date", "ransomware", "automatable", "seen_24h", "seen_7d", "trending_at",
           "last_change", "evidence", "filter_sources", "poc_trust"]


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def shard_of(cve_id: str) -> str:
    digits = cve_id.rsplit("-", 1)[-1]
    return f"{int(digits) % SHARDS:03d}" if digits.isdigit() else "000"


def _dump(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")


def stats(conn, now: datetime) -> dict:
    since = _iso(now - timedelta(hours=24))
    levels = {r[0]: r[1] for r in conn.execute(
        "SELECT e_level, COUNT(*) FROM vulns WHERE COALESCE(title, '') != 'REJECTED' GROUP BY e_level")}
    ev24 = {r[0]: r[1] for r in conn.execute(
        "SELECT new_level, COUNT(DISTINCT cve_id) FROM events WHERE at >= ? AND kind = 'level' GROUP BY new_level",
        (since,))}
    trending = conn.execute("SELECT COUNT(*) FROM vulns WHERE trending_at >= ?",
                            (_iso(now - timedelta(hours=48)),)).fetchone()[0]
    poc = {r[0]: r[1] for r in conn.execute("SELECT verdict, COUNT(*) FROM poc_repos GROUP BY verdict")}
    pub24 = conn.execute("SELECT COUNT(*) FROM vulns WHERE published >= ? AND e_level >= 1", (since,)).fetchone()[0]
    ransomware = conn.execute("SELECT COUNT(*) FROM vulns WHERE ransomware = 1").fetchone()[0]
    return {
        "levels": {str(k): levels.get(k, 0) for k in range(4)},
        "events_24h": {str(k): ev24.get(k, 0) for k in range(1, 4)},
        "published_exploitable_24h": pub24,
        "ransomware": ransomware,
        "trending_48h": trending,
        "poc_repos": poc,
        "total": sum(levels.values()),
    }


def sources(conn, collectors) -> list[dict]:
    state = {r["source"]: dict(r) for r in conn.execute("SELECT * FROM source_state")}
    out = []
    for c in collectors:
        s = {k: v for k, v in state.get(c.name, {}).items() if k != "source"}
        out.append({"source": c.name, "label": c.label, "interval_minutes": c.interval_minutes,
                    "confidence": c.confidence, **s})
    return out


def recent_events(conn) -> list[dict]:
    rows = conn.execute(
        "SELECT ev.id, ev.cve_id, ev.old_level, ev.new_level, ev.at, ev.kind, v.title, v.vendor, v.product,"
        " v.seen_24h FROM events ev JOIN vulns v USING (cve_id) ORDER BY ev.id DESC LIMIT ?",
        (RECENT_EVENTS,)).fetchall()
    return [dict(r) for r in rows]


def _remote_noauth(vec: str | None) -> int:
    return int(bool(vec) and "AV:N" in vec and "PR:N" in vec)


def export(out_dir: Path | str, collectors, scan_info: dict | None = None, now: datetime | None = None) -> dict:
    """Siteyi out_dir'e yazar (önce geçici klasöre, sonra yerine taşır). Özet döndürür."""
    now = now or datetime.now(timezone.utc)
    out = Path(out_dir)
    tmp = out.with_name(out.name + ".tmp")
    if tmp.exists():
        shutil.rmtree(tmp)
    shutil.copytree(WEB, tmp)
    data = tmp / "data"

    conn = db.connect()
    try:
        ev_counts: dict[str, dict[str, int]] = defaultdict(dict)
        filt: dict[str, set[str]] = defaultdict(set)
        evidence: dict[str, list] = defaultdict(list)
        for r in conn.execute("SELECT cve_id, source, kind, url, detail, confidence, first_seen FROM evidence"
                              " ORDER BY cve_id, CASE kind WHEN 'active' THEN 0 WHEN 'weaponized' THEN 1 ELSE 2 END,"
                              " source"):
            cve = r["cve_id"]
            ev_counts[cve][r["source"]] = ev_counts[cve].get(r["source"], 0) + 1
            # Kaynak filtresi: yüksek güvenli kanıt; yalnızca haber kaynaklarında düşük güven de sayılır
            if r["confidence"] == "high" or r["source"] in ("thehackernews", "bleepingcomputer"):
                filt[cve].add(r["source"])
            evidence[cve].append({k: r[k] for k in ("source", "kind", "url", "detail", "confidence", "first_seen")})

        last_change: dict[str, str] = {r[0]: r[1] for r in conn.execute(
            "SELECT cve_id, MAX(at) FROM events WHERE kind = 'level' GROUP BY cve_id")}
        events: dict[str, list] = defaultdict(list)
        for r in conn.execute("SELECT cve_id, old_level, new_level, at, kind FROM events ORDER BY at"):
            events[r["cve_id"]].append({k: r[k] for k in ("old_level", "new_level", "at", "kind")})

        repos_by_url = {r["url"]: dict(r) for r in conn.execute(
            "SELECT url, cve_id, stars, forks, repo_created, owner_created, verdict, score, reasons, analyzed_at, error"
            " FROM poc_repos")}
        repos_by_cve: dict[str, list] = defaultdict(list)
        for r in repos_by_url.values():
            repos_by_cve[r["cve_id"]].append(r)
        pt: dict[str, dict[str, int]] = defaultdict(dict)
        for r in repos_by_url.values():
            pt[r["cve_id"]][r["verdict"]] = pt[r["cve_id"]].get(r["verdict"], 0) + 1

        affected: dict[str, list] = defaultdict(list)
        for r in conn.execute("SELECT cve_id, vendor, product, versions FROM affected"):
            lst = affected[r["cve_id"]]
            if len(lst) < AFFECTED_MAX:
                v = r["versions"] or "[]"
                lst.append({"vendor": r["vendor"], "product": r["product"],
                            "versions": v if len(v) <= VERSIONS_MAX else "[]"})

        sight: dict[str, dict[str, int]] = defaultdict(dict)
        for r in conn.execute("SELECT cve_id, type, COUNT(*) n FROM sightings GROUP BY cve_id, type"):
            sight[r["cve_id"]][r["type"]] = r["n"]
        recent_seen: dict[str, list] = defaultdict(list)
        for r in conn.execute("SELECT cve_id, source, ts FROM sightings WHERE type = 'seen' AND source LIKE 'http%'"
                              " ORDER BY cve_id, ts DESC"):
            if len(recent_seen[r["cve_id"]]) < 10:
                recent_seen[r["cve_id"]].append({"source": r["source"], "ts": r["ts"]})

        src_names = sorted({s for c in ev_counts.values() for s in c})
        src_idx = {n: i for i, n in enumerate(src_names)}
        rows, shards = [], defaultdict(dict)
        for v in conn.execute("SELECT * FROM vulns WHERE COALESCE(title, '') != 'REJECTED'"):
            cve = v["cve_id"]
            title = v["title"] or ""
            rows.append([
                cve, title[:TITLE_MAX] or None, v["vendor"], v["product"], v["cvss"], _remote_noauth(v["cvss_vector"]),
                v["epss"], v["epss_pct"], v["published"], v["e_level"], v["kev_date"], v["ransomware"] or 0,
                int(v["ssvc_automatable"] == "yes"), v["seen_24h"] or 0, v["seen_7d"] or 0, v["trending_at"],
                last_change.get(cve),
                [x for s, n in sorted(ev_counts[cve].items()) for x in (src_idx[s], n)] if cve in ev_counts else None,
                sorted(src_idx[s] for s in filt[cve]) if cve in filt else None,
                [pt[cve].get(k, 0) for k in VERDICTS] if cve in pt else None,
            ])
            d = dict(v)
            d.pop("enriched_at", None)
            d["level_label"] = LEVEL_LABEL[d["e_level"]]
            d["evidence"] = evidence.get(cve, [])
            d["affected"] = affected.get(cve, [])
            d["events"] = events.get(cve, [])
            urls = {e["url"] for e in d["evidence"]}
            repos = {r["url"]: r for r in repos_by_cve.get(cve, [])}
            repos.update({u: repos_by_url[u] for u in urls if u in repos_by_url})
            order = {"guvenilir": 0, "belirsiz": 1, "supheli": 2}
            d["poc_repos"] = [
                {k: r[k] for k in ("url", "stars", "forks", "repo_created", "owner_created", "verdict", "score",
                                   "analyzed_at", "error")} | {"reasons": json.loads(r["reasons"] or "[]")}
                for r in sorted(repos.values(), key=lambda r: (order.get(r["verdict"], 3), -(r["stars"] or 0)))]
            d["sightings"] = {"counts": sight.get(cve, {}), "recent_seen": recent_seen.get(cve, [])}
            shards[shard_of(cve)][cve] = d

        for name, content in shards.items():
            _dump(data / "cve" / f"{name}.json", content)
        _dump(data / "index.json", {"columns": COLUMNS, "sources": src_names, "verdicts": VERDICTS, "rows": rows})
        idx_hash = hashlib.sha256((data / "index.json").read_bytes()).hexdigest()[:12]
        meta = {
            "generated_at": _iso(now),
            "version": idx_hash,
            "scan": scan_info or {},
            "interval_seconds": int(os.environ.get("HEIMDAL_SCAN_INTERVAL", "300")),
            "stats": stats(conn, now),
            "sources": sources(conn, collectors),
            "events": recent_events(conn),
        }
        _dump(data / "meta.json", meta)
    finally:
        conn.close()

    if out.exists():
        shutil.rmtree(out)
    tmp.rename(out)
    return {"rows": len(rows), "shards": len(shards), "version": meta["version"]}
