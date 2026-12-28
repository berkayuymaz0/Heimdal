"""PoC güven analizi kuyruğu: GitHub PoC depolarını analiz eder, şüpheli olanların kanıtını düşük güvene çeker.

GitHub API kullanır (depo, sahip, dosya ağacı = 3 istek/depo). Tokensız limit 60 istek/saat olduğu için
GITHUB_TOKEN önerilir. Dosya içerikleri limitsiz raw.githubusercontent.com'dan okunur.
"""
import json
import logging
from datetime import datetime, timedelta, timezone

import requests

from core import db, http, poctrust, settings
from core.exploitability import recompute, refresh_speed
from .base import Collector

log = logging.getLogger("heimdal")
API = "https://api.github.com"
POC_SOURCES = ("poc_github", "trickest", "circl")
REANALYZE_DAYS = 30
MIN_REMAINING = 15


class RateLimited(Exception):
    pass


def _api(path: str):
    """GitHub API GET. 404 -> None. Limit azaldıysa RateLimited."""
    try:
        r = http.get(f"{API}{path}", headers={"Accept": "application/vnd.github+json"}, timeout=30)
    except requests.HTTPError as e:
        resp = e.response
        if resp is not None and resp.status_code in (404, 451):
            return None, resp
        if resp is not None and resp.status_code in (403, 429):
            raise RateLimited(resp.headers.get("X-RateLimit-Reset", ""))
        raise
    if int(r.headers.get("X-RateLimit-Remaining", "999")) < MIN_REMAINING:
        raise RateLimited(r.headers.get("X-RateLimit-Reset", ""))
    return r.json(), r


class PocTrustCollector(Collector):
    name = "poc_trust"
    label = "PoC güven analizi"
    snapshot = False

    def budget(self) -> int:
        return 150 if settings.get("GITHUB_TOKEN") else 10

    def queue(self, conn, limit: int) -> list[tuple[str, str]]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=REANALYZE_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        done = {r[0] for r in conn.execute("SELECT url FROM poc_repos WHERE analyzed_at >= ?", (cutoff,))}
        # Öncelik (yaklaşık 25 bin depo, turda ≤150): önce seviyesi yalnızca GitHub PoC listelerine dayanan CVE'ler
        # (sahte/zararlı depo ise seviye tamamen yanlış ve kullanıcı o kodu çalıştırabilir), sonra EPSS ve CVSS
        # yüksek olanlar, sonra en yeniler.
        marks = ",".join("?" * len(POC_SOURCES))
        rows = conn.execute(
            f"SELECT e.url, e.cve_id, e.source FROM evidence e LEFT JOIN vulns v ON v.cve_id = e.cve_id"
            f" WHERE e.source IN ({marks}) AND e.url LIKE 'https://github.com/%'"
            f" ORDER BY NOT EXISTS (SELECT 1 FROM evidence o WHERE o.cve_id = e.cve_id AND o.confidence = 'high'"
            f"   AND o.source NOT IN ({marks})) DESC,"
            " COALESCE(v.epss, 0) DESC, COALESCE(v.cvss, 0) DESC, e.first_seen DESC, e.cve_id DESC",
            POC_SOURCES + POC_SOURCES).fetchall()
        out, seen = [], set()
        for r in rows:
            if not poctrust.is_poc_repo_url(r["url"], from_poc_list=r["source"] in ("poc_github", "trickest")):
                continue
            root = poctrust.repo_root(r["url"])
            if root and root not in done and root not in seen:
                seen.add(root)
                out.append((root, r["cve_id"]))
                if len(out) >= limit:
                    break
        return out

    def analyze_repo(self, root: str, cve: str) -> dict:
        owner_name, repo = poctrust.parse_repo_url(root)
        meta, _ = _api(f"/repos/{owner_name}/{repo}")
        if meta is None:
            verdict, score, reasons = poctrust.analyze(None, None, [], {}, cve)
            return {"verdict": verdict, "score": score, "reasons": reasons}
        owner, _ = _api(f"/users/{meta['owner']['login']}")
        branch = meta.get("default_branch") or "HEAD"
        tree, files = [], {}
        try:
            t, _ = _api(f"/repos/{owner_name}/{repo}/git/trees/{branch}?recursive=1")
            tree = (t or {}).get("tree") or []
        except requests.HTTPError:
            pass  # boş depo (409) vb.
        for path in poctrust.pick_files(tree):
            try:
                raw = http.get(f"https://raw.githubusercontent.com/{owner_name}/{repo}/{branch}/{path}", timeout=30)
                files[path] = raw.text[: poctrust.MAX_FILE_BYTES]
            except Exception:
                continue
        verdict, score, reasons = poctrust.analyze(meta, owner, tree, files, cve)
        return {"verdict": verdict, "score": score, "reasons": reasons, "stars": meta.get("stargazers_count"),
                "forks": meta.get("forks_count"), "repo_created": meta.get("created_at"),
                "owner_created": (owner or {}).get("created_at")}

    def run(self, conn):
        todo = self.queue(conn, self.budget())
        analyzed, counts, note = 0, {}, ""
        # Şüpheli depolar başka kaynaktan yeniden eklenmiş olabilir: kararları her turda yeniden uygula
        touched: set[str] = set()
        speed: set[str] = set()
        for r in conn.execute("SELECT url, verdict FROM poc_repos WHERE verdict IN (?, ?)",
                              (poctrust.SUPHELI, poctrust.KALDIRILMIS)).fetchall():
            touched |= apply_verdict(conn, r["url"], r["verdict"])
        try:
            for root, cve in todo:
                try:
                    res = self.analyze_repo(root, cve)
                    err = None
                except RateLimited as e:
                    reset = datetime.fromtimestamp(int(e.args[0])).strftime("%H:%M") if e.args[0] else "?"
                    note = f"GitHub API limiti doldu (sıfırlanma {reset})"
                    break
                except Exception as e:
                    res, err = {"verdict": poctrust.BELIRSIZ, "score": None, "reasons": []}, str(e)[:300]
                    log.warning("poc_trust: %s analiz edilemedi (%r)", root, e)
                conn.execute(
                    "INSERT INTO poc_repos(url, cve_id, stars, forks, repo_created, owner_created, verdict, score,"
                    " reasons, analyzed_at, error) VALUES (?,?,?,?,?,?,?,?,?,?,?)"
                    " ON CONFLICT(url) DO UPDATE SET stars=excluded.stars, forks=excluded.forks,"
                    " repo_created=excluded.repo_created, owner_created=excluded.owner_created,"
                    " verdict=excluded.verdict, score=excluded.score, reasons=excluded.reasons,"
                    " analyzed_at=excluded.analyzed_at, error=excluded.error",
                    (root, cve, res.get("stars"), res.get("forks"), res.get("repo_created"), res.get("owner_created"),
                     res["verdict"], res["score"], json.dumps(res["reasons"], ensure_ascii=False), db.now(), err))
                touched |= apply_verdict(conn, root, res["verdict"])
                speed.add(cve)          # deponun kararı ve oluşturulma tarihi ilk PoC tarihine girer
                counts[res["verdict"]] = counts.get(res["verdict"], 0) + 1
                analyzed += 1
                # Her depodan sonra kaydet: sonraki depo için GitHub beklenirken yazma kilidi tutulmasın
                # (tutulursa tarama dışındaki yazmalar, ör. Telegram botu ve push aboneliği, "database is locked" alır)
                conn.commit()
            recompute(conn, touched, emit_events=True, source=self.name)
            refresh_speed(conn, touched | speed)
        except Exception as e:
            conn.rollback()
            log.exception("poc_trust başarısız")
            # Önceki depoların kararları kaydedildi; etkiledikleri CVE'lerin seviyesi şimdi hesaplanmalı
            try:
                recompute(conn, touched, emit_events=True, source=self.name)
            except Exception:
                conn.rollback()
                log.exception("poc_trust kısmi yeniden hesaplama başarısız")
            db.set_source_state(conn, self.name, "error", message=str(e)[:500])
            conn.commit()
            return {"source": self.name, "status": "error", "error": str(e)}
        total = conn.execute("SELECT COUNT(*) FROM poc_repos").fetchone()[0]
        parts = [f"{analyzed} depo analiz edildi"] + [f"{k}: {v}" for k, v in sorted(counts.items())]
        if not settings.get("GITHUB_TOKEN"):
            parts.append("GITHUB_TOKEN yok, saatte ~15 depo")
        if note:
            parts.append(note)
        db.set_source_state(conn, self.name, "ok", count=total, message=" · ".join(parts))
        conn.commit()
        return {"source": self.name, "status": "ok", "records": analyzed, **counts}


def apply_verdict(conn, root: str, verdict: str) -> set[str]:
    """Şüpheli/kaldırılmış depoya dayanan PoC kanıtlarını düşük güvene çeker (seviyeyi yükseltmez).

    Yalnızca kind='poc': CIRCL'de bir PoC deposunu "exploited" diye işaretleyen bildirimler (kind='active')
    sınıflandırmada bilerek düşük güvenlidir; depo güvenilir bulundu diye sömürü kanıtına dönüşmemeli
    (CVE-2024-9264 yanlış E3 bildirimi)."""
    conf = "low" if verdict in (poctrust.SUPHELI, poctrust.KALDIRILMIS) else "high"
    ph = ",".join("?" * len(POC_SOURCES))
    like = root.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "/tree/%"
    where = f"source IN ({ph}) AND kind = 'poc' AND (url = ? OR url LIKE ? ESCAPE '\\')"
    args = [*POC_SOURCES, root, like]
    cves = {r[0] for r in conn.execute(f"SELECT cve_id FROM evidence WHERE {where} AND confidence != ?",
                                       [*args, conf])}
    conn.execute(f"UPDATE evidence SET confidence = ? WHERE {where}", [conf, *args])
    return cves
