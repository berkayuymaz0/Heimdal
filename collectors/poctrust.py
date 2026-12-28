"""PoC güven analizi kuyruğu: GitHub PoC depolarını analiz eder, şüpheli olanların kanıtını düşük güvene çeker.

GitHub API kullanır (depo, sahip, dosya ağacı = 3 istek/depo). Tokensız limit 60 istek/saat olduğu için
GITHUB_TOKEN önerilir. Dosya içerikleri limitsiz raw.githubusercontent.com'dan okunur.
"""
import json
import logging
import math
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import requests

from core import db, http, poctrust, settings
from core.exploitability import RISE_SQL, recompute, refresh_speed
from core.poctrust import POC_SOURCES
from .base import Collector

log = logging.getLogger("heimdal")
API = "https://api.github.com"
REANALYZE_DAYS = 30
MIN_REMAINING = 15
RETRY_HOURS = 6             # analiz edilemeyen depo bu süre dolmadan yeniden denenmez
NEW_DAYS = 14               # "yeni depo": kanıtının tarihi son bu kadar günde olan
TIME_BUDGET = 60            # tur bu kadar saniyeyi aşınca başlanmış depo bitirilir, kalanlar sonraki tura kalır
DEADLINE = 60               # tek GitHub isteğinin toplam süresi (sn)
MAX_NETWORK_ERRORS = 3      # art arda bu kadar ağ hatası: GitHub'a ulaşılamıyor, tur biter


class RateLimited(Exception):
    pass


class TokenInvalid(Exception):
    """GitHub token'ı reddetti (401): hiçbir depo analiz edilemez."""


class RepoError(Exception):
    """GitHub cevap verdi ama bu depo analiz edilemiyor (ör. kurum kuralı yüzünden 403). Önceki karar geçerli kalır.
    Ağ hataları ve 5xx ayrıdır: requests.RequestException olarak gelir ve art arda sayılır."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def _body(resp) -> str:
    try:
        return resp.text.lower()
    except requests.RequestException:
        return ""


def _refusal(e: requests.HTTPError) -> Exception:
    """HTTP hatasını turun nasıl süreceğine çevirir: hız sınırı, geçici sunucu hatası ya da yalnızca bu deponun hatası."""
    resp = e.response
    status = getattr(resp, "status_code", None)
    if status in (403, 429) and (resp.headers.get("X-RateLimit-Remaining") == "0" or resp.headers.get("Retry-After")
                                 or "rate limit" in _body(resp)):
        return RateLimited(resp.headers.get("X-RateLimit-Reset", ""))
    if status is None or status == 429 or status >= 500:
        return e
    return RepoError(str(e), status)


def _api(path: str):
    """GitHub API GET. Yoksa (404) ya da GitHub erişimi engellediyse None."""
    try:
        r = http.get(f"{API}{path}", headers={"Accept": "application/vnd.github+json"}, timeout=30,
                     deadline=DEADLINE)
    except requests.HTTPError as e:
        resp = e.response
        status = getattr(resp, "status_code", None)
        if status in (404, 451) or status == 403 and "access blocked" in _body(resp):
            return None, resp
        if status == 401:
            raise TokenInvalid() from e
        raise _refusal(e) from e
    if int(r.headers.get("X-RateLimit-Remaining", "999")) < MIN_REMAINING:
        raise RateLimited(r.headers.get("X-RateLimit-Reset", ""))
    return r.json(), r


def _reset_time(e: RateLimited) -> str:
    reset = str(e.args[0]) if e.args else ""
    return datetime.fromtimestamp(int(reset)).strftime("%H:%M") if reset.isdigit() else "?"


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class PocTrustCollector(Collector):
    name = "poc_trust"
    label = "PoC güven analizi"
    evidence_sources = ()
    snapshot = False
    slow = True
    waiting = 0        # son queue() çağrısında analiz bekleyen depo sayısı

    def budget(self) -> int:
        return 150 if settings.get("GITHUB_TOKEN") else 10

    def queue(self, conn, limit: int) -> list[tuple[str, str]]:
        """Bu turda analiz edilecek (depo, CVE) listesi.

        Bütçenin yarısı son 14 günün yeni depolarına, %40'ı diğer hiç analiz edilmemiş depolara, kalanı süresi dolanlara
        (30 gün) ayrılır; boş kalan pay sıradakine geçer. Böylece binlerce depoluk birikim ve yenileme, bugün
        yayımlanan bir PoC'yi bekletmez. Yenilik kanıtın tarihinden (source_date) anlaşılır: kaynağın sessiz ilk taraması
        bütün depoları bugün görür ama tarihsiz yazar, onlar birikimdir. Tarihsiz depo yalnızca CVE'sini E1'e çıkaran
        olayı doğurduysa (olay kanıtla aynı anda ya da sonra) yenidir. Gruplar payları oranında iç içe sıralanır: süre sınırına takılan turda da her
        grup payını alır. Hatası yeni olan (retry_at) depolar atlanır."""
        now = datetime.now(timezone.utc)
        cutoff, recent = _iso(now - timedelta(days=REANALYZE_DAYS)), _iso(now - timedelta(days=NEW_DAYS))
        known = {r["url"]: r for r in conn.execute("SELECT url, verdict, analyzed_at, retry_at FROM poc_repos")}
        # Grup içi sıra: önce seviyesi yalnızca GitHub PoC depolarına dayanan CVE'ler
        # (sahte/zararlı depo ise seviye tamamen yanlış ve kullanıcı o kodu çalıştırabilir), sonra EPSS ve CVSS
        # yüksek olanlar, sonra en yeniler.
        marks = ",".join("?" * len(POC_SOURCES))
        rows = conn.execute(
            f"SELECT e.url, e.cve_id, e.source, e.first_seen, e.source_date FROM evidence e LEFT JOIN vulns v ON v.cve_id = e.cve_id"
            f" WHERE e.source IN ({marks}) AND e.url LIKE 'https://github.com/%'"
            f" ORDER BY NOT EXISTS (SELECT 1 FROM evidence o WHERE o.cve_id = e.cve_id AND o.confidence = 'high'"
            f"   AND o.source NOT IN ({marks})) DESC,"
            " COALESCE(v.epss, 0) DESC, COALESCE(v.cvss, 0) DESC, e.first_seen DESC, e.cve_id DESC",
            POC_SOURCES + POC_SOURCES).fetchall()
        cves: dict[str, str] = {}          # depo -> en öncelikli CVE'si (sıra korunur)
        fresh: set[str] = set()
        raised = dict(conn.execute(f"SELECT e.cve_id, MAX(e.at) FROM events e WHERE {RISE_SQL} AND e.new_level = 1"
                                   " AND e.at >= ? GROUP BY e.cve_id", (recent,)).fetchall())
        for r in rows:
            if not poctrust.is_poc_repo_url(r["url"], from_poc_list=r["source"] in ("poc_github", "trickest")):
                continue
            root = poctrust.repo_root(r["url"])
            cves.setdefault(root, r["cve_id"])
            if (r["source_date"] >= recent[:10] if r["source_date"]
                    else recent <= r["first_seen"] <= raised.get(r["cve_id"], "")):
                fresh.add(root)
        new, backlog, due = [], [], []
        self.waiting = 0
        for root in cves:
            k = known.get(root)
            never = k is None or k["verdict"] is None
            if not never and (k["analyzed_at"] or "") >= cutoff:
                continue
            self.waiting += 1
            if k is None or (k["retry_at"] or "") <= _iso(now):
                (due if not never else new if root in fresh else backlog).append(root)
        # Hep hata veren depo payın başını tutmasın: son denemesi de sırayı belirler
        due.sort(key=lambda root: max(known[root]["analyzed_at"] or "", known[root]["retry_at"] or ""))
        shares = (limit - limit * 4 // 10 - limit // 10, limit * 4 // 10, limit // 10)
        out, rest, spare = [], [], 0
        for group, share in zip((new, backlog, due), shares):
            share += spare
            taken = group[:share]
            out += [((i + 0.5) / len(taken), root) for i, root in enumerate(taken)]
            rest += group[share:]
            spare = max(0, share - len(group))
        out.sort(key=lambda x: x[0])        # eşitlikte yeni depo önce (sıralama kararlıdır)
        return [(root, cves[root]) for root in [root for _, root in out] + rest[:spare]]

    def analyze_repo(self, root: str, cve: str) -> dict:
        """Depoyu okuyup kararını verir. Okuma hatasında karar vermez, hata fırlatır. Tamamı okunamayan depo güvenilir
        sayılmaz. Bazı dosyalar yoksa (404) sonuçta "incomplete" olur ve önceki şüpheli kararı korunur; boyut sınırı
        (kesik dosya listesi, büyük kod dosyası) kalıcıdır, "partial" olarak bildirilir (bkz. _keep_suspicion)."""
        owner_name, repo = poctrust.parse_repo_url(root)
        meta, _ = _api(f"/repos/{owner_name}/{repo}")
        if meta is None:
            verdict, score, reasons = poctrust.analyze(None, None, [], {}, cve)
            return {"verdict": verdict, "score": score, "reasons": reasons}
        owner, _ = _api(f"/users/{meta['owner']['login']}")
        branch = meta.get("default_branch") or "HEAD"
        files = {}
        try:
            t, _ = _api(f"/repos/{owner_name}/{repo}/git/trees/{quote(branch)}?recursive=1")
        except RepoError as e:
            if e.status != 409:
                raise
            t = {}             # boş depo
        incomplete = t is None
        tree = (t or {}).get("tree") or []
        empty = not incomplete and not tree
        partial = bool((t or {}).get("truncated")) or poctrust.has_oversized_code(tree)
        for path in poctrust.pick_files(tree):
            try:
                raw = http.get(f"https://raw.githubusercontent.com/{quote(meta['full_name'])}/{quote(branch)}/{quote(path)}",
                               timeout=30, deadline=DEADLINE)      # adı değişen depo raw'da yalnızca yeni adıyla bulunur
                files[path] = raw.text[: poctrust.MAX_FILE_BYTES]
            except http.ResponseTooLarge:
                partial = True
            except requests.HTTPError as e:
                if getattr(e.response, "status_code", None) != 404:
                    raise _refusal(e) from e
                incomplete = True
        verdict, score, reasons = poctrust.analyze(meta, owner, tree, files, cve)
        if verdict == poctrust.GUVENILIR and (incomplete or partial or empty):
            verdict = poctrust.BELIRSIZ
            reasons = ["Depo boş, incelenecek kod yok" if empty else "Deponun tamamı okunamadı"] + reasons
        return {"verdict": verdict, "score": score, "reasons": reasons, "stars": meta.get("stargazers_count"),
                "forks": meta.get("forks_count"), "repo_created": meta.get("created_at"),
                "owner_created": (owner or {}).get("created_at"), "incomplete": incomplete,
                "partial": partial}

    def _keep_suspicion(self, conn, root: str, res: dict) -> dict:
        """Tamamı okunamayan depo önceki şüpheli kararından aklanamaz: zararlı kod okunmayan kısma taşınmış olabilir.
        Boyut sınırı kalıcı olduğundan karar yeni tarihle yeniden kaydedilir (6 saatte bir denenmez); eksik dosya geçici
        olabilir, hata sayılıp yeniden denenir. Onarımın sıraya aldığı depoyu (analyzed_at boş) boyut sınırı tutmaz.
        Yalnızca hesabın ve deponun yeniliğine dayanan şüphe, onlar eskiyince geçer: korunmaz."""
        if res["verdict"] == poctrust.SUPHELI or not (res.get("partial") or res.get("incomplete")):
            return res
        old = conn.execute("SELECT analyzed_at, score, reasons FROM poc_repos WHERE url = ? AND verdict = ?",
                           (root, poctrust.SUPHELI)).fetchone()
        if old is None:
            return res
        note = "Deponun tamamı okunamadı, önceki şüpheli kararı korunuyor"
        reasons = [r for r in json.loads(old["reasons"] or "[]") if r != note]
        if reasons and all(map(poctrust.is_temporary, reasons)):
            return res
        if old["analyzed_at"] and res.get("partial"):
            return {**res, "verdict": poctrust.SUPHELI, "score": old["score"] or 0, "reasons": [note] + reasons}
        if res.get("incomplete"):
            raise RepoError("dosyaların bir kısmı okunamadı, şüpheli kararı korunuyor")
        return res

    def run(self, conn):
        started = time.monotonic()
        counts: dict[str, int] = {}
        failed = network_errors = 0
        note = stopped = ""
        answered = timed_out = False        # answered: GitHub'dan bir yanıt alındı mı (Scanner.round_failed)
        try:
            # Şüpheli depolar başka kaynaktan yeniden eklenmiş olabilir: kararları her turda yeniden uygula
            touched: set[str] = set()
            for r in conn.execute("SELECT url, verdict FROM poc_repos WHERE verdict IN (?, ?)",
                                  (poctrust.SUPHELI, poctrust.KALDIRILMIS)).fetchall():
                touched |= apply_verdict(conn, r["url"], r["verdict"])
            self._settle(conn, touched)
            for root, cve in self.queue(conn, self.budget()):
                if time.monotonic() - started >= TIME_BUDGET:
                    timed_out = True
                    break
                conn.commit()          # GitHub beklenirken yazma kilidi tutulmaz
                try:
                    res = self._keep_suspicion(conn, root, self.analyze_repo(root, cve))
                except RateLimited as e:
                    answered = True
                    note = f"GitHub API limiti doldu (sıfırlanma {_reset_time(e)})"
                    break
                except TokenInvalid:
                    stopped = ("GitHub token geçersiz veya süresi dolmuş, depolar analiz edilemiyor"
                               if settings.get("GITHUB_TOKEN") else "GitHub isteği reddetti (401)")
                    break
                except Exception as e:
                    self._save_error(conn, root, cve, e)
                    failed += 1
                    answered |= not isinstance(e, requests.RequestException) or getattr(e, "response", None) is not None
                    if isinstance(e, requests.RequestException):
                        network_errors += 1
                        if network_errors == MAX_NETWORK_ERRORS:
                            stopped = f"GitHub'a ulaşılamıyor, art arda {network_errors} hata: {e}"
                            break
                    continue
                network_errors, answered = 0, True
                self._save(conn, root, cve, res)
                counts[res["verdict"]] = counts.get(res["verdict"], 0) + 1
        except Exception as e:
            conn.rollback()            # yalnızca son deponun yarım kaydı gider; öncekiler seviyeleriyle kaydedildi
            log.exception("poc_trust başarısız")
            db.set_source_state(conn, self.name, "error", message=str(e)[:500])
            conn.commit()
            return {"source": self.name, "status": "error", "error": str(e)}
        analyzed = sum(counts.values())
        if stopped:
            log.warning("poc_trust: %s", stopped)
            db.set_source_state(conn, self.name, "error", message=stopped[:500])
            conn.commit()
            return {"source": self.name, "status": "error", "error": stopped, "records": analyzed, **counts}
        total = conn.execute("SELECT COUNT(*) FROM poc_repos WHERE verdict IS NOT NULL").fetchone()[0]
        parts = [f"{analyzed} depo analiz edildi"] + [f"{k}: {v}" for k, v in sorted(counts.items())]
        if failed:
            parts.append(f"{failed} depo okunamadı, {RETRY_HOURS} saat sonra yeniden denenecek")
        waiting = max(0, self.waiting - analyzed)
        if waiting:
            done = analyzed + failed if timed_out else self.budget()
            days = math.ceil(waiting / self._per_day(time.monotonic() - started, done))
            parts.append(f"{waiting} depo bekliyor, yaklaşık {days} gün")
        if not settings.get("GITHUB_TOKEN"):
            parts.append("GITHUB_TOKEN yok, saatte ~15 depo")
        if timed_out:
            parts.append(f"{TIME_BUDGET} sn süre sınırında durdu, sonraki turda sürecek")
        if note:
            parts.append(note)
        status = "warn" if failed and not analyzed else "ok"
        db.set_source_state(conn, self.name, status, count=total, message=" · ".join(parts))
        conn.commit()
        return {"source": self.name, "status": status, "records": analyzed, **counts} | ({} if answered else {"idle": True})

    def _per_day(self, elapsed: float, per_round: int) -> float:
        """Günde analiz edilebilecek depo: GitHub'ın saatlik sınırı (depo başına 3 istek) ya da turların hızı."""
        hourly = ((5000 if settings.get("GITHUB_TOKEN") else 60) - MIN_REMAINING) / 3
        return 24 * min(hourly, max(1, per_round) * 3600 / max(self.interval_minutes * 60, elapsed))

    def _settle(self, conn, cves: set[str], silent: bool = False) -> None:
        """Kararı değişen kanıtların seviyesini hesaplayıp hepsini birlikte kaydeder: süreç sonra ölürse kanıt ile
        seviye uyumsuz kalmaz, olaylar bekleyen bildirim olarak durur."""
        recompute(conn, cves, emit_events=not silent, source=self.name)
        refresh_speed(conn, cves)
        conn.commit()

    def _save(self, conn, root: str, cve: str, res: dict) -> None:
        # Tarihi onarımın boşalttığı şüpheli depo (poctrust-rules:1): aklanması yeni gelişme değil, kural değişikliğidir
        repaired = conn.execute("SELECT 1 FROM poc_repos WHERE url = ? AND verdict = ? AND analyzed_at IS NULL",
                                (root, poctrust.SUPHELI)).fetchone() is not None
        conn.execute(
            "INSERT INTO poc_repos(url, cve_id, stars, forks, repo_created, owner_created, verdict, score,"
            " reasons, analyzed_at) VALUES (?,?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(url) DO UPDATE SET stars=excluded.stars, forks=excluded.forks,"
            " repo_created=excluded.repo_created, owner_created=excluded.owner_created,"
            " verdict=excluded.verdict, score=excluded.score, reasons=excluded.reasons,"
            " analyzed_at=excluded.analyzed_at, error=NULL, retry_at=NULL",
            (root, cve, res.get("stars"), res.get("forks"), res.get("repo_created"), res.get("owner_created"),
             res["verdict"], res["score"], json.dumps(res["reasons"], ensure_ascii=False), db.now()))
        touched = apply_verdict(conn, root, res["verdict"])
        # Kararı ve oluşturulma tarihi, depoya bağlı bütün CVE'lerin ilk PoC tarihine girer
        refresh_speed(conn, {cve} | {r[0] for r in conn.execute("SELECT cve_id FROM evidence WHERE url = ?", (root,))})
        self._settle(conn, touched, silent=repaired)

    def _save_error(self, conn, root: str, cve: str, e: Exception) -> None:
        """Hata karar değildir: önceki karar, kanıtın güveni ve analiz tarihi olduğu gibi kalır."""
        log.warning("poc_trust: %s analiz edilemedi (%r)", root, e)
        retry = _iso(datetime.now(timezone.utc) + timedelta(hours=RETRY_HOURS))
        conn.execute("INSERT INTO poc_repos(url, cve_id, error, retry_at) VALUES (?,?,?,?)"
                     " ON CONFLICT(url) DO UPDATE SET error=excluded.error, retry_at=excluded.retry_at",
                     (root, cve, str(e)[:300] or type(e).__name__, retry))
        conn.commit()


def apply_verdict(conn, root: str, verdict: str) -> set[str]:
    """Şüpheli/kaldırılmış depoya dayanan PoC kanıtlarını düşük güvene çeker, diğerlerini geri verir; güveni değişen
    CVE'leri döner. Değişecek satır yoksa yazmaz (yazma kilidi almaz). Seviyeyi hesaplamak çağıranın işidir.

    Yalnızca kind='poc': CIRCL'de bir PoC deposunu "exploited" diye işaretleyen bildirimler (kind='active')
    sınıflandırmada bilerek düşük güvenlidir; depo güvenilir bulundu diye sömürü kanıtına dönüşmemeli
    (CVE-2024-9264 yanlış E3 bildirimi)."""
    root = poctrust.repo_root(root) or root
    conf = "low" if verdict in (poctrust.SUPHELI, poctrust.KALDIRILMIS) else "high"
    # Depo kökü ya da klasörü ('0', '/' işaretinden sonraki karakter). Aralık, LIKE'ın aksine ix_evidence_url'i
    # kullanır; "+source" planlayıcının kaynak indeksini seçip on binlerce satır gezmesini önler
    where = (f"(url = ? OR (url >= ? AND url < ?)) AND +source IN ({','.join('?' * len(POC_SOURCES))})"
             " AND kind = 'poc' AND confidence != ?")
    args = (root, root + "/tree/", root + "/tree0", *POC_SOURCES, conf)
    cves = {r[0] for r in conn.execute(f"SELECT cve_id FROM evidence WHERE {where}", args)}
    if cves:
        conn.execute(f"UPDATE evidence SET confidence = ? WHERE {where}", (conf, *args))
    return cves
