"""CIRCL Vulnerability-Lookup sightings.

- exploited: Shadowserver honeypot gözlemleri ve CIRCL KEV kataloğu -> E3 (yüksek güven),
  Telegram/blog gibi diğer kaynaklar -> düşük güven.
- published-proof-of-concept: GitHub deposu / Exploit-DB / Packet Storm -> E1, diğerleri düşük güven.
- seen: sosyal medya bahsetmeleri; kanıt değil, gündem (trend) sayacı.
"""
import logging
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from core import db, http, poctrust, trend
from core.exploitability import recompute, refresh_speed
from .base import Collector, norm_cve

log = logging.getLogger("heimdal")
API = "https://vulnerability.circl.lu/api/sighting/"
TYPES = ("exploited", "published-proof-of-concept", "seen")
SHADOWSERVER_URL = "https://dashboard.shadowserver.org/statistics/honeypot/vulnerability/"
# CIRCL'in birleştirdiği KEV katalogları (vulnerability_lookup_origin). Kurumsal kataloglar yüksek güvenli;
# ticari/topluluk katalogları (doğrulanamayan) düşük güvenli: gösterilir ama seviyeyi yükseltmez.
KEV_CATALOGS = {
    "1a89b78e-f703-45f3-bb86-59eb712668bd": ("CIRCL", "high"),
    "405284c2-e461-4670-8979-7fd2c9755a60": ("CISA", "high"),
    "cce329bf-df49-4c6e-a027-80be2e6483bd": ("ENISA", "high"),
    "c8fb6bf1-f81f-4cb8-95b1-eadbb3b54ee8": ("Shadowserver", "high"),
    "caeb2787-0d58-4236-9039-7c86c3e566f3": ("Previdian", "low"),
    "fc16d4f5-594d-5807-9bf1-71af4407c589": ("SiberKapan", "low"),
}
POC_HOSTS = {"github.com", "gist.github.com", "www.exploit-db.com", "exploit-db.com",
             "packetstormsecurity.com", "packetstorm.news", "sploitus.com"}


def norm_ts(s: str) -> str:
    """'2026-12-17T16:27:28.908045+00:00' -> '2026-12-17T16:27:28Z' (UTC)."""
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return db.now()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_shadowserver(source: str) -> bool:
    return (source or "").lower().startswith("the shadowserver")


def classify_sighting(s: dict) -> dict | None:
    """Bir sighting'i kanıta çevirir; kanıt değilse None. Shadowserver ayrıca toplanır."""
    typ, src = s.get("type"), poctrust.evidence_url((s.get("source") or "").strip())
    if typ == "seen" or is_shadowserver(src):
        return None
    parsed = urlparse(src)
    if parsed.scheme not in ("http", "https"):
        return None
    host = parsed.netloc.lower()
    if typ == "exploited":
        if "known-exploited-vulnerabilities-catalog" in src and host == "vulnerability.circl.lu":
            name, conf = KEV_CATALOGS.get(s.get("vulnerability_lookup_origin") or "", ("bilinmeyen", "low"))
            return {"kind": "active", "confidence": conf, "url": src, "detail": f"KEV kataloğu: {name} (CIRCL)"}
        return {"kind": "active", "confidence": "low", "url": src, "detail": f"Sömürü bildirimi: {host}"}
    if typ == "published-proof-of-concept":
        parts = [p for p in parsed.path.split("/") if p]
        repo_like = host != "github.com" or (len(parts) >= 2 and parts[0] not in ("advisories", "orgs", "topics"))
        high = host in POC_HOSTS and repo_like
        where = "GitHub security advisory" if "/security/advisories/" in parsed.path else host
        return {"kind": "poc", "confidence": "high" if high else "low", "url": src, "detail": f"Public PoC: {where}"}
    return None


SEEN_RETENTION_DAYS = 90


def prune_seen(conn, now: datetime | None = None) -> int:
    """90 günden eski sosyal medya bahsetmelerini siler (gündem hesabı yalnızca 7 günü kullanır).
    Sömürü ve PoC bildirimleri kanıt kaynağı olduğu için saklanır."""
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=SEEN_RETENTION_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return conn.execute("DELETE FROM sightings WHERE type = 'seen' AND ts < ?", (cutoff,)).rowcount


class CirclCollector(Collector):
    name = "circl"
    label = "CIRCL Vulnerability-Lookup"
    snapshot = False
    max_pages = 200
    seen_bootstrap_days = 30
    force_full: set[str] = set()      # bakım: bu tipleri baştan çek
    suppress_events = False           # bakım: yeniden sınıflandırmada bildirim olayı üretme

    def _fetch(self, typ: str, date_from: str | None, page: int, per_page: int) -> dict:
        params = {"type": typ, "per_page": per_page, "page": page}
        if date_from:
            params["date_from"] = date_from
        return http.get(API, params=params, timeout=120).json()

    def _pages(self, typ: str, date_from: str | None):
        page = 1
        while page <= self.max_pages:
            try:
                d = self._fetch(typ, date_from, page, 1000)
            except http.ResponseTooLarge:
                # Bazı bahsetmeler ~70 KB'lık "content" taşır; 1000'lik sayfa sınırı aşabilir (2026-12-28: 70,8 MB).
                # Aynı aralık 100'lük parçalarla okunur; yoksa ilk çekim her turda aynı sayfada takılır.
                d = {"data": []}
                for part in range((page - 1) * 10 + 1, page * 10 + 1):
                    sub = self._fetch(typ, date_from, part, 100)
                    d["metadata"] = sub.get("metadata")
                    d["data"] += [{k: v for k, v in s.items() if k != "content"} for s in sub.get("data") or []]
                    if len(sub.get("data") or []) < 100:
                        break
            data = d.get("data") or []
            yield data          # sayfa sayfa: çağıran her sayfadan sonra kaydeder
            if len(data) < 1000 or page * 1000 >= (d.get("metadata") or {}).get("count", 0):
                break
            page += 1

    def run(self, conn):
        first_run = not db.source_has_run(conn, self.name) or self.suppress_events
        state = conn.execute("SELECT last_ok FROM source_state WHERE source=?", (self.name,)).fetchone()
        now = datetime.now(timezone.utc)
        if state and state["last_ok"]:
            since = (datetime.strptime(state["last_ok"], "%Y-%m-%dT%H:%M:%SZ") - timedelta(days=1)).strftime("%Y-%m-%d")
        else:
            since = None
        new_count, events, shadow_count = 0, 0, 0
        try:
            for typ in TYPES:
                if typ in self.force_full:
                    date_from = None
                else:
                    date_from = since or ((now - timedelta(days=self.seen_bootstrap_days)).strftime("%Y-%m-%d")
                                          if typ == "seen" else None)
                for page in self._pages(typ, date_from):
                    touched, shadow = set(), set()
                    for s in page:
                        cve = (s.get("vulnerability") or "").strip().upper()
                        if not db.valid_cve(cve) or not s.get("uuid"):
                            continue
                        src = (s.get("source") or "")[:500]
                        cur = conn.execute(
                            "INSERT OR IGNORE INTO sightings(uuid, cve_id, type, source, ts, author) VALUES (?,?,?,?,?,?)",
                            (s["uuid"], cve, typ, src, norm_ts(s.get("creation_timestamp")),
                             trend.author_of(src) if typ == "seen" else None))
                        if cur.rowcount == 0:
                            continue
                        new_count += 1
                        if typ == "exploited" and is_shadowserver(s.get("source")):
                            shadow.add(cve)
                            continue
                        ev = classify_sighting({**s, "type": typ})
                        if ev and db.add_evidence(conn, cve, self.name, ev["kind"], ev["url"], ev["detail"],
                                                  ev["confidence"], source_date=norm_ts(s.get("creation_timestamp"))):
                            touched.add(cve)
                    # Her sayfadan sonra, kanıtı seviyesiyle birlikte kaydet: süreç arada ölürse kanıt seviyesiz
                    # kalmaz; sonraki sayfa (120 sn'ye kadar) beklenirken yazma kilidi tutulmaz
                    touched |= self._sync_shadowserver(conn, shadow)
                    events += recompute(conn, touched, emit_events=not first_run, source=self.name)
                    refresh_speed(conn, touched | shadow)
                    shadow_count += len(shadow)
                    conn.commit()
        except Exception as e:
            conn.rollback()     # yalnızca yarım sayfa gider; önceki sayfalar seviyeleriyle kaydedildi
            log.exception("circl başarısız")
            db.set_source_state(conn, self.name, "error", message=str(e)[:500])
            conn.commit()
            return {"source": self.name, "status": "error", "error": str(e)}

        trend_events = trend.compute(conn, emit_events=not first_run)
        pruned = prune_seen(conn, now)
        msg = f"+{new_count} sighting, {shadow_count} Shadowserver CVE güncellendi, {trend_events} gündem olayı"
        db.set_source_state(conn, self.name, "ok", count=new_count, message=msg)
        conn.commit()
        log.info("circl: %s, %d seviye olayı, %d eski bahsetme silindi", msg, events, pruned)
        return {"source": self.name, "status": "ok", "records": new_count, "events": events,
                "trend_events": trend_events}

    @staticmethod
    def _sync_shadowserver(conn, cves: set[str]) -> set[str]:
        """Shadowserver honeypot gözlemlerini CVE başına tek kanıt satırında özetler."""
        touched = set()
        for cve in cves:
            r = conn.execute(
                "SELECT MIN(ts) a, MAX(ts) b, COUNT(DISTINCT substr(ts, 1, 10)) n FROM sightings"
                " WHERE cve_id = ? AND type = 'exploited' AND source LIKE 'The Shadowserver%'", (cve,)).fetchone()
            detail = f"Shadowserver honeypot gözlemi: ilk {r['a'][:10]}, son {r['b'][:10]}, {r['n']} gün"
            if db.add_evidence(conn, cve, "shadowserver", "active", SHADOWSERVER_URL, detail, source_date=r["a"]):
                touched.add(cve)
            else:
                # Sayfalar yeniden eskiye gelebilir: ilk gözlem tarihi sonraki sayfalarda geriye çekilir
                first = db.norm_date(r["a"])
                conn.execute("UPDATE evidence SET detail = ?, source_date = MIN(COALESCE(source_date, ?), ?)"
                             " WHERE cve_id = ? AND source = 'shadowserver'", (detail, first, first, cve))
        return touched
