"""Hacker News (Y Combinator) tartışmalarında CVE bahsetmeleri — Algolia HN Search API (anahtarsız, ücretsiz).

"CVE" geçen hikâye ve yorumlar çekilir, metindeki CVE numaraları CIRCL'ın sosyal medya bahsetmeleriyle aynı yere
(sightings, type='seen') yazılır: 24 saat / 7 gün sayaçlarına, ani artış (gündem) tespitine ve detaydaki
"son bahsetmeler" listesine girer. E-level'ı etkilemez. ("The Hacker News" haber sitesi ayrı bir kaynaktır: feeds.py)
"""
import html
from datetime import datetime, timedelta, timezone

from core import db, http, trend
from .base import CVE_RE, Collector, norm_cve

URL = "https://hn.algolia.com/api/v1/search_by_date"
BOOTSTRAP_DAYS = 7
OVERLAP = timedelta(hours=2)
MAX_PAGES = 10


def mentions(hit: dict) -> set[str]:
    text = " ".join(str(hit.get(k) or "") for k in ("title", "url", "story_text", "comment_text"))
    return {c for c in (norm_cve(m) for m in CVE_RE.findall(html.unescape(text))) if db.valid_cve(c)}


class YcombinatorCollector(Collector):
    name = "ycombinator"
    label = "Hacker News (Y Combinator) tartışmaları"
    interval_minutes = 30
    evidence_sources = ()
    snapshot = False

    def _since(self, conn) -> datetime:
        st = conn.execute("SELECT last_ok FROM source_state WHERE source = ?", (self.name,)).fetchone()
        if st and st[0]:
            return datetime.strptime(st[0], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) - OVERLAP
        return datetime.now(timezone.utc) - timedelta(days=BOOTSTRAP_DAYS)

    def collect(self):
        since = int(self._since(self._conn).timestamp())
        hits = []
        for page in range(MAX_PAGES):
            # typoTolerance=false: yoksa "cve" sorgusu benzer kelimeleri de eşler (haftada 175 yerine 7.000+ sonuç)
            d = http.get(URL, timeout=30, params={"query": "CVE", "tags": "(story,comment)", "typoTolerance": "false",
                                             "numericFilters": f"created_at_i>{since}", "hitsPerPage": 1000,
                                             "page": page}).json()
            hits += d.get("hits") or []
            if page + 1 >= (d.get("nbPages") or 0):
                break
        self._hits = hits
        return iter(())

    def after_sync(self, conn, records):
        emit = db.source_has_run(conn, self.name)
        self._new = 0
        for h in getattr(self, "_hits", []):
            oid, ts = h.get("objectID"), h.get("created_at")
            if not oid or not ts:
                continue
            for cve in mentions(h):
                cur = conn.execute(
                    "INSERT OR IGNORE INTO sightings(uuid, cve_id, type, source, ts, author) VALUES (?,?,?,?,?,?)",
                    (f"hn:{oid}:{cve}", cve, "seen", f"https://news.ycombinator.com/item?id={oid}", ts[:19] + "Z",
                     f"news.ycombinator.com/{(h.get('author') or oid)}".lower()))
                self._new += cur.rowcount
        # İlk çalıştırmada gündem hesaplanmaz: olaysız hesap trending_at'i yazar ve CIRCL'ın o CVE için yakında
        # üreteceği gerçek gündem olayını bastırırdı. Sayaçlar CIRCL'ın bir sonraki turunda zaten yenilenir.
        if self._new and emit:
            trend.compute(conn, emit_events=True)
        return set()

    def summary(self, new: int) -> str:
        return f"+{getattr(self, '_new', 0)} bahsetme ({len(getattr(self, '_hits', []))} yazı/yorum tarandı)"
