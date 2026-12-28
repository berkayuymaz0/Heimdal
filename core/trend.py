"""Sosyal medya bahsetmelerinden (CIRCL 'seen' sightings, Hacker News) gündem ve ani artış tespiti.

Bahsetmeler ham sayılmaz, **farklı kişi** sayılır ve otomatik hesaplar hariç tutulur. Bahsetmelerin büyük
çoğunluğu (ölçümde %85) her yeni CVE'yi paylaşan botlardan ve yayın sitelerinden gelir (infosec.exchange/@cve,
cve.skyfleet.blue, lore.kernel.org, HKCERT…); ham sayımda yeni bir CVE'yi beş bot paylaşınca "ani artış" olurdu.
Otomatik hesap: son 30 günde AUTO_MIN_CVES veya daha fazla farklı CVE paylaşan yazar (sabit liste yok, yeni
botlar da yakalanır).
"""
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from core import db

SPIKE_MIN = 5          # 24 saatte en az bu kadar farklı kişi
SPIKE_RATIO = 3        # önceki 7 günün günlük ortalamasının en az 3 katı
REARM_DAYS = 7         # aynı CVE için en fazla 7 günde bir gündem olayı
TRACK_MIN_7D = 3       # vulns tablosuna eklenmesi için 7 günde en az bu kadar farklı kişi
AUTO_MIN_CVES = 50     # 30 günde bu kadar farklı CVE paylaşan yazar otomatik hesap sayılır
AUTO_WINDOW_DAYS = 30
TRENDING_HOURS = 48    # gündem olayından sonra CVE bu süre "Gündemde" gösterilir

_AUTHOR = (re.compile(r"^https?://bsky\.app/profile/([^/?#]+)"),
           re.compile(r"^https?://([^/]+)/@([^/?#]+)"),
           re.compile(r"^https?://([^/]+)/users/([^/?#]+)"),
           re.compile(r"^https?://(t\.me/[^/?#]+)"))


def author_of(url: str | None) -> str:
    """Bahsetmenin yazarı: Bluesky tanıtıcısı, Mastodon host/kullanıcı, Telegram kanalı; yoksa site adı."""
    u = (url or "").strip()
    for rx in _AUTHOR:
        m = rx.match(u)
        if m:
            return "/".join(m.groups()).lower()
    return (urlparse(u).netloc or u[:100]).lower()


def automated_authors(conn, now: datetime | None = None) -> set[str]:
    now = now or datetime.now(timezone.utc)
    return {r[0] for r in conn.execute(
        "SELECT author FROM sightings WHERE type = 'seen' AND ts >= ? AND author IS NOT NULL"
        " GROUP BY author HAVING COUNT(DISTINCT cve_id) >= ?",
        (_ts(now - timedelta(days=AUTO_WINDOW_DAYS)), AUTO_MIN_CVES))}


def _ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def is_spike(s24: int, prev7: int) -> bool:
    return s24 >= SPIKE_MIN and s24 >= SPIKE_RATIO * max(1.0, prev7 / 7)


def compute(conn, emit_events: bool = True, now: datetime | None = None) -> int:
    """seen_24h/seen_7d sayaçlarını günceller, yeni gündem olaylarını yazar. Olay sayısını döner."""
    now = now or datetime.now(timezone.utc)
    t24, t7, t8 = _ts(now - timedelta(hours=24)), _ts(now - timedelta(days=7)), _ts(now - timedelta(days=8))
    rearm = _ts(now - timedelta(days=REARM_DAYS))
    # Otomatik hesap listesi her hesapta yenilenir; detay API'si de aynı tabloyu kullanır
    conn.execute("DELETE FROM auto_authors")
    conn.executemany("INSERT INTO auto_authors(author) VALUES (?)", [(a,) for a in automated_authors(conn, now)])
    rows = conn.execute(
        """SELECT cve_id,
                  COUNT(DISTINCT CASE WHEN ts >= :t24 THEN author END) AS s24,
                  COUNT(DISTINCT CASE WHEN ts >= :t7 THEN author END) AS s7,
                  COUNT(DISTINCT CASE WHEN ts < :t24 THEN author END) AS prev7
           FROM sightings WHERE type = 'seen' AND ts >= :t8
             AND author NOT IN (SELECT author FROM auto_authors)
           GROUP BY cve_id""",
        {"t24": t24, "t7": t7, "t8": t8},
    ).fetchall()
    conn.execute("UPDATE vulns SET seen_24h = 0, seen_7d = 0 WHERE seen_7d > 0 OR seen_24h > 0")
    events = 0
    ts = _ts(now)
    for r in rows:
        s24, s7, prev7 = r["s24"] or 0, r["s7"] or 0, r["prev7"] or 0
        if s7 < TRACK_MIN_7D and not is_spike(s24, prev7):
            continue
        cve = r["cve_id"]
        db.ensure_vuln(conn, cve)
        conn.execute("UPDATE vulns SET seen_24h = ?, seen_7d = ? WHERE cve_id = ?", (s24, s7, cve))
        if not is_spike(s24, prev7):
            continue
        cur = conn.execute("SELECT e_level, trending_at FROM vulns WHERE cve_id = ?", (cve,)).fetchone()
        if cur["trending_at"] and cur["trending_at"] >= rearm:
            continue
        conn.execute("UPDATE vulns SET trending_at = ? WHERE cve_id = ?", (ts, cve))
        if emit_events:
            conn.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind) VALUES (?,?,?,?,'trend')",
                         (cve, cur["e_level"], cur["e_level"], ts))
            events += 1
    return events
