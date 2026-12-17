"""Sosyal medya bahsetmelerinden (CIRCL 'seen' sightings) gündem ve ani artış tespiti."""
from datetime import datetime, timedelta, timezone

from core import db

SPIKE_MIN = 5          # 24 saatte en az bu kadar bahsetme
SPIKE_RATIO = 3        # önceki 7 günün günlük ortalamasının en az 3 katı
REARM_DAYS = 7         # aynı CVE için en fazla 7 günde bir gündem olayı
TRACK_MIN_7D = 3       # vulns tablosuna eklenmesi için 7 günlük en az bahsetme


def _ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def is_spike(s24: int, prev7: int) -> bool:
    return s24 >= SPIKE_MIN and s24 >= SPIKE_RATIO * max(1.0, prev7 / 7)


def compute(conn, emit_events: bool = True, now: datetime | None = None) -> int:
    """seen_24h/seen_7d sayaçlarını günceller, yeni gündem olaylarını yazar. Olay sayısını döner."""
    now = now or datetime.now(timezone.utc)
    t24, t7, t8 = _ts(now - timedelta(hours=24)), _ts(now - timedelta(days=7)), _ts(now - timedelta(days=8))
    rearm = _ts(now - timedelta(days=REARM_DAYS))
    rows = conn.execute(
        """SELECT cve_id,
                  SUM(ts >= :t24) AS s24,
                  SUM(ts >= :t7) AS s7,
                  SUM(ts < :t24 AND ts >= :t8) AS prev7
           FROM sightings WHERE type = 'seen' AND ts >= :t8 GROUP BY cve_id""",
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
