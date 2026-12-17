"""SQLite şeması ve yardımcılar."""
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DATA_DIR = Path(os.environ.get("HEIMDAL_DATA_DIR") or Path(__file__).resolve().parent.parent / "data")
DB_PATH = DATA_DIR / "heimdal.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS vulns (
    cve_id TEXT PRIMARY KEY,
    title TEXT,
    description TEXT,
    vendor TEXT,
    product TEXT,
    cvss REAL,
    cvss_vector TEXT,
    epss REAL,
    epss_pct REAL,
    published TEXT,
    updated TEXT,
    e_level INTEGER NOT NULL DEFAULT 0,
    e_changed_at TEXT,
    kev_date TEXT,
    ransomware INTEGER NOT NULL DEFAULT 0,
    ssvc_exploitation TEXT,
    ssvc_automatable TEXT,
    ssvc_impact TEXT,
    enriched_at TEXT,
    first_seen TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_vulns_level ON vulns(e_level, e_changed_at);
CREATE INDEX IF NOT EXISTS ix_vulns_published ON vulns(published);

CREATE TABLE IF NOT EXISTS evidence (
    cve_id TEXT NOT NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,          -- active | weaponized | poc
    url TEXT NOT NULL DEFAULT '',
    detail TEXT,
    confidence TEXT NOT NULL DEFAULT 'high',
    first_seen TEXT NOT NULL,
    PRIMARY KEY (cve_id, source, url)
);
CREATE INDEX IF NOT EXISTS ix_evidence_cve ON evidence(cve_id);

CREATE TABLE IF NOT EXISTS affected (
    cve_id TEXT NOT NULL,
    vendor TEXT,
    product TEXT,
    versions TEXT,               -- JSON
    cpes TEXT                    -- JSON
);
CREATE INDEX IF NOT EXISTS ix_affected_cve ON affected(cve_id);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id TEXT NOT NULL,
    old_level INTEGER NOT NULL,
    new_level INTEGER NOT NULL,
    at TEXT NOT NULL,
    notified INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS http_cache (
    url TEXT PRIMARY KEY,
    etag TEXT,
    last_modified TEXT
);

CREATE TABLE IF NOT EXISTS feed_items (
    source TEXT NOT NULL,
    item_key TEXT NOT NULL,      -- guid + sürüm/tarih: advisory güncellenirse yeniden işlenir
    seen_at TEXT NOT NULL,
    PRIMARY KEY (source, item_key)
);

CREATE TABLE IF NOT EXISTS push_subscriptions (
    endpoint TEXT PRIMARY KEY,
    p256dh TEXT NOT NULL,
    auth TEXT NOT NULL,
    min_level INTEGER NOT NULL DEFAULT 3,
    created TEXT NOT NULL,
    last_ok TEXT,
    fail_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sightings (
    uuid TEXT PRIMARY KEY,
    cve_id TEXT NOT NULL,
    type TEXT NOT NULL,          -- exploited | published-proof-of-concept | seen
    source TEXT,
    ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_sightings_cve ON sightings(cve_id, type, ts);
CREATE INDEX IF NOT EXISTS ix_sightings_type_ts ON sightings(type, ts);

CREATE TABLE IF NOT EXISTS poc_repos (
    url TEXT PRIMARY KEY,
    cve_id TEXT NOT NULL,
    stars INTEGER,
    forks INTEGER,
    repo_created TEXT,
    owner_created TEXT,
    verdict TEXT,                -- guvenilir | belirsiz | supheli | kaldirilmis
    score INTEGER,
    reasons TEXT,                -- JSON listesi
    analyzed_at TEXT,
    error TEXT
);
CREATE INDEX IF NOT EXISTS ix_poc_repos_cve ON poc_repos(cve_id);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS source_state (
    source TEXT PRIMARY KEY,
    last_run TEXT,
    last_ok TEXT,
    status TEXT,
    count INTEGER,
    message TEXT
);
"""


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# Önceki sürümlerde oluşturulmuş veritabanlarına eklenecek kolonlar
MIGRATIONS = {
    "vulns": {"seen_24h": "INTEGER NOT NULL DEFAULT 0", "seen_7d": "INTEGER NOT NULL DEFAULT 0",
              "trending_at": "TEXT"},
    "events": {"kind": "TEXT NOT NULL DEFAULT 'level'"},
    "push_subscriptions": {"notify_trending": "INTEGER NOT NULL DEFAULT 0"},
}


def _migrate(conn: sqlite3.Connection) -> None:
    for table, cols in MIGRATIONS.items():
        have = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        for col, decl in cols.items():
            if col not in have:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_vulns_trending ON vulns(trending_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_events_cve ON events(cve_id, kind, at)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_vulns_kev ON vulns(kev_date)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_vulns_vendor ON vulns(vendor COLLATE NOCASE)")
    conn.commit()


def restrict_permissions(path: Path | str | None = None) -> None:
    """API anahtarları veritabanında tutulduğu için dosyaları yalnızca sahibine okunur yapar."""
    p = Path(path) if path else DB_PATH
    for f in (p, p.with_name(p.name + "-wal"), p.with_name(p.name + "-shm")):
        if f.exists():
            os.chmod(f, 0o600)


def connect(path: Path | str | None = None) -> sqlite3.Connection:
    p = Path(path) if path else DB_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(p, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    _migrate(conn)
    return conn


def ensure_vuln(conn: sqlite3.Connection, cve_id: str) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO vulns(cve_id, first_seen) VALUES (?, ?)", (cve_id, now())
    )


VULN_FIELDS = {
    "title", "description", "vendor", "product", "cvss", "cvss_vector", "epss",
    "epss_pct", "published", "updated", "kev_date", "ransomware", "ssvc_exploitation",
    "ssvc_automatable", "ssvc_impact", "enriched_at",
}


def update_vuln(conn: sqlite3.Connection, cve_id: str, fields: dict, only_if_empty: bool = False) -> None:
    fields = {k: v for k, v in fields.items() if k in VULN_FIELDS and v is not None}
    if not fields:
        return
    ensure_vuln(conn, cve_id)
    if only_if_empty:
        sets = ", ".join(f"{k} = COALESCE({k}, ?)" for k in fields)
    else:
        sets = ", ".join(f"{k} = ?" for k in fields)
    conn.execute(f"UPDATE vulns SET {sets} WHERE cve_id = ?", (*fields.values(), cve_id))


def add_evidence(conn, cve_id: str, source: str, kind: str, url: str = "", detail: str | None = None,
                 confidence: str = "high") -> bool:
    """Evidence ekler; yeni eklendiyse True döner."""
    ensure_vuln(conn, cve_id)
    cur = conn.execute(
        "INSERT OR IGNORE INTO evidence(cve_id, source, kind, url, detail, confidence, first_seen)"
        " VALUES (?,?,?,?,?,?,?)",
        (cve_id, source, kind, url or "", detail, confidence, now()),
    )
    return cur.rowcount > 0


def remove_evidence_source(conn, source: str, keep: set[tuple[str, str]]) -> set[str]:
    """Kaynakta artık bulunmayan evidence kayıtlarını siler; etkilenen CVE'leri döner."""
    rows = conn.execute("SELECT cve_id, url FROM evidence WHERE source = ?", (source,)).fetchall()
    gone = [(r["cve_id"], r["url"]) for r in rows if (r["cve_id"], r["url"]) not in keep]
    conn.executemany("DELETE FROM evidence WHERE source = ? AND cve_id = ? AND url = ?",
                     [(source, c, u) for c, u in gone])
    return {c for c, _ in gone}


def set_source_state(conn, source: str, status: str, count: int | None = None, message: str | None = None):
    ts = now()
    conn.execute(
        "INSERT INTO source_state(source, last_run, last_ok, status, count, message) VALUES (?,?,?,?,?,?)"
        " ON CONFLICT(source) DO UPDATE SET last_run=excluded.last_run, status=excluded.status,"
        " count=COALESCE(excluded.count, source_state.count), message=excluded.message,"
        " last_ok=CASE WHEN excluded.status='ok' THEN excluded.last_run ELSE source_state.last_ok END",
        (source, ts, ts if status == "ok" else None, status, count, message),
    )


def source_has_run(conn, source: str) -> bool:
    r = conn.execute("SELECT last_ok FROM source_state WHERE source = ?", (source,)).fetchone()
    return bool(r and r["last_ok"])
