"""SQLite şeması ve yardımcılar."""
import os
import re
import logging
import sqlite3
import threading
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

from .poctrust import SUPHELI, evidence_url, repo_root

log = logging.getLogger("heimdal")
DATA_DIR = Path(os.environ.get("HEIMDAL_DATA_DIR") or Path(__file__).resolve().parent.parent / "data")
DB_PATH = DATA_DIR / "heimdal.db"

# Geri çekilmiş (REJECTED) CVE'ler sayılara, önerilere ve bildirimlere girmez
NOT_REJECTED = "COALESCE(record_status, '') != 'rejected'"
# Varsayılan listede görünenler (api/filters.py ile aynı ölçüt): CVE Program'da kaydı olmayan ID'ler de hariç
LISTED = "COALESCE(record_status, '') NOT IN ('rejected', 'missing') AND COALESCE(title, '') != 'REJECTED'"


# Üretici/ürün alanına değer bilinmediğinde yazılan yer tutucular (kırpılmış, küçük harfli)
PLACEHOLDERS = {"n/a", "na", "unknown", "unspecified", "-", ""}


def real_name(s) -> str | None:
    """Üretici/ürün adı; boşsa ya da yer tutucuysa None. Yalnızca metnin tamamı yer tutucuysa elenir ("NA Gateway" addır)."""
    s = s.strip() if isinstance(s, str) else ""
    return None if s.lower() in PLACEHOLDERS else s


def fold(s: str) -> str:
    """Karşılaştırma için küçük harf; Türkçe "İ" ve "ı" da "i" olur (Python'un lower()'ı "İ"yi iki karaktere böler)."""
    return unicodedata.normalize("NFC", s).replace("İ", "i").replace("ı", "i").lower()


def like(s: str) -> str:
    """İçinde geçen metin için LIKE kalıbı; SQL tarafında ESCAPE '\\' ile kullanılır (% ve _ düz karakterdir)."""
    return "%" + re.sub(r"([\\%_])", r"\\\1", s) + "%"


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
CREATE INDEX IF NOT EXISTS ix_evidence_source ON evidence(source, confidence, cve_id);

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
    -- 0: gönderilmeyi bekliyor; 1: gönderildi ya da bildirim gerektirmiyor (düşüş, geri yükselme, geç kanıt);
    -- 2: gönderilmeden iptal edilen yükselme/çelişki ve yükselmeyi iptal eden düşüş (hiç olmamış sayılır)
    notified INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS http_cache (
    url TEXT PRIMARY KEY,
    etag TEXT,
    last_modified TEXT
);

CREATE TABLE IF NOT EXISTS telegram_outbox (   -- gönderilemeyen Telegram mesajları yeniden denenir
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    text TEXT NOT NULL,
    silent INTEGER NOT NULL DEFAULT 0,
    created TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS feed_items (
    source TEXT NOT NULL,
    item_key TEXT NOT NULL,      -- guid + sürüm/tarih + gövde özeti: advisory güncellenirse yeniden işlenir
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
-- Otomatik hesaplar (30 günde ≥50 farklı CVE paylaşan yazarlar; core/trend.py her hesapta yeniler)
CREATE TABLE IF NOT EXISTS auto_authors (author TEXT PRIMARY KEY);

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
    error TEXT,                  -- son deneme başarısızsa nedeni; karar önceki başarılı analizinkidir (yoksa NULL)
    retry_at TEXT                -- başarısız deneme bu andan önce yinelenmez
);
CREATE INDEX IF NOT EXISTS ix_poc_repos_cve ON poc_repos(cve_id);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- Seviyeyi etkilemeyen bağlam bilgisi (VulnRadar'dan uyarlandı):
--   denial      resmî kaynağın "sömürü yok / bilmiyoruz" beyanı (value: kanıt cümlesi)
--   correction  resmî kaynağın "sömürü raporları yanlıştı" düzeltmesi
--   workaround  CSAF'taki geçici çözüm / azaltım metni
--   zdi         Zero Day Initiative advisory'si (value: 'unpatched' | 'patched')
--   patch_status Linux dağıtımı yama durumu (source: redhat | ubuntu | debian; value: collectors/patchstatus.py)
CREATE TABLE IF NOT EXISTS context (
    cve_id TEXT NOT NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT,
    url TEXT NOT NULL DEFAULT '',
    source_date TEXT,
    seen_at TEXT NOT NULL,
    PRIMARY KEY (cve_id, source, kind, url)
);
CREATE INDEX IF NOT EXISTS ix_context_cve ON context(cve_id, kind);
CREATE INDEX IF NOT EXISTS ix_context_kind ON context(kind, cve_id);

CREATE TABLE IF NOT EXISTS source_state (
    source TEXT PRIMARY KEY,
    last_run TEXT,
    last_ok TEXT,
    status TEXT,
    count INTEGER,
    message TEXT,
    warning TEXT                 -- son işlenen içeriğin uyarısı (yoksa NULL); 304 yanıtında ve hatadan sonra hatırlanır
);
"""


def _fix_cut_titles(conn) -> None:
    """Onarım: eski sürüm başlığı olmayan kayıtlarda açıklamanın ilk 140 karakterini kelime ortasından keserek
    başlık yapıyordu ("…crafted ser"). Bu başlıklar kelime sınırında kesilip '…' ile yeniden yazılır.
    Yalnızca birebir kesik olanlara dokunur; düzeltilmişler tekrar eşleşmez."""
    from collectors.cvelist import TITLE_MAX, short_title   # geç içe aktarma: collectors core'u kullanır
    if not {"title", "description"} <= {r[1] for r in conn.execute("PRAGMA table_info(vulns)")}:
        return
    rows = conn.execute("SELECT cve_id, description FROM vulns WHERE length(title) = ? AND length(description) > ?"
                        " AND substr(description, 1, ?) = title", (TITLE_MAX, TITLE_MAX, TITLE_MAX)).fetchall()
    for cve, desc in rows:
        conn.execute("UPDATE vulns SET title = ? WHERE cve_id = ?", (short_title(desc), cve))
    if rows:
        log.info("kesik başlıklar düzeltildi: %d", len(rows))


def _start_nvd_vendor_backfill(conn) -> None:
    """Tek seferlik: NVD artık vendor/ürün de tamamlıyor. İlk tam tarama daha önce bittiyse eski kayıtlar bir daha
    okunmaz; bu yüzden tam tarama bir kez baştan başlatılır (artımlı mod korunur). İşaret feed_items'ta tutulur."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "feed_items" not in tables:
        return
    if conn.execute("SELECT 1 FROM feed_items WHERE source='nvd' AND item_key='vendor-backfill:1'").fetchone():
        return
    has_since = conn.execute("SELECT 1 FROM feed_items WHERE source='nvd' AND item_key LIKE 'since:%'").fetchone()
    has_cursor = conn.execute("SELECT 1 FROM feed_items WHERE source='nvd' AND item_key LIKE 'cursor:%'").fetchone()
    if has_since and not has_cursor:
        conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('nvd', 'cursor:0', ?)", (now(),))
        log.info("NVD: vendor/ürün tamamlama için tam geri tarama başlatıldı")
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('nvd', 'vendor-backfill:1', ?)", (now(),))


def _start_cwe_backfill(conn) -> None:
    """Tek seferlik: CWE alanı eklendi. E1+ kayıtlar CVE Program'dan yeniden okunur (cvelist birikim kuyruğu, turda
    1.500 kayıt; olay ve bildirim üretmez). İşaret feed_items'ta tutulur, böylece her veritabanında bir kez çalışır."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    vcols = {r[1] for r in conn.execute("PRAGMA table_info(vulns)")}
    if "feed_items" not in tables or not {"enriched_at", "e_level", "record_status", "cwe"} <= vcols:
        return
    if conn.execute("SELECT 1 FROM feed_items WHERE source='cvelist' AND item_key='cwe-backfill:1'").fetchone():
        return
    n = conn.execute("UPDATE vulns SET enriched_at = NULL WHERE e_level >= 1 AND record_status = 'ok'"
                     " AND cwe IS NULL").rowcount
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('cvelist', 'cwe-backfill:1', ?)", (now(),))
    if n:
        log.info("CWE için %d kayıt yeniden okunacak (cvelist birikim kuyruğu)", n)


_TEXT_SOURCES = ("certfr", "jpcert", "certcc", "fortinet", "cisco", "paloalto", "ivanti", "chrome", "rapid7",
                 "thehackernews", "bleepingcomputer", "securityweek", "therecord", "helpnetsecurity")
_NEWS_SOURCES = {"rapid7", "thehackernews", "bleepingcomputer", "securityweek", "therecord", "helpnetsecurity"}


def recheck_text_evidence(source: str, cve: str, kind: str, detail: str | None) -> str | None:
    """Metinden çıkarılmış bir kanıtı saklanan cümlesiyle yeniden değerlendirir: 'delete', daha düşük tür ya da None.

    Cümle başka CVE'leri adıyla anıp bu CVE'yi anmıyorsa (CERT-FR tablosunun tek cümleye düşmesi) ya da yeni
    sınıflandırıcı cümlede sömürü/PoC beyanı bulmuyorsa (varsayım, önleme, olumsuz cümle) kanıt silinir.
    CERT-FR zaman çizelgesi satırları tablo ayrıştırıcısının kararıdır, dokunulmaz."""
    from core.textclass import _CVE, classify
    if "“" not in (detail or ""):
        return None
    snip = detail.split("“", 1)[1].rstrip("”")
    named = {m.upper() for m in _CVE.findall(snip)}
    if named and cve.upper() not in named:
        return "delete"
    if " | " in snip or snip.lstrip("…").startswith("|"):
        return None
    new = classify(snip, hedge=source in _NEWS_SOURCES)[0]
    if new is None:
        return "delete"
    rank = {"active": 3, "poc": 1}
    return new if rank.get(new, 0) < rank.get(kind, 0) else None


def _repair_text_evidence(conn) -> None:
    """Tek seferlik onarım (2026-12-19 denetimi): sınıflandırıcı varsayım/önleme cümlelerini ("to prevent active
    exploitation", "sans faire mention de son exploitation active") sömürü sayıyor, CERT-FR tablosu tek cümleye
    düşüp bir CVE'nin PoC satırını diğerlerine yazıyordu. Bu kaynaklar eski öğeleri yeniden okumadığı için
    mevcut yanlış kanıtlar saklanan cümleleriyle yeniden değerlendirilir. Düşüşler yalnızca iz bırakır (bildirim gitmez).
    Ayrıca bağımsız kaynak grupları yeni kurallarla (CNA = üretici, ENISA ⊂ CISA, CERT aktarımları) yeniden hesaplanır."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {"feed_items", "evidence", "events"} <= tables or "e3_groups" not in {r[1] for r in conn.execute("PRAGMA table_info(vulns)")}:
        return
    if conn.execute("SELECT 1 FROM feed_items WHERE source='heimdal' AND item_key='audit-repair:1'").fetchone():
        return
    rows = conn.execute(f"SELECT cve_id, source, url, kind, detail FROM evidence WHERE source IN"
                        f" ({','.join('?' * len(_TEXT_SOURCES))})", _TEXT_SOURCES).fetchall()
    touched = set()
    for cve, source, url, kind, detail in rows:
        v = recheck_text_evidence(source, cve, kind, detail)
        if v == "delete":
            conn.execute("DELETE FROM evidence WHERE cve_id = ? AND source = ? AND url = ?", (cve, source, url))
        elif v:
            conn.execute("UPDATE evidence SET kind = ? WHERE cve_id = ? AND source = ? AND url = ?", (v, cve, source, url))
        if v:
            touched.add(cve)
            log.info("onarım: %s %s kanıtı (%s) -> %s", cve, source, kind, v)
    from core.exploitability import recompute, refresh_speed
    from core.provenance import refresh_groups
    if touched:
        recompute(conn, touched, emit_events=True, source="onarım")
        refresh_speed(conn, touched)
    refresh_groups(conn)
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', 'audit-repair:1', ?)", (now(),))


def certfr_header_verdict(cve: str, detail: str | None) -> str | None:
    """CERT-FR tablosunun sömürü bildirmeyen satırından (başlık "Exploitation | Date | Référence", boş ya da "Aucune"
    diyen satır) doğmuş kanıt mı: 'delete', saklanan metinde bu CVE'nin gerçek bir PoC satırı da varsa 'poc'; böyle bir
    satır değilse ya da gerçek sömürü satırı da varsa None."""
    from collectors.feeds import certfr_row_kind
    from core.textclass import _CVE
    snip = (detail or "").rsplit(" — “", 1)[-1].rstrip("”").strip(" |…")
    # Eski sürümler tabloyu tek satıra düşürerek saklıyordu: "|---|" varsa "| |" satır sonudur, yoksa boş hücredir
    flat = re.search(r"\|\s*:?-{3,}", snip)
    rows = [r.strip(" |") for r in re.split(r"\|\s*\|", snip)] if flat else [snip]
    if not re.match(r"exploitation\s*(?:\||$)", rows[0], re.I) or flat and "exploitation" in map(str.lower, rows):
        return None                                          # tablo satırı değil ya da boş hücre yüzünden ayrılamıyor
    kinds = set()
    for row, below in zip(rows, [*rows[1:], ""]):
        named = {c.upper() for c in _CVE.findall(row)}
        if not named or cve in named:
            kinds.add(certfr_row_kind(row, below))
    return None if "active" in kinds else "poc" if "poc" in kinds else "delete"


def _repair_certfr_headers(conn) -> None:
    """Tek seferlik onarım (2026-12-28 denetimi, B1): CERT-FR zaman çizelgesinin sütun başlığı "aktif sömürü" sayılıp
    yanlış E3 üretiyordu. Yalnızca başlıktan (ya da boş/olumsuz satırdan) doğduğu belli olan kanıt silinir; düşüşler iz
    bırakır, bildirim gitmez. Kanıtı değişen bildirimde gerçek bir PoC satırı da olabilir: "recheck:<url>" işaretiyle
    CertFrCollector onu (yaşına ve beslemede kalıp kalmadığına bakmadan) bir kez sessizce yeniden okur.
    Ayrıca bağımsız kaynak grupları değişen kurallarla (Rapid7'nin kendi gözlemi, CISA'yı anan üretici bülteni) bir kez
    yeniden hesaplanır."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {"feed_items", "evidence", "events"} <= tables or "e3_groups" not in {r[1] for r in conn.execute("PRAGMA table_info(vulns)")}:
        return
    if conn.execute("SELECT 1 FROM feed_items WHERE source='heimdal' AND item_key='certfr-header:1'").fetchone():
        return
    from core.provenance import refresh_groups
    _settle_repair(conn, _recheck_certfr_rows(conn))
    refresh_groups(conn)
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', 'certfr-header:1', ?)", (now(),))


def _recheck_certfr_rows(conn) -> set[str]:
    """CERT-FR'nin tablo satırından doğmuş "aktif" kanıtlarını bugünkü kuralla yeniden okur; kanıtı değişen CVE'ler."""
    touched = set()
    for cve, url, detail in conn.execute("SELECT cve_id, url, detail FROM evidence WHERE source = 'certfr'"
                                         " AND kind = 'active'").fetchall():
        v = certfr_header_verdict(cve, detail)
        if v == "delete":
            conn.execute("DELETE FROM evidence WHERE cve_id = ? AND source = 'certfr' AND url = ?", (cve, url))
        elif v:
            conn.execute("UPDATE evidence SET kind = ? WHERE cve_id = ? AND source = 'certfr' AND url = ?", (v, cve, url))
        if v:
            touched.add(cve)
            conn.execute("INSERT OR IGNORE INTO feed_items(source, item_key, seen_at) VALUES ('certfr', ?, ?)",
                         (f"recheck:{url}", now()))
            log.info("onarım: %s CERT-FR tablo satırı kanıtı -> %s", cve, v)
    return touched


def _settle_repair(conn, touched: set[str]) -> None:
    """Kanıtı onarımla değişen CVE'lerin seviyesi. E3'teki CVE yalnızca düşebilir (iz kalır). Seviyesi kanıtından geride
    kalmış CVE yükselebilir: sessizce (vulns satırı olmayan kanıt da olabilir: hata bütün göçü geri alırdı)."""
    from core.exploitability import recompute, refresh_speed
    if not touched:
        return
    at_top = {c for c in touched if conn.execute("SELECT 1 FROM vulns WHERE cve_id = ? AND e_level = 3", (c,)).fetchone()}
    recompute(conn, at_top, emit_events=True, source="onarım")
    recompute(conn, touched - at_top, emit_events=False, source="onarım")
    refresh_speed(conn, touched)


def _repair_text_claims(conn) -> None:
    """Tek seferlik onarım: CERT-FR'nin "Non, mais …" hücresi aktif sömürü sayılıyordu; Rapid7'nin KEV'i anan kalıp cümlesi
    sayfadaki bütün CVE'lere düşük güvenli sömürü kanıtı yazıyordu. Bu kaynaklar okunmuş öğeyi yeniden okumadığından saklanan
    cümleler yeniden değerlendirilir. Düşüşler iz bırakır, bildirim gitmez."""
    if conn.execute("SELECT 1 FROM feed_items WHERE source='heimdal' AND item_key='text-claims:1'").fetchone():
        return
    from collectors.rapid7 import relayed_claim
    touched = _recheck_certfr_rows(conn)
    for cve, url, detail in conn.execute("SELECT cve_id, url, detail FROM evidence WHERE source = 'rapid7' AND kind = 'active'"
                                         " AND confidence = 'low' AND detail LIKE '%based on evidence of active%'").fetchall():
        if relayed_claim(detail.rsplit(" — “", 1)[-1].rstrip("”"))[0] is None:
            conn.execute("DELETE FROM evidence WHERE cve_id = ? AND source = 'rapid7' AND url = ?", (cve, url))
            touched.add(cve)
    _settle_repair(conn, touched)
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', 'text-claims:1', ?)", (now(),))




def _repair_last_change(conn) -> None:
    """Tek seferlik onarım: gönderilmiş yükselmesinden sonra ara seviyeye düşen CVE'nin son yükselme tarihi siliniyordu.
    Tarih, core.exploitability._refresh_last_change ile aynı kuralla olaylardan yeniden hesaplanır (olay/bildirim yok)."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {"feed_items", "events"} <= tables or conn.execute(
            "SELECT 1 FROM feed_items WHERE source='heimdal' AND item_key='last-change:1'").fetchone():
        return
    conn.execute("UPDATE vulns SET last_change = (SELECT MAX(at) FROM events e WHERE e.cve_id = vulns.cve_id"
                 " AND e.kind = 'level' AND e.notified != 2 AND e.old_level < vulns.e_level)"
                 " WHERE cve_id IN (SELECT cve_id FROM events WHERE kind = 'level')")
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', 'last-change:1', ?)", (now(),))


def _repair_github_urls(conn) -> None:
    """Tek seferlik onarım: aynı GitHub deposu harf farkı ya da sondaki '/' yüzünden ayrı kanıt ve ayrı analiz satırı
    olabiliyordu; adresler artık yazılırken kullanılan tek biçime (poctrust.evidence_url) getirilir.

    Çakışan kanıtlarda satırı seviyeye en çok katkı veren kazanır (önce yüksek güvenli olanın türü): CVE'nin en güçlü
    yüksek güvenli kanıtı, dolayısıyla seviyesi değişmez. first_seen en eskisidir; source_date aynı tür ve güvendeki
    satırların en eskisidir (ilk PoC/sömürü tarihi de değişmez). Şüpheli bir deponun başka yazımla yüksek güvende
    kalmış kanıtını burası değil, bir sonraki PoC analizi turu düşürür: o düşüş zaman çizelgesinde görünür.
    Aynı deponun iki analizi varsa hatasız ve en yenisi kalır; kararları farklıysa depo yeniden analiz edilir."""
    if conn.execute("SELECT 1 FROM feed_items WHERE source='heimdal' AND item_key='github-url:1'").fetchone():
        return
    cols = "cve_id, source, kind, url, detail, confidence, first_seen, source_date"
    groups: dict[tuple, list] = {}
    for r in conn.execute(f"SELECT {cols} FROM evidence WHERE url LIKE '%github.com/%'"):
        groups.setdefault((r[0], r[1], evidence_url(r[3])), []).append(tuple(r))
    moved, merged = [], set()
    for (cve, source, url), rows in groups.items():
        if len(rows) == 1:
            if rows[0][3] != url:
                moved.append((url, cve, source, rows[0][3]))
            continue
        best = max(rows, key=lambda r: (r[5] == "high", _KIND_RANK.get(r[2], 0)))
        dates = [r[7] for r in rows if r[7] and (r[2], r[5]) == (best[2], best[5])]
        conn.executemany("DELETE FROM evidence WHERE cve_id = ? AND source = ? AND url = ?",
                         [(cve, source, r[3]) for r in rows])
        conn.execute(f"INSERT INTO evidence({cols}) VALUES (?,?,?,?,?,?,?,?)",
                     (cve, source, best[2], url, best[4], best[5], min(r[6] for r in rows), min(dates, default=None)))
        merged.add(cve)
    conn.executemany("UPDATE evidence SET url = ? WHERE cve_id = ? AND source = ? AND url = ?", moved)

    repos: dict[str, list] = {}
    for r in conn.execute("SELECT url, verdict, analyzed_at, error FROM poc_repos"):
        repos.setdefault(repo_root(r[0]) or r[0], []).append(tuple(r))
    for url, rows in repos.items():
        rows.sort(key=lambda r: (r[1] is not None, r[3] is None, r[2] or ""), reverse=True)
        conn.executemany("DELETE FROM poc_repos WHERE url = ?", [(r[0],) for r in rows[1:]])
        if rows[0][0] != url:
            conn.execute("UPDATE poc_repos SET url = ? WHERE url = ?", (url, rows[0][0]))
        if len({r[1] for r in rows}) > 1:
            conn.execute("UPDATE poc_repos SET analyzed_at = NULL WHERE url = ?", (url,))
    # Deponun oluşturulma tarihi artık depoya bağlı bütün CVE'lerin ilk PoC tarihine girer
    from core.exploitability import refresh_speed
    refresh_speed(conn, merged | {r[0] for r in conn.execute("SELECT e.cve_id FROM evidence e JOIN poc_repos p"
                                                             " ON p.url = e.url")})
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', 'github-url:1', ?)", (now(),))
    if moved or merged:
        log.info("GitHub adresleri tek biçime getirildi: %d kanıt, %d CVE'de çakışan satır birleştirildi",
                 len(moved), len(merged))


CLEAR_ERROR_REPOS = "poctrust-errors:1"


def _clear_error_repos(conn) -> None:
    """Tek seferlik onarım: eski sürüm GitHub hatasını "belirsiz" karar sayıp depoyu 30 gün denemiyordu. Karara
    dokunulmaz (doğrusu bilinmiyor); analyzed_at boşaltılır, depo süresi dolanların payından yeniden analiz edilir."""
    if conn.execute("SELECT 1 FROM feed_items WHERE source='heimdal' AND item_key=?", (CLEAR_ERROR_REPOS,)).fetchone():
        return
    n = conn.execute("UPDATE poc_repos SET analyzed_at = NULL WHERE error IS NOT NULL").rowcount
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', ?, ?)", (CLEAR_ERROR_REPOS, now()))
    if n:
        log.info("hatayla sonuçlanmış %d PoC deposu yeniden analiz edilecek", n)


def _reanalyze_suspicious(conn) -> None:
    """Tek seferlik onarım: tek başına zip/jar ya da "curl get.docker.com | sh" artık şüpheli yapmaz. Eski kuralla şüpheli
    bulunan depolar yeniden analiz edilir; o zamana kadar kararları (ve kanıtın düşük güveni) geçerlidir. Kararları
    olduğu için süresi dolanların payına girerler, yeni depoları bekletmezler."""
    if conn.execute("SELECT 1 FROM feed_items WHERE source='heimdal' AND item_key='poctrust-rules:1'").fetchone():
        return
    n = conn.execute("UPDATE poc_repos SET analyzed_at = NULL WHERE verdict = ?", (SUPHELI,)).rowcount
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', 'poctrust-rules:1', ?)", (now(),))
    if n:
        log.info("eski kuralla şüpheli bulunmuş %d PoC deposu yeniden analiz edilecek", n)


def _reread_trickest(conn) -> None:
    """Tek seferlik onarım: CVE-2019-1510, adında CVE-2019-15107 geçen depoyla eşleşiyordu. ETag silinir, liste bir
    sonraki turda baştan okunur; yanlış satırları listede olmayanı silen olağan temizlik kaldırır (düşüş bildirilmez).
    Okuma başarısız olursa hiçbir kanıt silinmez, ETag de kaydedilmediği için sonraki tur yeniden dener."""
    if conn.execute("SELECT 1 FROM feed_items WHERE source='heimdal' AND item_key='trickest-prefix:1'").fetchone():
        return
    from collectors.trickest import URL
    conn.execute("DELETE FROM http_cache WHERE url = ?", (URL,))
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', 'trickest-prefix:1', ?)", (now(),))


def _demote_msf_dos(conn) -> None:
    """Tek seferlik onarım: Metasploit'in auxiliary/dos modülleri artık E2 değil E1 (PoC). Toplayıcı "değişmedi" (304)
    alabileceği ve add_evidence türü düşürmediği için mevcut kayıtlar burada çevrilir. Sessizdir: olay yazılmaz."""
    if conn.execute("SELECT 1 FROM feed_items WHERE source='heimdal' AND item_key='msf-dos:1'").fetchone():
        return
    from collectors.metasploit import DOS_PATH
    from core.exploitability import recompute, refresh_speed
    where = "source = 'metasploit' AND kind = 'weaponized' AND url LIKE ?"
    args = (f"%/{DOS_PATH}%",)
    touched = {r[0] for r in conn.execute(f"SELECT cve_id FROM evidence WHERE {where}", args)}
    if touched:
        conn.execute(f"UPDATE evidence SET kind = 'poc' WHERE {where}", args)
        recompute(conn, touched, emit_events=False)
        refresh_speed(conn, touched)
        log.info("Metasploit dos modülleri E1'e çevrildi: %d CVE yeniden hesaplandı", len(touched))
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', 'msf-dos:1', ?)", (now(),))


def _clear_vendor_placeholders(conn) -> None:
    """Tek seferlik onarım: saklanmış "n/a", "unknown" gibi üretici ve ürün adları boşaltılır; KEV ve üretici bültenleri
    yalnızca boş alanı doldurduğu için yer tutucu onları engelliyordu. Gerçek ad kalır. Olay yazılmaz, seviye değişmez."""
    if not {"vendor", "product"} <= {r[1] for r in conn.execute("PRAGMA table_info(vulns)")} or conn.execute(
            "SELECT 1 FROM feed_items WHERE source='heimdal' AND item_key='vendor-placeholders:1'").fetchone():
        return
    changed = []
    for cve, *names in conn.execute("SELECT cve_id, vendor, product FROM vulns"):
        kept = [n if real_name(n) else None for n in names]
        if kept != names:
            changed.append((*kept, cve))
    conn.executemany("UPDATE vulns SET vendor = ?, product = ? WHERE cve_id = ?", changed)
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', 'vendor-placeholders:1', ?)", (now(),))
    if changed:
        log.info("%d kayıtta üretici/ürün yer tutucusu boşaltıldı", len(changed))


def _recheck_patchstatus(conn) -> None:
    """Tek seferlik: Linux yama durumu kuralları değişti (düzeltilmeyecek ürünler, çekirdeğin ana paketi). "Okundu"
    işaretleri silinir, CVE'ler olağan tur bütçesiyle yeniden sorulur; o zamana dek eski durum görünür. Seviye ve olay değişmez."""
    if conn.execute("SELECT 1 FROM feed_items WHERE source='heimdal' AND item_key='patchstatus-rules:1'").fetchone():
        return
    conn.execute("DELETE FROM feed_items WHERE source = 'patchstatus'")
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', 'patchstatus-rules:1', ?)", (now(),))


def _repair_cna_denial_dates(conn) -> None:
    """Tek seferlik onarım: CVE kaydındaki "sömürüden haberdar değiliz" beyanı, kaydın son dokunulduğu günle tarihlenip sahte
    çelişki üretiyordu. CNA'nın kendi tarihi saklanmadığından yayın günü yazılır. Artık çelişkili olmayan CVE'nin çelişki
    olayı sahtedir: silinir (bekleyen gönderilmez, ileride gerçek bir çelişki yine bildirilebilir). Bildirim üretmez."""
    if conn.execute("SELECT 1 FROM feed_items WHERE source='heimdal' AND item_key='cna-denial-date:1'").fetchone():
        return
    from core.exploitability import in_conflict
    denials = "source = 'cna_exploits' AND kind IN ('denial', 'correction')"
    cves = [r[0] for r in conn.execute(f"SELECT DISTINCT cve_id FROM context WHERE {denials}")]
    disputed = [cve for cve in cves if in_conflict(conn, cve)]
    if cves:
        conn.execute("UPDATE context SET source_date = COALESCE((SELECT substr(v.published, 1, 10) FROM vulns v"
                     f" WHERE v.cve_id = context.cve_id), source_date) WHERE {denials}")
    false = [cve for cve in disputed if not in_conflict(conn, cve)]
    conn.executemany("DELETE FROM events WHERE cve_id = ? AND kind = 'conflict'", [(cve,) for cve in false])
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', 'cna-denial-date:1', ?)", (now(),))
    if cves:
        log.info("CNA yalanlamalarının tarihi düzeltildi: %d kayıt, %d sahte çelişki kaldırıldı", len(cves), len(false))


def _demote_exploitdb(conn) -> None:
    """Tek seferlik (2026-12-20 güvenlik incelemesi): Exploit-DB'nin "doğrulanmış" işareti yalnızca OffSec'in exploit'i
    bir kez test ettiğini gösterir; bu kayıtlar artık E2 değil E1 (PoC). Toplayıcı ETag ile "değişmedi" dönebileceği ve
    add_evidence türü düşürmediği için mevcut kayıtlar burada çevrilir. Düşüşler yalnızca iz bırakır (bildirim gitmez).
    Nuclei kanıtlarının açıklamasına da "toplu tespit; sömürü kodu içermeyebilir" notu eklenir."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if not {"feed_items", "evidence", "events"} <= tables:
        return
    if conn.execute("SELECT 1 FROM feed_items WHERE source='heimdal' AND item_key='edb-poc:1'").fetchone():
        return
    from collectors.nuclei import NUCLEI_PREFIX
    touched = {r[0] for r in conn.execute("SELECT DISTINCT cve_id FROM evidence WHERE source = 'exploitdb'"
                                          " AND kind = 'weaponized'")}
    conn.execute("UPDATE evidence SET kind = 'poc', detail = detail || ' · doğrulanmış'"
                 " WHERE source = 'exploitdb' AND kind = 'weaponized'")
    conn.execute("UPDATE evidence SET detail = ? || substr(detail, length('Nuclei şablonu: ') + 1)"
                 " WHERE source = 'nuclei' AND detail LIKE 'Nuclei şablonu: %'", (NUCLEI_PREFIX,))
    if touched:
        from core.exploitability import recompute, refresh_speed
        recompute(conn, touched, emit_events=True, source="exploitdb")
        refresh_speed(conn, touched)
        log.info("Exploit-DB doğrulanmış kayıtları E1'e çevrildi: %d CVE yeniden hesaplandı", len(touched))
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', 'edb-poc:1', ?)", (now(),))


def _fix_promoted_circl_reports(conn) -> None:
    """Onarım: eski sürümde PoC güven analizi, güvenilir bulduğu bir depoyu "exploited" diye işaretleyen CIRCL
    bildirimlerini de yüksek güvene çekiyordu; PoC deposu böylece aktif sömürü kanıtı sayılıp yanlış E3 üretti.
    Bu bildirimler her zaman düşük güvenlidir; seviyeler yeniden hesaplanır (düşüş izi kalır, bildirim gitmez). Etkilenen yoksa iş yapmaz."""
    if "evidence" not in {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}:
        return
    where = "source = 'circl' AND kind = 'active' AND confidence = 'high' AND detail LIKE 'Sömürü bildirimi:%'"
    cves = {r[0] for r in conn.execute(f"SELECT cve_id FROM evidence WHERE {where}")}
    if not cves:
        return
    conn.execute(f"UPDATE evidence SET confidence = 'low' WHERE {where}")
    from core.exploitability import recompute, refresh_speed
    # Güven yalnızca düştüğü için yalnızca 'drop' olayı oluşur (notified=1): bildirim gitmez, zaman çizelgesinde görünür
    # Kaynak "onarım": "circl" yazılsaydı 14 gün içindeki gerçek bir CIRCL yükselmesi "geri yükseldi" sayılıp susardı
    recompute(conn, cves, emit_events=True, source="onarım")
    refresh_speed(conn, cves)
    log.info("CIRCL sömürü bildirimi güveni düzeltildi: %d CVE", len(cves))


def _drop_backlog_events(conn) -> None:
    """Tek seferlik temizlik: eski sürümde cvelist, birikmiş listeden ilk kez okuduğu eski kayıtlardaki SSVC
    değerini yeni yükselme sayıp olay (ve bildirim) üretiyordu. Yükselmeye yol açan tek kanıt o turda eklenen
    cisa_ssvc ise ve CVE kaydı olaydan 2 günden daha önce güncellenmişse (yani kayıt o gün değişmemişse) olay
    sahtedir: silinir, last_change kalan olaylardan yeniden hesaplanır."""
    bad = [r[0] for r in conn.execute("""
        SELECT ev.id FROM events ev JOIN vulns v ON v.cve_id = ev.cve_id
        WHERE ev.kind = 'level' AND v.updated IS NOT NULL
          AND julianday(v.updated) < julianday(ev.at) - 2
          AND EXISTS (SELECT 1 FROM evidence e WHERE e.cve_id = ev.cve_id AND e.source = 'cisa_ssvc'
                      AND e.confidence = 'high'
                      AND julianday(e.first_seen) BETWEEN julianday(ev.at) - 0.25 AND julianday(ev.at))
          AND NOT EXISTS (SELECT 1 FROM evidence e WHERE e.cve_id = ev.cve_id AND e.source != 'cisa_ssvc'
                      AND e.confidence = 'high'
                      AND julianday(e.first_seen) BETWEEN julianday(ev.at) - 0.25 AND julianday(ev.at))""")]
    for i in range(0, len(bad), 500):
        part = bad[i:i + 500]
        conn.execute(f"DELETE FROM events WHERE id IN ({','.join('?' * len(part))})", part)
    conn.execute("UPDATE vulns SET last_change = (SELECT MAX(at) FROM events e WHERE e.cve_id = vulns.cve_id"
                 " AND e.kind = 'level') WHERE last_change IS NOT NULL")
    if bad:
        log.info("cvelist birikmiş kayıt olayları temizlendi: %d", len(bad))


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# Önceki sürümlerde oluşturulmuş veritabanlarına eklenecek kolonlar
MIGRATIONS = {
    "vulns": {"seen_24h": "INTEGER NOT NULL DEFAULT 0", "seen_7d": "INTEGER NOT NULL DEFAULT 0",
              "trending_at": "TEXT",
              # Son seviye yükselmesi olayının zamanı (events'ten türetilir; sıralama ve zaman filtresi için)
              "last_change": "TEXT",
              # CVE kaydının durumu: ok | missing (CVE Program'da yok) | rejected
              "record_status": "TEXT",
              # CISA KEV yama son tarihi (dueDate)
              "kev_due": "TEXT",
              # Exploit hızı: türüne göre en erken gerçek kanıt tarihi (evidence.source_date'ten)
              "first_poc_at": "TEXT", "first_weapon_at": "TEXT", "first_active_at": "TEXT",
              # CVE kaydındaki ilk CWE (problemTypes) ve adı
              "cwe": "TEXT", "cwe_name": "TEXT",
              # CVSS puanının ve vektörünün geldiği yer: cna | adp (CVE kaydı) | nvd. NULL (eski puan): NVD üzerine yazmaz;
              # CVE kaydı yeniden okununca gerçek kaynağıyla yazılır
              "cvss_source": "TEXT",
              # Aktif sömürü kanıtının dayandığı bağımsız kurum grubu sayısı (core/provenance.py)
              "e3_groups": "INTEGER", "e3_basis": "TEXT",
              "hype": "INTEGER", "hype_rank": "INTEGER", "hype_at": "TEXT",
              # İlk kamuya açıklama (CVE kaydı, üretici bülteni, Project Zero yaması; core/exploitability.py)
              "disclosed_at": "TEXT",
              # vendor'ın eşleştirme anahtarı (core/vendors.py); yazan kod değil connect()'in tetikleyicisi günceller
              "vendor_key": "TEXT"},
    # Kaynağın verdiği gerçek tarih (KEV dateAdded, Exploit-DB yayın tarihi...). Yoksa ve kanıt ilk
    # çalıştırmadan sonra geldiyse görüldüğü an; ilk çalıştırmada (bootstrap) gelen tarihsiz kanıtta boş kalır.
    "evidence": {"source_date": "TEXT"},
    # Bahsetmenin yazarı (core/trend.author_of): gündem farklı kişileri sayar, otomatik hesapları ayırır
    "sightings": {"author": "TEXT"},
    # source: olayı tetikleyen kaynak (iz sürmek için)
    "poc_repos": {"retry_at": "TEXT"},
    "events": {"kind": "TEXT NOT NULL DEFAULT 'level'", "source": "TEXT"},
    "push_subscriptions": {"notify_trending": "INTEGER NOT NULL DEFAULT 0"},
    "source_state": {"warning": "TEXT"},
}


def _migrate(conn: sqlite3.Connection) -> None:
    """Göçü tek işlemde uygular. Veri doldurma adımları o turda eklenen kolonlara bakar; yarıda kesilen göç
    kalıcı ALTER bıraksaydı doldurma bir daha çalışmazdı. Hata olursa her şey geri alınır ve bağlantı kapatılır.
    Yazma kilidi kolon denetiminden önce alınır: aynı anda başlayan iki süreçten ikincisi bekler.
    Buradan çağrılan yardımcılar commit ya da executescript çağırmamalıdır."""
    try:
        conn.execute("BEGIN IMMEDIATE")
        _apply_migrations(conn)
        conn.commit()
    except BaseException:
        conn.rollback()
        conn.close()
        raise


def _sync_vendor_keys(conn) -> None:
    """vendor_key'i vendor'dan yeniden üretir. İşaretsizdir, her açılışta karşılaştırır ve yalnızca farklı olanı yazar: kolon
    yeni eklendiyse hepsini, bu kolonu bilmeyen eski sürüm araya kayıt yazdıysa ya da anahtar kuralları değiştiyse
    onları düzeltir. Kapsayan indeks sayesinde fark yoksa tablo okunmaz."""
    from .vendors import vendor_key
    if "vendor" not in {r[1] for r in conn.execute("PRAGMA table_info(vulns)")}:
        return
    conn.execute("CREATE INDEX IF NOT EXISTS ix_vulns_vendor_key ON vulns(vendor_key, vendor)")
    stale = [(new, old, name) for old, name in conn.execute("SELECT DISTINCT vendor_key, vendor FROM vulns").fetchall()
             if (new := vendor_key(name)) != old]
    n = conn.executemany("UPDATE vulns SET vendor_key = ? WHERE vendor_key IS ? AND vendor IS ?", stale).rowcount
    if stale:
        log.info("üretici anahtarı yazıldı: %d kayıt", n)


def _apply_migrations(conn: sqlite3.Connection) -> None:
    added = set()
    for table, cols in MIGRATIONS.items():
        have = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        for col, decl in cols.items():
            if col not in have:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
                added.add(f"{table}.{col}")
    if "vulns.last_change" in added:
        conn.execute("UPDATE vulns SET last_change = (SELECT MAX(at) FROM events ev WHERE ev.cve_id = vulns.cve_id"
                     " AND ev.kind = 'level') WHERE cve_id IN (SELECT cve_id FROM events WHERE kind = 'level')")
    vcols = {r[1] for r in conn.execute("PRAGMA table_info(vulns)")}
    if "vulns.record_status" in added and {"title", "description", "enriched_at"} <= vcols:
        conn.execute("UPDATE vulns SET record_status = 'rejected' WHERE title = 'REJECTED'")
        conn.execute("UPDATE vulns SET record_status = 'missing' WHERE enriched_at IS NOT NULL AND title IS NULL"
                     " AND description IS NULL")
        conn.execute("UPDATE vulns SET record_status = 'ok' WHERE record_status IS NULL AND enriched_at IS NOT NULL")
    if "evidence.source_date" in added:
        # Exploit hızı için geçmiş kanıtların gerçek tarihleri: CIRCL bildirimlerinin zamanı sightings'te var;
        # diğer kaynaklar için ETag'ler silinir, sonraki taramada listeler yeniden okunup tarihler doldurulur.
        conn.execute("UPDATE evidence SET source_date = (SELECT substr(MIN(s.ts), 1, 10) FROM sightings s"
                     " WHERE s.cve_id = evidence.cve_id AND s.source = evidence.url) WHERE source = 'circl'")
        conn.execute("UPDATE evidence SET source_date = (SELECT substr(MIN(s.ts), 1, 10) FROM sightings s"
                     " WHERE s.cve_id = evidence.cve_id AND s.type = 'exploited'"
                     " AND s.source LIKE 'The Shadowserver%') WHERE source = 'shadowserver'")
        conn.execute("DELETE FROM http_cache")
        from core.exploitability import refresh_speed
        refresh_speed(conn)
    if "source_state.warning" in added:
        conn.execute("UPDATE source_state SET warning = message WHERE status = 'warn'")
    if "sightings.author" in added:
        from core.trend import author_of
        rows = conn.execute("SELECT uuid, source FROM sightings WHERE type = 'seen'").fetchall()
        conn.executemany("UPDATE sightings SET author = ? WHERE uuid = ?", [(author_of(s), u) for u, s in rows])
    if "vulns.disclosed_at" in added and {"published", "first_poc_at"} <= vcols:
        from core.exploitability import refresh_speed
        refresh_speed(conn)
    if ("vulns.e3_groups" in added or "vulns.e3_basis" in added) and "e_level" in vcols:
        from core.provenance import refresh_groups
        refresh_groups(conn)
    if "events.source" in added and "updated" in {r[1] for r in conn.execute("PRAGMA table_info(vulns)")}:
        _drop_backlog_events(conn)
    _fix_promoted_circl_reports(conn)
    _fix_cut_titles(conn)
    _start_nvd_vendor_backfill(conn)
    _start_cwe_backfill(conn)
    _repair_text_evidence(conn)
    _demote_exploitdb(conn)
    _repair_certfr_headers(conn)
    _repair_last_change(conn)
    _repair_github_urls(conn)
    _clear_error_repos(conn)
    _reanalyze_suspicious(conn)
    _reread_trickest(conn)
    _demote_msf_dos(conn)
    _clear_vendor_placeholders(conn)
    _recheck_patchstatus(conn)
    _repair_cna_denial_dates(conn)
    _repair_text_claims(conn)
    # Kaldırılan toplayıcıların son durumu Telegram'daki kaynak sayımında asılı kalmasın (kanıtları durur)
    conn.execute("DELETE FROM source_state WHERE source IN ('therecord', 'helpnetsecurity')")
    # Depo kararını (poc_repos) o depoya dayanan kanıtlarla eşler; onarımdan sonra kurulur, satırlar tek tek taşınmasın
    conn.execute("CREATE INDEX IF NOT EXISTS ix_evidence_url ON evidence(url)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_sightings_author ON sightings(type, author, ts)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_vulns_last_change ON vulns(e_level, last_change)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_vulns_last_change2 ON vulns(last_change)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_vulns_trending ON vulns(trending_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_events_cve ON events(cve_id, kind, at)")
    conn.execute("CREATE INDEX IF NOT EXISTS ix_vulns_kev ON vulns(kev_date)")
    conn.execute("DROP INDEX IF EXISTS ix_vulns_vendor")   # üretici artık vendor_key ile süzülür
    _sync_vendor_keys(conn)
    conn.execute("CREATE INDEX IF NOT EXISTS ix_vulns_cwe ON vulns(cwe)")


def open_private(path: Path):
    """Baştan 600 izinle açılan yeni dosya (gizli değer hiçbir an başkasına okunur olmaz); eskisi varsa silinir."""
    path.unlink(missing_ok=True)
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb")


def write_private(path: Path, data: bytes) -> None:
    """Dosyayı 600 izinle ve tek adımda yazar: yarıda kesilirse eski hâli kalır."""
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        with open_private(tmp) as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def restrict_permissions(path: Path | str | None = None) -> None:
    """API anahtarları veritabanında tutulduğu için dosyaları yalnızca sahibine okunur yapar."""
    p = Path(path) if path else DB_PATH
    for f in (p, p.with_name(p.name + "-wal"), p.with_name(p.name + "-shm")):
        if f.exists():
            os.chmod(f, 0o600)


_initialized: set[str] = set()
_init_lock = threading.Lock()


def _keep_vendor_key(conn: sqlite3.Connection) -> None:
    """Bu bağlantıdan vendor yazan her sorguda vendor_key'i de yazan geçici tetikleyiciler. Dosyaya kaydedilmezler:
    vendor_key() işlevi olmayan bağlantı (eski sürüm, sqlite3 aracı) hata almaz, yazdığını sonraki açılış düzeltir."""
    from .vendors import vendor_key   # geç içe aktarma: vendors bu modülü kullanır
    conn.create_function("vendor_key", 1, vendor_key, deterministic=True)
    for event in ("INSERT", "UPDATE OF vendor"):
        conn.execute(f"CREATE TEMP TRIGGER vendor_key_{event[:6].lower()} AFTER {event} ON main.vulns"
                     " WHEN NEW.vendor_key IS NOT vendor_key(NEW.vendor) BEGIN"
                     " UPDATE vulns SET vendor_key = vendor_key(NEW.vendor) WHERE cve_id = NEW.cve_id; END")


def connect(path: Path | str | None = None) -> sqlite3.Connection:
    """Bağlantı açar. Şema ve geçişler süreç başına (dosya başına) yalnızca bir kez çalışır;
    her istekte çalışsaydı tarama uzun bir yazma işlemindeyken API istekleri kilit beklerdi."""
    p = Path(path) if path else DB_PATH
    key = str(p.resolve()) if p.exists() else None
    if key is None:
        p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(p, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 30000")
    if key is None or key not in _initialized:
        with _init_lock:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)
            _migrate(conn)
            _initialized.add(str(p.resolve()))
    _keep_vendor_key(conn)
    return conn


_CVE_ID = re.compile(r"CVE-(\d{4})-\d+")


def valid_cve(cve_id: str) -> bool:
    """Gerçek olabilecek bir CVE numarası mı: 1999 ile gelecek yıl arası (CVE Program yeni yılın numaralarını
    Aralık'ta dağıtmaya başlar). Metinlerdeki uydurmalar (CVE-1234-12345, CVE-2077-00666) elenir."""
    m = _CVE_ID.fullmatch(cve_id or "")
    return bool(m) and 1999 <= int(m.group(1)) <= datetime.now(timezone.utc).year + 1


def ensure_vuln(conn: sqlite3.Connection, cve_id: str) -> bool:
    if not valid_cve(cve_id):
        return False
    conn.execute(
        "INSERT OR IGNORE INTO vulns(cve_id, first_seen) VALUES (?, ?)", (cve_id, now())
    )
    return True


CVE_TABLES = ("evidence", "affected", "events", "sightings", "poc_repos", "context", "telegram_outbox", "vulns")


def purge_invalid_cves(conn) -> int:
    """Geçersiz numaralı (uydurma yıl) CVE'leri tüm tablolardan siler; silinen CVE sayısını döner."""
    bad = [r[0] for r in conn.execute("SELECT cve_id FROM vulns") if not valid_cve(r[0])]
    bad += [r[0] for r in conn.execute("SELECT DISTINCT cve_id FROM sightings") if not valid_cve(r[0])]
    bad = sorted(set(bad))
    have = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    for t in CVE_TABLES:
        if t in have and "cve_id" in {r[1] for r in conn.execute(f"PRAGMA table_info({t})")}:
            conn.executemany(f"DELETE FROM {t} WHERE cve_id = ?", [(c,) for c in bad])
    return len(bad)


VULN_FIELDS = {
    "title", "description", "vendor", "product", "cvss", "cvss_vector", "epss",
    "epss_pct", "published", "updated", "kev_date", "ransomware", "ssvc_exploitation",
    "ssvc_automatable", "ssvc_impact", "enriched_at", "record_status", "kev_due", "cwe", "cwe_name",
}


def update_vuln(conn: sqlite3.Connection, cve_id: str, fields: dict, only_if_empty: bool = False) -> None:
    fields = {k: real_name(v) if k in ("vendor", "product") else v for k, v in fields.items() if k in VULN_FIELDS}
    fields = {k: v for k, v in fields.items() if v is not None}
    if not fields or not ensure_vuln(conn, cve_id):
        return
    if only_if_empty:
        sets = ", ".join(f"{k} = COALESCE({k}, ?)" for k in fields)
    else:
        sets = ", ".join(f"{k} = ?" for k in fields)
    conn.execute(f"UPDATE vulns SET {sets} WHERE cve_id = ?", (*fields.values(), cve_id))


def add_evidence(conn, cve_id: str, source: str, kind: str, url: str = "", detail: str | None = None,
                 confidence: str = "high", source_date: str | None = None, seen_is_date: bool = False) -> bool:
    """Evidence ekler; yeni eklendiyse True döner.

    source_date: kaynağın verdiği gerçek tarih; mevcut kanıtın tarihi boşsa onu da doldurur.
    seen_is_date: gerçek tarih yoksa yeni eklenen kanıtın tarihi "görüldüğü gün" olsun mu (yalnızca ilk
    çalıştırmadan sonra doğru; ilk çalıştırmada gelen eski kayıtların görülme günü gerçek tarih değildir).
    """
    if not ensure_vuln(conn, cve_id):
        return False
    url = evidence_url(url)
    ts = now()
    sd = norm_date(source_date)
    if sd and sd > ts[:10]:
        sd = ts[:10]          # saat dilimi / hatalı besleme: kaynak tarihi bulunduğu günden sonra olamaz
    cur = conn.execute(
        "INSERT OR IGNORE INTO evidence(cve_id, source, kind, url, detail, confidence, first_seen, source_date)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (cve_id, source, kind, url or "", detail, confidence, ts, sd or (ts[:10] if seen_is_date else None)),
    )
    if cur.rowcount > 0:
        return True
    # Aynı kayıt daha yüksek bir türle yeniden geldi (ör. vendor advisory'si "PoC var"dan "sömürülüyor"a güncellendi,
    # URL aynı): tür yükseltilir ve değişiklik yeni kanıt sayılır; tarih eski türün değil yükselmenin tarihidir. Düşürme yapılmaz; yalnızca yüksek güvenli tür yükseltir.
    # Düşük güvenli "active" satırının yerini yüksek güvenli her tür alır: aynı beyan güçlenmiştir (Rapid7 aktardığı yazıya
    # kendi gözlemini ekledi) ya da aynı adres PoC'tir (CIRCL'de bir deponun hem "exploited" hem PoC bildirimi).
    # PoC'ta güven yükseltilmez: düşük güven depo analizinin kararıdır, liste her turda geri almamalı.
    old = conn.execute("SELECT kind, confidence FROM evidence WHERE cve_id = ? AND source = ? AND url = ?",
                       (cve_id, source, url or "")).fetchone()
    if old and outranks(kind, confidence, old):
        conn.execute("UPDATE evidence SET kind = ?, detail = ?, confidence = 'high', first_seen = ?,"
                     " source_date = ? WHERE cve_id = ? AND source = ? AND url = ?",
                     (kind, detail, ts, sd or (ts[:10] if seen_is_date else None), cve_id, source, url or ""))
        return True
    if sd:
        conn.execute("UPDATE evidence SET source_date = ? WHERE cve_id = ? AND source = ? AND url = ?"
                     " AND source_date IS NULL", (sd, cve_id, source, url or ""))
    return False


_KIND_RANK = {"active": 3, "weaponized": 2, "poc": 1}


def outranks(kind: str, confidence: str, old) -> bool:
    """Yeni gelen kanıt, kayıtlı (tür, güven) çiftini yükseltir mi? Kurallar add_evidence'ta açıklanır."""
    return confidence == "high" and (_KIND_RANK.get(kind, 0) > _KIND_RANK.get(old[0], 0)
                                     or (old[0] == "active" and old[1] == "low"))


def add_context(conn, cve_id: str, source: str, kind: str, value: str | None, url: str = "",
                source_date: str | None = None) -> bool:
    """Bağlam kaydı ekler veya değerini günceller; yeni eklendiyse True döner (seviyeye etkisi yoktur)."""
    if not ensure_vuln(conn, cve_id):
        return False
    existed = conn.execute("SELECT 1 FROM context WHERE cve_id = ? AND source = ? AND kind = ? AND url = ?",
                           (cve_id, source, kind, url or "")).fetchone()
    conn.execute(
        "INSERT INTO context(cve_id, source, kind, value, url, source_date, seen_at) VALUES (?,?,?,?,?,?,?)"
        " ON CONFLICT(cve_id, source, kind, url) DO UPDATE SET value = excluded.value,"
        " source_date = COALESCE(excluded.source_date, context.source_date)",
        (cve_id, source, kind, value, url or "", norm_date(source_date), now()))
    return existed is None


def norm_date(s: str | None) -> str | None:
    """Kaynak tarihlerini karşılaştırılabilir 'YYYY-MM-DD' biçimine indirir; geçersizse None."""
    s = (s or "").strip()
    return s[:10] if len(s) >= 10 and s[4] == "-" and s[7] == "-" and s[:4].isdigit() else None


def missing_evidence(conn, source: str, keep: set[tuple[str, str]]) -> tuple[list[tuple[str, str]], int]:
    """(kaynakta artık bulunmayan (cve, url) kayıtları, kaynağın mevcut kayıt sayısı)."""
    rows = conn.execute("SELECT cve_id, url FROM evidence WHERE source = ?", (source,)).fetchall()
    return [(r["cve_id"], r["url"]) for r in rows if (r["cve_id"], r["url"]) not in keep], len(rows)


def remove_evidence_source(conn, source: str, keep: set[tuple[str, str]],
                           gone: list[tuple[str, str]] | None = None) -> set[str]:
    """Kaynakta artık bulunmayan evidence kayıtlarını siler; etkilenen CVE'leri döner."""
    if gone is None:
        gone, _ = missing_evidence(conn, source, keep)
    conn.executemany("DELETE FROM evidence WHERE source = ? AND cve_id = ? AND url = ?",
                     [(source, c, u) for c, u in gone])
    return {c for c, _ in gone}


def set_source_state(conn, source: str, status: str, count: int | None = None, message: str | None = None):
    """'ok' ve 'warn' bir içeriğin işlendiğini söyler: uyarısı saklanır ya da silinir. 'error' ve 'disabled' yeni bir içerik
    işlememiştir, son işlenenin uyarısına dokunmaz (set_source_unchanged onu geri getirir)."""
    ts = now()
    conn.execute(
        "INSERT INTO source_state(source, last_run, last_ok, status, count, message, warning) VALUES (?,?,?,?,?,?,?)"
        " ON CONFLICT(source) DO UPDATE SET last_run=excluded.last_run, status=excluded.status,"
        " count=COALESCE(excluded.count, source_state.count), message=excluded.message,"
        " warning=CASE WHEN excluded.status IN ('ok', 'warn') THEN excluded.warning ELSE source_state.warning END,"
        " last_ok=CASE WHEN excluded.status IN ('ok', 'warn') THEN excluded.last_run ELSE source_state.last_ok END",
        (source, ts, ts if status in ("ok", "warn") else None, status, count, message,
         message if status == "warn" else None),
    )


def set_source_unchanged(conn, source: str) -> str:
    """Kaynak 304 verdi: içerik en son işlenenle aynı, onun uyarısı da geçerlidir. ETag yalnızca içerik işlenip
    kaydedilince saklandığından araya giren bir hata (ör. ağ) burada kalkar. Yazılan durumu döner."""
    row = conn.execute("SELECT warning FROM source_state WHERE source = ?", (source,)).fetchone()
    status, message = ("warn", row["warning"]) if row and row["warning"] else ("ok", "değişiklik yok")
    set_source_state(conn, source, status, message=message)
    return status


def source_has_run(conn, source: str) -> bool:
    r = conn.execute("SELECT last_ok FROM source_state WHERE source = ?", (source,)).fetchone()
    return bool(r and r["last_ok"])
