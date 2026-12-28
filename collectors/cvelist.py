"""CVE Program cvelistV5: yeni/güncellenen CVE'ler ve metadata zenginleştirme.

- deltaLog.json ile son değişen CVE'ler alınır (değişmediyse indirilmez). deltaLog yaklaşık son 30 günü tutar: imleç ondan
  eskiyse aradaki değişiklikler hiç görülmemiştir, E1+ kayıtlar yeniden okunur.
- Her turda en uzun süredir okunmamış birkaç kayıt da yenilenir: deltaLog'un kaçırdığı değişiklik er geç görülür.
- Evidence'ı olup metadatası eksik CVE'ler kayıt dosyasından zenginleştirilir.
- CISA Vulnrichment ADP container'ındaki SSVC `Exploitation` değeri evidence olur
  (active -> E3, poc -> E1).
- CNA'nın kayıttaki `exploits` beyanı (ör. Juniper SIRT) sınıflanıp `cna_exploits` evidence'ı olur.
"""
import json
import logging
import re
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from itertools import batched

from core import db, http
from core.exploitability import recompute, refresh_speed
from core.textclass import denial
from .base import Collector, classify_own, http_get, norm_cve

log = logging.getLogger("heimdal")
RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
DELTA_LOG = f"{RAW}/deltaLog.json"
SSVC_KIND = {"active": "active", "poc": "poc"}


def record_url(cve: str) -> str:
    _, year, num = cve.split("-")
    return f"{RAW}/{year}/{int(num) // 1000}xxx/{cve}.json"


def _cvss(metrics: list) -> tuple[float | None, str | None]:
    for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
        for m in metrics or []:
            if key in m and m[key].get("baseScore") is not None:
                return float(m[key]["baseScore"]), m[key].get("vectorString")
    return None, None


def _score(cna: dict, adps: list) -> tuple[float | None, str | None, str | None]:
    """(puan, vektör, kaynak). CNA'nın puanı, sürümü daha eski olsa da ADP'ninkinden (CISA Vulnrichment) önce gelir."""
    for source, c in (("cna", cna), *(("adp", a) for a in adps)):
        score, vector = _cvss(c.get("metrics"))
        if score is not None:
            return score, vector, source
    return None, None, None


def _vendor_product(containers: list) -> tuple[str | None, str | None]:
    """Üretici ve ürün, aynı `affected` girdisinden: önce ikisi de dolu olan ilk girdi, yoksa üreticisi, yoksa ürünü dolu
    olan. Eşitlikte CNA, ADP'den önce gelir; iki kapsayıcının bilgisi birbirine karışmaz."""
    pairs = [(db.real_name(a.get("vendor")), db.real_name(a.get("product")))
             for c in containers for a in c.get("affected") or []]
    return max(pairs, key=_pair_rank, default=(None, None))


def _pair_rank(pair: tuple[str | None, str | None]) -> int:
    return 2 * bool(pair[0]) + bool(pair[1])


TITLE_MAX = 140


def _cwe(containers: list) -> tuple[str | None, str | None]:
    """İlk CWE kimliği ve adı (önce CNA, sonra ADP/Vulnrichment). "CWE-78 Improper Neutralization…" -> ad kısmı."""
    for c in containers:
        for pt in c.get("problemTypes") or []:
            for d in pt.get("descriptions") or []:
                cwe = (d.get("cweId") or "").strip().upper()
                text = " ".join((d.get("description") or "").split())
                if not cwe and text.upper().startswith("CWE-"):
                    cwe = text.split()[0].rstrip(":").upper()
                if cwe.startswith("CWE-") and cwe[4:].isdigit():
                    name = text[len(cwe):].lstrip(" :-") if text.upper().startswith(cwe) else text
                    return cwe, (name[:200] or None)
    return None, None


def short_title(desc: str | None, limit: int = TITLE_MAX) -> str | None:
    """Başlığı olmayan kayıtlar için açıklamadan kısa başlık: kelime sınırında kesilir, kesildiyse '…' eklenir."""
    desc = " ".join((desc or "").split())
    if not desc:
        return None
    if len(desc) <= limit:
        return desc
    cut = desc[:limit - 1]
    sp = cut.rfind(" ")
    if sp >= limit // 2:          # çok uzun tek kelimede (URL vb.) kelime sınırı aranmaz
        cut = cut[:sp]
    return cut.rstrip(" ,.;:-") + "…"


def parse_record(rec: dict) -> dict | None:
    """cvelistV5 JSON kaydını düz bir sözlüğe çevirir. REJECTED kayıtlar için None."""
    meta = rec.get("cveMetadata", {})
    if meta.get("state") != "PUBLISHED":
        return None
    cna = rec.get("containers", {}).get("cna", {})
    adps = rec.get("containers", {}).get("adp", []) or []
    desc = next((d["value"] for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")),
                (cna.get("descriptions") or [{}])[0].get("value"))
    cvss, vector, cvss_source = _score(cna, adps)
    ssvc, ssvc_at = {}, None
    for adp in adps:
        for m in adp.get("metrics", []) or []:
            other = m.get("other") or {}
            if other.get("type") == "ssvc":
                for opt in other.get("content", {}).get("options", []):
                    ssvc.update(opt)
                # CISA'nın SSVC kararını verdiği an; yoksa ADP kapsayıcısının güncellenme tarihi
                ssvc_at = other.get("content", {}).get("timestamp") or (adp.get("providerMetadata") or {}).get("dateUpdated")
    affected = [
        {"vendor": a.get("vendor"), "product": a.get("product"),
         "versions": a.get("versions") or [], "cpes": a.get("cpes") or []}
        for a in cna.get("affected", []) or []
    ]
    vendor, product = _vendor_product([cna, *adps])
    title = cna.get("title") or short_title(desc)
    cwe, cwe_name = _cwe([cna, *adps])
    return {
        "cve_id": norm_cve(meta["cveId"]),
        "title": title, "description": desc,
        "vendor": vendor, "product": product,
        "cvss": cvss, "cvss_vector": vector, "cvss_source": cvss_source, "cwe": cwe, "cwe_name": cwe_name,
        "published": meta.get("datePublished"), "updated": meta.get("dateUpdated"),
        "ssvc_exploitation": (ssvc.get("Exploitation") or "").lower() or None,
        "ssvc_automatable": (ssvc.get("Automatable") or "").lower() or None,
        "ssvc_impact": (ssvc.get("Technical Impact") or "").lower() or None,
        "ssvc_at": ssvc_at,
        "affected": affected,
        # CNA'nın kendi sömürü beyanı (ör. Juniper: "malicious exploitation has been reported to the Juniper SIRT")
        "cna_exploits": " ".join(x.get("value") or "" for x in cna.get("exploits") or []).strip() or None,
        "cna_name": (cna.get("providerMetadata") or {}).get("shortName"),
        # CNA kapsayıcısının son güncellenmesi: exploit beyanı bu tarihte ya da daha önce yazılmıştır
        "cna_at": (cna.get("providerMetadata") or {}).get("dateUpdated"),
    }


def _sync_single(conn, cve: str, source: str, existing, kind: str, url: str, detail: str, date: str | None,
                 fresh: bool) -> None:
    """Kayıttaki tek satırlık kanıt (SSVC kararı, CNA beyanı). Tarih: kaydın kendi tarihi; değer yükselirse
    yükselmenin tarihi (yalnızca kayıt şimdi değiştiyse bilinir), düşerse eski tarih korunur."""
    sd = db.norm_date(date)
    if existing is None:
        db.add_evidence(conn, cve, source, kind, url, detail, source_date=sd, seen_is_date=fresh)
        return
    if existing["kind"] != kind:
        up = db._KIND_RANK.get(kind, 0) > db._KIND_RANK.get(existing["kind"], 0)
        conn.execute("UPDATE evidence SET kind = ?, detail = ?"
                     + (", source_date = COALESCE(?, source_date)" if up else "")
                     + " WHERE cve_id = ? AND source = ?",
                     (kind, detail, *((sd or (db.now()[:10] if fresh else None),) if up else ()), cve, source))
    if sd:
        conn.execute("UPDATE evidence SET source_date = ? WHERE cve_id = ? AND source = ? AND source_date IS NULL",
                     (sd, cve, source))


def _store_vendor_product(conn, p: dict) -> None:
    """Kayıttaki çift, saklanandan daha eksik değilse yazılır: NVD'nin ya da başka kaynağın tamamladığı ad "n/a" ile
    silinmez. Saklanmış yer tutucular temizlenir."""
    old = conn.execute("SELECT vendor, product FROM vulns WHERE cve_id = ?", (p["cve_id"],)).fetchone()
    if old is None:
        return
    pair = max((p["vendor"], p["product"]), (db.real_name(old["vendor"]), db.real_name(old["product"])), key=_pair_rank)
    if pair != (old["vendor"], old["product"]):
        conn.execute("UPDATE vulns SET vendor = ?, product = ? WHERE cve_id = ?", (*pair, p["cve_id"]))


def _store_score(conn, p: dict) -> None:
    """Puan, vektör ve kaynak hep birlikte değişir. Kayıtta puan yoksa kayıttan gelmiş puan geri çekilmiştir: silinir ve
    CVE NVD'ye yeniden sorulabilir. NVD'nin puanı kalır; kaynağı bilinmeyen eski puan da NVD'nin sayılır (eski sürüm
    NVD'den aldığının kaynağını yazmıyordu), yanlışsa NVD'nin sonraki cevabı düzeltir."""
    cve = p["cve_id"]
    if p["cvss"] is not None:
        conn.execute("UPDATE vulns SET cvss = ?, cvss_vector = ?, cvss_source = ? WHERE cve_id = ?",
                     (p["cvss"], p["cvss_vector"], p["cvss_source"], cve))
        return
    conn.execute("UPDATE vulns SET cvss_source = 'nvd' WHERE cve_id = ? AND cvss IS NOT NULL AND cvss_source IS NULL", (cve,))
    if conn.execute("UPDATE vulns SET cvss = NULL, cvss_vector = NULL, cvss_source = NULL WHERE cve_id = ?"
                    " AND cvss_source IN ('cna', 'adp')", (cve,)).rowcount:
        conn.execute("DELETE FROM feed_items WHERE source = 'nvd' AND item_key = ?", (f"tried:{cve}",))


def _store_affected(conn, p: dict) -> None:
    conn.execute("DELETE FROM affected WHERE cve_id = ?", (p["cve_id"],))
    conn.executemany(
        "INSERT INTO affected(cve_id, vendor, product, versions, cpes) VALUES (?,?,?,?,?)",
        [(p["cve_id"], a["vendor"], a["product"], json.dumps(a["versions"]), json.dumps(a["cpes"])) for a in p["affected"]],
    )


def store_parsed(conn, p: dict, fresh: bool = False) -> None:
    """fresh: kayıt deltaLog'dan geldi (şimdi değişti); yeni SSVC kanıtının tarihi bugün sayılır."""
    cve = p["cve_id"]
    # Başlık KEV'den gelmiş olabilir; CVE kaydı daha yetkili kaynak, üzerine yaz
    db.update_vuln(conn, cve, {k: v for k, v in p.items() if k not in ("affected", "vendor", "product", "cvss", "cvss_vector")}
                   | {"enriched_at": db.now()})
    _store_vendor_product(conn, p)
    _store_score(conn, p)
    _store_affected(conn, p)
    # SSVC evidence: tek satır, değer değişirse güncellenir
    kind = SSVC_KIND.get(p.get("ssvc_exploitation") or "")
    url = f"https://www.cve.org/CVERecord?id={cve}"
    existing = conn.execute("SELECT kind FROM evidence WHERE cve_id=? AND source='cisa_ssvc'", (cve,)).fetchone()
    if kind is None:
        # Yalnızca CISA açık bir karar verdiyse (ör. "none") silinir. Kayıtta SSVC hiç yoksa karar kaldırılmış
        # sayılmaz: CISA'nın Vulnrichment arşivinde karar olup resmi kayda henüz işlenmemiş CVE'ler var; silmek
        # her CVE kaydı okumasında "düştü", her arşiv taramasında "yükseldi" diye gidip gelirdi.
        if p.get("ssvc_exploitation"):
            conn.execute("DELETE FROM evidence WHERE cve_id=? AND source='cisa_ssvc'", (cve,))
    else:
        _sync_single(conn, cve, "cisa_ssvc", existing, kind, url, f"SSVC Exploitation: {p['ssvc_exploitation']}",
                     p.get("ssvc_at"), fresh)
    # CNA exploit beyanı: tek satır; beyan kaldırılır veya olumsuza dönerse kanıt silinir
    # Metin başka CVE'leri de anabilir: yalnızca bu kaydın CVE'si için geçerli olan beyan alınır
    kind, snippet = classify_own(p.get("cna_exploits") or "", {cve})[cve]
    existing = conn.execute("SELECT kind FROM evidence WHERE cve_id=? AND source='cna_exploits'", (cve,)).fetchone()
    detail = f"{p.get('cna_name') or 'CNA'} beyanı — “{snippet}”" if kind else None
    if kind is None:
        conn.execute("DELETE FROM evidence WHERE cve_id=? AND source='cna_exploits'", (cve,))
    else:
        _sync_single(conn, cve, "cna_exploits", existing, kind, url, detail, p.get("cna_at"), fresh)
    # CNA'nın sömürü yalanlaması ("Juniper SIRT is not aware of any malicious exploitation"): bağlam kaydı
    dk, dsnip = (None, None) if kind else classify_own(p.get("cna_exploits") or "", {cve}, fn=denial)[cve]
    _store_denial(conn, p, dk, f"{p.get('cna_name') or 'CNA'} beyanı — “{dsnip}”", url, fresh)


def _statement(value: str | None) -> str:
    """Saklanan beyanın cümlesi, boşluk farkları olmadan (CNA'nın adı değişse de aynı beyandır)."""
    return " ".join((value or "").split(" — “", 1)[-1].split())


def _store_denial(conn, p: dict, kind: str | None, value: str, url: str, fresh: bool) -> None:
    """CNA'nın yalanlaması ya da düzeltmesi (kind None: kayıtta yok ya da CNA sömürüyü doğruluyor). Tarihi CNA kapsayıcısının
    tarihidir, yoksa kaydın yayın günü. Kaydın `updated` tarihi kullanılmaz: ADP'nin eklediği bir alanla da kayar ve
    sömürüden önceki beyanı sonradan yapılmış gösterirdi. CNA toplu düzenlemede kendi tarihini de kaydırır: cümle aynıysa
    ilk tarih kalır."""
    cve = p["cve_id"]
    old = conn.execute("SELECT kind, value, source_date FROM context WHERE cve_id = ? AND source = 'cna_exploits'"
                       " AND kind IN ('denial', 'correction')", (cve,)).fetchone()
    if old and old["kind"] != kind:
        conn.execute("DELETE FROM context WHERE cve_id = ? AND source = 'cna_exploits' AND kind = ?", (cve, old["kind"]))
    if kind is None:
        return
    same = old is not None and _statement(old["value"]) == _statement(value)
    date = (old["source_date"] if same else None) or db.norm_date(p.get("cna_at")) or db.norm_date(p.get("published"))
    added = db.add_context(conn, cve, "cna_exploits", kind, value, url, date)
    if fresh and (added or not same):
        from core.exploitability import conflict_events
        conflict_events(conn, {cve}, "cvelist")


def _time(value) -> datetime | None:
    """deltaLog'un ve saklanan imlecin zamanı ("2026-12-28T10:00:00.000Z"). Zamanlar metin olarak karşılaştırıldığından
    başka biçim ("yok", sıfırsız ay) kabul edilmez."""
    if not isinstance(value, str) or not re.match(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", value, re.A):
        return None
    try:
        return datetime.strptime(value[:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None


def _throttled(e: Exception) -> bool:
    return getattr(getattr(e, "response", None), "status_code", None) == 429


UNDECODABLE = "içerik çözülemedi"
RECORD_DEADLINE = 40       # bir kaydın toplam süresi (sn): 16 işçi hep takılsa bile 1.600 kayıtlık tur ~70 dk'da biter


def _fetch(cve: str, deadline: float = RECORD_DEADLINE) -> tuple[str, dict | None, str | None]:
    """(cve, kayıt, hata). Hata "404" ve "429" dışında metindir; UNDECODABLE: cevap geldi ama JSON nesnesi değil."""
    try:
        r = http_get(record_url(cve), timeout=30, deadline=deadline)
    except Exception as e:
        status = getattr(getattr(e, "response", None), "status_code", None)
        return cve, None, str(status) if status in (404, 429) else str(e)
    try:
        rec = r.json()
    except (ValueError, RecursionError):      # RecursionError: aşırı iç içe JSON
        rec = None
    return (cve, rec, None) if isinstance(rec, dict) else (cve, None, UNDECODABLE)


def _mark_missing(conn, cve: str) -> None:
    db.update_vuln(conn, cve, {"enriched_at": db.now(), "record_status": "missing"})


def _mark_rejected(conn, cve: str) -> None:
    """Reddedilmiş kayıt: tekrar denenmesin."""
    db.update_vuln(conn, cve, {"title": "REJECTED"}, only_if_empty=True)
    db.update_vuln(conn, cve, {"enriched_at": db.now(), "record_status": "rejected"})


def _write(conn, cve: str, rec: dict, fresh: bool) -> bool:
    """Okunan kaydı yazar; reddedilmiş kayıtsa False. Hata verirse bu kayda ait yarım satır kalmaz."""
    if not conn.in_transaction:
        conn.execute("BEGIN")          # yoksa RELEASE kaydı tek başına, seviyesi hesaplanmadan commit ederdi
    conn.execute("SAVEPOINT kayit")
    try:
        p = parse_record(rec)
        if p is None:
            _mark_rejected(conn, cve)
        else:
            store_parsed(conn, p, fresh=fresh)
            db.update_vuln(conn, cve, {"record_status": "ok"})
    except Exception:
        conn.execute("ROLLBACK TO kayit")
        conn.execute("RELEASE kayit")
        raise
    conn.execute("RELEASE kayit")
    return p is not None


class CveListCollector(Collector):
    name = "cvelist"
    label = "CVE Program (cvelistV5)"
    evidence_sources = ("cisa_ssvc", "cna_exploits")
    slow = True
    enrich_limit = 1500
    preview_limit = 100          # bildirim öncesi okunan en fazla kayıt (before_dispatch)
    preview_deadline = 10        # ve her birinin süresi (sn): hepsi takılsa 16'lı gruplarla ~70 sn
    refresh_limit = 100          # her turda yeniden okunan en eski kayıt (değişenlere ve birikime ek)
    refresh_after_hours = 24     # bundan yeni okunmuş kayıt yenilenmez
    first_run_days = 3
    missing_recheck_days = 7     # kaydı bulunamayan (rezerve/hatalı) CVE'ler bu sıklıkla yeniden denenir
    delta_overlap_minutes = 30   # deltaLog yayın/önbellek gecikmesine karşı örtüşme

    # _delta_cves'in bu turda bulduğu: kaydedilecek ETag, yeni imleç, deltaLog'un kapsamadığı aralık (başı, sonu)
    _pending: dict = {}
    _delta_cursor: str | None = None
    _gap: tuple[str, str] | None = None

    def _delta_cves(self, conn) -> set[str]:
        """deltaLog'da imleçten sonraki değişiklikler. İmleç, son okunan girdinin fetchTime'ıdır (turun bittiği an
        değil): tur dakikalarca sürer ve deltaLog GitHub'a fetchTime'dan sonra, raw önbelleği 5 dk gecikmeyle düşer;
        bitiş anını kullanmak bu arada gelen değişiklikleri kalıcı olarak atlatıyordu. Örtüşme payı zararsızdır.
        304: ETag imleçle birlikte kaydedildiğinden bu dosya zaten işlenmiştir, değişiklik yoktur."""
        self._pending, self._delta_cursor, self._gap = {}, None, None
        # Çözülemeyen imleç yok sayılır: son başarılı turdan sürülür, bu turun imleci onun yerine geçer
        cur = max((r[0] for r in conn.execute("SELECT substr(item_key, 7) FROM feed_items WHERE source = 'cvelist'"
                                              " AND item_key LIKE 'delta:%'") if _time(r[0])), default=None)
        state = conn.execute("SELECT last_ok FROM source_state WHERE source=?", (self.name,)).fetchone()
        base = cur or (state["last_ok"] if state and state["last_ok"] else None)
        if base:
            since = (_time(base) - timedelta(minutes=self.delta_overlap_minutes)).strftime("%Y-%m-%dT%H:%M:%S")
        else:
            since = (datetime.now(timezone.utc) - timedelta(days=self.first_run_days)).strftime("%Y-%m-%dT%H:%M:%S")
        try:
            entries = http.get_conditional(conn, DELTA_LOG, self._pending, timeout=120).json()
        except http.NotModified:
            return set()
        dated = [e for e in entries if isinstance(e, dict) and _time(e.get("fetchTime"))] if isinstance(entries, list) else []
        if not dated:
            raise RuntimeError("deltaLog boş, biçim değişmiş olabilir")
        if len(dated) < len(entries):
            log.warning("cvelist: deltaLog'da zamanı okunamayan %d girdi atlandı", len(entries) - len(dated))
        times = [e["fetchTime"] for e in dated]
        if base and base[:19] < min(times)[:19]:
            self._gap = base[:19], min(times)[:19]
        out, newest = set(), cur
        for entry in dated:
            ft = entry["fetchTime"]
            if ft < since:
                continue
            newest = max(newest or "", ft)
            for item in (entry.get("new") or []) + (entry.get("updated") or []):
                out.add(norm_cve(item["cveId"]))
        self._delta_cursor = newest
        return out

    @staticmethod
    def _requeue_gap(conn, since: str, until: str) -> None:
        """since ile until arasındaki değişiklikler kaçırıldı: izlenen E1+ kayıtlar birikim kuyruğuna alınır. Kuyruk turda
        enrich_limit kadar ve sessizce okunur, hiç okunmamış CVE'ler önce gelir. 'gap:' işareti ve boşaltılan enriched_at
        kalıcıdır: yeniden başlatma telafiyi ne baştan başlatır ne unutturur."""
        # İmleç turun sonunda ilerler: tur yarıda kesildiyse aynı boşluk yeniden görülür
        if conn.execute("SELECT 1 FROM feed_items WHERE source = 'cvelist' AND item_key LIKE ?", (f"gap:{since}|%",)).fetchone():
            return
        conn.execute("DELETE FROM feed_items WHERE source = 'cvelist' AND item_key LIKE 'gap:%'")
        conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('cvelist', ?, ?)", (f"gap:{since}|{until}", db.now()))
        n = conn.execute("UPDATE vulns SET enriched_at = NULL WHERE e_level >= 1 AND enriched_at IS NOT NULL").rowcount
        conn.commit()
        log.warning("cvelist: deltaLog %s öncesini içermiyor, son okunan %s: %d kayıt yeniden okunacak", until, since, n)

    def _gap_note(self, conn, settled: set[str]) -> str | None:
        """Süren telafinin uyarısı; bittiyse işareti siler. Bu tur cevabı alınan (settled) ama yazılamayan kayıt (bozuk içerik,
        geçersiz CVE numarası) beklenmez, yoksa tek kayıt uyarıyı sonsuza dek sürdürürdü."""
        row = conn.execute("SELECT item_key FROM feed_items WHERE source = 'cvelist' AND item_key LIKE 'gap:%'").fetchone()
        if row is None:
            return None
        left = sum(r[0] not in settled for r in conn.execute(
            "SELECT cve_id FROM vulns WHERE e_level >= 1 AND enriched_at IS NULL AND record_status IS NOT NULL"))
        if not left:
            conn.execute("DELETE FROM feed_items WHERE source = 'cvelist' AND item_key = ?", (row[0],))
            if not self._gap:              # boşluğun görüldüğü tur, telafi aynı turda bitse de uyarır
                return None
        since, until = row[0].removeprefix("gap:").split("|")
        return f"deltaLog'da {since[:10]} – {until[:10]} arası yok: " + (
            f"{left} kayıt yeniden okunmayı bekliyor" if left else "kayıtlar yeniden okundu")

    @staticmethod
    def _pause_refresh(conn) -> None:
        """Sunucu 429 verdi: sonraki tur eski kayıtları yenilemez, istekleri değişenlere ve birikime kalır."""
        conn.execute("INSERT OR IGNORE INTO feed_items(source, item_key, seen_at) VALUES ('cvelist', 'throttled:1', ?)", (db.now(),))

    def before_dispatch(self, conn) -> None:
        """Bildirimler bu kaynaktan önce de gider. Bildirimi bekleyen ama kaydı hiç okunmamış CVE'lerin yalnızca bildirimde
        görünen alanları (başlık, ürün, puan, "kaydı yok"/"reddedildi") önden okunur. Kanıta ve enriched_at'e dokunulmaz:
        SSVC kararını ve olayını asıl tur yazar. Okunamayan kaydın bildirimi eksik metinle gider."""
        cves = [r[0] for r in conn.execute(
            "SELECT cve_id FROM events JOIN vulns USING (cve_id) WHERE notified = 0 AND enriched_at IS NULL"
            " AND record_status IS NULL GROUP BY cve_id ORDER BY MAX(new_level) DESC, cve_id DESC LIMIT ?",
            (self.preview_limit,))]
        if not cves:
            return
        with ThreadPoolExecutor(max_workers=16) as pool:
            fetched = list(pool.map(lambda cve: _fetch(cve, self.preview_deadline), cves))
        for cve, rec, err in fetched:
            if err == "404":
                _mark_missing(conn, cve)
            elif rec is not None:
                try:
                    p = parse_record(rec)
                except Exception as e:        # bozuk kaydı asıl tur bildirir
                    log.warning("cvelist: %s bildirim için okunamadı (%r)", cve, e)
                    continue
                if p is None:
                    _mark_rejected(conn, cve)
                elif p["cve_id"] == cve:
                    db.update_vuln(conn, cve, {k: p[k] for k in ("title", "ssvc_automatable")})
                    _store_vendor_product(conn, p)
                    _store_score(conn, p)
                    _store_affected(conn, p)
        conn.commit()

    @staticmethod
    def _to_back_of_queue(conn, cve: str) -> None:
        """İçeriği bozuk kayıt yenileme sırasının sonuna geçer: böyle kayıtlar en eski yerleri tutup yenilemeyi durdurmasın."""
        conn.execute("UPDATE vulns SET enriched_at = ? WHERE cve_id = ? AND enriched_at IS NOT NULL", (db.now(), cve))

    def run(self, conn):
        first_run = not db.source_has_run(conn, self.name)
        try:
            delta = self._delta_cves(conn)
        except Exception as e:
            log.exception("%s başarısız", self.name)
            if _throttled(e):
                self._pause_refresh(conn)
            db.set_source_state(conn, self.name, "error", message=str(e)[:500])
            conn.commit()
            return {"source": self.name, "status": "error", "error": str(e)}
        if self._gap:
            self._requeue_gap(conn, *self._gap)
        recheck = (datetime.now(timezone.utc) - timedelta(days=self.missing_recheck_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        backlog = [r[0] for r in conn.execute(
            "SELECT cve_id FROM vulns WHERE enriched_at IS NULL"
            " OR (record_status = 'missing' AND enriched_at < ?)"
            # Hiç okunmamış CVE (record_status boş), yeniden okunmayı bekleyenlerden önce gelir
            " ORDER BY enriched_at IS NOT NULL, record_status IS NOT NULL, e_level DESC, kev_date DESC, cve_id DESC LIMIT ?",
            (recheck, self.enrich_limit))]
        paused = conn.execute("SELECT 1 FROM feed_items WHERE source = 'cvelist' AND item_key = 'throttled:1'").fetchone()
        refresh = [r[0] for r in conn.execute(
            "SELECT cve_id FROM vulns WHERE enriched_at < ? AND COALESCE(record_status, '') != 'missing'"
            " ORDER BY enriched_at LIMIT ?",
            ((datetime.now(timezone.utc) - timedelta(hours=self.refresh_after_hours)).strftime("%Y-%m-%dT%H:%M:%SZ"),
             0 if paused else self.refresh_limit))]
        # Önceki turlarda okunamayan güncellemeler: imleç onları geçtiği için deltaLog'dan bir daha gelmezler
        delta |= {r[0] for r in conn.execute("SELECT substr(item_key, 7) FROM feed_items WHERE source = 'cvelist'"
                                             " AND item_key LIKE 'retry:%'")}
        todo = list(dict.fromkeys([*delta, *backlog, *refresh]))
        ok = failed = events = 0
        settled: set[str] = set()        # cevabı alınan (indirilen, çözülemeyen ya da 404) CVE'ler
        throttled = False
        with ThreadPoolExecutor(max_workers=16) as pool:
            # Parça parça: ağ beklenirken yazma kilidi tutulmaz; her commit kanıtı seviyesiyle birlikte kaydeder
            for part in batched(pool.map(_fetch, todo), 500):
                for cve, rec, err in part:
                    readable = True
                    if rec is not None or err in ("404", UNDECODABLE):
                        settled.add(cve)
                    if err == "429" and not throttled:
                        throttled = True
                        self._pause_refresh(conn)
                    if rec is None:
                        if err == "404":
                            # Kaydı yok: henüz yayınlanmamış (RESERVED) ya da hatalı ID. Yayınlanınca deltaLog'dan
                            # tekrar gelir; ayrıca missing_recheck_days günde bir yeniden denenir.
                            _mark_missing(conn, cve)
                        else:
                            readable = False
                            if err == UNDECODABLE:
                                self._to_back_of_queue(conn, cve)
                                log.warning("cvelist: %s: %s", cve, err)
                    else:
                        try:
                            ok += _write(conn, cve, rec, fresh=cve in delta and not first_run)
                        except sqlite3.OperationalError:
                            raise          # veritabanı hatası kaydın suçu değil: tur başarısız sayılır
                        except Exception as e:
                            readable = False
                            self._to_back_of_queue(conn, cve)
                            log.warning("cvelist: %s işlenemedi (%r)", cve, e)
                    failed += not readable
                    if readable:
                        conn.execute("DELETE FROM feed_items WHERE source = 'cvelist' AND item_key = ?",
                                     (f"retry:{cve}",))
                    elif cve in delta:  # birikimden okunamayan kayıt zaten kuyrukta kalır
                        conn.execute("INSERT OR IGNORE INTO feed_items(source, item_key, seen_at)"
                                     " VALUES ('cvelist', ?, ?)", (f"retry:{cve}", db.now()))
                cves = {cve for cve, _, _ in part}
                # Olay yalnızca CVE Program'da şimdi değişmiş (deltaLog) kayıtlar için: birikmiş listeden ilk kez
                # okunan eski bir kayıttaki SSVC "poc" değeri yeni bir gelişme değildir (aylar önce eklenmiş olabilir).
                events += recompute(conn, cves & delta, emit_events=not first_run, source=self.name)
                recompute(conn, cves - delta, emit_events=False)
                refresh_speed(conn, cves)  # SSVC/CNA kanıt tarihi ve CVE kaydı yayın tarihi değişmiş olabilir
                conn.commit()
        # İmleç (ve deltaLog'un ETag'i) en son ilerler: kapsadığı her CVE o ana kadar ya kaydedilmiş ya da retry: kuyruğuna
        # alınmıştır
        http.save_validators(conn, self._pending)
        if not throttled:
            conn.execute("DELETE FROM feed_items WHERE source = 'cvelist' AND item_key = 'throttled:1'")
        if self._delta_cursor:
            conn.execute("DELETE FROM feed_items WHERE source = 'cvelist' AND item_key LIKE 'delta:%'")
            conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('cvelist', ?, ?)",
                         (f"delta:{self._delta_cursor}", db.now()))
        msg = f"{len(delta)} delta, {ok} zenginleştirildi, {failed} hata"
        status = "warn" if failed > 20 and failed > (len(todo) - failed) * 0.10 else "ok"
        if gap := self._gap_note(conn, settled):
            status, msg = "warn", f"{msg} · {gap}"
        db.set_source_state(conn, self.name, status, count=ok, message=msg)
        conn.commit()
        log.info("cvelist: %s, %d olay", msg, events)
        return {"source": self.name, "status": status, "records": ok, "failed": failed, "events": events}
