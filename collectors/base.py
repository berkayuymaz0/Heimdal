"""Collector temel sınıfı."""
import logging
import re

from core import db, http
from core.exploitability import recompute, refresh_speed
from core.http import NotModified
from core.textclass import _SENT, classify, classify_per_cve

log = logging.getLogger("heimdal")
# Yıl 1999-2099: Telegram/sosyal metinlerdeki "CVE-1234-12345", "CVE-4045-2021" gibi uydurmalar baştan elensin.
# Gelecek yıllar (CVE-2077-…) db.valid_cve ile elenir.
CVE_RE = re.compile(r"CVE-(?:1999|20\d\d)-\d{4,}", re.I)
# Tam liste kaynağında bir turda bundan fazlası kaybolursa liste eksik gelmiş sayılır ve silme yapılmaz.
# (Yarım dosya binlerce kanıtı silip ertesi tur geri eklenince sahte "seviye yükseldi" bildirimi yağardı.)
SNAPSHOT_MAX_DELETE_ABS = 50
SNAPSHOT_MAX_DELETE_RATIO = 0.20


def deletion_allowed(gone: int, existing: int) -> bool:
    return gone <= max(SNAPSHOT_MAX_DELETE_ABS, existing * SNAPSHOT_MAX_DELETE_RATIO)


def http_get(url: str, **kw):
    return http.get(url, **kw)


def norm_cve(s: str) -> str:
    return s.strip().upper()


_THIS_FLAW = (r"(?:this|these|cette|ces) (?:[\w-]+ ){0,2}?"
              r"(?:vulnerabilit(?:y|ies)|flaws?|issues?|bugs?|vulnérabilités?|failles?)\b")
# Yabancı bir CVE anan cümlenin sömürü ifadesi yine de bu bültenin açığına ait: "exploitation of this vulnerability in
# conjunction with CVE-B", "this vulnerability, a bypass of CVE-B, is being exploited". "This vulnerability is similar to
# CVE-B, which was exploited" değildir.
_ABOUT_THIS_FLAW = re.compile(
    rf"\b(?:exploit\w*|malicious use|attacks?|proofs?[- ]of[- ]concept|pocs?)"
    rf"(?: (?:of|for|against|targeting|exploiting|de|both|CVE-[\d-]+,?|and|or)){{0,5}} {_THIS_FLAW}"
    rf"|{_THIS_FLAW}(?:,[^,]{{1,100}},)?(?: (?!CVE-)[\w-]+){{0,6}} (?:exploit|activement exploit)", re.I)


def classify_own(text: str, own: set[str], page_level: int = 3, fn=classify) -> dict[str, tuple[str | None, str | None]]:
    """classify_per_cve, metnin kendi CVE'leri dışındaki açıkları da anabildiği kaynaklar için: yalnızca yabancı CVE anan
    cümle ("CVE-B, which was exploited in the wild") kendi CVE'lerimize yazılmaz. Hiç CVE anmayan cümle
    `page_level` sınırıyla yine hepsi için geçerlidir."""
    ids = {c.upper() for c in own}
    sents = []
    for sent in _SENT.split(text or ""):
        named = {norm_cve(c) for c in CVE_RE.findall(sent)}
        # Yerine boş olmayan bir cümle konur: "this vulnerability" bir önceki cümledeki CVE'ye kaymasın
        sents.append("…" if named and not named & ids and not _ABOUT_THIS_FLAW.search(sent) else sent)
    return classify_per_cve("\n".join(sents), own, max_page_level=page_level, fn=fn)


class Collector:
    """Alt sınıflar `collect()` ile {cve, kind, url, detail} kayıtları üretir.

    snapshot=True: kaynak tam liste verir, listede artık olmayan evidence silinir.
    interval_minutes: tarama döngüsünde bu kaynağın en sık ne kadar aralıkla çalışacağı.
    """

    name = "base"
    label = "base"
    interval_minutes = 5
    snapshot = True
    confidence = "high"
    # Tam liste kaynağı bundan az kayıt verirse liste/biçim bozuk sayılır: durum 'warn', snapshot silmesi yapılmaz
    min_records = 0

    def disabled_reason(self) -> str | None:
        """Kaynak yapılandırılmamışsa (ör. token yok) açıklama döner."""
        return None

    def item_failed(self, what: str, exc: Exception) -> bool:
        """Tek bir öğe (bülten sayfası, advisory JSON) okunamadı: logla, say, diğer öğelerle devam et.

        True dönerse hata kalıcıdır (404/410): öğe işlenmiş sayılabilir, her turda yeniden denenmez.
        Geçici hatalarda öğe sonraki turda yeniden denenir; kaynak o tur 'warn' durumuna geçer.
        """
        status = getattr(getattr(exc, "response", None), "status_code", None)
        permanent = status in (404, 410)
        log.warning("%s: %s okunamadı (%s)%s", self.name, what, exc, " — atlanıyor" if permanent else "")
        if not permanent:
            self._item_errors = getattr(self, "_item_errors", 0) + 1
        return permanent

    def fetch(self, url: str, **kw):
        """Koşullu GET: değişmemişse NotModified fırlatır."""
        return http.get_conditional(self._conn, url, self._pending, **kw)

    def claim_date(self, cve: str, url: str, doc_date: str | None) -> str | None:
        """Her turda yeniden okunan (sonradan güncellenebilen) bültendeki sömürü notunun tarihi.

        İlk çalıştırmada (geçmiş bültenler taranırken) ya da not zaten kayıtlıysa (boş tarihi doldurmak için):
        bültenin yayın tarihi. Sonraki turlarda yeni beliren not: None, yani Heimdal'ın gördüğü gün; bültenler
        sık okunduğundan not son iki okuma arasında eklenmiştir (yeni bültende de yayın günüyle aynıdır).
        Sayfanın "son güncelleme" tarihi kullanılmaz: Android Mart bülteni Aralık'ta güncellenmiş görünür ama
        sömürü notu Mart'tan beri oradadır."""
        if not db.source_has_run(self._conn, self.name) or self._conn.execute(
                "SELECT 1 FROM evidence WHERE cve_id = ? AND source = ? AND url = ?", (cve, self.name, url)).fetchone():
            return doc_date
        return None

    def collect(self):  # pragma: no cover - alt sınıfta
        raise NotImplementedError

    def summary(self, new: int) -> str:
        """Kaynak durum mesajının başı. Evidence yazmayan (bağlam) toplayıcılar kendi özetini verir."""
        return f"+{new} yeni evidence"

    def after_sync(self, conn, records) -> set[str]:
        """Evidence dışı alanları (başlık, vendor vb.) yazmak için kanca. Değişen CVE'leri döner."""
        return set()

    def run(self, conn) -> dict:
        reason = self.disabled_reason()
        if reason:
            db.set_source_state(conn, self.name, "disabled", message=reason)
            conn.commit()
            return {"source": self.name, "status": "disabled"}
        first_run = not db.source_has_run(conn, self.name)
        self._conn, self._pending, self._item_errors = conn, {}, 0
        self._unread_items = 0       # ham metninde CVE olup hiç CVE çıkarılamayan öğeler (FeedCollector)
        try:
            records = list(self.collect())
        except NotModified:
            db.set_source_state(conn, self.name, "ok", message="değişiklik yok")
            conn.commit()
            return {"source": self.name, "status": "ok", "unchanged": True}
        except Exception as e:  # ağ/parse hatası: durumu kaydet, diğer kaynaklar devam etsin
            return self._failed(conn, e)

        try:
            result = self._store(conn, records, first_run)
            conn.commit()
        except Exception as e:  # yazma hatası: yarım tur kalmasın, sonraki kaynağın commit'i onu kalıcılaştırmasın
            return self._failed(conn, e)
        log.info("%s: %d kayıt, %d yeni evidence, %d olay", self.name, result["records"], result["new"],
                 result["events"])
        return result

    def _failed(self, conn, e: Exception) -> dict:
        """Yazılanları geri alır, hatayı kaynak durumuna kaydeder. except bloğu içinden çağrılır."""
        conn.rollback()
        log.exception("%s başarısız", self.name)
        db.set_source_state(conn, self.name, "error", message=str(e)[:500])
        conn.commit()
        return {"source": self.name, "status": "error", "error": str(e)}

    def _store(self, conn, records, first_run) -> dict:
        """Toplanan kayıtları yazar ve seviyeleri hesaplar; commit'i çağıran yapar."""
        touched: set[str] = set()
        keep: set[tuple[str, str]] = set()
        new = 0
        for r in records:
            cve, kind, url, detail = r["cve"], r["kind"], r.get("url", ""), r.get("detail")
            keep.add((cve, url or ""))
            if db.add_evidence(conn, cve, self.name, kind, url, detail, r.get("confidence", self.confidence),
                               source_date=r.get("source_date"), seen_is_date=not first_run):
                new += 1
                touched.add(cve)
        status, note = "ok", ""
        short = len(records) < self.min_records
        if short:
            status = "warn"
            note = f" · beklenenden az kayıt ({len(records)} < {self.min_records}), biçim değişmiş olabilir: silme atlandı"
            log.warning("%s: %d kayıt, beklenen en az %d", self.name, len(records), self.min_records)
        if self.snapshot and records and not short:
            gone, existing = db.missing_evidence(conn, self.name, keep)
            if deletion_allowed(len(gone), existing):
                touched |= db.remove_evidence_source(conn, self.name, keep, gone)
            else:
                status = "warn"
                note = f" · {len(gone)}/{existing} kayıt kaynaktan kayboldu, liste eksik olabilir: silme atlandı"
                log.warning("%s: %d/%d kayıt kayboldu, snapshot silmesi atlandı", self.name, len(gone), existing)
        if self._item_errors:
            status = "warn"
            note += f" · {self._item_errors} öğe okunamadı, sonraki turda yeniden denenecek"
        if self._unread_items:
            status = "warn"
            note += f" · {self._unread_items} öğede CVE okunamadı"
        touched |= self.after_sync(conn, records)
        note = getattr(self, "_note", "") + note
        # İlk çalıştırmada (bootstrap) geçmiş kayıtlar için bildirim olayı üretme
        events = recompute(conn, touched, emit_events=not first_run, source=self.name)
        refresh_speed(conn, touched | {r["cve"] for r in records if r.get("source_date")})
        # Okunamayan öğe varsa ETag kaydedilmez: yoksa sonraki tur 304 alır ve o öğe hiç yeniden denenmez
        if not self._item_errors:
            http.save_validators(conn, self._pending)
        db.set_source_state(conn, self.name, status, count=len(records), message=f"{self.summary(new)}{note}")
        return {"source": self.name, "status": status, "records": len(records), "new": new, "events": events}
