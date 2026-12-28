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


# --- Yalnızca yabancı (metnin konusu olmayan) CVE anan cümle ---
# Cümle bizim açığımızdan da söz ediyorsa ("this vulnerability", "a bypass") kalır; yalnızca CVE-B'ye bitişik ", which was
# exploited" çıkarılır. Söz etmiyorsa ve beyan CVE-B'ninse cümlenin tamamı boşaltılır. Şüphede cümle kalır.
_ID_LIST = re.compile(r"CVE-\d{4}-\d{4,}(?:(?:, ?(?:and |or |et |ou )?| (?:and|or|nor|et|ou|&) )CVE-\d{4}-\d{4,})*", re.I)
_B = r"\x01(?: ?\([^()]{0,200}\))?"                          # CVE listesi tek işarete indirgenmiş olarak ("CVE-B (CVSS 9.8)")
_FLAW = r"(?:vulnerabilit(?:y|ies)|flaws?|issues?|bugs?|vulnérabilités?|failles?)\b"
_BE = r"(?:is|are|was|were|has|have|had|being|est|sont|a|ont)(?:n['’]t)?"
_EXPLOITED = r"(?:exploited|exploitée?s?|under (?:\w+ ){0,2}(?:attack|exploitation)|used in (?:\w+ ){0,3}attacks)\b"
_GAP = r"(?:(?!(?:and|but|et|mais|which|that|it|they)\b)[\w'’-]+ ){0,8}?"
# "the vulnerability tracked as CVE-B", "an earlier flaw, CVE-B,": yabancı CVE'nin kendi adı, bizim açığımız değil
_INTRO = (rf"(?:an?|the|la|les) (?:[\w-]+ ){{0,4}}?(?:{_FLAW}|bypass)"
          r"(?:,? (?:that (?:is|are|was|were) )?(?:described|tracked|identified|known|listed|disclosed) (?:in|as|by|under))?")
_INTRODUCES = re.compile(rf"\b{_INTRO} \(?(?=\x01)"
                         rf"|\b(?:an?|the|another) (?:[\w-]+ )?(?:earlier|previous|older|related|similar|separate|different|other)"
                         rf" (?:[\w-]+ )?{_FLAW}, (?=\x01,)", re.I)
_OURS = re.compile(
    rf"\b(?:this|these|the|our|both|cette|ces|la|les) (?:[\w-]+ ){{0,3}}?{_FLAW}|\bthis one\b"
    r"|\b(?:an?|the|new) (?:(?!auth|security|feature)[\w-]+ ){0,2}(?:bypass|variant|regression)\b|\b(?:fix|patch) bypass"
    r"|\b(?:incomplete|insufficient|partial)(?:ly)?\b|\bnot (?:\w+ )?(?:completely|fully|properly) \w+ed\b", re.I)
_RELATIVE = re.compile(rf"(?<=\x01)(?:, (?:which|qui) {_BE} {_GAP}{_EXPLOITED}(?:(?! (?:and|but) )[^,;]){{0,200}}"
                       r"| ?\([^()]{0,100}exploited[^()]{0,100}\))", re.I)
_PARTS = re.compile(r"(?<=;)|(?<=,)(?= (?:but|however|although|though|while|whereas)\b)", re.I)
_CLAIM = r"(?:exploit(?:s|ation)?|attacks?|malicious use|abuse|pocs?|proofs?[- ]of[- ]concepts?|preuves? de concept)"
_SAID = (r"(?:in|the|wild|has|have|been|was|is|are|not|yet|being|also|observed|reported|seen|detected|confirmed|available|public"
         r"|publicly|published|released|code|activity|attempts?|exploits?|exploitation)")
_BEFORE = re.compile(rf"\b(?:{_CLAIM}|exploit(?:ed|ing))\b|^\W*(?:after|following|unlike|like|as with|similar to|besides|beyond"
                     r"|in addition to|together with|in contrast to)\b", re.I)
_THEIRS = re.compile(                                          # beyan CVE-B'nin nesnesi ya da öznesi
    rf"\b{_CLAIM} (?:{_SAID} ){{0,8}}?(?:of|for|against|targeting|exploiting|de) (?:both )?(?:{_INTRO} |[\w-]+ {_FLAW} )?\(?{_B}"
    rf"|(?<!that )(?<!who )(?<!previously )\bexploit(?:s|ed|ing)? (?:{_INTRO} )?\(?{_B}"
    rf"|{_B}\)?,? being {_GAP}{_EXPLOITED}|{_B} (?:has|have) (?:an? )?(?:[\w-]+ ){{0,3}}?{_CLAIM}\b"
    rf"|^\W*(?:for )?{_B} ?[:|,–-] ?(?:[^,;]{{0,60}}\| ?)?(?:active(?:ly)? )?exploit"
    rf"|(?<!\bof )(?<!\bfor )(?<!\bto )(?<!\bwith )(?<!\blike )(?<!\bafter )(?<!\bbefore )(?<!\bsince )(?<!\bas )"
    r"(?<!ing )(?<![a-z] and )(?<![a-z] or )(?<![a-z] nor )(?<![a-z] et )"
    rf"{_B}(?:[),]|,[^,;]{{1,100}},| (?:which|that|qui))? {_BE} (?:{_GAP}|an? (?:[\w-]+ ){{1,4}}(?:that|which) {_BE} {_GAP}"
    rf"|(?:(?!(?:that|which|it|they)\b)[\w'’-]+ ){{0,14}}?[\w'’-]+[,;]? (?:(?:and|but) )?(?:it )?{_BE} {_GAP}){_EXPLOITED}"
    rf"|\b(?:tracked|identified|known|listed) as {_B},? {_BE} {_GAP}{_EXPLOITED}", re.I)


def _is_theirs(part: str) -> bool:
    """Beyan yabancı CVE'nin mi? CVE-B'den önce başka bir beyan varsa ("no malicious use, unlike the exploitation of CVE-B")
    ya da CVE-B yalnızca bir kıyas/sıra bildiriyorsa ("After exploiting CVE-B, …") şüphelidir: hayır."""
    m = not _OURS.search(_INTRODUCES.sub("", part)) and _THEIRS.search(part)
    return bool(m) and not _BEFORE.search(part[:m.start()])


def _without_foreign_claim(sent: str) -> str:
    """Yalnızca yabancı CVE anan cümle; beyan o CVE'ninse "…", cümle bizim açığımızdan da söz ediyorsa kendisi."""
    sent = sent.replace("\x01", "")
    ids = iter(_ID_LIST.findall(sent))
    short = _RELATIVE.sub(lambda m: m[0] if _OURS.search(m[0]) else "…", _ID_LIST.sub("\x01", sent))
    if _is_theirs(short):
        return "…"
    if _OURS.search(_INTRODUCES.sub("", short)):
        # ";" ya da ", but" ile ayrılan ve bizim açığımızı anmayan yan cümle kendi başına değerlendirilir
        short = "".join(re.sub(r"[^\x01]+", "…", p) if _is_theirs(p) else p for p in _PARTS.split(short))
    return re.sub("\x01", lambda m: next(ids), short)


def classify_own(text: str, own: set[str], page_level: int = 3, fn=classify) -> dict[str, tuple[str | None, str | None]]:
    """classify_per_cve, metnin kendi CVE'leri dışındaki açıkları da anabildiği kaynaklar için: yabancı CVE'ye ait beyan
    ("CVE-B, which was exploited in the wild") kendi CVE'lerimize yazılmaz. CVE anmayan, kendi açığından da söz eden ya da
    beyanın kime ait olduğu açık olmayan cümle `page_level` sınırıyla hepsi için geçerlidir."""
    ids = {c.upper() for c in own}
    sents = []
    for sent in _SENT.split(text or ""):
        named = {norm_cve(c) for c in CVE_RE.findall(sent)}
        # Çıkarılan cümlenin yerinde "…" kalır: "this vulnerability" daha önceki bir cümledeki CVE'ye kaymasın
        sents.append(_without_foreign_claim(sent) if named and not named & ids else sent)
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
