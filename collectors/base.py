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
# Cümledeki beyan, yabancı CVE'nin öznesi ya da nesnesi olduğu ifadeyse o CVE'ye aittir ve çıkarılır. Geri kalan her
# beyan ("this vulnerability is a bypass of CVE-B and is being exploited", "exploited together with CVE-B") bizimdir.
_ID = r"CVE-\d{4}-\d{4,}(?!\d)"
_IDS = rf"(?:(?:both|les) )?{_ID}(?:(?:,? (?:and|or|et|ou|&) |, )(?:\w+ )?{_ID})*(?: ?\((?![^)]*exploited)[^)]*\))?"
_OURS = (r"(?:(?:this|these|the|our|both|cette|ces|la) (?:[\w-]+ ){0,3}?"
         r"(?:vulnerabilit(?:y|ies)|flaws?|issues?|bugs?|vulnérabilités?|failles?)|this one)\b")
_BE = r"(?:is|are|was|were|has|have|had|may|might|est|sont|a|ont)(?:n['’]t)?"
_NEW_SUBJECT = r"(?:this|these|the|it|they|that|which|who|our|its|attackers?|hackers?|exploitation|cette|ces|la|elles?)"
_EXPLOITED = (r"(?:exploited|under (?:\w+ ){0,2}(?:attack|exploitation)|used in (?:\w+ ){0,3}attacks|exploitée?s?"
              r"|seen (?:\w+ ){0,3}exploitation|l['’]objet d['’](?:une )?exploitation)\b")
_GAP = rf"(?:(?!(?:and|but|et|mais|{_NEW_SUBJECT})\b)[\w'’-]+,? ){{0,8}}?"        # aynı yüklem
_LONG_GAP = rf"(?:(?:(?:in|on|by|of|to|from) the |(?!{_NEW_SUBJECT}\b))[\w'’-]+,? ){{0,14}}?"                     # özne aynı, araya "and" girebilir
_TAIL = r"(?: in the wild| in (?:\w+ ){0,3}attacks)?"
# Sömürü sözcükleri + "of/for/…" + yabancı CVE: "active exploitation of CVE-B", "attackers are exploiting CVE-B"
_CLAIM_WORDS = (r"(?:(?:exploit(?:s|ation|ations|ing|able)?|exploited(?= (?:the |CVE-))|attempt(?:s|ed)?|attacks?|malicious"
                r"|use|abuse|activity|code|pocs?|proofs?[- ]of[- ]concepts?|preuves? de concept|active(?:ly)?"
                r"|continued|ongoing|public(?:ly)?|available|threat|actors?|attackers?|hackers?|campaigns?|is|are|have|has|been|were|being|in|the|wild"
                r"|observed|seen|targeting|leveraging|using|against) ){1,14}?")
_WORDS = (r"(?:(?!(?:this|these|with|and|or|via|together|in|alongside|chained|after|through|following|by|to|cette|ces|before|of|for"
          r"|on|from|against|like|unlike|similar|than|as|since|see|patched|fixed)\b)[\w'’-]+ ){0,5}?")
_FILLER = (rf"(?:(?:of|for|against|on|targeting|leveraging|using|exploiting|de|des|du|pour) {_WORDS}"
           rf"|(?<=exploiting )(?:the )?{_WORDS}|(?<=exploited )(?:the )?{_WORDS}|(?<=targeting )(?:the )?{_WORDS})"
           r"(?:(?:that (?:is|are|was|were) )?(?:described|tracked|identified|known|listed|disclosed|designated|assigned)"
           r" (?:in|as|by|under) )?")
_AS_OBJECT = re.compile(rf"\b{_CLAIM_WORDS}{_FILLER}{_IDS}(?!['’]s| (?:\w+ )?(?:patch|fix|bypass|variant))", re.I)
_AS_RELATIVE = re.compile(rf"{_IDS},? (?:which|that|qui) {_BE} {_GAP}{_EXPLOITED}{_TAIL}"
                          rf"|{_IDS} ?\([^)]*exploited[^)]*\)", re.I)
_AS_SUBJECT = re.compile(rf"{_IDS} {_BE} {_GAP}{_EXPLOITED}{_TAIL}", re.I)
# CVE cümlenin başındaki özneyse yüklem araya giren sıfat cümlesinden ya da "and"den sonra da gelebilir
_AS_HEAD = re.compile(rf"{_IDS}(?:,[^,;]{{1,100}},)? {_BE} {_LONG_GAP}{_EXPLOITED}{_TAIL}", re.I)
# "An earlier vulnerability, CVE-B, has been exploited"; "the previous flaw (CVE-B) was exploited"
_AS_APPOSITIVE = re.compile(
    rf"(?<!of )(?<!for )(?<!to )(?<!from )(?<!with )\b(?:an?|the|another) (?:[\w-]+ )?"
    r"(?:earlier|previous|prior|older|related|similar|separate|different|other|unrelated) "
    rf"(?:[\w-]+ )?(?:vulnerability|flaw|issue|bug)(?:, {_IDS},| \({_IDS}\)) {_BE} {_GAP}{_EXPLOITED}{_TAIL}", re.I)
_AS_POC = re.compile(rf"{_IDS} (?:has|have) (?:an? )?(?:[\w-]+ ){{0,3}}?(?:proofs?[- ]of[- ]concepts?|pocs?|exploits?)\b", re.I)
_STILL = re.compile(rf"[^;.]{{0,40}}?,? (?:and|but|although|though) (?:it |they )?{_BE} {_GAP}{_EXPLOITED}{_TAIL}", re.I)
_HEAD_START = re.compile(r"\W*(?:(?!(?:this|these|our|cette|ces)\b)[\w'’-]+,? ){0,4}", re.I)
# CVE'den önce gelen bağlaç/edat onu başka bir öznenin parçası yapar ("a bypass of CVE-B is", "this flaw and CVE-B are")
_NAMING = re.compile(r"\b(?:described|tracked|identified|known|listed|disclosed|designated|assigned) (?:in|as|by|under) $", re.I)
_LINKED = re.compile(r"\b(?:of|for|to|with|from|like|unlike|alongside|plus|as|after|before|since|than|by|via|using|into|in|because"
                     r"|once|de|du|avec) $", re.I)
_JOINED = re.compile(r"(?:\b(?:and|or|et|ou)|,|&) $", re.I)
_HAS_VERB = re.compile(rf"\b(?:{_BE}|released|published|confirmed|reported|said)\b", re.I)
# "a bypass of CVE-B that is being exploited": virgülsüz "that", CVE'yi değil baştaki adı niteler
_BYPASS_OF = re.compile(r"\b(?:an?|the) (?:[\w-]+ ){1,4}(?:of|for|to) $", re.I)
# Yabancı CVE'nin beyanı bizim açığı da kapsıyor: "CVE-B is being exploited together with this vulnerability"
_AND_OURS = re.compile(rf"(?:,? (?:(?:together|along|in conjunction|in combination|chained|combined) )?"
                       rf"(?:with|and|or|as well as|and so (?:is|are|was|were))"
                       rf"| (?:also )?(?:works?|applies|succeeds) (?:against|on|for|to)) {_OURS}(?! {_BE}\b)", re.I)
_CLAIM_TERM = re.compile(r"exploit|malicious|attack|proofs?[- ]of|\bpocs?\b|preuves? de|compromi", re.I)


def _is_subject(before: str) -> bool:
    """Önünde `before` metni olan CVE, kendisinden sonraki yüklemin öznesi mi?"""
    clause = re.split(r"[;:]", before)[-1]
    if _NAMING.search(clause):
        return True
    if _JOINED.search(clause):
        return bool(_HAS_VERB.search(clause)) or not re.search(rf"\b(?:{_OURS}|it|this|both)\b", clause, re.I)
    return not _LINKED.search(clause)


def _without_foreign_claims(sent: str) -> str:
    """Yalnızca yabancı CVE anan cümleden o CVE'lere ait beyanları çıkarır; geriye beyan kalmıyorsa "…"."""
    spans = []
    for m in [m for rx in (_AS_OBJECT, _AS_RELATIVE, _AS_APPOSITIVE) for m in rx.finditer(sent)]:
        if _CLAIM_TERM.search(re.sub(_ID, "", m.group(0))) and not (
                re.match(rf"{_ID} that ", m.group(0), re.I) and _BYPASS_OF.search(sent[:m.start()])):
            spans.append(m.span())
    for rx, head_only in ((_AS_SUBJECT, False), (_AS_POC, False), (_AS_HEAD, True)):
        for m in rx.finditer(sent):
            before = sent[:m.start()]
            if _is_subject(before) and (not head_only or _HEAD_START.fullmatch(before)):
                still = _STILL.match(sent, m.end())
                spans.append((m.start(), still.end() if still else m.end()))
    spans = [(a, b) for a, b in spans if not _AND_OURS.match(sent, b)]
    if not spans:
        return sent
    out, pos = "", 0
    for a, b in sorted(spans):
        if a >= pos:
            out += sent[pos:a] + "…"
        pos = max(pos, b)
    out += sent[pos:]
    return out if _CLAIM_TERM.search(out) else "…"


def classify_own(text: str, own: set[str], page_level: int = 3, fn=classify) -> dict[str, tuple[str | None, str | None]]:
    """classify_per_cve, metnin kendi CVE'leri dışındaki açıkları da anabildiği kaynaklar için: yabancı CVE'ye ait beyan
    ("CVE-B, which was exploited in the wild") kendi CVE'lerimize yazılmaz. CVE anmayan ya da beyanı yabancı CVE'ye
    bağlamayan cümle `page_level` sınırıyla hepsi için geçerlidir."""
    ids = {c.upper() for c in own}
    sents = []
    for sent in _SENT.split(text or ""):
        named = {norm_cve(c) for c in CVE_RE.findall(sent)}
        # Çıkarılan cümlenin yerinde "…" kalır: "this vulnerability" daha önceki bir cümledeki CVE'ye kaymasın
        sents.append(_without_foreign_claims(sent) if named and not named & ids else sent)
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
