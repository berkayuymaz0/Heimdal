"""Collector temel sınıfı."""
import logging
import re
from collections import Counter
from datetime import date, timedelta

from core import db, http, poctrust
from core.exploitability import recompute, refresh_speed
from core.http import NotModified
from core.textclass import _SENT, NEGATION, classify, classify_per_cve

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
# Cümle yan cümlelerine bölünür, her biri ayrı değerlendirilir. Varsayılan: kalır. Yalnızca beyanın öznesi ya da nesnesi
# açıkça CVE-B olan yan cümle ("CVE-B was exploited", "exploitation of CVE-B") ve onun devamı ("and it is still being
# exploited") çıkarılır. Kalıplarda CVE listesi ("CVE-B, CVE-C and CVE-D") tek bir \x01 işaretidir.
_ID_LIST = re.compile(r"CVE-\d{4}-\d{4,}(?:(?:, ?(?:and |or |et |ou )?| (?:and|or|nor|et|ou|&) )CVE-\d{4}-\d{4,})*", re.I)
_FLAW = r"(?:vulnerabilit(?:y|ies)|flaws?|issues?|bugs?|zero[- ]days?|vulnérabilités?|failles?)\b"
_VERB = r"(?:(?:is|are|was|were|has|have|had)(?:n['’]t)?|being|est|sont|ont|a(?= (?:été|pas)\b)|remains?|continues?)\b"
_CONJ = r"(?:but|however|although|though|even though|while|whereas|yet|mais|alors que|tandis que)\b"
_JOINED = (r"(?:and|or|et|ou|plus|with|along|alongside|together|as well|like|including|chained|combined|coupled|followed|then"
           r"|in (?:combination|conjunction|addition))\b")
_CLAIM = r"(?:exploit(?:s|ation)?|attacks?|malicious use|abuse|pocs?|proofs?[- ]of[- ]concepts?|preuves? de concept)"
_EXPLOITED = r"(?:exploited|exploitée?s?|under (?:\w+ ){0,2}(?:attack|exploitation)|used in (?:\w+ ){0,3}(?:attacks|campaigns))\b"
_GAP = r"(?:(?!(?:after|before|when|because|since(?! been)|until|where|who|whose|than|if|it|they|which|that)\b)\S+ ){0,20}?"
_B = r"\x01(?: ?\([^()]{0,200}\))?"
# CVE-B'nin adı, onu tanıtan sözlerle: "the vulnerability tracked as CVE-B (CVSS 9.8)", "an earlier flaw, CVE-B"
_NAME = (rf"(?:(?:both|only|just|neither) )?(?:(?:an?|the|another|la|les) (?:[\w-]+ ){{0,4}}?(?:{_FLAW}|bypass)"
         r"(?:,? (?:that (?:is|are|was|were) )?(?:described|tracked|identified|known|listed|disclosed) (?:in|as|by|under))? "
         rf"|(?:an?|the|another) (?:[\w-]+ )?(?:earlier|previous|older|related|similar|separate|different|other) (?:[\w-]+ )?{_FLAW}, "
         rf"|[\w-]+ {_FLAW} )?\(?{_B}(?:,? (?:and|or|nor) {_B})*\)?")
_RELATIVE = re.compile(rf"(?<=\x01)(?:, (?:which|qui) {_VERB} (?:(?!(?:and|but|et|mais|which|that|it|they)\b)[\w'’-]+ ){{0,8}}?{_EXPLOITED}"
                       r"(?:(?! (?:and|but) )[^,;]){0,200}| ?\([^()]{0,100}exploited[^()]{0,100}\))", re.I)
# CVE-B yan cümlenin öznesi: "Cisco is aware that CVE-B was …"; iki grup da CVE-B'den önceki giriş sözüdür
_SUBJECT = re.compile(
    rf"\W{{0,9}}(?:{_CONJ},? )?([^;\x01]{{0,150}}?\b(?:that|where|because|que) "
    rf"|(?:in|on|since|as of|according to|note)\b[^,;\x01]{{0,80}}[,:] )?"
    rf"{_NAME}…?(?:(?:, (?!{_JOINED})[^,;\x01]{{1,100}})?,)? (?={_VERB})|([^;\x01]{{0,150}}?)(?<!\w){_NAME},? (?=being\b)", re.I)
_PREDICATE = re.compile(rf"{_VERB} (?:(?:{_GAP}|(?:an?|the|one) {_GAP}(?:that|which) {_VERB} {_GAP}){_EXPLOITED}"
                        rf"|(?:(?:an?|no|public\w*|available|working|known|active) )*{_CLAIM}\b)", re.I)
_OBJECT = re.compile(                                          # "exploitation of CVE-B"; tablo satırı: "CVE-B: exploited"
    rf"\b(?:{_CLAIM} (?:(?:in|the|wild|has|have|been|was|is|are|not|yet|being|also|observed|reported|seen|detected|confirmed|available"
    r"|public|publicly|published|released|code|activity|attempts?|exploits?|exploitation) ){0,8}?(?:of|for|against|targeting|exploiting|de)"
    rf"|(?<!that )(?<!who )exploit(?:s|ed|ing)?) {_NAME}(?:, (?:an?|the) (?:(?!{_VERB})[^\s,;]+ ?){{1,12}}(?=[,.;]|$))?"
    rf"(?!,? (?!and {_VERB}){_JOINED})(?=\W*$|[…,.;:)]| (?:{_VERB}|\w+ly\b|(?:and|in|on|by|as|to|at|from|for|began|against"
    rf"|during|using|via|due|because|since)\b))|^\W{{0,9}}(?:for )?{_NAME} ?[:|,–-] ?(?:[^,;]{{0,60}}\| ?)?(?:active(?:ly)? )?exploit", re.I)
# Başka bir beyandan sonra ya da kıyasta anılan CVE-B: "not aware of any malicious use, unlike the exploitation of CVE-B"
_CLAIMED = re.compile(rf"\b(?:{_CLAIM}|exploit(?:ed|ing))\b", re.I)
_ASIDE = re.compile(rf"{_CLAIMED.pattern}|^\W*(?:after|following|unlike|like|besides|beyond|similar|in addition)\b", re.I)
_OURS = re.compile(                                            # kendi açığımız, ürünümüz ya da başka bir açık
    r"\b(?:this|these|cette|ces)\b(?! (?:time|point|month|week|year)\b)|\bproducts?\b|\b(?:others?|remaining|rest)\b"
    rf"|(?<!\bas )(?<!\bis )(?<!\bwas )\b(?:an?|the|another|la|les) (?:(?!as\b)[\w-]+ ){{0,4}}?{_FLAW}|\b(?:bypass|variant|regression"
    r"|incomplete|insufficient|partial)|\bnot (?:\w+ )?(?:completely|fully|properly) \w+ed\b|\bexploit(?:ed|ing) (?-i:[A-Z])", re.I)
# Aynı yan cümlede ikinci bir özne: "it", "CVE-B was exploited, FortiOS has been exploited"
_ALSO = re.compile(r"(?<!before )(?<!after )\b(?:it|itself|they|them)\b"
                   rf"|, (?:(?!{_VERB})[^\s,;\x01]+ ){{1,6}}{_VERB} (?:\w+ ){{0,3}}exploited\b", re.I)
# "and" yalnızca yeni bir özneden önce böler: "and has been …", "and later exploited" aynı öznenin devamıdır
_CLAUSE = re.compile(rf"(?<=;)|(?=,? {_CONJ})|(?<![\x01),])(?=,? and (?!\x01|(?:{_VERB}|then|now|still|later|also|so|not|never|seen|\w+ly"
                     rf"|neither {_VERB}|\w+ed(?= (?:in|by|to|on|as|for|since|at|with|from)\b|[.,;])|it (?:also )?(?:works|affects|applies|triggers))\b))", re.I)
_HAS_VERB = re.compile(rf"\b(?:{_VERB}|do|does|did|can|could|may|will|exists?|began|exploited|needs|requires|affects|covers)\b", re.I)
# CVE-B'nin beyanının devamı: öznesiz ("but has not been exploited since") ya da "it is …", "a PoC is available"
_NO_SUBJECT = re.compile(rf"\W{{0,9}}(?:(?:and|{_CONJ}),? )?(?:\w+ly )?{_VERB}(?!.*\b(?:aware|evidence|reports?)\b)", re.I)
_BARE = re.compile(rf"\W{{0,9}}(?:(?:and|{_CONJ}),? )?(?:it|they|there|(?:[\w-]+ ){{0,3}}?(?:{_CLAIM}|exploit code)|(?:attackers|threat actors|hackers)"
                   r"\b[^,;]{0,60} it)\b(?!.*\b(?:of|on|in|against|targeting) "
                   r"(?!(?:jan|feb|march|april|may|june|july|aug|sept|oct|nov|dec)[a-z]*\b)(?-i:[A-Z]))", re.I)


def _split_clauses(sent: str) -> list[str]:
    """Yan cümleler; yüklemi olmayan parça ("and this vulnerability") komşusundan ayrılmaz."""
    out = [""]
    for part in _CLAUSE.split(sent):
        for p in re.split(r"(?<=,)", part) if re.match(rf"\W{{0,9}}{_CONJ}", part, re.I) else [part]:
            if _HAS_VERB.search(p) and _HAS_VERB.search(out[-1]):
                out.append(p)
            else:
                out[-1] += p
    return out


def _is_theirs(clause: str) -> bool:
    """Beyan açıkça ve yalnızca CVE-B'nin mi?"""
    m = _SUBJECT.match(clause)
    # Giriş sözünde başka bir beyan varsa ("this vulnerability is being exploited where CVE-B was exploited") o silinmemeli
    if not (m and _PREDICATE.match(clause, m.end())) or _CLAIMED.search(m[1] or m[2] or ""):
        m = _OBJECT.search(clause)
    rest = m and f"{clause[:m.start()]} … {clause[m.end():]}"
    return bool(m) and not (_ASIDE.search(clause[:m.start()]) or _OURS.search(rest) or _ALSO.search(rest))


def _without_foreign_claim(sent: str) -> str:
    """Yalnızca yabancı CVE anan cümle; CVE-B'ye ait yan cümlelerin yerinde "…" kalır."""
    ids = iter(_ID_LIST.findall(sent))
    short = _RELATIVE.sub(lambda m: m[0] if _OURS.search(m[0]) else "…", _ID_LIST.sub("\x01", sent.replace("\x01", "")))
    out, about = [], None                  # önceki yan cümle: "claim" CVE-B'nin beyanı, "name" yalnızca CVE-B'yi anlatıyor
    for clause in _split_clauses(short):
        text = re.sub("\x01", lambda m: next(ids), clause)
        ours = _OURS.search(clause)
        if _is_theirs(clause):
            about, text = "claim", "…,"
        elif about and not ours and (_NO_SUBJECT.match(clause) or (
                about == "claim" and _BARE.match(clause) and not NEGATION.search(clause))):
            text = "…,"
        else:
            about = "name" if _SUBJECT.match(clause) and not ours else None
            text = re.sub(rf"^,? (?:and|{_CONJ}),? ", " ", text, flags=re.I) if out and out[-1] == "…," else text
        out.append(text)
    return "".join(out)


def classify_own(text: str, own: set[str], page_level: int = 3, fn=classify) -> dict[str, tuple[str | None, str | None]]:
    """classify_per_cve, metnin kendi CVE'leri dışındaki açıkları da anabildiği kaynaklar için: yabancı CVE'ye ait beyan
    ("CVE-B, which was exploited in the wild") kendi CVE'lerimize yazılmaz. CVE anmayan cümle ve
    yabancı CVE'ye ait olduğu açık olmayan her yan cümle `page_level` sınırıyla hepsi için geçerlidir."""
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
    slow = False     # uzun sürebilen kaynak: tarama motoru bekleyen bildirimleri ondan önce gönderir
    _idle = False    # collect() ağa hiç sormadıysa True: sonucu ağın çalıştığını göstermez (Scanner.round_failed)
    # Tam liste kaynağı bundan az kayıt verirse liste/biçim bozuk sayılır: durum 'warn', snapshot silmesi yapılmaz
    min_records = 0

    @property
    def evidence_sources(self) -> tuple[str, ...]:
        """Bu toplayıcının yazdığı kanıtların kaynak adları (kaynak tablosundaki kanıt sayısı). Kanıt yazmayan toplayıcı
        sınıf düzeyinde boş demet verir: sayı yerine "–" gösterilir."""
        return (self.name,)

    def disabled_reason(self) -> str | None:
        """Kaynak yapılandırılmamışsa (ör. token yok) açıklama döner."""
        return None

    def item_failed(self, what: str, exc: Exception, again: bool = False) -> bool:
        """Tek bir öğe (bülten sayfası, advisory JSON) okunamadı: logla, say, diğer öğelerle devam et.

        True dönerse hata kalıcıdır (404/410): öğe işlenmiş sayılabilir, her turda yeniden denenmez.
        Geçici hatalarda öğe sonraki turda yeniden denenir; kaynak o tur 'warn' durumuna geçer.
        again: daha önce okunmuş öğenin yenilenmesiydi; ETag yine kaydedilir, yeniden denemeyi çağıran izler.
        """
        status = getattr(getattr(exc, "response", None), "status_code", None)
        permanent = status in (404, 410)
        log.warning("%s: %s okunamadı (%s)%s", self.name, what, exc, " — atlanıyor" if permanent else "")
        if again and not permanent:
            self._warnings["bülten yeniden okunamadı, sonraki turda yeniden denenecek"] += 1
        elif not permanent:
            self._item_errors = getattr(self, "_item_errors", 0) + 1
        return permanent

    def fetch(self, url: str, **kw):
        """Koşullu GET: değişmemişse NotModified fırlatır."""
        return http.get_conditional(self._conn, url, self._pending, **kw)

    def claim_date(self, cve: str, url: str, doc_date: str | None, kind: str = "active",
                   confidence: str = "high") -> str | None:
        """Yeniden okunan (sonradan güncellenebilen) bültendeki beyanın tarihi.

        İlk çalıştırmada (geçmiş bültenler taranırken) ya da not zaten kayıtlıysa (boş tarihi doldurmak için):
        bültenin yayın tarihi. Sonraki turlarda yeni beliren ya da güçlenen (PoC iken sömürü, düşük güvenli iken yüksek)
        not: None, yani Heimdal'ın gördüğü gün; bültenler
        sık okunduğundan not son iki okuma arasında eklenmiştir (yeni bültende de yayın günüyle aynıdır).
        Sayfanın "son güncelleme" tarihi kullanılmaz: Android Mart bülteni Aralık'ta güncellenmiş görünür ama
        sömürü notu Mart'tan beri oradadır."""
        if not db.source_has_run(self._conn, self.name):
            return doc_date
        old = self._conn.execute("SELECT kind, confidence FROM evidence WHERE cve_id = ? AND source = ? AND url = ?",
                                 (cve, self.name, url)).fetchone()
        return doc_date if old and not db.outranks(kind, confidence, old) else None

    def collect(self):  # pragma: no cover - alt sınıfta
        raise NotImplementedError

    def summary(self, new: int) -> str:
        """Kaynak durum mesajının başı. Evidence yazmayan (bağlam) toplayıcılar kendi özetini verir."""
        return f"+{new} yeni evidence"

    def received(self, records) -> int:
        """Kaynağın verdiği kayıt sayısı (`min_records` ile karşılaştırılır). Kayıtları yazmadan önce eleyen toplayıcı
        elemeden önceki sayıyı döner."""
        return len(records)

    def before_dispatch(self, conn) -> None:
        """Tur ortasında, bildirimler gönderilmeden önce çağrılır; bildirimlerin metnini tamamlayan kaynak için kanca."""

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
        self._idle = False
        self._warnings = Counter()   # öğe başına diğer uyarılar: {açıklama: sayı}
        try:
            records = list(self.collect())
        except NotModified:
            status = db.set_source_unchanged(conn, self.name)
            conn.commit()
            return {"source": self.name, "status": status, "unchanged": True}
        except Exception as e:  # ağ/parse hatası: durumu kaydet, diğer kaynaklar devam etsin
            return self._failed(conn, e)

        try:
            result = self._store(conn, records, first_run)
            conn.commit()
        except Exception as e:  # yazma hatası: yarım tur kalmasın, sonraki kaynağın commit'i onu kalıcılaştırmasın
            return self._failed(conn, e)
        log.info("%s: %d kayıt, %d yeni evidence, %d olay", self.name, result["records"], result["new"],
                 result["events"])
        return result | {"idle": True} if self._idle else result

    def _failed(self, conn, e: Exception) -> dict:
        """Yazılanları geri alır, hatayı kaynak durumuna kaydeder. except bloğu içinden çağrılır."""
        conn.rollback()
        log.exception("%s başarısız", self.name)
        db.set_source_state(conn, self.name, "error", message=str(e)[:500])
        conn.commit()
        return {"source": self.name, "status": "error", "error": str(e)}

    def _add(self, conn, r: dict, first_run: bool) -> bool:
        """"undated": tarih veren kaynağın bu kaydında tarih yok. Görüldüğü gün yazılmaz (uydurma olur ve kaynak tarihi
        sonradan verince yerini doldurmasını engellerdi); boş kalır."""
        return db.add_evidence(conn, r["cve"], self.name, r["kind"], r.get("url", ""), r.get("detail"),
                               r.get("confidence", self.confidence), source_date=r.get("source_date"),
                               # "silent": eski beyan bugün yapılmadı
                               seen_is_date=not first_run and not r.get("silent") and not r.get("undated"))

    def _store(self, conn, records, first_run) -> dict:
        """Toplanan kayıtları yazar ve seviyeleri hesaplar; commit'i çağıran yapar.

        "silent" kayıtlar (yükseltmeden sonra yeniden okunan eski öğeler) en son ve ayrı hesaplanır: olay üretmezler,
        ama aynı turda aynı CVE'ye gelen gerçekten yeni kanıtın bildirimini de susturmazlar."""
        touched: set[str] = set()
        keep: set[tuple[str, str]] = set()
        new = 0
        for r in records:
            r["url"] = poctrust.evidence_url(r.get("url") or "")     # saklanan biçim: silme karşılaştırması onunla yapılır
            keep.add((r["cve"], r["url"]))
            if not r.get("silent") and self._add(conn, r, first_run):
                new += 1
                touched.add(r["cve"])
        status, note = "ok", ""
        count = self.received(records)
        short = count < self.min_records
        if short:
            status = "warn"
            note = f" · beklenenden az kayıt ({count} < {self.min_records}), biçim değişmiş olabilir: silme atlandı"
            log.warning("%s: %d kayıt, beklenen en az %d", self.name, count, self.min_records)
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
        for what, n in self._warnings.items():
            status = "warn"
            note += f" · {n} {what}"
        touched |= self.after_sync(conn, records)
        note = getattr(self, "_note", "") + note
        # İlk çalıştırmada (bootstrap) geçmiş kayıtlar için bildirim olayı üretme
        events = recompute(conn, touched, emit_events=not first_run, source=self.name)
        silent = [r["cve"] for r in records if r.get("silent") and self._add(conn, r, first_run)]
        recompute(conn, silent, emit_events=False, source=self.name)
        new += len(silent)
        refresh_speed(conn, touched | set(silent) | {r["cve"] for r in records if r.get("source_date")})
        # Okunamayan öğe varsa ETag kaydedilmez: yoksa sonraki tur 304 alır ve o öğe hiç yeniden denenmez
        if not self._item_errors:
            http.save_validators(conn, self._pending)
        db.set_source_state(conn, self.name, status, count=len(records), message=f"{self.summary(new)}{note}")
        return {"source": self.name, "status": status, "records": len(records), "new": new, "events": events}


class BulletinCollector(Collector):
    """Son bültenlerini her tur yeniden okuyan kaynak (Apple, Android).

    Yükseltmeden sonraki ilk başarılı tur eski bültenleri yeni kurallarla ve daha geniş pencereyle okur: orada bulunanlar
    yeni gelişme değildir, sessizce ve bültenin yayın tarihiyle yazılır. Kaynağın önceki son başarılı turundan sonra
    yayımlanan bülteni eski sürüm okumuş olamaz; o her zamanki gibi bildirilir. O tur okunamayan eski bültenler
    okunana kadar 'unread:<url>' işaretiyle beklenir."""

    FIRST_PASS = "first-pass:1"
    snapshot = False

    def run(self, conn):
        keys = {r[0] for r in conn.execute("SELECT item_key FROM feed_items WHERE source = ?", (self.name,))}
        row = conn.execute("SELECT substr(last_ok, 1, 10) FROM source_state WHERE source = ?", (self.name,)).fetchone()
        self._first_pass = self.FIRST_PASS not in keys
        self._waiting = {k.removeprefix("unread:") for k in keys if k.startswith("unread:")}
        # Bir gün pay: bülten Pasifik saatiyle tarihlenir, last_ok UTC'dir. İlk kurulumda boş: hiçbir bülten "eski" değildir
        self._since = str(date.fromisoformat(row[0]) - timedelta(days=1)) if row and row[0] else ""
        self._unread: set[str] = set()
        return super().run(conn)

    def _is_old(self, url: str, released: str | None) -> bool:
        """released yalnızca ay ("2026-12") olabilir: o zaman ay ay karşılaştırılır."""
        released = released or ""
        return url in self._waiting or (self._first_pass and released < self._since[:len(released) or None])

    def bulletin_failed(self, url: str, released: str | None, exc: Exception) -> None:
        if not self.item_failed(url, exc) and self._is_old(url, released):
            self._unread.add(url)

    def exploited(self, cve: str, url: str, released: str | None, detail: str) -> dict:
        """Bültendeki sömürü notunun kanıt kaydı."""
        old = self._is_old(url, released)
        return {"cve": cve, "kind": "active", "url": url, "detail": detail, "silent": old,
                "source_date": released if old else self.claim_date(cve, url, released)}

    def after_sync(self, conn, records) -> set[str]:
        conn.execute("DELETE FROM feed_items WHERE source = ? AND item_key LIKE 'unread:%'", (self.name,))
        conn.executemany("INSERT OR IGNORE INTO feed_items(source, item_key, seen_at) VALUES (?,?,?)",
                         [(self.name, k, db.now()) for k in (self.FIRST_PASS, *(f"unread:{u}" for u in self._unread))])
        return set()
