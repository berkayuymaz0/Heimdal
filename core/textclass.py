"""Vendor/haber metinlerinden exploitation durumu çıkarımı.

Cümle bazında çalışır: olumsuz cümleler ("not aware of any malicious use") atlanır,
böylece aynı metindeki "PoC mevcut ama aktif sömürü yok" doğru sınıflanır. Bir şeyi reddedip başka bir şeyi
bildiren cümle ("While X has not been exploited, Y is being exploited") yan cümlelerine ayrılarak değerlendirilir.

Bültenler yüzlerce KB olabildiği için kalıplardaki boşluklar sınırlıdır ({0,n}); sınırsız tekrar kullanılmaz.
"""
import html
import re
from bisect import bisect_left
from functools import cache

# Noktadan sonra boşluk bırakılmamış cümle de bölünür ("requests.This vulnerability"): yalnızca bilinen cümle
# başlangıçlarında, böylece sürüm numarası (7.4.12) ve alan adı (www.example.com) bölünmez.
_SENT = re.compile(r"(?<=[.!?])\s+|\n+"
                   r"|(?<=[^\s.][.!?])(?=(?:This|The|These|We|If|In|It|An?|At|Users|Customers)\s)")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)

_NOT = r"(?: not|n['’]t)"
_POC_NAME = r"(?:pocs?|proofs?[- ]of[- ]concept)"
# "has been", "is currently being", "are known to have been" … exploited
_IS_EXPLOITED = (r"(?:has|have|had|is|are|was|were) (?:(?:been|being|to|be|have|known|believed|reported|currently|yet|ever"
                 r"|actively|publicly) ){0,6}exploited")
# "none of …" ile "… exploited" arasındaki özne: başka bir yüklemi aşmaz ("Neither login nor a click is required, and it
# is being exploited" olumsuz değildir), yalnızca "that were fixed" gibi sıfat cümlesi olabilir
_SUBJECT_GAP = r"(?:(?:that|which) (?:is|are|was|were|has|have) |(?!(?:is|are|was|were|has|have|it|but)\b)[^\s;]+ ){1,12}?"

NEGATION = re.compile(
    r"\b(not aware|no (?:known|evidence|indications?|reports?|signs?)|unaware|has not (?:been )?(?:observed|seen|detected)"
    r"|have not (?:been )?(?:observed|seen|detected)|is not being exploited|not been exploited"
    r"|not currently aware|no active exploitation|exploited:\s*no|no (?:known |confirmed )?attacks?"
    # "No (malicious/public) exploitation has been reported", "no exploit exists in the wild"
    r"|no (?:\w+ ){0,2}exploit(?:s|ation)?"
    # "is not exploited", "has not yet been exploited", "hasn't been exploited"
    r"|not (?:yet )?(?:been )?(?:actively )?exploited|no pocs?"
    r"|(?:is|are) not (?:yet )?(?:publicly )?(?:available|released|published)"
    # "has never been exploited", "exploitation has never been observed"
    r"|never (?:been |being )?(?:known to (?:be|have been) )?(?:actively |publicly )?exploited"
    r"|never been (?:observed|seen|detected|reported) (?:\w+ ){0,3}exploited"
    r"|exploitation (?:\S+ ){0,6}(?:has|have) (?:not (?:yet )?|never )been (?:observed|seen|detected|reported|confirmed)"
    # "none of these have been exploited", "neither CVE-A nor CVE-B is being exploited"
    rf"|(?:none of|neither) {_SUBJECT_GAP}{_IS_EXPLOITED}|yet to be (?:actively )?exploited"
    # "nobody has reported this being exploited", "no instances of active exploitation"
    r"|(?:nobody|no one|no customers?) (?:has|have|is|are) (?:\S+ ){0,4}exploit(?:ed|ation)"
    r"|no (?:\w+ ){0,2}(?:instances?|cases?|incidents?) of (?:\w+ ){0,3}exploitation"
    # "has not received any reports", "do not have any evidence", "haven't seen", "aren't aware"
    rf"|(?:has|have|had){_NOT} (?:yet )?received (?:any )?(?:\w+ ){{0,2}}"
    r"(?:reports?|evidence|indications?|information (?:indicating|suggesting|that|of))"
    rf"|(?:do|does|did){_NOT} (?:currently |yet )?have (?:any )?(?:\w+ )?(?:evidence|indications?|reports?|knowledge)"
    rf"|(?:has|have|had){_NOT} (?:yet |currently )?(?:been )?(?:observed|seen|detected|made aware)"
    rf"|(?:has|have|had){_NOT} (?:yet )?(?:identified|found|confirmed) (?:\w+ ){{0,5}}(?:exploitation|exploited)"
    rf"|did{_NOT} (?:observe|see)|(?:is|are|was|were)n['’]t (?:currently |yet )?aware"
    rf"|exploits? (?:\S+ ){{0,12}}?(?:do|does){_NOT} exist)\b"
    # "has not, to date, been exploited", "isn't currently being exploited", "not known to have been exploited"
    r"|(?:\bnot|n['’]t),?(?: (?:yet|currently|to date|at this time|known to|believed to|have|been|being|be|actively"
    r"|publicly),?){0,6} exploited\b"
    # CERT-FR (Fransızca)
    r"|\bn['’](?:a|ont|avait|avaient) pas (?:encore |actuellement |à ce jour )?connaissance|\bne pas avoir connaissance"
    r"|\baucune (?:exploitation|preuve)|\baucun cas d['’](?:exploitation|attaque)|\bpas d['’]exploitation"
    # "n'est pas activement exploitée", "ne semble pas être exploitée", "n'a, à ce jour, pas été exploitée"
    r"|\bpas (?:(?:encore|actuellement|à ce jour|été|être|avoir|activement) ){0,5}exploitée?s?\b"
    r"|\bpas (?:encore |actuellement )?l['’]objet d['’](?:une )?exploitation",
    re.I,
)

ACTIVE = re.compile(
    r"(exploited in the wild|in[- ]the[- ]wild exploitation|actively exploited|active(?:ly)? exploitation"
    r"|exploitation detected|exploited:\s*yes|under active attack|zero[- ]day attacks?"
    r"|exploited as a zero[- ]day|exploited (?:in|by) (?:attacks|threat actors|hackers|ransomware)"
    r"|aware of (?:\w+ ){0,6}(?:attacks|exploitation|exploit attempts|attempted exploitation|malicious (?:use|activity))"
    r"|(?:observed|seen|detected) (?:\w+ ){0,4}(?:exploitation|being exploited|exploited)"
    r"|has been exploited|have been exploited|being exploited|was exploited|were exploited"
    # JPCERT/CERT: "attacks exploiting this vulnerability have been observed", "confirmed attacks exploiting"
    r"|attacks? exploiting (?:[\w.-]+ ){0,4}(?:ha(?:ve|s) been|were|was) (?:observed|confirmed|reported|detected)"
    r"|confirmed (?:\w+ ){0,3}attacks? exploiting"
    # Juniper/CISA ICS: "malicious exploitation has been reported" (olumsuz hali NEGATION'da elenir)
    r"|exploitation (?:[\w-]+ ){0,5}(?:has|have) been reported"
    # "Exploitation in the wild has been observed", "exploitation has already occurred". Laboratuvar sonucu ve koşul
    # cümlesi sayılmaz (_NOT_IN_THE_WILD); "has been observed to require …" bir gözlem değil, açıklamadır
    r"|(?P<observed>exploitation (?:[\w-]+ ){0,6}(?:(?:has|have) (?:(?:already|now|also|since|recently) )?been|was|were)"
    r" (?:observed|confirmed|detected|seen)\b(?! to (?!occur|take place))"
    r"|exploitation (?:[\w-]+ ){0,6}(?:has|have) (?:(?:already|now|also|since|recently) )?occurred"
    r"|\b(?:attackers|threat actors|hackers) are (?:(?:now|currently|actively|already|also|still) ){0,2}exploiting)"
    # Chrome: "an exploit for CVE-… exists in the wild", "exploits for CVE-A and CVE-B exist in the wild"
    r"|exploits? (?:for (?:\S+ ){1,12}?)?exists? in the wild"
    # Android: "may be under limited, targeted exploitation"
    r"|limited,? targeted exploitation"
    # CERT-FR (Fransızca)
    r"|activement exploité|(?:ont|a) été exploité|exploitations? (?:actives?|constatées?)"
    r"|connaissance d['’](?:une |des )?(?:exploitations?|compromissions?)|compromissions? dans lesquelles)",
    re.I,
)

POC = re.compile(
    r"(proof[- ]of[- ]concept|\bpoc\b|exploit code (?:is |has been )?(?:publicly )?(?:available|released|published)"
    r"|public(?:ly available)? exploits?\b|exploit (?:is |has been )?(?:publicly )?(?:released|published|available)"
    r"|preuves? de concept|codes? d['’]exploitation publics?)",
    re.I,
)


# İddia olmayan ama resmî yalanlama da sayılmayan cümleler: `classify` atlar, `denial` kullanmaz.
# "Exploitation Unlikely" tek başına yer almaz: MSRC'nin "Exploited:Yes;…:Exploitation Unlikely" satırı bir beyandır.
NOT_A_CLAIM = re.compile(
    r"\bpwn2own\b"
    r"|\bunlikely (?:\S+ ){0,10}?exploit|\bexploitation (?:is|remains|seems|appears) (?:\w+ )?unlikely"
    r"|\b(?:cannot|can not|can['’]t) be (?:\w+ ){0,3}exploited"
    r"|\b(?:anticipe(?:nt)?|anticipates?) (?:\S+ ){0,5}?(?:[dl]['’])?exploit"
    rf"|\b(?:do|does|did){_NOT} (?:believe|think) (?:\S+ ){{0,6}}exploited"
    r"|\bexploitation (?:\S+ ){0,4}(?:could not|cannot) be confirmed"
    r"|\bwithout (?:any )?(?:\w+ )?(?:evidence|indications?|reports?|signs?) of\b"
    rf"|\bno (?:\w+ ){{0,3}}{_POC_NAME}\b"
    rf"|\b{_POC_NAME} (?:\w+ ){{0,4}}(?:has|have|is|are|was|were){_NOT} (?:(?:yet|been|publicly|currently) ){{0,3}}"
    r"(?:published|released|available|public|disclosed)\b", re.I)

# Vendor ve CERT metinlerinde de sömürü beyanı olmayan varsayım/önleme ifadeleri: "to prevent active exploitation",
# "risk of active exploitation", "likely to be actively exploited", "protect against zero-day attacks". "may"/"might"
# burada yoktur: Android'in "may be under limited, targeted exploitation" ve Apple'ın "may have been exploited" notları
# resmî sömürü beyanıdır. Yalnızca kendi yan cümlesinde geçerlidir: "This flaw, which could allow RCE, is being
# actively exploited" bir beyandır.
HYPOTHETICAL = re.compile(
    r"\b(?:prevent(?:s|ing)?|risk of|likely to|expected to|in order to|protect(?:s|ing)? (?:\w+ )?against|could|would)\b",
    re.I)
# Sömürü ifadesinden önce geliyorsa araya yan cümle girse de geçerli olan koşullar ("If the vulnerability was exploited").
# CERT-FR: "… sans faire mention de son exploitation active" (bülten sömürüden söz etmiyor)
CONDITION = re.compile(r"\b(?:if|whether)\b|\bsans (?:faire )?mention", re.I)
_PREVENTION = re.compile(r"prevent|protect|risk", re.I)
_SEPARATOR = re.compile(r"[,;:]|\b(?:and|but|which|that)\b", re.I)
_FINITE = re.compile(r"\b(?:is|are|was|were|has|have|had|est|sont|a|ont)\b", re.I)
_FINITE_AFTER = re.compile(r"(?: in the wild)?(?: of \S+(?: \S+)?)? (?:is|are|was|were|has|have)\b", re.I)

# "Exploitation has been confirmed" kalıbının sömürü beyanı olmadığı bağlamlar: laboratuvar/araştırma ve koşul
_NOT_IN_THE_WILD = re.compile(
    r"\blaborator(?:y|ies)\b|\b(?:in|our|a|the|internal) labs?\b|\btest(?:ing)? environments?\b|\b(?:in|during) (?:our |internal )?testing\b"
    r"|\bcontrolled (?:environment|conditions)\b"
    rf"|\b(?:with|using|via|through) (?:\w+ ){{0,3}}{_POC_NAME}\b"
    r"|\bsuccessful exploitation (?:\S+ ){0,8}?confirmed (?:on|against|with|using|for)\b"
    r"|\b(?:once|unless|until) (?:\S+ ){0,12}?exploitation\b"
    r"|\b(?:when|signs|indicators|look for|check for|verify|determine|assume) (?:\S+ ){0,3}?"
    r"(?:exploitation|attackers|threat actors|hackers)\b", re.I)

# Haber metinlerinde iddia sayılmayan belirsiz ifadeler (VulnRadar verification.py'den uyarlandı).
# Yalnızca düşük güvenli haber kaynaklarında kullanılır: vendor bültenlerinde "may be under limited, targeted
# exploitation" (Android) resmî bir sömürü beyanıdır ve E3 sayılır.
HEDGE = re.compile(
    r"\?|\b(?:may|might|could|would|reportedly|allegedly|alleged|suspected(?:ly)?|potential(?:ly)?|possibl[ey]"
    r"|unconfirmed|not (?:yet )?confirmed|according to|claims?|claimed|if|whether|rumou?red)\b", re.I)

# Resmî kaynağın sömürüyü reddettiği cümlede sömürüye dair bir kelime olmalı ("no known workaround" yalanlama değildir)
_EXPLOITATION_TERM = re.compile(
    r"exploitation|exploited|malicious (?:use|activity|exploitation)|\battacks?\b|in the wild"
    r"|exploitée?s?|compromissions?", re.I)
# Yalnızca PoC/exploit kodunun yokluğu ("no known public exploit code") sömürü yalanlaması değildir
_ONLY_CODE = re.compile(r"\bno (?:\w+ ){0,2}exploits?(?: code)?\b", re.I)
_BEYOND_CODE = re.compile(r"wild|exploitation|exploited|malicious|attack", re.I)
# Kodun ya da yamanın yokluğu ("patches are not available", "no PoC") da sömürü yalanlaması değildir
_AVAILABILITY = re.compile(r"no pocs?|.*(?:available|released|published)", re.I)
# "limited, targeted" kısıtlı bir sömürü beyanıdır; olumsuz sözcük içerse de yalanlama sayılmaz
_LIMITED = re.compile(r"\b(?:limited|targeted)\b", re.I)
# Düzeltme: önceki sömürü bilgisinin yanlış olduğu açıklaması
CORRECTION = re.compile(
    r"\b(?:reports? of (?:active |in[- ]the[- ]wild )?exploitation (?:were|was|are|is) (?:incorrect|false|inaccurate|erroneous)"
    r"|false reports? of (?:active )?exploitation"
    r"|(?:incorrectly|erroneously|mistakenly) (?:stated|reported|listed|marked|indicated|flagged)(?: as| that)?"
    r" (?:\w+ ){0,4}(?:being )?(?:actively )?exploited"
    r"|(?:updated|corrected|revised) to (?:indicate|reflect|state) (?:that )?(?:there (?:is|are|has been) )?no (?:known )?"
    r"(?:active )?exploitation)\b", re.I)


# ---- Bir şeyi reddedip başka bir şeyi bildiren cümleler ----
# Yanlış ayırma yalanlamayı E3'e çevirir ("no evidence, however, that this has been exploited"). Bu yüzden cümle ancak
# iki taraf da kendi başına tam bir yan cümleyse ve aralarında karşıtlık varsa ayrılır; değilse bütünü olumsuz sayılır.
_CONTRAST = r"(?:but|while|whereas|although|though|however|mais|alors que|tandis que)"
_CLAUSE = re.compile(rf"(?<=[,;])\s+|\s(?={_CONTRAST}\b)"
                     # "A patch is not available and the flaw is being exploited", "exploited at Pwn2Own and is now …"
                     r"|(?:(?<=available)|(?<=released)|(?<=published)|(?<=pwn2own))\s+(?=and\b)", re.I)
_HAS_CONTRAST = re.compile(rf"\b{_CONTRAST}\b|;", re.I)
_STARTS_CONTRAST = re.compile(rf"{_CONTRAST}\b", re.I)
_STARTS_AND = re.compile(r"and\b", re.I)
_CONTINUES_LIST = re.compile(r"(?:or|nor|ou|ni)\b", re.I)
# Reddedilen tarafın tam olduğunu gösteren sözcükler ("While X has not been exploited", "A patch is not available")
_COMPLETE = re.compile(r"exploit|malicious|attack|attaque|compromis|available|released|published", re.I)
# Özne + çekimli fiil: "Y is being", "it has been"; "exploited in the wild" ya da "has been exploited" tek başına yetmez
_SUBJECT_VERB = re.compile(
    rf"(?:(?:{_CONTRAST}|and),? )?(?!(?:is|are|was|were|has|have|est|sont|a|ont)\b)\S+ (?:\S+ ){{0,15}}?"
    r"(?:is|are|was|were|has|have|est|sont|a|ont)\b", re.I)
_VERB_AFTER_AND = re.compile(r"and (?:is|are|was|were|has|have)\b", re.I)
# İddia tarafını şüpheli yapan sözcükler: yan cümle bağı, belirsizlik, başka/eski açıklardan söz etme
_DOUBTFUL = re.compile(
    r"(?<!aware )\bthat\b|\b(?:or|nor|any|if|whether|may|might|possibl[ey]|assume|suspect|believe|unclear|unknown"
    r"|other|another|similar|previous(?:ly)?|earlier|prior|past|last year|historically|autres?)\b", re.I)


def _is_barrier(s: str) -> bool:
    return bool(NEGATION.search(s) or NOT_A_CLAIM.search(s))


def _statements(sent: str) -> list[str]:
    """Cümleyi ayrı değerlendirilecek yan cümlelere böler; güvenle ayrılamıyorsa [cümle]."""
    if not _is_barrier(sent) or CORRECTION.search(sent):
        return [sent]
    parts = _CLAUSE.split(sent)
    if len(parts) == 1:
        return [sent]
    kinds, contrast = [], bool(_HAS_CONTRAST.search(sent))
    for i, part in enumerate(parts):
        if i and _CONTINUES_LIST.match(part):
            return [sent]
        kind = None
        if _is_barrier(part):
            if not _COMPLETE.search(part):
                return [sent]
            kind = "barrier"
        elif not _DOUBTFUL.search(part) and _active_match(part):
            after_pwn2own = i and "pwn2own" in parts[i - 1].lower() and _VERB_AFTER_AND.match(part)
            if _SUBJECT_VERB.match(part) or after_pwn2own:
                kind = "claim"
                contrast = contrast or bool(_STARTS_AND.match(part))
        kinds.append(kind)
    if not contrast or not {"barrier", "claim"} <= set(kinds):
        return [sent]
    # Belirsiz parçalar ("CVE-A," listesi, "according to X,") kendilerinden sonraki yan cümleye, yeni bir karşıtlık
    # başlıyorsa öncekine eklenir
    out, pending = [], []
    for part, kind in zip(parts, kinds):
        if pending and out and _STARTS_CONTRAST.match(part):
            out[-1], pending = " ".join([out[-1], *pending]), []
        pending.append(part)
        if kind:
            out.append(" ".join(pending))
            pending = []
    if pending:
        out[-1] = " ".join([out[-1], *pending])
    return out


def _active_match(s: str) -> re.Match | None:
    """Varsayım, önleme ya da laboratuvar bağlamında olmayan ilk sömürü ifadesi."""
    condition = CONDITION.search(s)
    hypo = separators = None
    for m in ACTIVE.finditer(s):
        if condition and condition.start() < m.start():
            return None
        if m.group("observed") and _NOT_IN_THE_WILD.search(s[max(0, m.start() - 200):m.end() + 200]):
            continue
        if hypo is None:
            hypo = [(h.start(), bool(_PREVENTION.match(h.group(0)))) for h in HYPOTHETICAL.finditer(s)]
            separators = [x.end() for x in _SEPARATOR.finditer(s)] if hypo else []
        i = bisect_left(hypo, (m.start(),))
        if not i:
            return m
        j = bisect_left(separators, m.start() + 1)
        # Varsayım ile sömürü ifadesi arasında yeni bir yan cümle başlamalı ve çekimli fiili olmalı; yoksa virgül yalnızca
        # bir listeyi ayırıyordur ("protect against malware, ransomware, and zero-day attacks")
        if j and separators[j - 1] > hypo[i - 1][0]:
            # "protect against vulnerabilities that are actively exploited" genel öğüttür, belirli bir beyan değil
            if hypo[i - 1][1] and s[separators[j - 1] - 4:separators[j - 1]].lower() == "that":
                continue
            start = max(separators[j - 1], m.start() - 300)
            if _FINITE.search(s, start, m.end()) or _FINITE_AFTER.match(s, m.end()):
                return m
    return None


def _only_code(s: str) -> bool:
    """Cümledeki olumsuzluk yalnızca exploit kodunun yokluğunu mu anlatıyor?"""
    last = None
    for last in _ONLY_CODE.finditer(s):
        pass
    return bool(last) and not _BEYOND_CODE.search(s, last.end())


def denial(text: str) -> tuple[str | None, str | None]:
    """Resmî metinde sömürünün reddi: ('correction' | 'denial' | None, kanıt cümlesi).

    'correction': "sömürü raporları yanlıştı" gibi açık düzeltme. 'denial': "sömürüden haberdar değiliz",
    "No known public exploitation … has been reported". Koşullu/soru cümleleri ve "limited, targeted"
    ifadeleri sayılmaz. Aynı metinde olumlu sömürü cümlesi varsa yalanlama yok sayılır.
    """
    found, snippet = None, None
    for sent in _SENT.split(text or ""):
        s = sent.strip()
        if not s:
            continue
        if CORRECTION.search(s):
            return "correction", _around(s, CORRECTION.search(s))
        if found or "?" in s or re.search(r"\b(?:if|whether)\b", s, re.I) or _LIMITED.search(s):
            continue
        for part in _statements(s):
            m = next((m for m in NEGATION.finditer(part) if not _AVAILABILITY.fullmatch(m.group(0))), None)
            if m and _EXPLOITATION_TERM.search(part) and not _only_code(part):
                found, snippet = "denial", _around(part, m)
                break
    if found and classify(text)[0] == "active":
        return None, None
    return found, snippet


def classify(text: str, hedge: bool = False) -> tuple[str | None, str | None]:
    """('active' | 'poc' | None, kanıt cümlesi). hedge=True: belirsiz cümleler (haberler) atlanır."""
    best, snippet = None, None
    for sent in _SENT.split(text or ""):
        sent = sent.strip()
        if not sent or (hedge and HEDGE.search(sent)):
            continue
        for s in _statements(sent):
            # Düzeltme cümlesi ("reports of active exploitation were incorrect") olumlu sömürü beyanı değildir
            if _is_barrier(s) or CORRECTION.search(s):
                continue
            m = _active_match(s)
            if m:
                return "active", _around(s, m)
            # Varsayım cümlesinde sömürü beyanı yok; PoC beyanı ("could be used with the public PoC") yine sayılır
            m = POC.search(s) if best is None else None
            if m:
                best, snippet = "poc", _around(s, m)
    return best, snippet


def _around(s: str, m: re.Match, width: int = 130) -> str:
    """Eşleşen ifadenin çevresindeki metin (uzun cümlelerde kanıtı görünür tutar)."""
    if len(s) <= 2 * width + len(m.group(0)):
        return s
    start, end = max(0, m.start() - width), min(len(s), m.end() + width)
    return ("…" if start else "") + s[start:end].strip() + ("…" if end < len(s) else "")


def strip_html(s: str) -> str:
    s = re.sub(r"<[^>]+>", " ", s or "")
    s = html.unescape(s).replace("’", "'").replace("‘", "'")
    return re.sub(r"\s+", " ", s).strip()


# Tek bir zafiyeti gösteren ifade ("this vulnerability", "cette vulnérabilité"); cümledeki CVE'leri gösteren zamir
_THIS_ONE = re.compile(r"\b(?:this|cette) (?:\w+ )?(?:vulnerability|flaw|issue|bug|vulnérabilité|faille)\b", re.I)
_PRONOUN = re.compile(r"\b(?:it|they|this|these|cette|ces|elles?)\b", re.I)


def _named(sent: str) -> set[str]:
    return {m.upper() for m in _CVE.findall(sent)}


def _split_results(sent: str, parts: list[str], cves: set[str], everyone: set[str], fn) -> list[tuple[tuple, set[str]]]:
    """Yan cümlelerine ayrılmış cümlede her sonucun hangi CVE'ler için geçerli olduğu: [(sonuç, CVE'ler)].

    Yan cümle CVE adı vermiyorsa: zamir kullanıyorsa ya da diğer taraf sömürüyle ilgili değilse ("A patch is not
    available, but …") cümlede adı geçenler, o da yoksa `everyone`. "While CVE-A has not been exploited, the second
    vulnerability is" gibi hangi CVE olduğu bilinmeyen iddia yazılmaz."""
    whole, out = fn(sent)[0], []
    about_exploitation = any(_is_barrier(p) and _EXPLOITATION_TERM.search(p) for p in parts)
    for part in parts:
        r = fn(part)
        # Cümlenin bütününde belirsizlik varsa (haber: "according to …") yan cümlesi de iddia sayılmaz
        if not r[0] or (r[0] == "active" and whole != "active"):
            continue
        mentioned = _named(part)
        named = mentioned & cves
        if not mentioned and (len(cves) == 1 or not about_exploitation or _PRONOUN.search(part)):
            named = _named(sent) & cves or everyone
        out.append((r, named))
    return out


def classify_per_cve(text: str, cves: set[str], max_page_level: int = 3,
                     fn=classify) -> dict[str, tuple[str | None, str | None]]:
    """Birden çok CVE içeren metinde her CVE'yi kendi çevresine göre sınıflar.

    En fazla `max_page_level` CVE varsa (tek konulu uyarı) sömürü cümlesi CVE adı vermiyorsa hepsi için,
    CVE adı veriyorsa yalnızca adı geçenler için geçerlidir ("Fortinet, CVE-A'nın sömürüldüğünü belirtiyor"
    cümlesi aynı bildirimdeki CVE-B'yi işaretlemez).
    "Bu zafiyet" diyen cümle, önceki cümle tek bir CVE anıyorsa yalnızca onun için geçerlidir. `max_page_level=99`
    "tek konulu bülten" demektir.
    Daha fazlaysa (ör. aylık güncelleme özeti) yalnızca CVE'nin geçtiği cümle ile bir önceki cümleye bakılır; böylece "aşağıdakiler sömürüldü" listesi dışındaki CVE'ler işaretlenmez.
    """
    rank = {"active": 2, "correction": 2, "poc": 1, "denial": 1, None: 0}
    upper = {c.upper() for c in cves}
    if len(cves) <= max_page_level:
        out = {c: (None, None) for c in cves}
        prev_named = set()
        for sent in _SENT.split(text or ""):
            if not sent.strip():
                continue
            named = _named(sent)
            everyone = prev_named if len(prev_named) == 1 and prev_named <= upper and _THIS_ONE.search(sent) else upper
            prev_named = named
            parts = _statements(sent)
            results = ([(fn(sent), named & upper or everyone)] if len(parts) == 1
                       else _split_results(sent, parts, upper, everyone, fn))
            for r, targets in results:
                for c in cves:
                    if c.upper() in targets and rank.get(r[0], 0) > rank.get(out[c][0], 0):
                        out[c] = r
        return out
    sents = [x.strip() for x in _SENT.split(text or "") if x.strip()]
    # Aynı uzun cümle onlarca CVE için yeniden sınıflanmasın
    judge = cache(fn)
    split = cache(_statements)
    split_results = cache(lambda sent: _split_results(sent, split(sent), upper, set(), fn))
    out = {}
    for c in cves:
        hit = (None, None)
        for i, sent in enumerate(sents):
            if c.lower() in sent.lower():
                # Önceki cümle + CVE'nin cümlesi: "aşağıdakiler sömürüldü:" başlığı listeden önce gelir;
                # sonraki cümleye bakılmaz (yoksa başlıktan önceki CVE'ler de işaretlenirdi).
                # Önceki cümle başka CVE'leri adıyla sayıyorsa o cümle bu CVE için sayılmaz
                # ("CVE-A sömürülüyor. CVE-B: DoS." -> CVE-B işaretlenmez).
                prev = sents[i - 1] if i else ""
                prev_named = _named(prev)
                use_prev = prev and (not prev_named or c.upper() in prev_named)
                if len(split(sent)) == 1:
                    r = judge(f"{prev} {sent}" if use_prev else sent)
                else:
                    r = max((r for r, targets in split_results(sent) if c.upper() in targets),
                            key=lambda r: rank[r[0]], default=(None, None))
                if r[0] in ("active", "correction") or (r[0] and not hit[0]):
                    hit = r
                if hit[0] in ("active", "correction"):
                    break
        out[c] = hit
    return out
