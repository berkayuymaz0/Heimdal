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

# "hasn't been patched" gibi sömürüyle ilgisiz kullanımlar olumsuz sayılmaz
_UNRELATED = (r"(?! (?:\w+ly )?(?:patched|fixed|assigned|addressed|resolved|remediated|mitigated|upgraded|updated(?! to)"
              r"|scored|rated|analy[sz]ed)\b)")
# "has not been publicly disclosed or actively exploited", "has not been any active exploitation": aradaki sözcükler yeni
# bir yükleme ya da yan cümleye geçmez
_NOT_BEEN = (rf"(?:has|have|had){_NOT} (?:yet |currently )?been{_UNRELATED}"
             r"(?: (?!(?:is|are|was|were|has|have|and|but|while)\b)[^\s,;]+){0,8}? (?:exploit(?:ed|ation)|attacks?)")

NEGATION = re.compile(
    r"\b(not aware|no (?:known|evidence|indications?|reports?|signs?)|unaware|has not (?:been )?(?:observed|seen|detected)"
    r"|have not (?:been )?(?:observed|seen|detected)|is not being exploited|not been exploited"
    r"|not currently aware|no active exploitation|exploited(?: in the wild)?:\s*no|no (?:known |confirmed )?attacks?"
    # "No (malicious/public) exploitation has been reported", "no exploit exists in the wild"
    r"|no (?:\w+ ){0,2}exploit(?:s|ation)?"
    # "is not exploited", "has not yet been exploited", "hasn't been any active exploitation"
    r"|not (?:yet )?(?:been )?(?:actively )?exploited|no pocs?"
    rf"|{_NOT_BEEN}|(?:has|have)n['’]t (?:yet )?been{_UNRELATED}"
    r"|(?:is|are) not (?:yet )?(?:publicly )?(?:available|released|published)"
    # "has never been exploited", "exploitation has never been observed", "exploitation hasn't yet been confirmed"
    r"|never (?:been |being )?(?:known to (?:be|have been) )?(?:actively |publicly )?exploited"
    r"|never been (?:observed|seen|detected|reported) (?:\w+ ){0,3}exploited"
    rf"|exploitation (?:\S+ ){{0,6}}(?:has|have)(?:{_NOT}| never) (?:yet )?been (?:\w+ly )?"
    r"(?:observed|seen|detected|reported|confirmed|verified|established)"
    # "none of these have been exploited", "none were exploited", "neither CVE-A nor CVE-B is being exploited"
    rf"|(?:none of|neither) {_SUBJECT_GAP}{_IS_EXPLOITED}|none {_IS_EXPLOITED}|yet to be (?:actively )?exploited"
    rf"|neither {_SUBJECT_GAP}(?:has|have|had) (?:seen|observed|detected) (?:\w+ ){{0,3}}exploitation"
    r"|nor (?:has|have|is|are|was|were) (?:\S+ ){1,4}?(?:been |being )?(?:actively )?exploited"
    # "nobody has reported this being exploited", "no instances of active exploitation"
    r"|(?:nobody|no one|no customers?) (?:has|have|is|are) (?:\S+ ){0,4}exploit(?:ed|ation)"
    r"|no (?:\w+ ){0,2}(?:instances?|cases?|incidents?) of (?:\w+ ){0,3}exploitation"
    # "has not received any reports", "do not have any evidence", "haven't seen", "aren't aware"
    rf"|(?:has|have|had){_NOT} (?:yet )?received (?:any )?(?:\w+ ){{0,2}}"
    r"(?:reports?|evidence|indications?|information (?:indicating|suggesting|that|of))"
    rf"|(?:do|does|did){_NOT} (?:currently |yet )?have (?:any )?(?:\w+ )?(?:evidence|indications?|reports?|knowledge)"
    rf"|(?:has|have|had){_NOT} (?:yet |currently )?(?:been )?(?:observed|seen|detected|made aware)"
    rf"|(?:has|have|had){_NOT} (?:yet )?(?:identified|found|confirmed) (?:\w+ ){{0,5}}"
    r"(?:exploitation|exploited|attacks? exploiting)"
    rf"|did{_NOT} (?:observe|see)|(?:is|are|was|were)n['’]t (?:currently |yet )?aware"
    rf"|exploits? (?:\S+ ){{0,12}}?(?:do|does){_NOT} exist)\b"
    # "has not, to date, been exploited", "isn't currently being exploited", "not known to have been exploited"
    # ("can not be exploited" bir özelliktir, yalanlama değil: NOT_A_CLAIM)
    r"|(?:\bnot|n['’]t),?(?: (?:yet|currently|to date|at this time|known to be|believed to be|known to|believed to|have"
    r"|been|being|actively|publicly),?){0,6} exploited\b"
    # CERT-FR (Fransızca)
    r"|\bn['’](?:a|ont|avait|avaient) pas (?:encore |actuellement |à ce jour )?connaissance|\bne pas avoir connaissance"
    r"|\baucune (?:exploitation|preuve)|\baucun cas d['’](?:exploitation|attaque)|\bpas d['’]exploitation"
    # "n'est pas activement exploitée", "ne semble pas être exploitée", "n'a, à ce jour, pas été exploitée"
    r"|\b(?:pas|n['’](?:a|ont) jamais) (?:(?:encore|actuellement|à ce jour|été|être|avoir|activement) ){0,5}exploitée?s?\b"
    r"|\bexploitation (?:active )?n['’]a (?:pas |jamais )(?:encore )?été (?:confirmée|observée|constatée|signalée|détectée)"
    r"|\bn['’](?:a|ont) pas (?:encore )?confirmé\b[^.]{0,80}?exploit"
    r"|\bpas (?:encore |actuellement )?l['’]objet d['’](?:une )?exploitation",
    re.I,
)

# Bültenin konusu olan açığı gösteren ifade: "it", "this critical vulnerability", "CVE-…". "Attackers are exploiting weak
# passwords", "this class of bug", "similar flaws" belirli bir açığı göstermez
_FLAW_NOUN = r"(?:vulnerabilit(?:y|ies)|flaws?|issues?|bugs?|weakness(?:es)?|zero[- ]days?|exploits?|vulnérabilités?|failles?)"
_THIS_FLAW = (r"(?:(?:it|they|them|elles?)\b|CVE-\d"
              rf"|(?:this|these|the|both|cette|ces|la|les) (?:(?!of\b)[\w-]+ ){{0,3}}?{_FLAW_NOUN}\b)")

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
    # "Exploitation in the wild has been observed", "exploitation has already occurred", "attackers are exploiting":
    # yalnızca gerçek saldırı gözlemi sayılır, araştırma sonucu sayılmaz (_is_real_observation)
    r"|(?P<observed>exploitation (?:[\w-]+ ){0,6}(?:has (?:(?:already|now|also|since|recently) )?been|was)"
    r" (?:observed|confirmed|detected|seen)\b(?! (?:as|to (?!occur|take place)))"
    r"|exploitation (?:attempts|activity) (?:[\w-]+ ){0,5}(?:have (?:(?:already|now|also|since|recently) )?been|were)"
    r" (?:observed|detected|seen)\b"
    r"|exploitation (?:[\w-]+ ){0,6}has (?:(?:already|now|also|since|recently) )?occurred"
    r"|\b(?:attackers|threat actors|hackers) are (?:(?:now|currently|actively|already|also|still) ){0,2}exploiting"
    rf"(?= {_THIS_FLAW}))"
    # Chrome: "an exploit for CVE-… exists in the wild", "exploits for CVE-A and CVE-B exist in the wild"
    r"|exploits? (?:for (?:\S+ |(?:both|this|these|the|CVE-\S+) (?:\S+ ){0,11}?))?exists? in the wild"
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
    r"\bunlikely (?:\S+ ){0,10}?exploit|\bexploitation (?:of (?:\S+ ){1,6}?)?(?:is|remains|seems|appears) (?:\w+ )?unlikely"
    r"|\bexploitation (?:in the wild |of (?:\S+ ){1,4}?)?(?:is|was)(?: not|n['’]t) (?:currently |yet )?(?:known|expected|anticipated)"
    r"|\bconsider\w* (?:\w+ ){0,3}exploitation (?:to be )?unlikely"
    r"|\b(?:cannot|can not|can['’]t) be (?:\w+ ){0,3}exploited"
    r"|\b(?:anticipe(?:nt)?|anticipates?) (?:\S+ ){0,5}?(?:[dl]['’])?exploit"
    # "artık sömürülmüyor" daha önce sömürüldüğünü söyler; yalanlama değildir
    r"|\bn(?:['’]est|e sont) plus (?:activement )?exploitée?s?\b"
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
CONDITION = re.compile(r"\b(?:if|whether)\b|\bsans (?:faire )?mention"
                       r"|\b(?:si (?:la|le|les|l['’]|cette|ces|une?|elles?)|s['’]ils?)\b", re.I)
_PREVENTION = re.compile(r"prevent|protect|risk", re.I)
# "that" ve virgülsüz "which" varsayımı bitirmez ("could chain bugs that were exploited in the wild"); "and" yalnızca
# aynı özneyle sürüyorsa bitirir ("could allow RCE and is being exploited")
_SEPARATOR = re.compile(r"[,;:]|\bbut\b|\band(?= (?:is|are|was|were|has|have)\b)", re.I)
_FINITE = re.compile(r"\b(?:is|are|was|were|has|have|had|est|sont|a|ont)\b", re.I)
_FINITE_AFTER = re.compile(r"(?: in the wild)?(?: of \S+(?: \S+)?)? (?:is|are|was|were|has|have)\b", re.I)

# "Exploitation has been observed/confirmed" kalıbının gerçek saldırı bildirmediği bağlamlar
_CONDITIONAL = re.compile(
    r"\b(?:once|unless|until|possib\w+|likely|as though|as if|assum\w+|suspect\w*|believ\w+|when|signs|indicators"
    r"|look for|check for|verify|determine) (?:\S+ ){0,12}?(?:exploitation|attackers|threat actors|hackers)\b", re.I)
_RESEARCH = re.compile(
    r"\blab(?:s|orator(?:y|ies))?\b|\btest(?:s|ed|ing)?\b|\bresearch(?:ers?)?\b|\bour team\b|\breproduc|\bworking exploit"
    rf"|\b{_POC_NAME}\b|\bcontrolled (?:environment|conditions)\b|\bsimulat|\bdemo"
    r"|\b(?:ways?|methods?|techniques?) of (?:\w+ ){0,2}exploitation\b", re.I)
_WILD = re.compile(r"\b(?:in[- ]the[- ]wild|real[- ]world)\b", re.I)
_WILD_AFTER = re.compile(r"[^,;]{0,40}(?<!not )\bin the wild\b", re.I)
_CLAUSE_END = re.compile(r"\s*(?:[.!;]|$)")
_FOR_SOMETHING_ELSE = re.compile(r"(?: in the wild)? (?:for|against|with|in|of) (?:other|another|similar|related|older|previous)\b", re.I)
# "exploitation of this vulnerability", "of CVE-…"; "of other flaws", "of VPN devices" bu açığı anlatmaz
_OF_SOMETHING_ELSE = re.compile(r"exploitation of (?!it\b|this\b|these\b|the\b|both\b|CVE-)", re.I)
_AT_PWN2OWN = re.compile(r"\b(?:at|during) pwn2own\b", re.I)
# "exploited (together with two others,) at Pwn2Own"
_EXPLOITED_AT_PWN2OWN = re.compile(r"(?: (?!wild\b|demonstrated\b|shown\b)\S+|,){0,6} (?:at|during) pwn2own\b", re.I)
_REAL_ATTACK = re.compile(r"wild|activ|attack|ransomware|threat actors", re.I)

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
# Sömürünün reddi olmayan olumsuzluklar: kodun ya da yamanın yokluğu ("patches are not available", "no PoC"), neyin
# olmadığı belirsiz "hasn't been", "has not been able to confirm …", "has not been updated to reflect …"
_NOT_A_DENIAL = re.compile(r"no pocs?|.*(?:available|released|published)|.*n['’]t (?:yet )?been"
                           r"|.*been (?:able|updated)\b.*", re.I)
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


# ---- Bir şeyi reddedip (ya da varsayıp) başka bir şeyi bildiren cümleler ----
# Yanlış ayırma yalanlamayı E3'e çevirir ("no evidence, however, that this has been exploited"). Bu yüzden cümle ancak
# iki taraf da kendi başına tam bir yan cümleyse ve aralarında karşıtlık varsa ayrılır; değilse bütünü olumsuz sayılır.
_CONTRAST = r"(?:but|while|whereas|although|though|however|mais|alors que|tandis que)"
_VERB = r"(?:is|are|was|were|has|have|est|sont|a|ont)"
_CLAUSE = re.compile(rf"(?<=[,;])\s+|\s(?={_CONTRAST}\b)"
                     # "A patch is not available and the flaw is being exploited"
                     r"|(?:(?<=available)|(?<=released)|(?<=published))\s+(?=and\b)", re.I)
_HAS_CONTRAST = re.compile(rf"\b{_CONTRAST}\b|;", re.I)
_STARTS_CONTRAST = re.compile(rf"{_CONTRAST}\b", re.I)
_STARTS_AND = re.compile(r"and\b", re.I)
_CONTINUES_LIST = re.compile(r"(?:or|nor|ou|ni)\b", re.I)
# Olumsuz tarafın tam bir yan cümle olduğunu gösteren sözcükler ("None of CVE-A," ya da "We have no evidence," tam değildir)
_COMPLETE = re.compile(rf"\b{_VERB}\b|\bexists?\b|n['’]t\b|exploit|malicious|attack|attaque|compromis", re.I)
_OPEN_ENDED = re.compile(r"\b(?:evidence|indications?|reports?|signs?|proof|confirmation|information|aware|preuve),?\s*$", re.I)
# "there is no evidence of this", "not aware of any such activity", "no known impact on our products": reddedilen,
# cümledeki iddianın kendisidir
_REFERS_BACK = re.compile(r"\bsuch\b|\bno (?:known )?impact on\b"
                         r"|\b(?:of|for|about|confirm\w*|support\w*) (?:this|that|it|these|them)\s*[.;,]?\s*$", re.I)
# Olumsuzluk ya da varsayımdan ayrılan iddia, bu açığı açıkça anmalıdır: "Y is being", "it has been", "the flaw was",
# "Acme is aware of active exploitation", "active exploitation has been", "attackers are exploiting the flaw".
# "VPN devices are being exploited" ya da "Citrix Bleed was exploited" bu bülteni anlatmayabilir
_LEAD = rf"\s*(?:(?:{_CONTRAST}|and|now|today),? )*"
_ABOUT_THIS_FLAW = re.compile(
    rf"{_LEAD}(?:{_THIS_FLAW}|(?:(?:active|widespread|limited|in[- ]the[- ]wild) )?exploitation\b"
    r"|(?:[\w./-]+ ){1,5}?(?:is|are|became) (?:(?:also|now|currently) )?aware (?:of|that)\b"
    r"|(?:attackers|threat actors|hackers) are\b)", re.I)
# Öznesi önceki yan cümlede kalan devam: "This flaw could allow RCE and is being exploited"
_SAME_SUBJECT = re.compile(r"\s*(?:(?:and|but) )?(?:is|are|was|were|has|have|may have)\b", re.I)
_SHARES_SUBJECT = re.compile(r"(?:[,;]|\band|\bbut|\bwhich)\s*$", re.I)
_WHICH = re.compile(r"\s*which\b", re.I)
_ENDS_WITH_THIS_FLAW = re.compile(rf"(?:{_THIS_FLAW}|CVE-[\d-]+)\s*,$", re.I)
# İddiayı şüpheli yapan sözcükler: başkasının sözü, belirsizlik, başka/eski açıklar
_DOUBTFUL_WORDS = (r"or|nor|any|if|whether|possib\w+|assum\w+|suspect\w*|believ\w+|unclear|unknown|as though|claim(?:s|ed)?"
                   r"|alleg\w+|rumou?rs?|reports?|reportedly|suggest\w*|according to|others?|another|similar|related|previous(?:ly)?"
                   r"|earlier|older|prior|past|last (?:week|month|year)|historically|autres?"
                   r"|labs?|laborator\w+|tests?|testing")
_DOUBTFUL = re.compile(rf"(?<!aware )\bthat\b|\b(?:{_DOUBTFUL_WORDS})\b", re.I)
_DOUBTFUL_OR_MAY = re.compile(rf"{_DOUBTFUL.pattern}|\b(?:may|might)\b", re.I)
_EARLIER = re.compile(r"\b(?:previously|in the past|last (?:week|month|year)|historically)\b", re.I)
_PAST = re.compile(r"\b(?:was|were)\b", re.I)
_NOW = re.compile(r"\b(?:now|since)\b", re.I)


def _is_barrier(s: str) -> bool:
    return bool(NEGATION.search(s) or NOT_A_CLAIM.search(s))


def _denies_exploitation(s: str) -> bool:
    """Olumsuz yan cümle sömürüyü mü (ya da "no evidence of this" ile cümledeki iddiayı mı) reddediyor?"""
    return bool(_REFERS_BACK.search(s)) or bool(_EXPLOITATION_TERM.search(s)) and not _only_code(s)


def _named(s: str) -> set[str]:
    return {m.upper() for m in _CVE.findall(s)}


def _outweighs(claims: list[str], denials: list[tuple[int, str]], first_claim: int) -> bool:
    """Sömürünün reddedildiği cümlede iddia ayrı bir şeyi mi anlatıyor?

    Ya iki taraf da ayrı CVE'leri adıyla anar ve iddia bugünü anlatır ("While A has not been exploited, B is being
    exploited") ya da durum sonradan değişmiştir ("No exploitation was known at release, but it is now being exploited").
    "Last month's bug was exploited, but this vulnerability has not been" gibi karşılaştırmalarda yalanlama geçerlidir."""
    for i, denied in denials:
        for claim in claims:
            a, b = _named(claim), _named(denied)
            separate = a and b and not a & b and not _PAST.search(claim)
            changed = i < first_claim and _NOW.search(claim) and a <= b
            if not (separate or changed):
                return False
    return True


def _statements(sent: str) -> list[str]:
    """Cümleyi ayrı değerlendirilecek yan cümlelere böler; güvenle ayrılamıyorsa [cümle]."""
    negative = _is_barrier(sent)
    # Varsayım cümlesi yalnızca birden çok CVE anıyorsa ayrılır ("A could allow RCE, and B has been exploited")
    if CORRECTION.search(sent) or not (negative or (HYPOTHETICAL.search(sent) and len(_named(sent)) > 1)):
        return [sent]
    parts = _CLAUSE.split(sent)
    if len(parts) == 1:
        return [sent]
    contrast = bool(_HAS_CONTRAST.search(sent))
    # Belirsiz parçalar ("CVE-A," listesi, "according to X,") kendilerinden sonraki yan cümleye, yeni bir karşıtlık
    # başlıyorsa öncekine eklenir
    units, kinds, pending = [], [], []
    for i, part in enumerate(parts):
        if i and _CONTINUES_LIST.match(part):
            return [sent]
        if pending and units and _STARTS_CONTRAST.match(part):
            units[-1], pending = " ".join([units[-1], *pending]), []
        pending.append(part)
        kind = None
        if _is_barrier(part):
            if not _COMPLETE.search(part) or _OPEN_ENDED.search(part):
                return [sent]
            kind = "barrier"
        elif _ABOUT_THIS_FLAW.match(part) and _active_match(part) and not _DOUBTFUL_OR_MAY.search(" ".join(pending)):
            kind = "claim"
        elif HYPOTHETICAL.search(part):
            kind = "hypothesis"
        if kind:
            contrast = contrast or bool(i and _STARTS_AND.match(part))
            units.append(" ".join(pending))
            kinds.append(kind)
            pending = []
    if pending and units:
        units[-1] = " ".join([units[-1], *pending])
    claims = [u for u, k in zip(units, kinds) if k == "claim"]
    if not contrast or not claims or len(claims) == len(units):
        return [sent]
    if negative:
        denials = [(i, u) for i, (u, k) in enumerate(zip(units, kinds)) if k == "barrier" and _denies_exploitation(u)]
        return units if _outweighs(claims, denials, kinds.index("claim")) else [sent]
    return units if all(_named(c) for c in claims) else [sent]


def _is_real_observation(s: str, m: re.Match) -> bool:
    """ "Exploitation has been observed/confirmed" gerçek saldırıyı mı, araştırma sonucunu ya da olasılığı mı anlatıyor?"""
    if (_CONDITIONAL.search(s, max(0, m.start() - 200), m.end()) or _OF_SOMETHING_ELSE.match(m.group(0))
            or _DOUBTFUL.search(m.group(0)) or _FOR_SOMETHING_ELSE.match(s, m.end())):
        return False
    if _WILD.search(m.group(0)) or _WILD.match(s[max(0, m.start() - 11):m.start()].strip()) or _WILD_AFTER.match(s, m.end()):
        return True
    if _RESEARCH.search(s, max(0, m.start() - 200), m.end() + 200):
        return False
    # "confirmed" araştırmacıların doğrulaması için de kullanılır: yalnızca yalın hâli sayılır
    if m.group(0).lower().endswith("confirmed"):
        return (" has " in m.group(0).lower() and bool(_CLAUSE_END.match(s, m.end()))
                and not s[:m.start()].lower().endswith("successful "))
    return True


def _is_pwn2own(s: str, m: re.Match) -> bool:
    return bool(_EXPLOITED_AT_PWN2OWN.match(s, m.end())
                or not _REAL_ATTACK.search(s, m.start(), m.end() + 15) and _AT_PWN2OWN.search(s))


def _active_match(s: str) -> re.Match | None:
    """Varsayım, önleme ya da araştırma bağlamında olmayan ilk sömürü ifadesi."""
    condition = CONDITION.search(s)
    pwn2own = "pwn2own" in s.lower()
    hypo = None
    for m in ACTIVE.finditer(s):
        if condition and condition.start() < m.start():
            return None
        if m.group("observed") and not _is_real_observation(s, m) or pwn2own and _is_pwn2own(s, m):
            continue
        if hypo is None:
            hypo = list(HYPOTHETICAL.finditer(s))
            if not hypo:
                return m
            hypo_starts = [h.start() for h in hypo]
            separators = [x.end() for x in _SEPARATOR.finditer(s)]
            named = _CVE.findall(s)
            several = len({c.upper() for c in named}) > 1
        i, j = bisect_left(hypo_starts, m.start()), bisect_left(separators, m.start() + 1)
        clause = separators[j - 1] if j else 0
        # Birden çok CVE anan cümlede iddianın hangisine ait olduğu belirsizdir (ayrılabilenleri _statements ayırır)
        if several or i and clause < hypo_starts[i - 1]:
            continue
        start = max(clause, m.start() - 300)
        # Tek CVE yalnızca iddiada geçiyorsa varsayım başka bir açığı anlatıyor olabilir ("The flaw could allow RCE, and
        # CVE-… has been exploited"); "CVE-… is being exploited and could allow RCE" ise tek öznelidir
        if len(named) == 1 and _CVE.search(s, start, m.end()) and (i or not _SHARES_SUBJECT.search(
                s[max(0, hypo_starts[0] - 20):hypo_starts[0]])):
            continue
        if _tells_of_this_flaw(s, start, m, hypo[i - 1] if i else None):
            return m
    return None


def _tells_of_this_flaw(s: str, start: int, m: re.Match, hypothesis: re.Match | None) -> bool:
    """Varsayım içeren cümlede `start`'ta başlayan yan cümle bültenin açığının sömürüldüğünü açıkça söylüyor mu?

    `hypothesis`: iddiadan önceki varsayım. Ondan sonra çekimli fiilli yeni bir yan cümle başlamalıdır; yoksa virgül
    yalnızca bir listeyi ayırıyordur ("protect against malware, ransomware, and zero-day attacks")."""
    if hypothesis and not (_FINITE.search(s, start, m.end()) or _FINITE_AFTER.match(s, m.end())):
        return False
    if hypothesis and _WHICH.match(s, start):
        # "protect against this flaw, which has been exploited"; "could be chained with X, which has been exploited" ise
        # başka bir açığı gösterebilir
        about = _PREVENTION.match(hypothesis.group(0)) and _ENDS_WITH_THIS_FLAW.search(s[max(0, start - 100):start])
    else:
        about = _ABOUT_THIS_FLAW.match(s, start) or _SAME_SUBJECT.match(s, start)
    return bool(about) and not _DOUBTFUL.search(s, start, m.end()) and not _EARLIER.search(s, m.end(), m.end() + 60)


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
            m = next((m for m in NEGATION.finditer(part) if not _NOT_A_DENIAL.fullmatch(m.group(0))), None)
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


def _split_results(sent: str, parts: list[str], cves: set[str], everyone: set[str], fn) -> list[tuple[tuple, set[str]]]:
    """Yan cümlelerine ayrılmış cümlede her sonucun hangi CVE'ler için geçerli olduğu: [(sonuç, CVE'ler)].

    Yan cümle CVE adı vermiyorsa: zamir kullanıyorsa ya da diğer taraf sömürüyle ilgili değilse ("A patch is not
    available, but …") cümlede adı geçenler, o da yoksa `everyone`. "While CVE-A has not been exploited, the second
    vulnerability is" gibi hangi CVE olduğu bilinmeyen iddia yazılmaz."""
    whole, out = fn(sent)[0], []
    about_exploitation = any(_is_barrier(p) and _denies_exploitation(p) for p in parts)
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
