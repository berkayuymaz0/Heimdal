"""Vendor/haber metinlerinden exploitation durumu çıkarımı.

Cümle bazında çalışır: olumsuz cümleler ("not aware of any malicious use") atlanır,
böylece aynı metindeki "PoC mevcut ama aktif sömürü yok" doğru sınıflanır. Bir şeyi reddedip başka bir şeyi
bildiren cümle ("While X has not been exploited, Y is being exploited") yan cümlelerine ayrılarak değerlendirilir.

Bültenler yüzlerce KB olabildiği için kalıplardaki boşluklar sınırlıdır ({0,n}); sınırsız tekrar kullanılmaz.
"""
import html
import re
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

# Bültenin konusu olan açık, kapalı liste: "it", "CVE-…", "this critical vulnerability", "the zero-day vulnerability".
# "the SharePoint flaw", "the vulnerability in Citrix", "similar flaws" başka bir açık olabilir
_VERB = r"(?:is|are|was|were|has|have|had|may have|est|sont|ont|a)"
_FLAW_NOUN = r"(?:vulnerabilit(?:y|ies)|flaws?|issues?|bugs?|zero[- ]days?|gadget|vulnérabilités?|failles?)"
_THIS_FLAW = (r"(?:(?:it|they|both|all|elles?)\b|CVE-\d{4}-\d+"
              rf"|(?:this|these|cette|ces) (?:(?!of\b)[\w-]+ ){{0,3}}?{_FLAW_NOUN}\b"
              rf"|(?:the|la|les) (?:(?:zero-day|critical|security|same|actively exploited) ){{0,2}}{_FLAW_NOUN}"
              rf"(?: \(?CVE-[\d-]+\)?)?(?=\s*(?:[.,;]|$)| (?:{_VERB}|now|in the wild|in attacks)\b))")

# "has not been …" yalnızca sömürünün kendisinden söz ediyorsa yalanlamadır; "has not" ile "hasn't" aynı kalıpları kullanır.
_UNRELATED = (r"(?! (?:\w+ly )?(?:patched|fixed|assigned|addressed|resolved|remediated|mitigated|upgraded|updated(?! to)"
              r"|scored|rated|analy[sz]ed|identified)\b)")
_HAS_NOT_BEEN = rf"(?:has|have|had){_NOT} (?:yet )?been"
# Sıfatlar edat, fiil ya da belirteç aşmaz: "publicly reported attacks" olur, "a fix for the attacks" olmaz
_PREP = r"of|by|behind|for|from|with|during|in|on|to|after|against|under|through|via|despite|about"
_ADJ = (rf"(?:(?!(?:{_PREP}|at|before|as|since|ransomware|phishing|ddos|the|this|that|these|those|which|who|whose|and|but|is"
        r"|are|was|were|has|have|had|(?!ongoing)\w+ing)(?![\w-]))[\w'’-]+ )")
_FLAW = (rf"(?:(?:it|they|(?:any|either|both|all|none) of (?:these|them|those)|(?:this|these|the|any|either|any of (?:these|the))"
         rf" (?:[\w-]+ ){{0,3}}?{_FLAW_NOUN}(?: (?:in|affecting)(?: [\w.-]+){{1,4}}?)?)(?: \(?CVE-[\d-]+\)?)?"
         r"|CVE-[\d-]+(?:,? (?:(?:and|or) )?CVE-[\d-]+)*)")
# Sömürünün kendisi: "active exploitation", "verified reports of attacks", "evidence that this vulnerability has been exploited"
_ATTACK_NOUN = (r"(?:exploitation|(?:exploit|exploitation) attempts?|malicious (?:use|activity)|exploits?(?= in the wild)"
                r"|attacks?(?! (?:surface|vectors?|complexity|paths?|chains?)\b))\b")
_ATTACK = rf"(?:{_ADJ}{{1,4}}?(?:or|and) )?{_ADJ}{{0,4}}?{_ATTACK_NOUN}"
_FLAW_EXPLOITED = (rf"(?:(?:{_FLAW}|this|these|(?:any )?(?:customers?|users|systems|devices))"
                   rf" (?:being (?:\w+ly )?exploited|{_IS_EXPLOITED})"
                   r"|(?:attackers|threat actors|hackers|anyone) (?:(?:are|is) )?(?:\w+ly )?exploiting)")
_REPORTS_OF = (r"(?:reports?|claims?|evidence|signs?|cases?|instances?|incidents?|indications?|indicators?|confirmation)"
               r"(?: from [\w-]+(?: [\w-]+){0,2}?)? (?:of|about|regarding|involving|that|(?:to )?(?:suggest|indicat|show)\w*(?: that)?)")
_EXPLOITING = rf"(?:{_ATTACK}|{_ADJ}{{0,4}}?{_REPORTS_OF} (?:{_ATTACK}|{_FLAW_EXPLOITED}))"
_AGAINST = rf"(?: (?:against|on|targeting|affecting|impacting|involving|in) (?!{_FLAW}|the wild\b)\S+)"
_TOLD = r"(?:made aware|notified|informed|alerted|advised|told|contacted)"
_NOT_BEEN = (
    # "there have not been any reports of this vulnerability being exploited", "it has not been confirmed that …"
    rf"(?:there {_HAS_NOT_BEEN}|it {_HAS_NOT_BEEN} (?:\w+ly )?(?:observed|reported|confirmed|verified|established) that"
    # Kaynağın kendi bilgisi; "customers have not been notified of attacks" yalanlama değildir (_NOT_A_DENIAL)
    rf"|(?:(?:we (?:has|have|had)|(?:vendor|company|manufacturer|team|(?-i:[A-Z])[\w.&-]*) (?:has|had)){_NOT} (?:yet )?been"
    rf"|{_HAS_NOT_BEEN}) {_TOLD} (?:of|about|to|that)) (?:{_EXPLOITING}|{_FLAW_EXPLOITED}){_AGAINST}?"
    rf"|{_HAS_NOT_BEEN} (?:(?:\w+ly )?(?:disclosed|known|reported|weaponized) (?:or|nor) (?:\w+ ){{0,2}}?(?:exploited|used in attacks)"
    r"|(?:\w+ly )?(?:reported|confirmed|known|observed|identified) (?:to (?:be|have been)|as)(?: being)? (?:\w+ly )?exploited"
    r"|(?:\w+ly (?:(?:or|and) )?){0,2}exploited"
    r"|(?:able to (?:\w+ly )?(?:confirm|identify|verify|determine|establish|find|observe|detect|reproduce|substantiate|rule out)"
    r"|updated to (?:reflect|indicate|mention)) (?:[\w-]+ ){0,4}?(?:exploitation|exploited|attacks?)"
    r"|(?:listed|flagged|marked) as (?:being )?(?:\w+ly )?exploited)"
    rf"|(?:it|they|CVE-[\d-]+|{_FLAW_NOUN}) {_HAS_NOT_BEEN} (?:\w+ly )?"
    r"(?:identified (?:as being )?)?(?:subject to|(?:leveraged |used )?in|(?:linked|tied) to)"
    r" (?:(?:any|active|confirmed|known|public|malicious|successful|in-the-wild|zero-day) ){0,3}(?:exploitation|attacks?)")
# "active exploitation of this flaw (is suspected but) has not been confirmed" yalanlamadır. `governed`: sömürü başka bir adın
# tümlecidir ("the group behind the active exploitation has not been identified"); _negations bu eşleşmeyi saymaz
_QUALIFIER = (r"(?:(?:active|ongoing|recent|known|in-the-wild|real-world|zero-day|mass|initial|first|malicious|public|possible"
              r"|potential|\w+(?:ly|ed|ful|spread)) )")
_GOVERNS = (rf"(?:{_PREP}|regarding|concerning|involving|surrounding|following|causing|driving|conducting|running|launching"
            r"|performing|to (?:achieve|gain|perform|conduct|launch|enable|trigger|start|detect|prevent)|(?:who|which) \w+)")
_NEW_SUBJECT = r"(?:is|are|was|were|has|have|had|it|but|that|which|who|where|and (?:the|its|their|an?|no))"
_EXPLOITATION_NOT_SEEN = (
    rf"(?<![\w-])(?:{_REPORTS_OF} (?:{_FLAW_EXPLOITED}|{_QUALIFIER}{{0,3}}{_ATTACK_NOUN})"
    rf"|(?P<governed>{_GOVERNS} (?:the |this |these |an? |its |their )?{_QUALIFIER}{{0,3}}"
    rf"|(?:the|these|those) {_QUALIFIER}{{0,3}}(?=attack)|(?:ransomware|phishing|ddos) )?{_ATTACK_NOUN})"
    r"(?: activity)?(?: \([^()]{1,60}\))?(?:,? (?:or|of|in|by|against|on|from|to|at|using|via|with|targeting|exploiting"
    rf"|leveraging|involving|(?:associated|linked|tied) (?:with|to)|related)\b(?: (?!{_NEW_SUBJECT}\b)[^\s;]+){{1,8}}?)?,?"
    r"(?: (?:is|are|was|were|has been|have been|remains?|exists?)"
    r"(?: (?!confirmed|verified|observed|detected|seen|ongoing|occurring|underway)[\w-]+){0,3}?,? (?:but|and|yet|though|although)"
    rf"(?: it| they)?)? (?:has|have|had)(?:{_NOT}| never) (?:yet )?been (?:\w+ly )?"
    r"(?:observed|seen|detected|reported|confirmed|verified|established|identified|found|documented|disclosed)\b")

NEGATION = re.compile(
    r"\b(not aware|no (?:known|evidence|indications?|reports?|signs?)|unaware|not currently aware|no pocs?"
    r"|exploited(?: in the wild)?:\s*no|no (?:known |confirmed )?attacks?"
    # "No (malicious/public) exploitation has been reported", "no exploit exists in the wild"
    r"|no (?:\w+ ){0,2}exploit(?:s|ation)?"
    rf"|{_NOT_BEEN}"
    r"|(?:is|are) not (?:yet )?(?:publicly )?(?:available|released|published)"
    r"|never (?:been |being )?(?:known to (?:be|have been) |(?:observed|seen|detected|reported) (?:\w+ ){0,3})?"
    r"(?:actively |publicly )?exploited"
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
    rf"|exploits? (?:\S+ ){{0,12}}?(?:do|does){_NOT} exist"
    # Belirli biçimlerden hiçbiri tutmazsa genel "hasn't been": cümle iddia sayılmaz, yalanlama da değildir
    rf"|(?:has|have)n['’]t (?:yet )?been{_UNRELATED})\b"
    rf"|{_EXPLOITATION_NOT_SEEN}"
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
    # Chrome: "an exploit for CVE-… exists in the wild", "exploits for CVE-A and CVE-B exist in the wild"
    r"|exploits? (?:for (?:\S+ |(?:both|this|these|CVE-\S+) (?:\S+ ){0,11}?))?exists? in the wild"
    # Android: "may be under limited, targeted exploitation"
    r"|limited,? targeted exploitation"
    # CERT-FR (Fransızca)
    r"|activement exploité|(?:ont|a) été exploité|exploitations? (?:actives?|constatées?)"
    r"|connaissance d['’](?:une |des )?(?:exploitations?|compromissions?)|compromissions? dans lesquelles)",
    re.I,
)

# Tek başına yetmeyen kalıplar: araştırma sonucunu da anlatabilir, yalnızca _real_attack kabul ederse sayılır
OBSERVED = re.compile(
    r"exploitation (?:[\w-]+ ){0,6}(?:has (?:(?:already|now|also|since|recently) )?(?:been|occurred)|was)\b"
    r"(?:(?<=occurred)| (?:observed|confirmed|detected|seen)\b)"
    r"|exploitation (?:attempts|activity) (?:[\w-]+ ){0,5}(?:have (?:\w+ )?been|were) (?:observed|detected|seen)\b(?! to (?!occur))"
    r"|\b(?:attackers|threat actors|hackers) are (?:(?:now|currently|actively|already|also|still) ){0,2}exploiting\b", re.I)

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
# resmî sömürü beyanıdır. Bu ifadeleri içeren cümlede yalnızca _real_attack'ın kabul ettiği yan cümle sayılır: "This flaw,
# which could allow RCE, is being actively exploited" bir beyandır.
HYPOTHETICAL = re.compile(
    r"\b(?:prevent(?:s|ing)?|risk of|likely to|expected to|in order to|protect(?:s|ing)? (?:\w+ )?against|could|would)\b",
    re.I)
# Sömürü ifadesinden önce geliyorsa araya yan cümle girse de geçerli olan koşullar ("If the vulnerability was exploited").
# CERT-FR: "… sans faire mention de son exploitation active" (bülten sömürüden söz etmiyor)
CONDITION = re.compile(r"\b(?:if|whether)\b|\bsans (?:faire )?mention"
                       r"|\b(?:si (?:la|le|les|l['’]|cette|ces|une?|elles?)|s['’]ils?)\b", re.I)

# ---- _real_attack: yan cümle bu açığa yönelik gerçek bir saldırıyı mı anlatıyor? ----
_CONTRAST = r"(?:but|while|whereas|although|though|however|mais|alors que|tandis que)"
_CLAUSE = re.compile(rf"(?<=[,;:])\s+|\s(?={_CONTRAST}\b)|\s(?=and (?:{_VERB}|it|they|this|these|the|there|no)\b)"
                     # "A patch is not available and the flaw is being exploited"
                     r"|(?:(?<=available)|(?<=released)|(?<=published)|(?<=poc))\s+(?=and\b)"
                     # "… in the wild (attacks on banks have not been reported)", "… - attacks have not been reported"
                     rf"|\s(?=(?:[(–—-]|and )[^()–—,;]{{0,200}}?{_NOT} (?:yet )?been\b)", re.I)
_PREDICATE = re.compile(r"\b(?:is|are|was|were|has|have|had|could|would|may|can|exists?|est|sont|ont|a été)\b|n['’]t\b", re.I)
_LEAD = rf"\s*(?:(?:{_CONTRAST}|and|now|today),? )*"
_SUBJECT = re.compile(
    rf"{_LEAD}(?:{_THIS_FLAW}|(?:attackers|threat actors|hackers) are (?:\w+ ){{0,2}}exploiting {_THIS_FLAW}"
    # "Acme is aware of active exploitation (of this issue)"
    r"|(?:[\w./-]+ ){1,5}?(?:is|are|became) (?:(?:also|now|currently) )?aware of (?:[\w-]+ ){0,2}(?:exploitation|attacks)"
    rf"(?: in the wild)?(?: of {_THIS_FLAW}|\s*(?:[.,;]|$)))", re.I)
_CONTINUES = re.compile(rf"(?:(?:and|but) )?{_VERB}\b", re.I)          # öznesi önceki yan cümlede: "and is being exploited"
_COULD = re.compile(r"(?:(?:and|but|which) )?(?:could|would)\b", re.I)
_WHICH = re.compile(r"which\b", re.I)
_PROTECT_AGAINST_THIS = re.compile(rf"\b(?:protect|prevent)\w* (?:\w+ )?{_THIS_FLAW}\s*,\s*$", re.I)
# "exploitation (of this flaw) has been observed": gerçek saldırı işareti ister; işaretsiz yalnızca yalın hâli sayılır
_EXPLOITATION = re.compile(rf"{_LEAD}(?:[\w-]+ ){{0,3}}?exploitation\b(?! of (?!{_THIS_FLAW}))", re.I)
# Gözlemciler kapalı listedir ve yalnızca "observed/detected/seen" için geçerlidir: "confirmed by Rapid7" bir deneme olabilir
_ATTACK_SIGN = re.compile(
    r"(?<!not )\bin[- ]the[- ]wild\b|\breal[- ]world (?:exploitation|attacks?)\b|\bactive(?:ly)? (?:exploitation|exploited|attacks?)\b"
    r"|\bin (?:\w+ )?attacks\b|\bexploitation (?:attempts?|activity|evidence)\b"
    r"|\b(?:observed|detected|seen)\b[^,;]{0,60}?\b(?:honeypots?|by (?:the )?(?:Shadowserver|GreyNoise|CISA|Mandiant"
    r"|(?:JP|US-|UA)?CERT(?:[/-]\w+)?|(?:\w+ ){0,3}threat intelligence))\b", re.I)
_BARE_EXPLOITATION = re.compile(
    rf"{_LEAD}exploitation (?:of {_THIS_FLAW} )?(?:has (?:already )?(?:been \w+|occurred)|(?:has been|was) \w+"
    r" (?:since|in|on) (?:(?:\d{1,2}|early|mid|late)[ -])?(?:january|february|march|april|may|june|july|august|september|october|november|december"
    r"|\d{4})(?: \d{4})?)\s*[.!;]?\s*$", re.I)
# Yan cümlenin hiçbir yerinde geçmemesi gerekenler: araştırma, başka/eski açık, söylenti ve olasılık
_NOT_REAL = re.compile(
    r"(?<!aware )\bthat\b|\b(?:labs?|laborator\w+|test\w*|research\w*|reproduc\w+|simulat\w+|demo\w*|audit\w*|assessments?"
    r"|analys\w+|tools?|scanners?|teams?|red-team\w*|reporters?|finders?|pentest\w*|penetration|pocs?|proofs?|controlled"
    r"|others?|another|autres?|similar|related|previous(?:ly)?|earlier|older|prior|past|last (?:week|month|year)|historically"
    r"|or|nor|any|if|whether|possib\w+|assum\w+|suspect\w*|believ\w+|unclear|unknown|as though|claim(?:s|ed)?|alleg\w+"
    r"|rumou?rs?|reportedly|suggest\w*|according to|likely|once|might)\b", re.I)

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
# olmadığı belirsiz "hasn't been", "has not been able to confirm …", yalnızca yeni ya da
# bir kesime yönelik sömürünün reddi ("no further attacks"), başkasının haberi olmaması
_NOT_A_DENIAL = re.compile(r"no pocs?|.*(?:available|released|published)|.*n['’]t (?:yet )?been"
                           r"|.*been (?:able|updated|listed|flagged|marked)\b.*"
                           rf"|{_HAS_NOT_BEEN} {_TOLD}\b.*"
                           rf"|there {_HAS_NOT_BEEN} .*\b(?:further|additional|new|other|more|subsequent)\b.*"
                           rf"|there {_HAS_NOT_BEEN} .*{_AGAINST}", re.I)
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
_HAS_CONTRAST = re.compile(rf"\b{_CONTRAST}\b|;|\s[(–—-]", re.I)
_THAT = re.compile(r"\b(?:that|where|in which)\b", re.I)
_CONTINUES_LIST = re.compile(r"(?:or|nor|ou|ni)\b", re.I)
# Olumsuz tarafın tam bir yan cümle olduğunu gösteren sözcükler ("None of CVE-A," ya da "We have no evidence," tam değildir)
_COMPLETE = re.compile(rf"\b{_VERB}\b|\bexists?\b|n['’]t\b|exploit|malicious|attack|attaque|compromis", re.I)
_OPEN_ENDED = re.compile(r"\b(?:evidence|indications?|reports?|signs?|proof|confirmation|information|aware|preuve),?\s*$", re.I)
# "there is no evidence of this", "not aware of any such activity", "no known impact on our products": reddedilen,
# cümledeki iddianın kendisidir
_REFERS_BACK = re.compile(r"\bsuch\b|\bno (?:known )?impact on\b"
                         r"|\b(?:of|for|about|confirm\w*|support\w*) (?:this|that|it|these|them)\s*[.;,]?\s*$", re.I)
# İddiayla çelişen, bu yüzden ona yenilmeyen "not been": "it has not been exploited", "version 7 has not been exploited"
_NOT_BEEN_WORDS = re.compile(rf"(?:{_NOT}| never) (?:yet )?been\b", re.I)
_FLAW_NOT_EXPLOITED = re.compile(
    rf"\b(?:{_FLAW}|versions? [\w.]+) {_HAS_NOT_BEEN} (?:actively |publicly )?exploited\b(?! by\b)"
    rf"|{_NOT} (?:yet )?been (?:any )?(?:active )?exploitation of {_THIS_FLAW}", re.I)
_PAST = re.compile(r"\b(?:was|were)\b", re.I)
_NOW = re.compile(r"\b(?:now|since)\b", re.I)


def _negations(s: str):
    return (m for m in NEGATION.finditer(s) if not m["governed"])


def _is_barrier(s: str) -> bool:
    return bool(next(_negations(s), None) or NOT_A_CLAIM.search(s))


def _denies_exploitation(s: str) -> bool:
    """Olumsuz yan cümle sömürüyü mü (ya da "no evidence of this" ile cümledeki iddiayı mı) reddediyor?"""
    return bool(_REFERS_BACK.search(s) or _denial_match(s)
                or NOT_A_CLAIM.search(s) and _EXPLOITATION_TERM.search(s) and not _only_code(s))


def _denial_match(s: str) -> re.Match | None:
    m = next((m for m in _negations(s) if not _NOT_A_DENIAL.fullmatch(m.group(0))), None)
    return m if m and _EXPLOITATION_TERM.search(s) and not _only_code(s) else None


def _named(s: str) -> set[str]:
    return {m.upper() for m in _CVE.findall(s)}


def _outweighs(claims: list[str], denials: list[tuple[int, str]], first_claim: int) -> bool:
    """Sömürünün reddedildiği cümlede iddia geçerli kalıyor mu?

    Taraflar ayrı CVE'leri anar ve iddia bugünü anlatırsa ("While A has not been exploited, B is being exploited"), durum
    sonradan değişmişse ("No exploitation was known at release, but it is now being exploited") ya da reddeden taraf açığın
    kendisinden değil, sömürünün kapsamından söz eden bir "not been" ise ("widespread attacks have not been reported")."""
    for i, denied in denials:
        b = _named(denied)
        not_been = (all(_NOT_BEEN_WORDS.search(m.group(0)) for m in _negations(denied))
                    and not any(p.search(denied) for p in (_REFERS_BACK, NOT_A_CLAIM, _FLAW_NOT_EXPLOITED)))
        for claim, a in ((c, _named(c)) for c in claims):
            separate = a and b and not a & b and not _PAST.search(claim)
            changed = i < first_claim and _NOW.search(claim) and a <= b
            if not (separate or changed or not_been and (a & b or not (a and b))):
                return False
    return True


def _clauses(s: str) -> list[tuple[int, int]]:
    cuts = [0, *(m.end() for m in _CLAUSE.finditer(s)), len(s)]
    return list(zip(cuts, cuts[1:]))


def _real_attack(s: str, spans: list[tuple[int, int]], i: int, after_barrier: bool = False) -> re.Match | None:
    """`i`. yan cümle bu açığın gerçek saldırıda sömürüldüğünü açıkça söylüyorsa sömürü ifadesi.

    Kendi başına sömürü beyanı sayılmayan her cümle (varsayım, olumsuzluk, "exploitation has been observed") yalnızca
    buradan geçerek iddia olabilir. Özne kapalı listededir; dışlayan sözcükler bütün yan cümlede ve ona bağlı yüklemsiz
    parçalarda ("In our lab, …", "…, but only by researchers") aranır. `after_barrier`: önceki yan cümlelerden biri olumsuz;
    öznesi orada kalan devam ("no evidence that it was disclosed and has been exploited") kabul edilmez."""
    start, end = spans[i]
    m = ACTIVE.search(s, start, end) or OBSERVED.search(s, start, end)
    if not m or not _PREDICATE.search(s, start, end) or HYPOTHETICAL.search(s, start, m.start()) or _is_pwn2own(s, m):
        return None
    first, last = i, i
    while first and not _PREDICATE.search(s, *spans[first - 1]):
        first -= 1
    while last + 1 < len(spans) and not _PREDICATE.search(s, *spans[last + 1]):
        last += 1
    if _NOT_REAL.search(s, spans[first][0], spans[last][1]):
        return None
    if _EXPLOITATION.match(s, start, end):
        bare = end == len(s) and _BARE_EXPLOITATION.match(s, start, end) and not _NOT_REAL.search(s)
        return m if bare or _ATTACK_SIGN.search(s, start, end) else None
    if (_SUBJECT.match(s, start, end) or i and not after_barrier and _CONTINUES.match(s, start, end)
            or _WHICH.match(s, start, end) and _PROTECT_AGAINST_THIS.search(s, max(0, start - 100), start)):
        return m
    return None


def _statements(sent: str) -> list[str]:
    """Cümleyi ayrı değerlendirilecek yan cümlelere böler; güvenle ayrılamıyorsa [cümle]."""
    negative = _is_barrier(sent)
    # Varsayım cümlesi yalnızca birden çok CVE anıyorsa ayrılır ("A could allow RCE, and B has been exploited")
    if CORRECTION.search(sent) or not (negative or (HYPOTHETICAL.search(sent) and len(_named(sent)) > 1)):
        return [sent]
    spans = _clauses(sent)
    contrast = bool(_HAS_CONTRAST.search(sent))
    negations = [m.span() for m in _negations(sent)]
    condition, that = CONDITION.search(sent), _THAT.search(sent)
    # Belirsiz parçalar ("CVE-A," listesi, "according to X,") kendilerinden sonraki yan cümleye, yeni bir karşıtlık
    # başlıyorsa öncekine eklenir
    units, pending, after_barrier = [], None, False          # units: [başlangıç, bitiş, tür]
    for i, (a, b) in enumerate(spans):
        part = sent[a:b]
        if i and _CONTINUES_LIST.match(part):
            return [sent]
        if pending is not None and units and _HAS_CONTRAST.match(part):
            units[-1][1], pending = a, None
        pending = a if pending is None else pending
        kind = None
        if _is_barrier(part):
            if not _COMPLETE.search(part) or _OPEN_ENDED.search(part):
                return [sent]
            kind, after_barrier = "barrier", True
        elif (m := _real_attack(sent, spans, i, after_barrier)) and not (
                condition and condition.start() < m.start() or any(x < m.end() and m.start() < y for x, y in negations)):
            kind = "claim"
        elif HYPOTHETICAL.search(part):
            kind = "hypothesis"
        if kind:
            # "no evidence that data was stolen, and it has been exploited": "that" ikisini de kapsayabilir
            contrast = contrast or bool(i and part[:4].lower() == "and " and not (that and that.start() < a))
            units.append([pending, b, kind])
            pending = None
    if pending is not None and units:
        units[-1][1] = len(sent)
    kinds = [k for _, _, k in units]
    texts = [sent[a:b].strip() for a, b, _ in units]
    claims = [t for t, k in zip(texts, kinds) if k == "claim"]
    if not contrast or not claims or len(claims) == len(units):
        return [sent]
    if negative:
        denials = [(i, t) for i, (t, k) in enumerate(zip(texts, kinds)) if k == "barrier" and _denies_exploitation(t)]
        return texts if _outweighs(claims, denials, kinds.index("claim")) else [sent]
    return texts if all(_named(c) for c in claims) else [sent]


def _is_pwn2own(s: str, m: re.Match) -> bool:
    return bool(_EXPLOITED_AT_PWN2OWN.match(s, m.end())
                or not _REAL_ATTACK.search(s, m.start(), m.end() + 15) and _AT_PWN2OWN.search(s, max(0, m.start() - 200), m.end() + 200))


def _active_match(s: str) -> re.Match | None:
    """Cümledeki ilk sömürü beyanı; varsayım içeren cümlede ve OBSERVED kalıplarında yalnızca _real_attack'ın kabul ettiği."""
    condition = CONDITION.search(s)
    limit = condition.start() if condition else len(s)
    if not HYPOTHETICAL.search(s):
        m = next((m for m in ACTIVE.finditer(s) if not _is_pwn2own(s, m)), None)
        if m or not OBSERVED.search(s):
            return m if m and m.start() <= limit else None
    elif len(_named(s)) > 1:
        return None                                          # iddianın hangi CVE'ye ait olduğu belirsiz
    spans = _clauses(s)
    for i, (start, end) in enumerate(spans):
        m = _real_attack(s, spans, i)
        # "The flaw could allow RCE, and CVE-… has been exploited": CVE başka bir açık olabilir. "CVE-… is being exploited
        # and could allow RCE" ise tek öznelidir
        if m and m.start() <= limit and (not _CVE.search(s, start, end) or _CVE.search(s, 0, start) or _CVE.search(s, end)
                                         or HYPOTHETICAL.search(s, m.end(), end) or _COULD.match(s, end)
                                         or not HYPOTHETICAL.search(s)):
            return m
    return None


def _only_code(s: str) -> bool:
    """Cümledeki olumsuzluk yalnızca exploit kodunun yokluğunu mu anlatıyor?"""
    ends = [m.end() for m in _ONLY_CODE.finditer(s)]
    return bool(ends) and not _BEYOND_CODE.search(s, ends[-1])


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
            m = _denial_match(part)
            if m:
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
