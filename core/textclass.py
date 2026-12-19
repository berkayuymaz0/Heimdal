"""Vendor/haber metinlerinden exploitation durumu çıkarımı.

Cümle bazında çalışır: olumsuz cümleler ("not aware of any malicious use") atlanır,
böylece aynı metindeki "PoC mevcut ama aktif sömürü yok" doğru sınıflanır.
"""
import re

_SENT = re.compile(r"(?<=[.!?])\s+|\n+")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)

NEGATION = re.compile(
    r"\b(not aware|no (?:known|evidence|indications?|reports?|signs?)|unaware|has not (?:been )?(?:observed|seen|detected)"
    r"|have not (?:been )?(?:observed|seen|detected)|is not being exploited|not been exploited"
    r"|not currently aware|no active exploitation|exploited:\s*no|no (?:known |confirmed )?attacks?"
    # "No (malicious/public) exploitation has been reported", "no exploit exists in the wild"
    r"|no (?:\w+ ){0,2}exploit(?:s|ation)?"
    # "is not exploited", "has not yet been exploited", "hasn't been exploited"
    r"|not (?:yet )?(?:been )?(?:actively )?exploited|(?:has|have)n['’]t (?:yet )?been|no pocs?"
    r"|(?:is|are) not (?:yet )?(?:publicly )?(?:available|released|published))\b"
    # CERT-FR (Fransızca)
    r"|n['’]a pas connaissance|aucune (?:exploitation|preuve)|pas d['’]exploitation",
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
    # Chrome: "an exploit for CVE-… exists in the wild"
    r"|exploits? (?:for \S+ )?exists? in the wild"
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


# Vendor ve CERT metinlerinde de sömürü beyanı olmayan varsayım/önleme cümleleri: "If the vulnerability was
# exploited…", "to prevent active exploitation", "risk of active exploitation", "likely to be actively exploited",
# "protect against zero-day attacks". "may"/"might" burada yoktur: Android'in "may be under limited, targeted
# exploitation" ve Apple'ın "may have been exploited" notları resmî sömürü beyanıdır.
HYPOTHETICAL = re.compile(
    r"\b(?:if|whether|prevent(?:s|ing)?|risk of|likely to|expected to|in order to|protect(?:s|ing)? (?:\w+ )?against"
    r"|could|would)\b"
    # CERT-FR: "… sans faire mention de son exploitation active" (bülten sömürüden söz etmiyor)
    r"|\bsans (?:faire )?mention", re.I)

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
_ONLY_CODE = re.compile(r"\bno (?:\w+ ){0,2}exploits?(?: code)?\b(?!.*(?:wild|exploitation|exploited|malicious|attack))", re.I)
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
        m = NEGATION.search(s)
        if m and _EXPLOITATION_TERM.search(s) and not _ONLY_CODE.search(s):
            found, snippet = "denial", _around(s, m)
    if found and classify(text)[0] == "active":
        return None, None
    return found, snippet


def classify(text: str, hedge: bool = False) -> tuple[str | None, str | None]:
    """('active' | 'poc' | None, kanıt cümlesi). hedge=True: belirsiz cümleler (haberler) atlanır."""
    best, snippet = None, None
    for sent in _SENT.split(text or ""):
        s = sent.strip()
        # Düzeltme cümlesi ("reports of active exploitation were incorrect") olumlu sömürü beyanı değildir
        if not s or NEGATION.search(s) or CORRECTION.search(s) or (hedge and HEDGE.search(s)):
            continue
        if HYPOTHETICAL.search(s):
            # Varsayım cümlesinde sömürü beyanı yok; PoC beyanı ("could be used with the public PoC") yine sayılır
            m = POC.search(s) if best is None else None
            if m:
                best, snippet = "poc", _around(s, m)
            continue
        m = ACTIVE.search(s)
        if m:
            return "active", _around(s, m)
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
    s = s.replace("&nbsp;", " ").replace("&amp;", "&").replace("&#39;", "'").replace("&quot;", '"')
    return re.sub(r"\s+", " ", s).strip()


def classify_per_cve(text: str, cves: set[str], max_page_level: int = 3,
                     fn=classify) -> dict[str, tuple[str | None, str | None]]:
    """Birden çok CVE içeren metinde her CVE'yi kendi çevresine göre sınıflar.

    En fazla `max_page_level` CVE varsa (tek konulu uyarı) sömürü cümlesi CVE adı vermiyorsa hepsi için,
    CVE adı veriyorsa yalnızca adı geçenler için geçerlidir ("Fortinet, CVE-A'nın sömürüldüğünü belirtiyor"
    cümlesi aynı bildirimdeki CVE-B'yi işaretlemez).
    Daha fazlaysa (ör. aylık güncelleme özeti) yalnızca CVE'nin geçtiği cümle ile bir önceki cümleye bakılır; böylece "aşağıdakiler sömürüldü" listesi dışındaki CVE'ler işaretlenmez.
    """
    if len(cves) <= max_page_level:
        rank = {"active": 2, "correction": 2, "poc": 1, "denial": 1, None: 0}
        out = {c: (None, None) for c in cves}
        for sent in _SENT.split(text or ""):
            r = fn(sent)
            if not r[0]:
                continue
            named = {m.upper() for m in _CVE.findall(sent)} & {c.upper() for c in cves}
            for c in cves:
                if (not named or c.upper() in named) and rank.get(r[0], 0) > rank.get(out[c][0], 0):
                    out[c] = r
        return out
    sents = [x.strip() for x in _SENT.split(text or "") if x.strip()]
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
                prev_named = {m.upper() for m in _CVE.findall(prev)}
                use_prev = prev and (not prev_named or c.upper() in prev_named)
                r = fn(f"{prev} {sent}" if use_prev else sent)
                if r[0] in ("active", "correction") or (r[0] and not hit[0]):
                    hit = r
                if hit[0] in ("active", "correction"):
                    break
        out[c] = hit
    return out
