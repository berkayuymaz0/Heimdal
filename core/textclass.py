"""Vendor/haber metinlerinden exploitation durumu çıkarımı.

Cümle bazında çalışır: olumsuz cümleler ("not aware of any malicious use") atlanır,
böylece aynı metindeki "PoC mevcut ama aktif sömürü yok" doğru sınıflanır.
"""
import re

_SENT = re.compile(r"(?<=[.!?])\s+|\n+")

NEGATION = re.compile(
    r"\b(not aware|no (?:known|evidence|indication|reports?)|unaware|has not (?:been )?(?:observed|seen|detected)"
    r"|have not (?:been )?(?:observed|seen|detected)|is not being exploited|not been exploited"
    r"|not currently aware|no active exploitation|exploited:\s*no)\b",
    re.I,
)

ACTIVE = re.compile(
    r"(exploited in the wild|in[- ]the[- ]wild exploitation|actively exploited|active(?:ly)? exploitation"
    r"|exploitation detected|exploited:\s*yes|under active attack|zero[- ]day attacks?"
    r"|exploited as a zero[- ]day|exploited (?:in|by) (?:attacks|threat actors|hackers|ransomware)"
    r"|aware of (?:\w+ ){0,6}(?:attacks|exploitation|exploit attempts|attempted exploitation|malicious (?:use|activity))"
    r"|(?:observed|seen|detected) (?:\w+ ){0,4}(?:exploitation|being exploited|exploited)"
    r"|has been exploited|have been exploited|being exploited|was exploited|were exploited)",
    re.I,
)

POC = re.compile(
    r"(proof[- ]of[- ]concept|\bpoc\b|exploit code (?:is |has been )?(?:publicly )?(?:available|released|published)"
    r"|public(?:ly available)? exploits?\b|exploit (?:is |has been )?(?:publicly )?(?:released|published|available))",
    re.I,
)


def classify(text: str) -> tuple[str | None, str | None]:
    """('active' | 'poc' | None, kanıt cümlesi)."""
    best, snippet = None, None
    for sent in _SENT.split(text or ""):
        s = sent.strip()
        if not s or NEGATION.search(s):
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
