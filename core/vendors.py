"""Üretici adlarının ortak anahtarı: aynı üreticinin yazımları ("Microsoft", "Microsoft Corporation") tek anahtara iner.

Farklı şirketleri birleştirmektense iki yazımı ayrı bırakır: yalnızca aşağıdaki kapalı listedeki son ekler atılır,
ad boş ya da genel bir sözcüğe inmez. Ekle açıklanamayan yazımlar ALIASES'tadır. Kurallar değişirse saklı anahtarlar
açılışta kendiliğinden yenilenir (core/db.py, _sync_vendor_keys).
"""
from .db import fold, real_name

# Kaynakların yer tutucu olarak yazdığı, db.PLACEHOLDERS'ta olmayan adlar
_NOT_NAMES = {"none", "not specified", "[unknown]"}
# Şirket türleri (noktasız: "S.r.l." = "srl"). "Project" yoktur: "Swift Project" ile "swift" başka üreticiler çıktı.
_SUFFIXES = {"inc", "incorporated", "corp", "corporation", "ltd", "limited", "llc", "llp", "co", "company", "plc", "pte",
             "pty", "pvt", "pbc", "gmbh", "ag", "kg", "se", "sa", "sas", "sarl", "srl", "spa", "sro", "bv", "nv", "ab", "oy",
             "oyj", "kk", "aş", "şti"}
# Tek başına üretici adı olmayan sözcükler: son ek atılınca geriye yalnızca bu kalıyorsa ek atılmaz
_GENERIC = {"the", "software", "systems", "system", "technology", "technologies", "network", "networks", "security", "group",
            "solutions", "services", "foundation", "digital", "electronics", "electric", "international", "global", "open",
            "open source", "data", "web", "cloud", "computer", "media", "mobile", "labs", "studio", "design", "my", "new", "test"}
# Verideki açık durumlar (ortak biçim -> anahtar). Buraya yalnızca aynı üretici olduğu kesin olanlar eklenir.
ALIASES = {
    "adobe systems": "adobe",
    "check point software technologies": "check point",
    "checkpoint": "check point",
    "cisco systems": "cisco",
    "codeprojects": "code projects",
    "eclipse foundation": "eclipse",
    "f5 networks": "f5",
    "hewlett packard enterprise (hpe)": "hewlett packard enterprise",
    "huawei technologies": "huawei",
    "joomla! project": "joomla!",
    "node.js": "nodejs",
    "node.js project": "nodejs",
    "php group": "php",
    "progress software": "progress",
    "qnap systems": "qnap",
    "redhat": "red hat",
    "samsung electronics": "samsung",
    "samsung mobile": "samsung",
    "tp link systems": "tp link",
    "tp link technologies": "tp link",
    "vllm project": "vllm",
    "wordpress foundation": "wordpress",
}


def _drop_suffix(words: list[str]) -> list[str]:
    if words[-2:] == ["software", "foundation"]:
        return words[:-2]
    return words[:-1] if words[-1].replace(".", "") in _SUFFIXES else words


def _words(name: str) -> list[str]:
    return fold(name).translate(str.maketrans(",_-", "   ")).split()


def only_suffixes(name: str) -> bool:
    """Ad yalnızca şirket türünden mi oluşuyor ("Inc.", "Co., Ltd.")? Öyleyse hiçbir üreticiyi göstermez."""
    return all(w.replace(".", "") in _SUFFIXES for w in _words(name))


def vendor_key(name: str | None) -> str | None:
    """Üretici adının eşleştirme anahtarı ("Fortinet, Inc." -> "fortinet"); ad yoksa ya da yer tutucuysa None.
    Büyük/küçük harf, boşluk, virgül, "-" ve "_" farkı sayılmaz."""
    name = real_name(name)
    if not name or fold(name) in _NOT_NAMES:
        return None
    words = _words(name)
    if not words:
        return fold(name)                     # yalnızca noktalama: olduğu gibi
    if words[0] == "the" and len(words) > 1 and " ".join(words[1:]) not in _GENERIC:
        words = words[1:]
    while (rest := _drop_suffix(words)) != words and rest and " ".join(rest) not in _GENERIC:
        words = rest
    key = " ".join(words)
    return ALIASES.get(key, key)
