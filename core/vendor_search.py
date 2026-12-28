"""Üretici adı arama: panelin önerileri ve otomatik tamamlaması ile Telegram'daki /vendor aynı kuralları kullanır."""
import re
import unicodedata

from . import db
from .db import like
from .vendors import only_suffixes, vendor_key

# SQLite'ın LIKE'ı yalnızca İngilizce harflerde büyük/küçük ayırmaz; Türkçe harfler ayrıca eşlenir (saklanan -> aranan)
_TR_LETTERS = (("İ", "i"), ("ı", "i"), ("Ş", "ş"), ("Ç", "ç"), ("Ğ", "ğ"), ("Ö", "ö"), ("Ü", "ü"))


def contains(col: str, word: str) -> tuple[str, list[str]]:
    """col içinde word (fold edilmiş) geçiyor mu: (SQL koşulu, argümanlar)."""
    pairs = [(a, b) for a, b in _TR_LETTERS if b in word]
    plain = rf"{col} LIKE ? ESCAPE '\'"
    if not pairs:
        return plain, [like(word)]
    # Harf çevirme pahalıdır: yalnızca düz aramanın tutmadığı, o harflerin yerinde başka karakterle eşleşen ve çevrilecek
    # harflerden birini gerçekten içeren metinde yapılır
    folded, loose = col, like(word)
    for a, b in pairs:
        folded, loose = f"replace({folded}, '{a}', '{b}')", loose.replace(b, "_")
    has_letter = " OR ".join(f"instr({col}, '{a}')" for a, _ in pairs)
    return rf"({plain} OR {plain} AND ({has_letter}) AND {folded} LIKE ? ESCAPE '\')", [like(word), loose, like(word)]


_SEPARATORS = " -_,"
_AFTER_SEPARATOR = re.compile(r"(?:^|(?<=[ \-_,])|(?<![^\W_])(?=[^\W_])).")


def _join(s: str) -> str:
    return s.translate(dict.fromkeys(map(ord, _SEPARATORS)))


def _joined_at_word(name: str, joined: str) -> bool:
    """Ayraçları atılmış metin, adın bir kelimesinin başından mı başlıyor? ("a c": "NVIDIA Corporation" hayır) Küçükten büyük
    harfe geçiş de kelime başıdır (GoogleCloudPlatform); bu yüzden ad, küçültülmeden önceki yazımıyla bölünür."""
    name = unicodedata.normalize("NFC", name)
    starts = {m.start() for m in _AFTER_SEPARATOR.finditer(name)}
    starts |= {i for i in range(1, len(name)) if name[i - 1].islower() and name[i].isupper()}
    return any(_join(db.fold(name[i:])).startswith(joined) for i in starts)


def vendor_counts(conn, q: str, limit: int) -> list[dict]:
    """Adında q geçen üreticiler, E1+ kayıt sayısına göre; ad en çok kaydı olan yazımdır. Sayı, üretici filtresi gibi bütün
    yazımları kapsar. Hiçbiri yoksa boşluk, "-", "_" ve virgül atılarak yeniden aranır ("palo-alto" -> "Palo Alto Networks").
    Birden çok kelimede önce, ayraçsız aramada her zaman eşleşme bir kelimenin başından başlamalıdır ("a c", "NVIDIA Corporation"
    demek değildir). Gruplama SQL'dedir: binlerce ad Python'a alınmaz."""
    def find(cond: str, args: list, name: str = "vendor") -> list[dict]:
        # name ve koşul kayıt başına değil ad başına bir kez hesaplanır: LIMIT -1, SQLite'ın iç sorguları dışarıyla birleştirmesini önler
        rows = conn.execute(
            "SELECT trim(vendor) AS vendor, SUM(n) AS count, MAX(n) FROM"      # MAX: vendor, n'si en büyük satırdan gelir
            f" (SELECT vendor_key, vendor, COUNT(*) n FROM vulns WHERE e_level >= 1 AND {db.LISTED} AND vendor_key IN"
            f"  (SELECT vendor_key FROM (SELECT vendor_key, vendor, {name} AS name FROM"
            "    (SELECT DISTINCT vendor_key, vendor FROM vulns WHERE vendor_key IS NOT NULL LIMIT -1) LIMIT -1)"
            f"  WHERE {cond}) GROUP BY vendor_key, vendor)"
            " GROUP BY vendor_key ORDER BY count DESC, vendor_key LIMIT ?", (*args, limit)).fetchall()
        return [{"vendor": r["vendor"], "count": r["count"]} for r in rows]

    conn.create_function("joined_at_word", 2, _joined_at_word, deterministic=True)
    word = db.fold(q)
    joined = _join(word)
    several = joined != word.strip(_SEPARATORS)
    cond, args = contains("name", word)
    plain = (f"vendor_key = ? OR {cond}", [vendor_key(q), *args])
    found = find(f"{plain[0]} AND joined_at_word(vendor, ?)", [*plain[1], joined]) if several else find(*plain)
    if found or not joined:
        return found
    name = "vendor"
    for sep in _SEPARATORS:
        name = f"replace({name}, '{sep}', '')"
    cond, args = contains("name", joined)
    found = find(f"{cond} AND joined_at_word(vendor, ?)", [*args, joined], name)
    return found or (find(*plain) if several else [])      # son çare: kelime ortasından başlayan yazım ("soft corp")


def similar_vendors(conn, name: str, limit: int = 5) -> list[str]:
    """Yazılan ad hiçbir üreticiye uymadığında önerilecek adlar. Yalnızca şirket türü yazıldıysa ("Inc.") öneri yoktur."""
    return [] if only_suffixes(name) else [v["vendor"] for v in vendor_counts(conn, name, limit)]
