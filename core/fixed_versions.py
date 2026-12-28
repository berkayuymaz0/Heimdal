"""Düzeltildiği sürüm: CVE kaydındaki sürüm aralıklarından, dal dal. Yanlış bir değer kullanıcıya güvende olduğunu
söyler; emin olunamayan her değer boş bırakılır. Ağ ve veritabanı kullanmaz."""
import json
import re
from collections import Counter
from itertools import zip_longest
from typing import NamedTuple

MAX_VERSIONS, MAX_PRODUCTS, MAX_RANGES, MAX_VERSION_LEN, MAX_NAME_LEN = 8, 6, 200, 40, 200
MAX_ENTRIES = 300                               # bir CVE'nin bütün ürünlerinde bakılan girdi; maliyet ürün başına karesel
# Sayıyla (ya da "v2.9", "R81.20", "r54p0" gibi tek harfle) başlayan sürüm + isteğe bağlı ek ("-rc1", "R3-S5", "_1", ".Final")
_VERSION = re.compile(r"[vr]?(\d+(?:\.\d+)*)(?:(\.[*x]|\*)|(\.?[a-z][\w.+~()-]*|[-_+~(][\w.+~()-]*))?", re.I | re.A)
_COMMIT = re.compile(r"(?=.*[a-f])[0-9a-f]{7,40}|\d{12,40}", re.I | re.A)
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}|\d{2}-\d{2}-\d{4}", re.A)
_PRERELEASE = re.compile(r"(?<![a-z])(?:(?:rc|cr|alpha|beta|dev|pre|prerelease|preview|snapshot|nightly|canary|milestone|test)"
                         r"(?![a-z])|[abm]\d)|^-0$")
_WILDCARD_END = re.compile(r"\.?[*x]$", re.I)
# "version" alanına sürüm yerine ürünün adını yazan Microsoft ürünleri (Office 2019: 19.0.0 -> 16.0.10417.20207)
_NAMED_START = re.compile(r"\boffice\b|\bskype for business\b", re.I)
_NETSCALER = re.compile(r"citrix|netscaler", re.I)
# Açıklamanın hâlâ etkilenen saydığı son sürüm: "through 2.3.2", "V1.31.460 and prior", "5.4.x to 5.4.9",
# "5.1.3.001-9.2.0.006" (noktalı iki sürüm arasında tire). İki kalıp ayrı aranır: "7.0.2-12.5 and earlier" ekli tek sürüm de
# aralık da olabilir, ikisi de elenir.
# Yalın "up to X" sayılmaz: X'in dahil olup olmadığı belirsizdir. Bütün yinelemeler sınırlıdır (doğrusal)
_TOKEN = r"(?<![\w.])([vr]?\d[\w.+~-]{0,39})(?![\w+~-]|\.\w)"
_STILL_AFFECTED = (re.compile(
    r"(?:\bthrough|\bup\s{1,3}to,?\s{1,3}(?:and,?\s{1,3})?including,?|\.x\s{1,3}to|<=|≤"
    r"|(?<![\w.-])[vr]?\d{1,6}(?:\.\d{1,6}){1,4}\s?[-–](?=\s?[vr]?\d{1,6}\.\d))\s{0,3}(?:versions?\s{1,3})?" + _TOKEN
    + r"(?!\s{0,3}\(?(?:exclu|not\s{1,3}inclu|alpha|beta|rc\b))", re.I),
    re.compile(_TOKEN + r",?\s{1,3}\(?(?:and|or)\s{1,3}(?:all\s{1,3})?(?:versions?\s{1,3})?(?:earlier|prior|below|lower|older|previous)\b"
    r"(?!\s{1,3}to\b)", re.I))
# Aynı açıklama sürümü düzeltme olarak da anıyorsa ("prior to 2.2.3, and older", "patched in 1.28.1") kayıt geçerlidir
_FIXED_IN = re.compile(r"\b(?:before|(?:prior|earlier|older|lower)\s{1,3}(?:to|than)|(?:fixed|patched|resolved|addressed)\s{1,3}(?:in|by|with))"
                       r"\s{1,3}(?:versions?\s{1,3})?" + _TOKEN, re.I)


class _Version(NamedTuple):
    release: tuple[str, ...]
    suffix: tuple[str, ...] = ()
    wildcard: bool = False      # "6.0.*": 6.0 dalının sonu


class _Range(NamedTuple):
    """Etkilenen aralık. start None: başı bilinmiyor/en baştan; end None: sonu bilinmiyor/açık."""
    row: int
    start: _Version | None
    label: str | None           # başlangıcın kayıttaki yazılışı
    end: _Version | None
    inclusive: bool
    fix: str | None = None      # kaydın düzeltme diye adlandırdığı sürüm (end ile aynı)
    single: bool = False


def _text(x) -> str | None:
    if type(x) is int:                          # ondalık sayı alınmaz: 2.10 okunurken 2.1 olmuştur
        x = str(x)
    if not isinstance(x, str):
        return None
    try:
        x.encode()                              # yarım Unicode karakteri ("\\ud800") yanıta yazılamaz
    except UnicodeEncodeError:
        return None
    return x.strip()


def _version(s: str | None) -> _Version | None:
    if not s or len(s) > MAX_VERSION_LEN or _COMMIT.fullmatch(s) or _DATE.fullmatch(s) or not (m := _VERSION.fullmatch(s)):
        return None
    suffix = (m[3] or "").lower()
    if re.match(r"\.?x(\W|$)", suffix):         # "77.2X.0": sürüm değil, kalıp
        return None
    return _Version(tuple(m[1].split(".")), tuple(re.findall(r"\d+|[a-z]+|.", suffix)), bool(m[2]))


def _compare(a: _Version, b: _Version) -> int | None:
    """-1, 0, 1; güvenle söylenemiyorsa None (1.2.3 ile 1.2.3-rc1, 10.2.4 ile 10.2.4-h16, 5.06 ile 5.1). a joker olamaz."""
    def number(x: str, y: str) -> int | None:
        i, j = int(x), int(y)
        padded = i and j and x != y and "0" in (x[0], y[0]) and (i == j or len(x) != len(y))    # ondalık da olabilir
        return None if padded else (i > j) - (i < j)
    for i, (x, y) in enumerate(zip_longest(a.release, b.release, fillvalue="0")):
        if b.wildcard and i >= len(b.release):
            return -1
        if c := number(x, y):
            return c
        if c is None:
            return None
    if b.wildcard:
        return -1
    for x, y in zip(a.suffix, b.suffix):
        if x != y:
            c = number(x, y) if x.isdigit() and y.isdigit() else None
            if c != 0:
                return c
    return 0 if len(a.suffix) == len(b.suffix) else None


def _same(v: _Version) -> tuple:
    """Eşit sürümlerin ortak anahtarı (3.0 = 3.0.0)."""
    n = len(v.release)
    while n > 1 and not int(v.release[n - 1]):
        n -= 1
    return v.release[:n], v.suffix


def _above(v: _Version, r: _Range) -> bool:
    """v kesin olarak aralığın bittiği yerde ya da sonrasında."""
    return r.end is not None and _compare(v, r.end) in ((1,) if r.inclusive else (0, 1))


def _below(v: _Version, r: _Range) -> bool:
    return r.start is not None and _compare(v, r.start) == -1


def _disagree(a: _Range, b: _Range) -> bool:
    """Çakışan iki aralık farklı yerde bitiyor (ya da ayrı oldukları, aynı yerde bittikleri söylenemiyor)."""
    if a.start and _above(a.start, b) or b.start and _above(b.start, a):
        return False
    return not (a.end and b.end and not b.end.wildcard and a.inclusive == b.inclusive and _compare(a.end, b.end) == 0)


def _fix(s: str | None) -> _Version | None:
    """Düzeltme olarak gösterilebilecek sürüm: okunabilen, joker, ön sürüm ya da sıfır olmayan."""
    v = _version(s)
    return v if v and not v.wildcard and any(map(int, v.release)) and not _PRERELEASE.search("".join(v.suffix)) else None


def _named_start(vendor: str, product: str, start: _Version, end: _Version) -> bool:
    if vendor.casefold() != "microsoft":
        return False
    if product.casefold() == "windows admin center" and start.release == ("1809", "0"):
        return True
    return len(end.release) == 4 and bool(_NAMED_START.search(product))


def _range(row: int, e: dict, vendor: str = "", product: str = "") -> _Range:
    label = _text(e.get("version"))
    start = _version(label)
    bounds = [k for k in ("lessThan", "lessThanOrEqual") if e.get(k) is not None]
    changes = e.get("changes") or []
    if e.get("status") != "affected":           # "unknown" ya da biçimsiz: düzeltme vermez, içine düşen aday elenir
        if len(bounds) != 1 and (bounds or changes):
            return _Range(row, None, None, None, True)
        changes = []
    end, inclusive, fix, single = None, False, None, False
    if len(bounds) == 1:
        text = _text(e[bounds[0]])
        end, inclusive = _version(text), bounds[0] == "lessThanOrEqual"
        fix = None if inclusive or e.get("status") != "affected" else text
    elif not bounds and not changes:
        end, inclusive, single = start, True, True
    # Birden çok "unaffected" değişikliği ara sürümlerin yamalarıdır (PAN-OS 10.2.8-h3): aralık ancak en büyüğünde biter
    at = [_text(c.get("at")) if isinstance(c, dict) and c.get("status") == "unaffected" else None
          for c in changes] if isinstance(changes, list) else []
    known = [(v, t) for t in at if (v := _version(t)) and not v.wildcard]
    if at and len(known) == len(at):
        top = next(((v, t) for v, t in known if all(_compare(v, w) in (0, 1) for w, _ in known)), None)
        if top and (end is None or not inclusive or _compare(top[0], end) == 1):
            (end, fix), inclusive = top, False
    if start and end and not single and (order := _compare(start, end)) in (0, 1):
        if order == 1 and not _named_start(vendor, product, start, end):
            return _Range(row, None, None, None, True)      # kayıt kendisiyle çelişiyor (PaperCut 22.0.10 -> 2.1.1)
        if order == 1 or not inclusive:         # Chrome ve WPScan "X öncesi"ni X -> X yazar
            start = None
    if start is None or not any(map(int, start.release)):
        start = label = None
    elif start.wildcard:
        start, label = start._replace(wildcard=False), _WILDCARD_END.sub("", label)
    return _Range(row, start, label, end, inclusive, fix if fix and _fix(fix) else None, single)


def _branch_builds(entries: list[dict], vendor: str, product: str) -> list[tuple[str, str]] | None:
    """NetScaler: "version" dal (14.1), "lessThan" o dalın yapı numarasıdır (43.56); ikisi aynı dizide sıralanmaz.
    Yalnızca Citrix/NetScaler ürününde ve tür "patch" iken böyle okunur; değilse None."""
    if not _NETSCALER.search(f"{vendor} {product}"):
        return None
    out = []
    for e in entries:
        label, end = _text(e.get("version")), _text(e.get("lessThan"))
        if e.get("status") != "affected" or (_text(e.get("versionType")) or "").lower() != "patch" \
                or e.get("changes") or e.get("lessThanOrEqual") is not None or not end:
            return None
        m, n = re.match(r"\d+", label or "", re.A), re.match(r"\d+", end, re.A)
        if m and (not int(m[0]) or n and int(n[0]) == int(m[0])):
            return None                         # "0 -> 14.1-73.46": tam sürüm, sıradan aralık
        out.append((label or "", end))
    # "2308 Current Release -> 1" gibi dal numarası olmayan girdi gösterilmez
    return [(label, end) for label, end in out if len(label) <= MAX_VERSION_LEN and re.match(r"\d+\.\d+", label, re.A)]


def _windows_builds_unclear(ranges: list[_Range], product: str) -> bool:
    """Aynı başlangıçtan farklı Windows sürümlerinin yapılarına giden aralıklar: düzeltme işletim sistemine göre değişir ama
    kayıt hangisinin kime ait olduğunu söylemez. Internet Explorer'da tek Windows yapısı da diğer Windows'lar için yanlıştır."""
    builds: dict[_Version | None, set] = {}
    for r in ranges:
        n = r.end.release if r.end and not r.single else ()
        if len(n) == 4 and len(n[2]) >= 4 and (n[0] == "6" or n[:2] == ("10", "0")):
            builds.setdefault(r.start, set()).add(n[:3])
    return any(len(b) > 1 for b in builds.values()) or bool(builds) and "internet explorer" in product.casefold()


def _ordered_fixes(rows: list[list[dict]], vendor: str, product: str) -> tuple[list[tuple[str | None, str]], bool]:
    """(dal, sürüm) listesi ve aynı başlangıçlı daha düşük düzeltmelerin dışarıda kalıp kalmadığı."""
    ranges, unaffected = [], []
    for i, entries in enumerate(rows):
        for e in entries:
            if e.get("status") == "unaffected" and not e.get("changes"):
                unaffected.append((i, e))
            else:
                ranges.append(_range(i, e, vendor, product))
    ranges = list(dict.fromkeys(ranges))
    if any(r.start is None and r.end is None for r in ranges) or _windows_builds_unclear(ranges, product):
        return [], False
    # Platform/paket adı saklanmıyor: ayrı satırların çakışan aralıkları farklı bitiyorsa hangisinin kime ait olduğu bilinmez
    spans = [r for r in ranges if not r.single]
    if any(r.row < o.row and (r.fix or o.fix) and _disagree(r, o) for r in spans for o in spans):
        return [], False

    # Linux düzeltmeleri dal dal "5.10.200 … 5.10.*" diye yazar; oradaki lessThan (5.4.295 -> 5.5) yalnızca dalın sonudur
    by_branch = any((_text(e.get("lessThanOrEqual")) or "").endswith(".*") for _, e in unaffected)
    found: list[tuple[_Version, str, _Range, bool]] = [
        (_fix(r.fix), r.fix, r, False) for r in ranges if r.fix and not by_branch]
    named = [v for v, *_ in found]
    labelled: list[tuple[_Version, str, str | None]] = []           # dalı kayıtta yazan (Linux: 5.10.200 … 5.10.*)
    later = []
    for i, e in unaffected:
        text, bounds = _text(e.get("version")), [_text(e[k]) for k in ("lessThan", "lessThanOrEqual") if e.get(k) is not None]
        v, own = _fix(text), [r for r in ranges if r.row == i]
        end = _version(bounds[0]) if len(bounds) == 1 else None
        # Mozilla yalnızca "162 ve sonrası (<= *) etkilenmiyor" yazar. Red Hat'in "lessThan: *" girdisi ürünün değil, adı
        # saklanmayan bir paketin sürümüdür; sınırı olmayan tek "unaffected" ise düzeltme olmayabilir
        from_here = not own and e.get("lessThanOrEqual") is not None and (end and end.wildcard or bounds == ["*"])
        # Dalı yazılı girdinin etkilenen aralığı başka satırda olabilir (Linux: 6.6.18 -> 6.6.51 ile 6.6.51 … 6.6.*)
        if not v or not (from_here or any(_above(v, r) for r in (ranges if end and end.wildcard else own))):
            continue                            # etkilenen bir sürümden sonra gelmiyorsa düzeltme değildir
        if end and end.wildcard:
            if _same(v) == _same(end._replace(wildcard=False)):
                if own and not by_branch:       # 9.1.0 … 9.1*: dalın tamamı etkilenmiyor; dalın düzeltmesi değildir
                    later.append((v, text, i, own))
            elif v.release[:len(end.release)] == end.release:
                labelled.append((v, text, _WILDCARD_END.sub("", bounds[0])))
        else:
            later.append((v, text, i, own))
    for v, text, i, own in later:
        if not own or by_branch:
            labelled.append((v, text, None))
            continue
        # Kendisinden önce başka düzeltmesi olmayan aralıklar bu sürümde düzelmiştir
        nearer = named + [w for w, _, j, _ in later if j == i and _compare(w, v) == -1]
        open_ = [r for r in own if _above(v, r) and not any(_above(w, r) and _compare(w, v) == -1 for w in nearer)]
        for r in open_:
            found.append((v, text, r, len(open_) > 1))

    # Aynı düzeltmeye varan aralıklar birleşir; dal, zincirin en baştaki aralığıdır ([2.0, 3.0) + [3.0, 3.4) -> 2.0)
    merged: dict[str, tuple[_Version, _Range, bool]] = {}
    lower_omitted = False
    for v, text, r, joined in found:
        if inside := [o for o in ranges if not _above(v, o) and not _below(v, o)]:
            lower_omitted |= any(o.start == r.start and not o.single for o in inside)
            continue                            # hâlâ etkilenen bir aralığın içinde ya da karşılaştırılamıyor
        while r.start and (prev := next((o for o in ranges if (o.start is None or _compare(o.start, r.start) == -1)
                                         and (o.end is None or _compare(r.start, o.end) in (-1, 0))), None)):
            r, joined = prev, True
        if text in merged:
            _, old, was = merged[text]
            joined = joined or was
            if old.start is None or r.start and _compare(old.start, r.start) in (-1, 0):
                r = old
        merged[text] = (v, r, joined)
    fixes = [(v, text, r.label) for text, (v, r, _) in merged.items()]
    labelled = [f for f in dict.fromkeys(labelled) if f[1] not in merged]
    per_label = Counter(label for *_, label in labelled)        # aynı dal için iki farklı sürüm: hangisi olduğu bilinmiyor
    fixes += [f for f in labelled if per_label[f[2]] == 1
              and not any(not _above(f[0], o) and not _below(f[0], o) for o in ranges)]
    out = []
    for v, text, label in fixes:
        above = [o for o in ranges if not _above(v, o)]
        if not above and len(fixes) == 1 and text in merged and merged[text][2]:
            label = None
        elif above and label is None:           # dalsız yazılan sürüm "bundan sonrası güvenli" demektir; üstte etkilenen var
            low = next((o for o in above if all(_compare(o.start, p.start) in (-1, 0) for p in above)), None)
            if low is None:
                continue
            label = f"{low.label} öncesi"
        out.append((label, text))
    return out, lower_omitted


def _product_fixes(rows: list[list[dict]], vendor: str, product: str) -> tuple[list[tuple[str | None, str]], bool]:
    builds = [_branch_builds(r, vendor, product) for r in rows]
    if all(b is None for b in builds):
        return _ordered_fixes(rows, vendor, product)
    if any(b is None for b in builds):
        return [], False
    pairs = list(dict.fromkeys(p for b in builds for p in b))
    labels = Counter(label for label, _ in pairs)
    return [(label, end) for label, end in pairs if labels[label] == 1 and _fix(end)], False


def _size(rows: list[list[dict]]) -> int:
    return sum(1 + (len(e["changes"]) if isinstance(e.get("changes"), list) else 0) for r in rows for e in r)


def _names_a_fix(rows: list[list[dict]]) -> bool:
    return any(e.get("lessThan") is not None or e.get("changes") or e.get("status") == "unaffected" for r in rows for e in r)


def _still_affected(description) -> set[tuple]:
    """Açıklamanın hâlâ etkilenen dediği, düzeltme olarak da anmadığı sürümlerin anahtarları."""
    if not isinstance(description, str):
        return set()

    def versions(*patterns: re.Pattern) -> set[tuple]:
        found = (_version(m[1].rstrip(".+~-")) for p in patterns for m in p.finditer(description))
        return {_same(v) for v in found if v and not v.wildcard}
    return versions(*_STILL_AFFECTED) - versions(_FIXED_IN)


def fixed_versions(affected: list[dict], description: str | None = None) -> dict:
    """CVE kaydındaki sürüm aralıklarından, ürün başına dal dal düzeltildiği sürümler. Düzeltme sayılanlar: lessThan,
    changes[].at (unaffected) ve etkilenen bir sürümden sonra gelen "unaffected" girdisi. lessThanOrEqual düzeltmeyi
    söylemez, yalnızca sınırdır; git commit'leri atlanır. Aynı üretici/ürünün (yazılışı farklı olsa da) bütün satırları
    birlikte değerlendirilir: herhangi birinde hâlâ etkilenen ya da karşılaştırılamayan sürüm gösterilmez. CVE'nin kendi
    açıklamasının (description) hâlâ etkilendiğini söylediği sürüm de gösterilmez. highest_only: aynı başlangıçlı daha düşük
    dalların düzeltmesi dışarıda kaldı. more / more_products gösterilmeyen (ürünlerde: bakılmayan dahil) sayısıdır."""
    products: dict[tuple[str, str], tuple[str | None, str | None, list[list[dict]]]] = {}
    for a in affected or []:
        if not isinstance(a, dict):
            continue
        try:
            versions = json.loads(a.get("versions") or "[]")
        except (TypeError, ValueError, RecursionError):
            versions = [{}]                     # okunamayan satır: ürünün etkilenen sürümleri bilinmiyor
        vendor, product = _text(a.get("vendor")), _text(a.get("product"))
        key = tuple(" ".join((t or "").casefold().split()) for t in (vendor, product))
        rows = [v if isinstance(v, dict) else {} for v in (versions if isinstance(versions, list) else [{}])
                if not (isinstance(v, dict) and v.get("versionType") == "git")]
        if rows:
            products.setdefault(key, (vendor, product, []))[2].append(rows)
    still_affected = _still_affected(description)
    items, unread, budget = [], 0, MAX_ENTRIES
    for vendor, product, rows in products.values():
        size = _size(rows)
        if size > MAX_RANGES or not _names_a_fix(rows):     # yarım okunan kayıt, etkilenen bir aralığı gözden kaçırır
            continue
        if size > budget:
            unread += 1
            continue
        budget -= size
        fixes, lower_omitted = _product_fixes(rows, vendor or "", product or "")
        fixes = [(b, f) for b, f in fixes if _same(_version(f)) not in still_affected]
        if fixes:
            items.append({"vendor": vendor and vendor[:MAX_NAME_LEN], "product": product and product[:MAX_NAME_LEN],
                          "versions": [{"branch": b, "fixed": f} for b, f in fixes[:MAX_VERSIONS]],
                          "more": max(0, len(fixes) - MAX_VERSIONS), "highest_only": lower_omitted})
    return {"items": items[:MAX_PRODUCTS], "more_products": max(0, len(items) - MAX_PRODUCTS) + unread}
