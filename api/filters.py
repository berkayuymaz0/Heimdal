"""/api/vulns filtre mantığı.

Kurallar:
- Tüm filtreler VE ile birleşir; çok değerli bir filtre (levels, sources) kendi içinde VEYA'dır.
- Her filtrenin tek anlamı vardır. Zaman filtresi neye uygulandığını `date_field` ile açıkça söyler.
- Seviye facet'leri, seviye filtresi hariç diğer tüm filtreler uygulanarak sayılır.
"""
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from collectors import ALL
from core.db import fold, like
from core.exploitability import CONFLICT_SQL
from core.exposure import EXPOSURE_SQL
from core.trend import TRENDING_HOURS
from core.vendors import vendor_key

CVE_EXACT = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
DEFAULT_LEVELS = (3, 2, 1)
DATE_FIELDS = ("change", "published", "kev", "any")
DATE_LABELS = {"change": "seviye yükselmesi", "published": "yayın", "kev": "KEV'e eklenme", "any": "herhangi bir aktivite"}
# Düşük güvenli kanıt üreten kaynaklar: seçilirlerse düşük güvenli kanıt da sayılır
# (Rapid7 yalnızca kendi gözlemini yüksek güvenle verir; aktardığı haberler düşük güvenlidir)
LOW_ONLY_SOURCES = {"thehackernews", "bleepingcomputer", "securityweek", "therecord", "helpnetsecurity", "rapid7"}
# Kanıt tablosunda görülebilen ama kendi toplayıcısı olmayan kaynaklar: başka kaynağın yazdıkları (CISA SSVC, CNA beyanı,
# Shadowserver) ve toplayıcısı kaldırılmış, eski kanıtı duranlar
EXTRA_SOURCES = {"cisa_ssvc", "cna_exploits", "shadowserver", "therecord", "helpnetsecurity"}
KNOWN_SOURCES = frozenset({c.name for c in ALL} | EXTRA_SOURCES)
ALL_LEVELS = (3, 2, 1, 0)
MAX_TEXT = 200   # arama ve vendor metni (karakter)
MAX_WORDS = 6    # aramada kullanılan kelime; fazlası yok sayılır
# parse()'ın okuduğu parametrelerin tamamı; yanıt önbelleğinin anahtarı da bunlardan üretilir (api/app.py)
PARAMS = frozenset({"levels", "min_level", "q", "vendor", "sources", "source", "date_field", "days", "kev", "ransomware",
                    "trending", "exposure", "remote_noauth", "automatable", "poc", "include_missing", "kev_due", "fast",
                    "conflict", "single_source", "zdi_0day", "distro_pending", "cwe_type", "sort"})

# CWE kökenli zafiyet türleri (CVE kaydındaki ilk CWE'ye göre)
CWE_TYPES = {
    "cmd": ("Komut / kod enjeksiyonu", (77, 78, 88, 94, 95, 96, 98, 917, 1336)),
    "deser": ("Güvensiz deserialization", (502,)),
    "upload": ("Tehlikeli dosya yükleme", (434,)),
    "memory": ("Bellek bozulması", (119, 120, 121, 122, 125, 415, 416, 787, 788, 822, 823, 824, 843, 190, 908)),
    "auth": ("Kimlik doğrulama / yetki atlatma", (287, 288, 290, 294, 302, 304, 306, 425, 639, 798, 862, 863, 1390)),
    "privesc": ("Yetki yükseltme", (250, 266, 268, 269, 274, 276, 732)),
    "sqli": ("SQL enjeksiyonu", (89, 564)),
    "xss": ("XSS", (79, 80)),
    "ssrf": ("SSRF", (918,)),
    "path": ("Dizin geçişi", (22, 23, 35, 36, 59, 73)),
}


def cwe_type(cwe: str | None) -> str | None:
    """'CWE-78' -> 'cmd' (bilinmeyen CWE'de None)."""
    if not cwe or not cwe.upper().startswith("CWE-") or not cwe[4:].isdigit():
        return None
    n = int(cwe[4:])
    return next((k for k, (_, ids) in CWE_TYPES.items() if n in ids), None)

# Son seviye yükselmesi: recompute her seviye değişiminde vulns.last_change kolonunu olaylardan yeniden hesaplar (indeksli)
LAST_CHANGE = "v.last_change"
SORTS = {
    "level": f"v.e_level DESC, {LAST_CHANGE} DESC NULLS LAST, COALESCE(v.epss, 0) DESC",
    "changed": f"{LAST_CHANGE} DESC NULLS LAST, v.e_level DESC",
    # Acil: aynı yenilikte önce bağımsız bir kurumun (CISA, üretici, CERT) doğruladığı E3'ler, yalnızca derleyiciye
    # (VulnCheck vb.) dayananlar sonra
    "urgent": f"v.e3_basis IS NOT NULL, {LAST_CHANGE} DESC NULLS LAST, v.e_level DESC",
    "published": "v.published DESC NULLS LAST, v.e_level DESC",
    "kev": "v.kev_date DESC NULLS LAST, v.e_level DESC",
    "epss": "v.epss DESC NULLS LAST",
    "cvss": "v.cvss DESC NULLS LAST",
    "trend": "v.seen_24h DESC, v.seen_7d DESC, COALESCE(v.hype, 0) DESC, v.e_level DESC",
    "kev_due": "v.kev_due ASC NULLS LAST, v.e_level DESC",
}
# İlk kamuya açıklamadan (CVE kaydı veya daha önceki üretici bülteni) ilk sömürü kanıtına geçen gün
# (negatif: açıklamadan önce sömürülmüş, yani 0-day)
DAYS_TO_ACTIVE = "(julianday(v.first_active_at) - julianday(COALESCE(v.disclosed_at, substr(v.published, 1, 10))))"
SORTS["speed"] = f"{DAYS_TO_ACTIVE} ASC NULLS LAST, v.e_level DESC"
SORTS = {k: f"{order}, v.cve_id DESC" for k, order in SORTS.items()}   # eşitlikte sıra sayfadan sayfaya değişmesin


def _since(hours: float, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    return (now - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _csv(s: str | None) -> list[str]:
    return [x.strip() for x in (s or "").split(",") if x.strip()]


def _flag(s) -> bool:
    return str(s).lower() in ("1", "true", "yes", "on")


def _int(name: str, value, lo: int, hi: int) -> int:
    s = str(value).strip()
    if not re.fullmatch(r"[0-9]{1,9}", s) or not lo <= int(s) <= hi:
        raise ValueError(f"{name} {lo}-{hi} arası bir sayı olmalı")
    return int(s)


def text(name: str, value: str | None) -> str | None:
    """Serbest metin parametresi: boşsa None, MAX_TEXT'i aşarsa ValueError."""
    s = (value or "").strip()
    if len(s) > MAX_TEXT:
        raise ValueError(f"{name} en çok {MAX_TEXT} karakter olabilir")
    return s or None


def words(q: str | None, limit: int | None = MAX_WORDS) -> list[str]:
    """Arama metninin aranacak parçaları (küçük harf, en çok limit): tırnak içi tek ifadedir, eşi olmayan tırnak
    düz karakter sayılır. 'palo "pan os"' -> ["palo", "pan os"]"""
    parts = (" ".join((phrase or word).split()) for phrase, word in re.findall(r'"([^"]*)"|(\S+)', fold(q or "")))
    return list(dict.fromkeys(p for p in parts if p))[:limit]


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


@dataclass
class Filters:
    levels: tuple[int, ...] = DEFAULT_LEVELS
    q: str | None = None
    vendor: str | None = None
    sources: tuple[str, ...] = ()
    date_field: str = "change"
    days: int | None = None
    kev: str | None = None             # yes | no | None
    ransomware: bool = False
    trending: bool = False
    exposure: str | None = None        # open (giriş gerektirmeyen) | any (hesap gerekenler dahil) | None
    automatable: bool = False
    poc: str | None = None             # trusted | suspicious | None
    include_missing: bool = False      # CVE Program'da kaydı olmayan (hatalı/yayınlanmamış) ID'ler
    kev_due: str | None = None         # "N" (N gün içinde dolan) | "overdue" | None
    fast: int | None = None            # ilk kamuya açıklamadan sonraki N gün içinde sömürü kanıtı
    conflict: bool = False             # ⚖ resmî yalanlama/düzeltme ile çelişen sömürü kanıtı
    single_source: bool = False        # yalnızca tek bağımsız kaynak grubuna dayanan E3
    zdi_0day: bool = False             # ZDI'ın yamasız (0Day) açıkladıkları
    distro_pending: bool = False       # Linux dağıtımlarından en az birinde yaması bekleyen E3
    cwe_type: str | None = None        # CWE_TYPES anahtarı
    sort: str = "published"
    applied: list[dict] = field(default_factory=list)

    @property
    def exact(self) -> str | None:
        """Arama tek bir tam CVE numarasıysa o numara. O kayıt seviyesi ve kayıt durumu ne olursa olsun aranır;
        kullanıcının ayrıca seçtiği diğer filtreler geçerlidir."""
        w = words(self.q)
        return w[0].upper() if len(w) == 1 and CVE_EXACT.match(w[0]) else None

    @property
    def effective_levels(self) -> tuple[int, ...]:
        return ALL_LEVELS if self.exact else self.levels


def parse(params: dict) -> Filters:
    """Sorgu parametrelerini doğrular ve normalize eder. Geçersiz değerde ValueError."""
    f = Filters()
    if params.get("levels") not in (None, ""):
        try:
            lv = sorted({int(x) for x in _csv(params["levels"])}, reverse=True)
        except ValueError:
            raise ValueError("levels yalnızca 0-3 arası sayılar olabilir")
        if not lv or any(x not in (0, 1, 2, 3) for x in lv):
            raise ValueError("levels yalnızca 0-3 arası sayılar olabilir")
        f.levels = tuple(lv)
    elif params.get("min_level") not in (None, ""):          # geriye uyumluluk
        f.levels = tuple(range(3, _int("min_level", params["min_level"], 0, 3) - 1, -1))
    f.q = text("q", params.get("q"))
    if not words(f.q):                                       # yalnızca boş tırnak
        f.q = None
    f.vendor = text("vendor", params.get("vendor"))
    f.sources = tuple(dict.fromkeys(_csv(params.get("sources") or params.get("source"))))
    unknown = next((s for s in f.sources if s not in KNOWN_SOURCES), None)
    if unknown is not None:
        raise ValueError(f"Bilinmeyen kaynak: {unknown[:40]}")
    df = params.get("date_field") or "change"
    if df not in DATE_FIELDS:
        raise ValueError(f"date_field şunlardan biri olmalı: {', '.join(DATE_FIELDS)}")
    f.date_field = df
    if params.get("days") not in (None, ""):
        f.days = _int("days", params["days"], 1, 3650)
    kev = params.get("kev")
    if kev in ("true", "1"):                                 # eski boolean biçim
        kev = "yes"
    if kev not in (None, "", "yes", "no"):
        raise ValueError("kev 'yes' veya 'no' olmalı")
    f.kev = kev or None
    f.ransomware = _flag(params.get("ransomware"))
    f.trending = _flag(params.get("trending"))
    exp = (params.get("exposure") or "").strip() or None
    if exp not in (None, "open", "any"):
        raise ValueError("exposure 'open' veya 'any' olmalı")
    # Eski 'remote_noauth=1' bağlantıları: aynı amacın yeni karşılığı (giriş gerektirmeyen, internetten)
    f.exposure = exp or ("open" if _flag(params.get("remote_noauth")) else None)
    f.automatable = _flag(params.get("automatable"))
    poc = params.get("poc") or None
    if poc not in (None, "trusted", "suspicious"):
        raise ValueError("poc 'trusted' veya 'suspicious' olmalı")
    f.poc = poc
    f.include_missing = _flag(params.get("include_missing"))
    kd = (params.get("kev_due") or "").strip() or None
    if kd is not None and kd != "overdue":
        kd = str(_int("kev_due 'overdue' veya", kd, 1, 365))
    f.kev_due = kd
    if params.get("fast") not in (None, ""):
        f.fast = _int("fast", params["fast"], 0, 365)
    f.conflict = _flag(params.get("conflict"))
    f.single_source = _flag(params.get("single_source"))
    f.zdi_0day = _flag(params.get("zdi_0day"))
    f.distro_pending = _flag(params.get("distro_pending"))
    ct = (params.get("cwe_type") or "").strip() or None
    if ct is not None and ct not in CWE_TYPES:
        raise ValueError(f"cwe_type şunlardan biri olmalı: {', '.join(CWE_TYPES)}")
    f.cwe_type = ct
    sort = params.get("sort") or "published"   # varsayılan: en yeni yayınlanan üstte
    if sort == "newest":                                     # eski ad
        sort = "published"
    f.sort = sort if sort in SORTS else "published"
    return f


# CIRCL/HN bahsetmelerinde ani artış veya cvemon (X dahil sosyal medya) gündem listesi; iki argüman: _since(TRENDING_HOURS)
TRENDING_SQL = "(v.trending_at >= ? OR v.hype_at >= ?)"


def _repo_verdict(verdicts: str) -> str:
    """Bu kararlardan birini almış bir PoC deposu olan CVE'ler. Depo birden çok CVE'nin PoC'si olabilir: analiz
    kaydındaki CVE'nin yanında, kanıtı o depoya dayanan bütün CVE'ler sayılır.
    CROSS JOIN sırayı sabitler: önce bu karardaki az sayıda depo, sonra onların kanıtları (ix_evidence_url)."""
    return (f"v.cve_id IN (SELECT p.cve_id FROM poc_repos p WHERE p.verdict IN ({verdicts})"
            " UNION SELECT e.cve_id FROM poc_repos p CROSS JOIN evidence e ON e.url = p.url"
            f" WHERE p.verdict IN ({verdicts}))")


def build(f: Filters, include_levels: bool = True, now: datetime | None = None) -> tuple[list[str], list, list[dict]]:
    """(where parçaları, argümanlar, uygulanan filtre özeti)."""
    # Sayaçlarla aynı ölçüt (db.NOT_REJECTED): geri çekilmiş kayıt durumu; eski kayıtlar için başlık da
    where = ["COALESCE(v.record_status, '') != 'rejected' AND COALESCE(v.title, '') != 'REJECTED'"]
    args: list = []
    applied: list[dict] = []
    exact = f.exact
    if f.include_missing:
        applied.append({"key": "include_missing", "label": "Kaydı olmayanlar dahil"})
    elif not exact:   # tam CVE aramasında her zaman bulunsun
        where.append("COALESCE(v.record_status, '') != 'missing'")

    if include_levels and not exact:
        where.append(f"v.e_level IN ({','.join('?' * len(f.levels))})")
        args += list(f.levels)
        if f.levels != DEFAULT_LEVELS:
            applied.append({"key": "levels", "label": "Seviye: " + ", ".join(f"E{x}" for x in f.levels)})
    if f.q:
        label = f"Arama: {f.q}"
        if exact:
            where.append("v.cve_id = ?")
            args.append(exact)
            if f.levels != ALL_LEVELS:
                label += " (tüm seviyeler)"
        else:
            # Her kelime alanlardan en az birinde geçmeli. Uzun kelime daha seçicidir: önce o elerse kısalar hiç aranmaz
            for word in sorted(words(f.q), key=len, reverse=True):
                conds = [contains(c, word) for c in ("v.cve_id", "v.title", "v.vendor", "v.product", "v.description")]
                where.append("(" + " OR ".join(sql for sql, _ in conds) + ")")
                args += [a for _, given in conds for a in given]
            if len(words(f.q, limit=None)) > MAX_WORDS:
                label += f" (ilk {MAX_WORDS} kelime)"
        applied.append({"key": "q", "label": label})
    if f.vendor:
        where.append("v.vendor_key = ?")     # yer tutucu yazıldıysa anahtar None'dır, hiçbir kayıt eşleşmez
        args.append(vendor_key(f.vendor))
        applied.append({"key": "vendor", "label": f"Vendor: {f.vendor}"})
    if f.sources:
        ph = ",".join("?" * len(f.sources))
        low = [s for s in f.sources if s in LOW_ONLY_SOURCES]
        cond = "e.confidence = 'high'" + (f" OR e.source IN ({','.join('?' * len(low))})" if low else "")
        # İlişkisiz alt sorgu bir kez çalışır (ix_evidence_source); EXISTS her zafiyet için ayrı arama yapardı
        where.append(f"v.cve_id IN (SELECT e.cve_id FROM evidence e WHERE e.source IN ({ph}) AND ({cond}))")
        args += [*f.sources, *low]
        applied.append({"key": "sources", "label": "Kaynak: " + ", ".join(f.sources)})
    if f.days:
        s = _since(f.days * 24, now)
        change = "v.last_change >= ?"
        if f.date_field == "change":
            where.append(change)
            args.append(s)
        elif f.date_field == "published":
            where.append("v.published >= ?")
            args.append(s)
        elif f.date_field == "kev":
            where.append("v.kev_date >= ?")
            args.append(s[:10])
        else:
            where.append(f"(v.published >= ? OR v.kev_date >= ? OR {change})")
            args += [s, s[:10], s]
        span = "24 saat" if f.days == 1 else f"{f.days} gün"
        applied.append({"key": "days", "label": f"Son {span} ({DATE_LABELS[f.date_field]})"})
    if f.kev == "yes":
        where.append("v.kev_date IS NOT NULL")
        applied.append({"key": "kev", "label": "KEV'de"})
    elif f.kev == "no":
        where.append("v.kev_date IS NULL")
        applied.append({"key": "kev", "label": "KEV'de değil"})
    if f.kev_due == "overdue":
        where.append("v.kev_due < ?")
        args.append((now or datetime.now(timezone.utc)).strftime("%Y-%m-%d"))
        applied.append({"key": "kev_due", "label": "KEV yama süresi geçmiş"})
    elif f.kev_due:
        today = now or datetime.now(timezone.utc)
        where.append("v.kev_due >= ? AND v.kev_due <= ?")
        args += [today.strftime("%Y-%m-%d"), (today + timedelta(days=int(f.kev_due))).strftime("%Y-%m-%d")]
        applied.append({"key": "kev_due", "label": f"KEV yama son tarihi {f.kev_due} gün içinde"})
    if f.fast is not None:
        where.append(f"{DAYS_TO_ACTIVE} <= ?")
        args.append(f.fast)
        applied.append({"key": "fast", "label": f"Açıklamadan ≤{f.fast} günde sömürüldü"})
    if f.ransomware:
        where.append("v.ransomware = 1")
        applied.append({"key": "ransomware", "label": "Ransomware"})
    if f.trending:
        where.append(TRENDING_SQL)
        args += [_since(TRENDING_HOURS, now)] * 2
        applied.append({"key": "trending", "label": "🔥 Gündemde"})
    if f.exposure == "open":
        where.append(f"{EXPOSURE_SQL} = 'open'")
        applied.append({"key": "exposure", "label": "🌐 İnternetten, giriş gerektirmeyen"})
    elif f.exposure == "any":
        where.append(f"{EXPOSURE_SQL} IS NOT NULL")
        applied.append({"key": "exposure", "label": "🌐 İnternetten (hesap gerekenler dahil)"})
    if f.automatable:
        where.append("v.ssvc_automatable = 'yes'")
        applied.append({"key": "automatable", "label": "Otomatize edilebilir"})
    if f.poc == "trusted":
        where.append(_repo_verdict("'guvenilir'"))
        applied.append({"key": "poc", "label": "Güvenilir PoC var"})
    elif f.poc == "suspicious":
        where.append(_repo_verdict("'supheli', 'kaldirilmis'"))
        applied.append({"key": "poc", "label": "Şüpheli PoC var"})
    if f.conflict:
        where.append(CONFLICT_SQL)
        applied.append({"key": "conflict", "label": "⚖ Çelişkili kanıt"})
    if f.single_source:
        where.append("v.e_level = 3 AND v.e3_groups = 1")
        applied.append({"key": "single_source", "label": "Tek kaynağa dayanan E3"})
    if f.zdi_0day:
        where.append("EXISTS (SELECT 1 FROM context c WHERE c.cve_id = v.cve_id AND c.kind = 'zdi_0day')")
        applied.append({"key": "zdi_0day", "label": "⏳ Yamasız açıklanmış (ZDI 0-day)"})
    if f.distro_pending:
        where.append("v.e_level = 3 AND EXISTS (SELECT 1 FROM context c WHERE c.cve_id = v.cve_id"
                     " AND c.kind = 'patch_status' AND (c.value LIKE 'pending%' OR c.value LIKE 'partial%'))")
        applied.append({"key": "distro_pending", "label": "🐧 Linux dağıtımında yaması bekleyen E3"})
    if f.cwe_type:
        label, ids = CWE_TYPES[f.cwe_type]
        where.append(f"v.cwe IN ({','.join('?' * len(ids))})")
        args += [f"CWE-{i}" for i in ids]
        applied.append({"key": "cwe_type", "label": f"Tür: {label}"})
    return where, args, applied
