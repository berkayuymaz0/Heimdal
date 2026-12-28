"""GitHub PoC depoları için güven analizi (sahte/zararlı PoC sezgileri).

Arka plan: GitHub'daki CVE PoC depolarının ~%2'si zararlı bulunmuştur (El Yadmani ve ark.,
"Beyond the Surface", 2022; SecurePoC, USENIX WOOT 2025). Burada yalnızca statik, hızlı sinyaller
kullanılır: depo/sahip metadatası, dosya listesi ve az sayıda kaynak dosyanın içeriği.
"""
import re
from datetime import datetime, timezone

GUVENILIR, BELIRSIZ, SUPHELI, KALDIRILMIS = "guvenilir", "belirsiz", "supheli", "kaldirilmis"

# PoC depolarının listesini veren kaynaklar: güven analizi (poc_trust) bunların kanıtının güvenini değiştirir
POC_SOURCES = ("poc_github", "trickest", "circl")

STRONG_EXT = (".exe", ".dll", ".scr", ".msi", ".hta", ".lnk", ".vbs", ".apk", ".docm", ".iso")
WEAK_EXT = (".zip", ".jar", ".so", ".bin", ".pyc", ".rar", ".7z")      # kütüphane, eklenti ve payload olarak olağan
CODE_EXT = (".py", ".sh", ".ps1", ".js", ".go", ".c", ".rb", ".php", ".bat")
MAX_FILE_BYTES = 200_000
MAX_FILES = 12
INSTALL_FILES = ("setup.py", "install.sh", "setup.sh", "requirements.txt", "package.json", "makefile")

_REPO_RE = re.compile(r"^https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/*([/?#].*)?$", re.I)
# Depo kökü veya dosya ağacı dışındaki GitHub sayfaları (advisory, issue, commit...) PoC deposu değildir
_NON_REPO_PATH = re.compile(r"^https?://(?:www\.)?github\.com/[^/]+/[^/]+/(?:security|issues|pull|commit|commits|compare|releases"
                            r"|discussions|wiki|actions|blob)(?:[/?#]|$)", re.I)
# Zamanla kendiliğinden geçen işaretler: yalnızca bunlara dayanan şüphe, depo tam okunamıyor diye sürdürülmez
# (gerekçenin tamamı eşleşir: "Depo 3 günden yeni/install.sh: …" bir dosya yoludur)
YOUNG_OWNER, YOUNG_REPO = "Sahip hesabı çok yeni", "Depo 3 günden yeni"
_TEMPORARY = re.compile(rf"{YOUNG_OWNER} \(-?\d+ gün\)|{YOUNG_REPO} ve hiç yıldızı yok")
POC_NAME = re.compile(r"cve|poc|exploit|vuln|rce|lpe", re.I)
NAMED_POC = re.compile(r"cve|exploit|poc", re.I)
BUILD_WRAPPERS = ("gradle-wrapper.jar", "maven-wrapper.jar")
_RESERVED_OWNERS = {"advisories", "orgs", "topics", "features", "settings", "marketplace", "sponsors", "apps"}

# Aşağıdaki desenler saldırganın yazdığı metinde çalışır ve re GIL'i tutar: hepsi metin boyuyla doğrusal kalmalı
# (sınırsız tekrar ya sol sınırla başlar ya da ardındaki başarısızlıkta geri dönmez)
B64_BLOB = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{400,}={0,2}")
DECODE_EXEC = re.compile(
    r"(?:exec|eval)\s*\(\s*(?:[\w.]*b64decode|base64\.|bytes\.fromhex|codecs\.decode|zlib\.decompress"
    r"|marshal\.loads|__import__\(\s*['\"](?:base64|zlib|marshal)|compile\()", re.I)
DECODER = re.compile(r"(?:b64decode|FromBase64String|base64\s+-d|atob\s*\(|exec\s*\(|eval\s*\()", re.I)
PS_ENC = re.compile(r"powershell(?:\.exe)?[^\n]{0,80}\s-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", re.I)
# Borudan önceki son indirme komutundan başlar ("apt install curl && curl … | sh" içinde ikincisinden)
PIPE_SHELL = re.compile(r"(?:curl|wget)\s(?:(?!(?:curl|wget)\s)[^\n|;]){0,200}\|\s*+(?:sudo\s++)?(?:ba|z)?sh\b", re.I)
EXFIL = re.compile(r"(discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|pastebin\.com/raw/"
                   r"|transfer\.sh/|ngrok\.io|webhook\.site/)", re.I)
# İstek yakalama adresleri: README'de çoğunlukla "kendi adresinizi yazın" örneğidir, orada sayılmaz
REQUEST_CATCHERS = ("webhook.site/", "ngrok.io")

# Bilinen kurulum betiği adresleri. Ana makine adı tam eşleşir; '@', '%' ve '..' içeren adres bilinen sayılmaz
# (https://get.docker.com@evil.tld, …/nvm-sh/../evil/…)
_KNOWN_INSTALLER = re.compile(
    r"(?:https?://)?(?:(?:get\.docker\.com|sh\.rustup\.rs|install\.python-poetry\.org|astral\.sh)(?=/|$)"
    r"|raw\.githubusercontent\.com/nvm-sh/)(?!\S*\.\.)[\w./+~-]*", re.I | re.A)
# Nereden indirildiğini değiştirmeyen seçenekler: -fsSL, -o-, -qO-, -O -, --tlsv1.2, --proto '=https'. Vekil sunucu (-x),
# ayar dosyası (-K) ve adres listesi (-i) gibileri burada yoktur: komutu bilinmeyen yaparlar
_FETCH_OPTION = re.compile(r"-[fsSLqv46]*(?:[oO]-?)?|=https|--(?:fail|silent|show-error|location|proto|tlsv1\.[0-3]"
                           r"|quiet|no-verbose|compressed|https-only)")
_NUMBER_OPTION = re.compile(r"\s--(?:retry|connect-timeout|max-time)\s+\d{1,5}(?!\S)", re.A)
# Bilinen kurulum komutunun satırında, komutun dışında kalan başka bir indirme komutu (argümansız ad sayılmaz) ya da adres
_OTHER_FETCH = re.compile(
    r"://|(?<!command -v )(?<!which )\b(?:curl|wget|fetch|aria2c|ncat|nc|iwr|irm|invoke-webrequest)\s++(?!&&|\|\||;)"
    r"|[\w-]\.[a-z]{2,63}(?:/|:\d)|(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", re.I | re.A)
# xargs/parallel, girdisindeki adresi argümansız görünen indirme komutuna (ya da çıkarılan bilinen komuta, \0) ekler.
# Tırnaklı ya da kaçışlı ayraç (-d ';') komutu bitirmez; tarama sonraki xargs'ta durur, onu kendi eşleşmesi okur
_XARGS_FETCH = re.compile(
    r"\b(?:g?xargs|parallel)\s(?:(?!(?:xargs|parallel)\s)(?:[^;&|]|(?<=['\"\\])[;&|]))*?"
    r"(?:\0|\b(?:curl|wget|fetch|aria2c|ncat|nc|iwr|irm|invoke-webrequest)\b)", re.I | re.A)
_CONTINUATION = re.compile(r"\\\r?\n[ \t]*+")
# Paket kurma komutu: buradaki curl/wget paket adıdır, çalışmaz. Yalnızca komut yerinde sayılır: satır başında ya da
# ayraçtan sonra, araya yalnızca kabuk sözcüğü, "- run:", RUN, atama ve sudo girebilir ("curl apt install 3232235777"
# indirme komutudur). Bu önek (1. grup) metinde kalır, içindeki adres görülür. Nokta, '/' ya da ':' içeren argüman eşleşmez
_ASSIGNMENTS = r"(?:[A-Za-z_]\w{0,60}+=[^\s;&|()`$'\"]{0,100}+[ \t]++){0,5}+"
_PACKAGE_INSTALL = re.compile(
    r"((?:^|&&|\|\||[;|])[ \t]*+(?:(?:-[ \t]++)?+run:[ \t]++|RUN[ \t]++)?+(?:(?:then|do|else|\{)[ \t]++|\([ \t]*+){0,5}+"
    + _ASSIGNMENTS +
    r"(?:sudo(?:[ \t]++(?:-[ug][ \t]++[\w-]{1,40}+|--?[A-Za-z][\w-]{0,40}+(?:=[\w,]{1,100}+)?+))*+[ \t]++)?+" + _ASSIGNMENTS + r")"
    r"(?:apt-get|apt|yum|dnf|apk|zypper|brew)(?:[ \t]{1,5}-[\w-]{1,40}+){0,5}+[ \t]{1,5}(?:install|add)"
    r"(?:[ \t]{1,5}[\w+-]{1,40}+){1,30}+[ \t]{0,5}(?=&&|\|\||[;)]|$)", re.A)


def is_temporary(reason: str) -> bool:
    """Gerekçe yalnızca hesabın ya da deponun yeniliği mi?"""
    return _TEMPORARY.fullmatch(reason) is not None


def parse_repo_url(url: str) -> tuple[str, str] | None:
    m = _REPO_RE.match(url or "")
    if not m or m.group(1).lower() in _RESERVED_OWNERS:
        return None
    return m.group(1), m.group(2)


def repo_root(url: str) -> str | None:
    """Deponun tek biçimli adresi: küçük harfli, sonunda '/' yok (GitHub sahip ve depo adında harf ayırmaz)."""
    p = parse_repo_url(url)
    return f"https://github.com/{p[0]}/{p[1]}".lower() if p else None


def evidence_url(url: str) -> str:
    """Kanıtın saklanacak adresi. Depo adresi (sonundaki '/', '.git', '?tab=…', '#readme' dahil) repo_root biçimine
    gelir; yoksa aynı depo ikinci bir kanıt satırı olur. Klasör bağlantısının (/tree/…) yalnızca sahip/depo kısmı
    değişir, klasör yolu harf ayırır. Dosya, advisory, gist ve başka siteler olduğu gibi kalır."""
    if "github.com/" not in (url or "").lower():
        return url or ""
    root = repo_root(url)
    if root is None:
        return url
    rest = _REPO_RE.match(url).group(3) or ""
    if rest.startswith("/tree/"):
        return root + rest
    return url if rest.startswith("/") else root


def is_poc_repo_url(url: str, from_poc_list: bool) -> bool:
    """Analize uygun PoC deposu mu? PoC-in-GitHub listesi doğrudan PoC depolarıdır; diğer kaynaklarda
    yalnızca adı PoC'ye benzeyen depo kökleri alınır (projenin kendi advisory/issue sayfaları değil)."""
    p = parse_repo_url(url)
    if not p or _NON_REPO_PATH.match(url):
        return False
    return from_poc_list or bool(POC_NAME.search(p[1]))


def pick_files(tree: list[dict]) -> list[str]:
    """Okunacak dosyalar: README, kurulum dosyaları (her addan en sığdaki), adında cve/exploit/poc geçen kod, sonra
    diğer küçük kod dosyaları; her grupta sığ dizindekiler önce."""
    blobs = [t for t in tree if t.get("type") == "blob"]
    readmes = [t["path"] for t in blobs if _is_readme(t["path"])]
    small = [t["path"] for t in sorted(blobs, key=lambda t: (t["path"].count("/"), t.get("size") or 0))
             if (t.get("size") or 0) <= MAX_FILE_BYTES]
    install: dict[str, str] = {}
    for path in small:
        if _file_name(path) in INSTALL_FILES:
            install.setdefault(_file_name(path), path)
    code = [path for path in small if path.lower().endswith(CODE_EXT)]
    code.sort(key=lambda path: not NAMED_POC.search(_file_name(path)))
    return list(dict.fromkeys(readmes[:1] + list(install.values()) + code))[:MAX_FILES]


def has_oversized_code(tree: list[dict]) -> bool:
    """Yalnızca boyutu yüzünden okunmayan kod ya da kurulum dosyası var mı?"""
    return any(t.get("type") == "blob" and (t.get("size") or 0) > MAX_FILE_BYTES
               and (t["path"].lower().endswith(CODE_EXT) or _file_name(t["path"]) in INSTALL_FILES) for t in tree)


def _age_days(iso: str | None, now: datetime) -> float | None:
    if not iso:
        return None
    try:
        return (now - datetime.fromisoformat(iso.replace("Z", "+00:00"))).total_seconds() / 86400
    except ValueError:
        return None


def _file_name(path: str) -> str:
    return path.lower().split("/")[-1]


def _is_readme(path: str) -> bool:
    return _file_name(path).startswith("readme") and not path.lower().endswith(CODE_EXT)


def _known_installer(command: str) -> bool:
    """curl/wget komutu yalnızca bilinen kurulum adreslerinden mi indiriyor? Tanınmayan her argüman ("$URL", ikinci bir
    adres, vekil sunucu) komutu bilinmeyen yapar."""
    args = [a.strip("'\"`") for a in _NUMBER_OPTION.sub(" ", command.split("|")[0]).split()[1:]]
    addresses = [a for a in args if not _FETCH_OPTION.fullmatch(a)]
    return bool(addresses) and all(_KNOWN_INSTALLER.fullmatch(a) for a in addresses)


def _pipes_unknown_to_shell(text: str) -> bool:
    """İnternetten indirilip doğrudan shell'e verilen, bilinen kurulum adresi olmayan bir betik var mı? Bilinen komutun
    satırında başka bir indirme ya da adres varsa o da bilinmeyen sayılır. "\\" ile bölünmüş satır hem olduğu gibi hem
    birleştirilerek okunur: bölünme, indirme komutunun argümanını ("curl \\", "apt install 3232235777") paket kurma gibi gösterir."""
    text = text.replace("\0", " ")
    if not all(_known_installer(m.group()) for m in PIPE_SHELL.finditer(text)):
        return True
    text = PIPE_SHELL.sub("\0", text)
    joined = _CONTINUATION.sub(" ", text)
    return _mixed_line(text, _OTHER_FETCH) or _mixed_line(joined, _OTHER_FETCH) or _mixed_line(joined, _XARGS_FETCH)


def _mixed_line(text: str, fetch: re.Pattern) -> bool:
    """Bilinen komutun (NUL) bulunduğu satırların birinde, paket kurma komutları dışında, fetch eşleşiyor mu?"""
    return any("\0" in line and fetch.search(_PACKAGE_INSTALL.sub(r"\1 ", line)) for line in text.split("\n"))


def analyze(meta: dict | None, owner: dict | None, tree: list[dict], files: dict[str, str], cve: str,
            now: datetime | None = None) -> tuple[str, int, list[str]]:
    """(karar, skor 0-100, gerekçeler)."""
    now = now or datetime.now(timezone.utc)
    if meta is None:
        return KALDIRILMIS, 0, ["Depo silinmiş veya erişilemiyor (zararlı PoC'ler sıklıkla kaldırılır)"]

    strong: list[str] = []
    weak: list[str] = []
    info: list[str] = []

    owner_age = _age_days((owner or {}).get("created_at"), now)
    repo_age = _age_days(meta.get("created_at"), now)
    stars = meta.get("stargazers_count") or 0
    # Köklü depo: çok yıldızlı ve eski hesap; büyük projelerde test/build ikilileri olağandır
    established = stars >= 100 and owner_age is not None and owner_age >= 730

    for exts, what, signals in ((STRONG_EXT, "Çalıştırılabilir dosya", strong),
                                (WEAK_EXT, "Derlenmiş dosya veya arşiv", weak)):
        bins = [t["path"] for t in tree if t.get("type") == "blob" and t["path"].lower().endswith(exts)
                and not t["path"].lower().endswith(BUILD_WRAPPERS)]
        if bins:
            msg = f"{what} içeriyor: {', '.join(bins[:3])}" + (f" (+{len(bins) - 3})" if len(bins) > 3 else "")
            if established:
                info.append(msg + " (köklü depoda olağan; yine de kaynağı görmeden çalıştırmayın)")
            else:
                signals.append(msg + ". Kaynağı görmeden çalıştırmayın")

    for path, text in files.items():
        if DECODE_EXEC.search(text):
            strong.append(f"{path}: gizlenmiş kod çözülüp çalıştırılıyor (exec/eval + decode)")
        elif B64_BLOB.search(text) and DECODER.search(text):
            strong.append(f"{path}: uzun base64 bloğu ve çözücü/çalıştırıcı birlikte")
        if PS_ENC.search(text):
            strong.append(f"{path}: kodlanmış PowerShell komutu (-enc)")
        leak = next((m.group(1) for m in EXFIL.finditer(text)
                     if not (_is_readme(path) and m.group(1).lower() in REQUEST_CATCHERS)), None)
        if leak:
            strong.append(f"{path}: veri sızdırma göstergesi ({leak})")
        if _pipes_unknown_to_shell(text):
            if _file_name(path) in INSTALL_FILES:
                strong.append(f"{path}: kurulumda internetten indirilen betik doğrudan shell'e veriliyor")
            elif _is_readme(path):
                weak.append(f"{path}: internetten indirilen betiği doğrudan shell'e veren komut")
            else:
                weak.append(f"{path}: indirip shell'e veren komut (payload da olabilir)")

    if owner_age is not None and owner_age < 30:
        weak.append(f"{YOUNG_OWNER} ({int(owner_age)} gün)")
    if repo_age is not None and repo_age < 3 and stars == 0:
        weak.append(f"{YOUNG_REPO} ve hiç yıldızı yok")
    haystack = " ".join([meta.get("name") or "", meta.get("description") or "", *files.values()])
    if cve and not established and cve.lower() not in haystack.lower():
        weak.append(f"README/kodda {cve} geçmiyor")

    positive = stars >= 20 and owner_age is not None and owner_age >= 365
    score = max(0, min(100, 60 - 40 * len(strong) - 15 * len(weak) + (30 if positive else 0) + min(stars, 100) // 10))
    if strong or len(weak) >= 2:
        verdict = SUPHELI
    elif positive and not weak:
        verdict = GUVENILIR
    else:
        verdict = BELIRSIZ
    reasons = strong + weak + info
    if positive:
        reasons.append(f"{stars} yıldız, sahip hesabı {int(owner_age // 365)}+ yıllık")
    return verdict, score, reasons
