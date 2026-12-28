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

BINARY_EXT = (".exe", ".dll", ".so", ".scr", ".msi", ".jar", ".pyc", ".bin", ".zip", ".rar", ".7z")
CODE_EXT = (".py", ".sh", ".ps1", ".js", ".go", ".c", ".rb", ".php", ".bat")
MAX_FILE_BYTES = 200_000
MAX_FILES = 8

_REPO_RE = re.compile(r"^https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/*([/?#].*)?$", re.I)
# Depo kökü veya dosya ağacı dışındaki GitHub sayfaları (advisory, issue, commit...) PoC deposu değildir
_NON_REPO_PATH = re.compile(r"^https?://github\.com/[^/]+/[^/]+/(?:security|issues|pull|commit|commits|compare|releases"
                            r"|discussions|wiki|actions|blob)(?:[/?#]|$)", re.I)
POC_NAME = re.compile(r"cve|poc|exploit|vuln|rce|lpe", re.I)
BUILD_WRAPPERS = ("gradle-wrapper.jar", "maven-wrapper.jar")
_RESERVED_OWNERS = {"advisories", "orgs", "topics", "features", "settings", "marketplace", "sponsors", "apps"}

B64_BLOB = re.compile(r"[A-Za-z0-9+/]{400,}={0,2}")
DECODE_EXEC = re.compile(
    r"(?:exec|eval)\s*\(\s*(?:[\w.]*b64decode|base64\.|bytes\.fromhex|codecs\.decode|zlib\.decompress"
    r"|marshal\.loads|__import__\(\s*['\"](?:base64|zlib|marshal)|compile\()", re.I)
DECODER = re.compile(r"(?:b64decode|FromBase64String|base64\s+-d|atob\s*\(|exec\s*\(|eval\s*\()", re.I)
PS_ENC = re.compile(r"powershell(?:\.exe)?[^\n]{0,80}\s-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", re.I)
PIPE_SHELL = re.compile(r"(?:curl|wget)\s[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b", re.I)
EXFIL = re.compile(r"(discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|pastebin\.com/raw/"
                   r"|transfer\.sh/|ngrok\.io|webhook\.site/)", re.I)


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
    """README ve sığ dizindeki küçük kod dosyalarını seçer."""
    blobs = [t for t in tree if t.get("type") == "blob"]
    readmes = [t["path"] for t in blobs if t["path"].lower().split("/")[-1].startswith("readme")]
    code = sorted((t for t in blobs if t["path"].lower().endswith(CODE_EXT) and (t.get("size") or 0) <= MAX_FILE_BYTES),
                  key=lambda t: (t["path"].count("/"), t.get("size") or 0))
    return (readmes[:1] + [t["path"] for t in code])[:MAX_FILES]


def _age_days(iso: str | None, now: datetime) -> float | None:
    if not iso:
        return None
    try:
        return (now - datetime.fromisoformat(iso.replace("Z", "+00:00"))).total_seconds() / 86400
    except ValueError:
        return None


def _is_install_file(path: str) -> bool:
    name = path.lower().split("/")[-1]
    return name.startswith("readme") or name in ("setup.py", "install.sh", "setup.sh", "requirements.txt",
                                                 "package.json", "makefile")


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

    bins = [t["path"] for t in tree if t.get("type") == "blob" and t["path"].lower().endswith(BINARY_EXT)
            and not t["path"].lower().endswith(BUILD_WRAPPERS)]
    if bins:
        msg = (f"Derlenmiş dosya veya arşiv içeriyor: {', '.join(bins[:3])}"
               + (f" (+{len(bins) - 3})" if len(bins) > 3 else ""))
        if established:
            info.append(msg + " (köklü depoda olağan; yine de kaynağı görmeden çalıştırmayın)")
        else:
            strong.append(msg + ". Kaynağı görmeden çalıştırmayın")

    for path, text in files.items():
        if DECODE_EXEC.search(text):
            strong.append(f"{path}: gizlenmiş kod çözülüp çalıştırılıyor (exec/eval + decode)")
        elif B64_BLOB.search(text) and DECODER.search(text):
            strong.append(f"{path}: uzun base64 bloğu ve çözücü/çalıştırıcı birlikte")
        if PS_ENC.search(text):
            strong.append(f"{path}: kodlanmış PowerShell komutu (-enc)")
        m = EXFIL.search(text)
        if m:
            strong.append(f"{path}: veri sızdırma göstergesi ({m.group(1)})")
        if PIPE_SHELL.search(text):
            if _is_install_file(path):
                strong.append(f"{path}: kurulumda internetten indirilen betik doğrudan shell'e veriliyor")
            else:
                weak.append(f"{path}: indirip shell'e veren komut (payload da olabilir)")

    if owner_age is not None and owner_age < 30:
        weak.append(f"Sahip hesabı çok yeni ({int(owner_age)} gün)")
    if repo_age is not None and repo_age < 3 and stars == 0:
        weak.append("Depo 3 günden yeni ve hiç yıldızı yok")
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
