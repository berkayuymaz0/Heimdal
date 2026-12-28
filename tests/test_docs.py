"""README ve arayüz metinleri kodla uyumlu mu: ortam değişkenleri, kaynak aralıkları, terimler ve bağlantılar.

Yalnızca depodaki dosyalar okunur; data/ klasörüne ve ağa dokunulmaz.
"""
import ast
import re
from pathlib import Path

import pytest

from collectors import ALL
from core.settings import SPECS

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text()
PY = [p for d in ("core", "api", "collectors") for p in sorted((ROOT / d).rglob("*.py"))]
CODE = "\n".join(p.read_text() for p in PY)
DOCS = [ROOT / "README.md", ROOT / "deploy/vds/README.md"]
WEB = sorted((ROOT / "web").glob("*.html")) + sorted((ROOT / "web").glob("*.js"))
DEPLOY = sorted(p for p in (ROOT / "deploy/vds").iterdir() if p.is_file())


def _env_table() -> str:
    return README.split("### Ortam değişkenleri", 1)[1].split("\n## ", 1)[0]


# ---------------- README tabloları ----------------

def test_readme_lists_all_env_vars():
    names = set(re.findall(r'"((?:HEIMDAL|TELEGRAM)_[A-Z_]+|GITHUB_TOKEN|NVD_API_KEY|VULNCHECK_API_TOKEN)"', CODE))
    table = _env_table()
    assert len(names) > 15 and sorted(n for n in names if f"`{n}`" not in table) == []


def test_env_table_marks_panel_settings():
    """Son sütun: ayar 🔑 panelinden de girilebiliyor mu, yoksa yalnızca ortamdan mı okunuyor?"""
    rows = dict(re.findall(r"^\| `([A-Z_]+)` \|.*\| ([^|]+) \|$", _env_table(), re.M))
    assert set(SPECS) <= set(rows)
    assert {n for n, where in rows.items() if where == "evet"} == set(SPECS)
    assert {where for n, where in rows.items() if n not in SPECS} == {"yalnızca ortam"}


def test_readme_intervals_match_collectors():
    rows = dict(re.findall(r"^\| `(\w+)` \|[^|]*\| (\d+) dk \|", README, re.M))
    assert rows == {c.name: str(c.interval_minutes) for c in ALL}


def test_readme_source_names_match_collectors():
    rows = dict(re.findall(r"^\| `(\w+)` \| ([^|]*) \| \d+ dk \|", README, re.M))
    assert rows == {c.name: c.label for c in ALL}


def test_no_stale_claims():
    assert "sha256" not in README and "ON_FAILURE" not in README


# ---------------- Terimler ----------------

# Bırakılan yazım -> bugünkü terim. Kod içi adlar (single_source, AGGREGATORS) ve saklanan değerler değişmez.
OLD_TERMS = {
    r"yükseliş": "seviye yükselmesi",
    r"derleyici|derleme(?!z)|\bderler\b": "toplayıcı",             # "derlenmiş kitaplık" (derlenmiş dosya) serbesttir
    r"tek (?:bir )?(?:bağımsız )?(?:kaynağa|gruba) dayan": "tek kuruma dayanan",
    r"kaynak grub|kaynak grup": "bağımsız kurum",
    r"\bsilah(?!lan)|\bsilahlandırıl": "silahlanmış",
    r"GitHub PoC(?! depo)": "PoC-in-GitHub",                       # "GitHub PoC deposu": listenin değil deponun adı
    r"Y Combinator": "Hacker News (YC)",
    r"internetten, hesapla|internet · hesap": "internetten · hesap gerekir",
    r"bahsetme sayısı": "bahseden kişi sayısı",
    r"[\"'“>`]Dene[\"'”<`]": "Test et",
    r"CVE Programı": "CVE Program",
    r"(?-i:VulnCheck)(?!['’]?\w*[ -](?:KEV|XDB|(?:API )?token)|\.com)": "VulnCheck KEV",
}
# vulns.e3_basis'te saklanan kurum adı ve onu olduğu gibi gösteren rozet
ALLOWED = re.compile(r"yalnız VulnCheck\b")


def _strings(path: Path):
    """Python dosyasındaki metinler (satır, metin); belge metinleri (docstring) hariç."""
    tree = ast.parse(path.read_text())
    docs = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs:
            yield n.lineno, n.value


def _visible():
    for p in dict.fromkeys(DOCS + WEB + DEPLOY):
        for i, line in enumerate(p.read_text().splitlines(), 1):
            yield f"{p.relative_to(ROOT)}:{i}", line
    for p in [*PY, ROOT / "scheduler.py"]:
        for i, s in _strings(p):
            if s != "VulnCheck":            # core/provenance.py: saklanan kurum adı
                yield f"{p.relative_to(ROOT)}:{i}", s


def test_term_search_covers_all_texts():
    files = {where.rsplit(":", 1)[0] for where, _ in _visible()}
    assert {"scheduler.py", "README.md", "web/index.js", "core/telegram.py"} <= files
    assert {f"deploy/vds/{n}" for n in ("README.md", "heimdal.env.example", "heimdal.service", "setup.sh", "set-keys.sh", "harden.sh")} <= files


@pytest.mark.parametrize("old", OLD_TERMS)
def test_old_terms_do_not_return(old):
    pat = re.compile(old, re.I)
    found = [f"{where}: {m.group()}" for where, text in _visible() for m in pat.finditer(ALLOWED.sub("", text))]
    assert found == [], f"bunun yerine: {OLD_TERMS[old]}"


@pytest.mark.parametrize("text", [
    "yükselişi bildirilmiş", "yalnızca derleyiciye dayanan", "kurumların beyanlarını derler", "bunlar derlemedir",
    "Tek kaynağa dayanan E3", "tek bir bağımsız kaynağa dayanıyor", "2 bağımsız kaynak grubu", "ilk silaha", "E2 silah", "GitHub PoC, Exploit-DB",
    "Hacker News (Y Combinator)", "İnternetten, hesapla sömürülebilir", "🌐 internet · hesap", "bahsetme sayısına", "'Dene' gruba",
    "CVE Programı kaynağı", "ör. VulnCheck) dayanan"])
def test_term_patterns_catch_old_wording(text):
    assert any(re.search(old, text, re.I) for old in OLD_TERMS)


@pytest.mark.parametrize("text", [
    "derlenmiş kitaplık", "silahlanmış exploit", "Silahlanmışa (E2) yükselen", "GitHub PoC deposu: a/b", "VulnCheck KEV", "VulnCheck XDB",
    "VulnCheck API token", "VulnCheck token'ı reddetti", "vulncheck.com", "Test et", "Yeniden dene", "tek kuruma dayanan"])
def test_term_patterns_allow_current_wording(text):
    assert not [old for old in OLD_TERMS if re.search(old, text, re.I)]


# ---------------- Bağlantılar ----------------

def _slug(heading: str) -> str:
    """GitHub'ın başlıktan ürettiği bağlantı adı."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def _anchors(path: Path) -> set[str]:
    text = path.read_text()
    if path.suffix == ".md":
        return {_slug(h) for h in re.findall(r"^#+ (.+)$", re.sub(r"^```.*?^```", "", text, flags=re.M | re.S), re.M)}
    return set(re.findall(r'\bid="([^"]+)"', text))


@pytest.mark.parametrize("path", DOCS + [p for p in WEB if p.suffix == ".html"], ids=lambda p: str(p.relative_to(ROOT)))
def test_local_links_exist(path):
    text = path.read_text()
    links = re.findall(r"\]\(([^)\s]+)\)", text) if path.suffix == ".md" else re.findall(r'\b(?:href|src)="([^"]+)"', text)
    broken = []
    for link in links:
        if re.match(r"[a-z]+:", link):
            continue
        target, _, anchor = link.partition("#")
        target = target.split("?")[0]
        base = ROOT / "web" if target.startswith("/") else path.parent
        file = path if not target else base / (target.lstrip("/") or "index.html")
        if not file.exists() or anchor and anchor not in _anchors(file):
            broken.append(link)
    assert broken == []


def test_mentioned_files_exist():
    names = {(p.relative_to(ROOT), f) for p in DOCS
             for f in re.findall(r"(?<![\w/.])((?:core|collectors|api|web|deploy|tests|config|\.github)/[\w./-]*\w)", p.read_text())}
    assert len(names) > 10 and sorted(f for _, f in names if not (ROOT / f).exists()) == []


def test_structure_lists_every_module():
    """"Yapı" bölümü: core/, api/ ve kök betiklerin hepsi anılır; toplayıcı modülleri kaynak tablosundadır."""
    part = README.split("\n## Yapı", 1)[1].split("\n## ", 1)[0]
    modules = [p for p in PY if p.name != "__init__.py" and "collectors" not in p.parts]
    assert [str(p.relative_to(ROOT)) for p in modules if f"`{p.name}`" not in part and f"`{p.relative_to(ROOT)}`" not in part] == []
