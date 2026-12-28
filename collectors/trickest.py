"""trickest/cve: CVE başına GitHub PoC depoları -> E1.

`github.txt` "CVE-… - https://github.com/sahip/depo" satırlarından oluşur ama yalnızca o CVE'den bahseden
depoları da içerir (eğitim notları, araç listeleri). Gürültüyü azaltmak için yalnızca depo adında CVE
numarası geçenler alınır. Bu depolar PoC güven analizinden geçer (şüpheliler düşük güvene iner).
"""
import re

from .base import CVE_RE, Collector, norm_cve

URL = "https://raw.githubusercontent.com/trickest/cve/main/github.txt"
LINE = re.compile(r"^(CVE-\d{4}-\d{4,})\s+-\s+(https://github\.com/[\w.-]+/[\w.-]+)/?\s*$", re.I | re.M)
MAX_REPOS = 25


def parse(text: str):
    """(cve, depo url) — yalnızca depo adı CVE numarasını içerenler, CVE başına en fazla MAX_REPOS."""
    per: dict[str, int] = {}
    for m in LINE.finditer(text):
        cve, url = norm_cve(m.group(1)), m.group(2)
        if not CVE_RE.fullmatch(cve) or cve.startswith("CVE-0000"):
            continue
        repo = url.rsplit("/", 1)[-1].upper().replace("_", "-")
        if not re.search(re.escape(cve) + r"(?!\d)", repo):      # CVE-2019-1510, CVE-2019-15107 deposuna uymaz
            continue
        if per.get(cve, 0) >= MAX_REPOS:
            continue
        per[cve] = per.get(cve, 0) + 1
        yield cve, url


class TrickestCollector(Collector):
    name = "trickest"
    label = "Trickest CVE (GitHub PoC depoları)"
    interval_minutes = 720

    def collect(self):
        text = self.fetch(URL, timeout=300).text
        n = 0
        for cve, url in parse(text):
            n += 1
            yield {"cve": cve, "kind": "poc", "url": url, "detail": f"GitHub PoC deposu: {url.split('github.com/', 1)[1]}"}
        if n < 5000:  # biçim değiştiyse veya dosya yarım geldiyse tüm kanıtları silmemek için
            raise RuntimeError(f"github.txt beklenenden az PoC içeriyor ({n}); biçim değişmiş olabilir")
