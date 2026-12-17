"""nomi-sec/PoC-in-GitHub: GitHub'da PoC deposu bulunan CVE'ler -> E1.

README.md raw.githubusercontent üzerinden okunur: GitHub API limiti yoktur, ETag desteklenir
ve her CVE başlığının altında PoC depolarının linkleri bulunur.
"""
import re

from .base import CVE_RE, Collector, norm_cve

README = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/README.md"
HEAD = re.compile(r"^###\s+(CVE-\d{4}-\d{4,})", re.M)
REPO = re.compile(r"^- \[([^\]]+)\]\((https://github\.com/[^)\s]+)\)", re.M)
MAX_REPOS = 25  # CVE başına en fazla bu kadar depo linki saklanır


def parse_readme(text: str):
    heads = list(HEAD.finditer(text))
    for i, h in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        repos = REPO.findall(text, h.end(), end)
        yield norm_cve(h.group(1)), repos


class PocGithubCollector(Collector):
    name = "poc_github"
    label = "PoC-in-GitHub"

    def collect(self):
        text = self.fetch(README, timeout=180).text
        seen = 0
        for cve, repos in parse_readme(text):
            if not CVE_RE.fullmatch(cve):
                continue
            seen += 1
            for name, url in repos[:MAX_REPOS]:
                yield {"cve": cve, "kind": "poc", "url": url, "detail": f"GitHub PoC deposu: {name}"}
        if seen < 1000:  # biçim değiştiyse tüm kanıtları silmemek için
            raise RuntimeError(f"README beklenenden az CVE içeriyor ({seen}); biçim değişmiş olabilir")
