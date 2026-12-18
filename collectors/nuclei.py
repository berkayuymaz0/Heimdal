"""ProjectDiscovery nuclei-templates CVE şablonları -> E2."""
import json

from .base import CVE_RE, Collector, norm_cve

URL = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"


class NucleiCollector(Collector):
    name = "nuclei"
    min_records = 2500   # mevcut kayıt sayısının ~yarısı; altı liste/biçim bozukluğu sayılır
    label = "Nuclei"

    def collect(self):
        for line in self.fetch(URL, timeout=120).text.splitlines():
            if not line.strip():
                continue
            t = json.loads(line)
            if not CVE_RE.fullmatch(t.get("ID", "")):
                continue
            info = t.get("Info") or {}
            yield {
                "cve": norm_cve(t["ID"]), "kind": "weaponized",
                "url": f"https://github.com/projectdiscovery/nuclei-templates/blob/main/{t.get('file_path', '')}",
                "detail": f"Nuclei şablonu: {info.get('Name', '')} ({info.get('Severity', '?')})",
            }
