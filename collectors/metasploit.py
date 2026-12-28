"""Metasploit Framework modülleri -> E2; yalnızca hizmet engelleyen auxiliary/dos modülleri -> E1 (PoC)."""
from .base import CVE_RE, Collector, norm_cve

URL = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
DOS_PATH = "modules/auxiliary/dos/"      # hedefi çökertir ama ele geçirmez: silah değil, PoC
RANKS = {600: "excellent", 500: "great", 400: "good", 300: "normal", 200: "average", 100: "low", 0: "manual"}


class MetasploitCollector(Collector):
    name = "metasploit"
    min_records = 1500   # mevcut kayıt sayısının ~yarısı; altı liste/biçim bozukluğu sayılır
    label = "Metasploit"

    def collect(self):
        data = self.fetch(URL, timeout=180).json()
        for key, mod in data.items():
            if mod.get("type") not in ("exploit", "auxiliary"):
                continue
            path = (mod.get("path") or "").lstrip("/")
            for ref in mod.get("references") or []:
                m = CVE_RE.fullmatch(ref)
                if m:
                    yield {
                        "cve": norm_cve(ref), "kind": "poc" if path.startswith(DOS_PATH) else "weaponized",
                        "url": f"https://github.com/rapid7/metasploit-framework/blob/master/{path}",
                        "detail": f"{mod.get('type')}: {mod.get('name')} (rank {RANKS.get(mod.get('rank'), mod.get('rank'))})",
                    }
