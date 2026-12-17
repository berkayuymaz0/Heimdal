"""Microsoft MSRC (Patch Tuesday CVRF): Exploited:Yes -> E3."""
from core import db
from core.http import NotModified
from .base import CVE_RE, Collector, norm_cve

UPDATES = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
JSON = {"Accept": "application/json"}


class MsrcCollector(Collector):
    name = "msrc"
    label = "Microsoft MSRC"
    interval_minutes = 30
    snapshot = False   # yalnızca son birkaç ayın belgeleri işlenir
    months = 3

    def collect(self):
        from core import http
        docs = http.get(UPDATES, headers=JSON).json()["value"]
        docs.sort(key=lambda d: d.get("CurrentReleaseDate") or "", reverse=True)
        changed = False
        for doc in docs[: self.months + 2]:  # "early" ara bültenleri de kapsasın
            try:
                cvrf = self.fetch(doc["CvrfUrl"], headers=JSON, timeout=120).json()
            except NotModified:
                continue
            changed = True
            for v in cvrf.get("Vulnerability") or []:
                cve = v.get("CVE") or ""
                if not CVE_RE.fullmatch(cve):
                    continue
                texts = [(t.get("Description") or {}).get("Value") or "" for t in v.get("Threats") or []
                         if t.get("Type") == 1]
                if any("Exploited:Yes" in t for t in texts):
                    yield {
                        "cve": norm_cve(cve), "kind": "active",
                        "url": f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}",
                        "detail": f"MSRC {doc['ID']}: {(v.get('Title') or {}).get('Value', '')} (Exploited:Yes)",
                        "title": (v.get("Title") or {}).get("Value"),
                    }
        if not changed:
            raise NotModified(UPDATES)

    def after_sync(self, conn, records):
        for r in records:
            db.update_vuln(conn, r["cve"], {"title": r.get("title"), "vendor": "Microsoft"}, only_if_empty=True)
        return set()
