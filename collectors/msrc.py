"""Microsoft MSRC (Patch Tuesday CVRF): Exploited:Yes -> E3."""
import re

from core import db
from core.http import NotModified
from .base import CVE_RE, Collector, norm_cve

UPDATES = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
JSON = {"Accept": "application/json"}
EXPLOIT_NOTE = re.compile(r"exploit(?:ed|ation)", re.I)


def exploited_date(v: dict) -> str | None:
    """Revizyon notu sömürüden söz ediyorsa ("Exploitation Detected" olarak güncellendi) o revizyonun tarihi."""
    noted = [r["Date"] for r in v.get("RevisionHistory") or [] if db.norm_date(r.get("Date"))
             and EXPLOIT_NOTE.search((r.get("Description") or {}).get("Value") or "")]
    return min(noted)[:10] if noted else None


def _revision_dates(v: dict) -> list[str]:
    return sorted(r["Date"][:10] for r in v.get("RevisionHistory") or [] if db.norm_date(r.get("Date")))


def published_date(v: dict) -> str | None:
    """Açığın ilk yayımlandığı revizyonun tarihi."""
    dates = _revision_dates(v)
    return dates[0] if dates else None


def latest_revision(v: dict) -> str | None:
    """Açığın son revizyonu. Microsoft sömürü durumunu revizyonla değiştirir: beyan bu tarihten geç olamaz.
    Belgeler son güncellenmeye göre seçildiğinden eski bir ay yeniden pencereye girebilir; oradaki aylardır duran
    beyan "bugün" değil, en geç bu tarih sayılır."""
    dates = _revision_dates(v)
    return dates[-1] if dates else None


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
                    url = f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}"
                    yield {
                        "cve": norm_cve(cve), "kind": "active",
                        "url": url,
                        "detail": f"MSRC {doc['ID']}: {(v.get('Title') or {}).get('Value', '')} (Exploited:Yes)",
                        "title": (v.get("Title") or {}).get("Value"),
                        "source_date": (exploited_date(v) or self.claim_date(norm_cve(cve), url, published_date(v))
                                        or latest_revision(v)),
                    }
        if not changed:
            raise NotModified(UPDATES)

    def after_sync(self, conn, records):
        for r in records:
            db.update_vuln(conn, r["cve"], {"title": r.get("title"), "vendor": "Microsoft"}, only_if_empty=True)
        return set()
