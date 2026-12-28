"""CISA Known Exploited Vulnerabilities -> E3."""
from core import db
from .base import Collector, norm_cve

URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"


class KevCollector(Collector):
    name = "cisa_kev"
    min_records = 900   # mevcut kayıt sayısının ~yarısı; altı liste/biçim bozukluğu sayılır
    label = "CISA KEV"

    def collect(self):
        data = self.fetch(URL).json()
        for v in data["vulnerabilities"]:
            cve = norm_cve(v["cveID"])
            yield {
                "cve": cve, "kind": "active",
                "url": f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={cve}",
                "detail": f"KEV'e eklendi {v.get('dateAdded')}", "raw": v, "source_date": v.get("dateAdded"),
            }

    def after_sync(self, conn, records):
        for r in records:
            v = r["raw"]
            db.update_vuln(conn, r["cve"], {
                "kev_date": v.get("dateAdded"), "kev_due": v.get("dueDate"),
                "ransomware": 1 if v.get("knownRansomwareCampaignUse") == "Known" else 0,
            })
            # Üretici bilinmiyorsa çift bütün olarak KEV'den gelir: kayıttaki ürün başka bir üreticinin adıyla birleşmez
            vendor, product = db.real_name(v.get("vendorProject")), db.real_name(v.get("product"))
            stored = conn.execute("SELECT vendor FROM vulns WHERE cve_id = ?", (r["cve"],)).fetchone()
            if vendor and stored and db.real_name(stored[0]) is None:
                conn.execute("UPDATE vulns SET vendor = ?, product = ? WHERE cve_id = ?", (vendor, product, r["cve"]))
            db.update_vuln(conn, r["cve"], {
                "title": v.get("vulnerabilityName"), "description": v.get("shortDescription"),
                "vendor": vendor, "product": product,
            }, only_if_empty=True)
        # CISA kaydı katalogdan çıkardıysa (snapshot silmesi kanıtı kaldırdı) KEV alanları da temizlenir; yoksa CVE
        # "KEV'de" görünmeye, KEV sayılarına ve yama son tarihi uyarılarına girmeye devam ederdi. Liste eksik geldiği
        # için silme atlandıysa kanıt durduğundan alanlar da korunur.
        listed = {r["cve"] for r in records}
        gone = [r[0] for r in conn.execute(
            "SELECT cve_id FROM vulns v WHERE kev_date IS NOT NULL AND NOT EXISTS"
            " (SELECT 1 FROM evidence e WHERE e.cve_id = v.cve_id AND e.source = 'cisa_kev')") if r[0] not in listed]
        conn.executemany("UPDATE vulns SET kev_date = NULL, kev_due = NULL, ransomware = 0 WHERE cve_id = ?",
                         [(c,) for c in gone])
        return set()
