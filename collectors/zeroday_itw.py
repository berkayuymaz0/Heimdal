"""Google Project Zero "0day In the Wild" tablosu -> E3.

Tablo, gerçek saldırılarda sıfırıncı gün olarak yakalanmış açıkları yıl başına bir sayfada tutar.
Yeni yıllar yeni sayfa olarak eklendiği için sayfalar (gid) her çalıştırmada tablonun
htmlview sayfasından bulunur; başlığı "CVE," ile başlayan her sayfa CSV olarak okunur.
Tam liste olduğu için snapshot=True; herhangi bir sayfa alınamazsa tur hata sayılır.
"""
import csv
import io
import re

from core import db, http
from core.exploitability import refresh_speed
from .base import CVE_RE, Collector, norm_cve

SHEET = "1lkNJ0uQwbeC1ZTRrxdtuPLCIl7mlUreoKfSIgajnSyY"
HTMLVIEW = f"https://docs.google.com/spreadsheets/d/{SHEET}/htmlview"
CSV_URL = f"https://docs.google.com/spreadsheets/d/{SHEET}/export?format=csv&gid={{gid}}"
PUBLIC_URL = f"https://docs.google.com/spreadsheets/d/{SHEET}/edit#gid={{gid}}"
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def sheet_gids(html: str) -> list[str]:
    return list(dict.fromkeys(re.findall(r"gid=(\d+)", html)))


def parse_sheet(text: str, gid: str) -> list[dict]:
    """Bir yıl sayfasının CSV'sinden kanıt kayıtları. Başlığı CVE ile başlamayan sayfa (giriş) boş döner."""
    if not text.lstrip("﻿").startswith("CVE,"):
        return []
    out = []
    for row in csv.DictReader(io.StringIO(text)):
        cves = CVE_RE.findall(row.get("CVE") or "")
        if not cves:
            continue
        found = (row.get("Date Discovered") or "").strip()
        patched = (row.get("Date Patched") or "").strip()
        # Keşif tarihi çoğu zaman "???"; o zaman yama tarihi (sömürünün en geç olduğu an) kullanılır
        date = found if _DATE.match(found) else patched if _DATE.match(patched) else None
        what = " ".join(x for x in (row.get("Vendor"), row.get("Product")) if x)
        detail = f"0-day olarak gerçek saldırıda yakalandı ({what}"
        detail += f", keşif {found})" if _DATE.match(found) else f", yama {patched})" if _DATE.match(patched) else ")"
        for c in cves:
            out.append({"cve": norm_cve(c), "kind": "active", "url": PUBLIC_URL.format(gid=gid),
                        "detail": detail, "source_date": date,
                        "patched": patched if _DATE.match(patched) else None})
    return out


class ZeroDayItwCollector(Collector):
    name = "zeroday_itw"
    min_records = 200   # mevcut kayıt sayısının ~yarısı; altı liste/biçim bozukluğu sayılır
    label = "Project Zero 0-day ITW"
    interval_minutes = 360

    def collect(self):
        gids = sheet_gids(http.get(HTMLVIEW, timeout=60).text)
        if not gids:
            raise RuntimeError("Project Zero tablosunda sayfa bulunamadı (biçim değişmiş olabilir)")
        records = []
        for gid in gids:
            records += parse_sheet(http.get(CSV_URL.format(gid=gid), timeout=60).text, gid)
        if not records:
            raise RuntimeError("Project Zero tablosundan kayıt okunamadı (biçim değişmiş olabilir)")
        # Aynı CVE birden çok sayfada olabilir (ör. özet ve yıl sayfası): CVE başına tek kanıt,
        # tarihi olan ve en erken tarihli kayıt tercih edilir
        best: dict[str, dict] = {}
        for r in records:
            cur = best.get(r["cve"])
            if cur is None or (r["source_date"] and (not cur["source_date"] or r["source_date"] < cur["source_date"])):
                best[r["cve"]] = r
        # Yama tarihi = açığın kamuya açıklandığı gün (exploit hızının referansı); CVE başına en erkeni
        self._patched = {}
        for r in records:
            if r["patched"] and (r["cve"] not in self._patched or r["patched"] < self._patched[r["cve"]]):
                self._patched[r["cve"]] = r["patched"]
        yield from best.values()

    def after_sync(self, conn, records):
        for cve, d in getattr(self, "_patched", {}).items():
            db.add_context(conn, cve, self.name, "patched", d, PUBLIC_URL.format(gid=0), d)
        refresh_speed(conn, set(self._patched))
        return set()
