"""RSS tabanlı kaynaklar: vendor PSIRT bültenleri ve güvenlik haberleri.

Her RSS öğesi (guid + sürüm/tarih) bir kez işlenir. Vendor bültenleri için advisory'nin
makine okunur detayı (CSAF / CVE JSON) çekilir ve resmi exploitation ifadesi sınıflanır.
Vendor ifadeleri yüksek güvenli, haber çıkarımları düşük güvenlidir (seviyeyi yükseltmez).
"""
import xml.etree.ElementTree as ET

from core import db, http
from core.textclass import classify, strip_html
from .base import CVE_RE, Collector, norm_cve


def rss_items(xml_bytes: bytes) -> list[dict]:
    root = ET.fromstring(xml_bytes)
    out = []
    for it in root.iter("item"):
        d = {}
        for c in it:
            tag = c.tag.split("}")[-1] if c.tag.startswith("{") else c.tag
            ns = c.tag[1:].split("}")[0] if c.tag.startswith("{") else ""
            key = f"{ns}|{tag}" if ns and tag in ("link",) else tag
            d.setdefault(key, (c.text or "").strip())
        out.append(d)
    return out


class FeedCollector(Collector):
    snapshot = False
    feed_url = ""
    vendor: str | None = None

    def item_key(self, item: dict) -> str:
        return f"{item.get('guid') or item.get('link')}|{item.get('pubVersion') or item.get('pubDate') or ''}"

    def process(self, item: dict) -> tuple[set[str], str | None, str | None, str]:
        """(cve'ler, kind, kanıt cümlesi, url) döner."""
        raise NotImplementedError

    def collect(self):
        items = rss_items(self.fetch(self.feed_url).content)
        self._done, self._mentions = [], {}
        for item in items:
            key = self.item_key(item)
            if self._conn.execute("SELECT 1 FROM feed_items WHERE source=? AND item_key=?",
                                  (self.name, key)).fetchone():
                continue
            cves, kind, snippet, url = self.process(item)
            self._done.append(key)
            for cve in cves:
                self._mentions.setdefault(cve, item.get("title"))
                if kind:
                    yield {"cve": cve, "kind": kind, "url": url,
                           "detail": f"{item.get('title', '')[:160]} — “{snippet}”"}

    def after_sync(self, conn, records):
        ts = db.now()
        conn.executemany("INSERT OR IGNORE INTO feed_items(source, item_key, seen_at) VALUES (?,?,?)",
                         [(self.name, k, ts) for k in self._done])
        for cve, title in self._mentions.items():
            db.ensure_vuln(conn, cve)
            if self.vendor:
                db.update_vuln(conn, cve, {"vendor": self.vendor}, only_if_empty=True)
        return set()


# ---------------- Vendor PSIRT ----------------

class FortinetCollector(FeedCollector):
    name = "fortinet"
    label = "Fortinet PSIRT"
    vendor = "Fortinet"
    feed_url = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"

    def process(self, item):
        url = item.get("link", "")
        csaf_url = next((v for k, v in item.items() if k.endswith("csaf|link")), None)
        text, cves = strip_html(item.get("description", "")), set(CVE_RE.findall(item.get("description", "")))
        if csaf_url:
            d = http.get(csaf_url).json()
            notes = [n.get("text", "") for n in d.get("document", {}).get("notes", [])]
            for v in d.get("vulnerabilities", []):
                if v.get("cve"):
                    cves.add(v["cve"])
                notes += [n.get("text", "") for n in v.get("notes", [])]
                notes += [t.get("details", "") for t in v.get("threats", [])]
            text += " " + " ".join(notes)
        kind, snippet = classify(text)
        return {norm_cve(c) for c in cves}, kind, snippet, url


class CiscoCollector(FeedCollector):
    name = "cisco"
    label = "Cisco PSIRT"
    vendor = "Cisco"
    feed_url = "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"
    csaf = "https://sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory/{id}/csaf/{id}.json"

    def process(self, item):
        guid = item.get("guid") or ""
        adv_id = guid.rstrip("/").split("/")[-1]
        cves = set(CVE_RE.findall(item.get("description", "")))
        text = ""
        try:
            d = http.get(self.csaf.format(id=adv_id)).json()
            for n in d.get("document", {}).get("notes", []):
                # Yalnızca resmi exploitation bölümü; "Details" gibi bölümler "could exploit" içerir
                if (n.get("title") or "").lower().startswith("exploitation"):
                    text += " " + n.get("text", "")
            cves |= {v["cve"] for v in d.get("vulnerabilities", []) if v.get("cve")}
        except Exception:
            text = strip_html(item.get("description", ""))
        kind, snippet = classify(text)
        return {norm_cve(c) for c in cves}, kind, snippet, guid


class PaloAltoCollector(FeedCollector):
    name = "paloalto"
    label = "Palo Alto PSIRT"
    vendor = "Palo Alto Networks"
    feed_url = "https://security.paloaltonetworks.com/rss.xml"

    def process(self, item):
        url = item.get("link") or item.get("guid") or ""
        adv_id = url.rstrip("/").split("/")[-1]
        cves = set(CVE_RE.findall(item.get("title", "")))
        texts: list[str] = []
        try:
            d = http.get(f"https://security.paloaltonetworks.com/json/{adv_id}").json()
            cves |= set(CVE_RE.findall(str(d)[:200000]))

            def walk(o, under_exploit=False):
                if isinstance(o, dict):
                    for k, v in o.items():
                        walk(v, under_exploit or "exploit" in k.lower())
                elif isinstance(o, list):
                    for v in o:
                        walk(v, under_exploit)
                elif isinstance(o, str) and under_exploit:
                    texts.append(o)
            walk(d)
        except Exception:
            pass
        kind, snippet = classify(" ".join(dict.fromkeys(texts)))
        return {norm_cve(c) for c in cves}, kind, snippet, url


# ---------------- Haberler (düşük güven) ----------------

class NewsCollector(FeedCollector):
    confidence = "low"

    def process(self, item):
        text = strip_html(f"{item.get('title', '')}. {item.get('description', '')}")
        cves = {norm_cve(c) for c in CVE_RE.findall(text)}
        kind, snippet = classify(text) if cves else (None, None)
        return cves, kind, snippet, item.get("link", "")

    def collect(self):
        for r in super().collect():
            r["confidence"] = "low"
            yield r


class HackerNewsCollector(NewsCollector):
    name = "thehackernews"
    label = "The Hacker News"
    feed_url = "https://feeds.feedburner.com/TheHackersNews"


class BleepingComputerCollector(NewsCollector):
    name = "bleepingcomputer"
    label = "BleepingComputer"
    feed_url = "https://www.bleepingcomputer.com/feed/"
