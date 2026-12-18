"""RSS tabanlı kaynaklar: vendor PSIRT bültenleri ve güvenlik haberleri.

Her RSS öğesi (guid + sürüm/tarih) bir kez işlenir. Vendor bültenleri için advisory'nin
makine okunur detayı (CSAF / CVE JSON) çekilir ve resmi exploitation ifadesi sınıflanır.
Vendor ifadeleri yüksek güvenli, haber çıkarımları düşük güvenlidir (seviyeyi yükseltmez).
"""
import re
import xml.etree.ElementTree as ET

from core import db, http
from core.http import NotModified
from core.textclass import NEGATION, classify, classify_per_cve, strip_html
from .base import CVE_RE, Collector, norm_cve


def _split(tag: str) -> tuple[str, str]:
    return (tag[1:].split("}")[0], tag.split("}")[-1]) if tag.startswith("{") else ("", tag)


def rss_items(xml_bytes: bytes) -> list[dict]:
    """RSS 2.0, RSS 1.0 (RDF; ör. JPCERT) ve Atom (ör. CERT/CC) öğelerini düz sözlüklere çevirir.

    Öğeyle aynı ad alanındaki alanlar düz adıyla, başka ad alanındaki `link` alanları "ad_alanı|link"
    anahtarıyla yazılır (ör. Fortinet'in csaf:link'i). Atom'da link href özniteliğinden, açıklama
    summary/content'ten, guid id'den alınır.
    """
    root = ET.fromstring(xml_bytes)
    out = []
    for it in root.iter():
        item_ns, name = _split(it.tag)
        if name not in ("item", "entry"):
            continue
        d = {}
        for c in it:
            ns, tag = _split(c.tag)
            key = f"{ns}|{tag}" if ns and ns != item_ns and tag == "link" else tag
            val = (c.text or "").strip()
            if tag == "link" and not val and c.get("href") and c.get("rel", "alternate") == "alternate":
                val = c.get("href")
            if val:
                d.setdefault(key, val)
        if name == "entry":
            d.setdefault("guid", d.get("id", ""))
            d.setdefault("description", d.get("summary") or d.get("content", ""))
            d.setdefault("pubDate", d.get("updated") or d.get("published", ""))
        elif "date" in d:   # RDF: dc:date
            d.setdefault("pubDate", d["date"])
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
        if not items:  # beslemeler her zaman öğe içerir; boşsa adres/biçim değişmiştir
            raise RuntimeError(f"beslemede öğe yok, biçim değişmiş olabilir: {self.feed_url}")
        self._done, self._mentions = [], {}
        for item in items:
            key = self.item_key(item)
            if self._conn.execute("SELECT 1 FROM feed_items WHERE source=? AND item_key=?",
                                  (self.name, key)).fetchone():
                continue
            try:
                cves, kind, snippet, url = self.process(item)
            except Exception as e:  # tek bozuk advisory tüm kaynağı kilitlemesin
                if self.item_failed(item.get("link") or key, e):
                    self._done.append(key)
                continue
            self._done.append(key)
            # process() CVE başına sonuç da döndürebilir: kind = {cve: (kind, snippet)}
            per = kind if isinstance(kind, dict) else {c: (kind, snippet) for c in cves}
            for cve in cves:
                self._mentions.setdefault(cve, item.get("title"))
                k, snip = per.get(cve, (None, None))
                if k:
                    yield {"cve": cve, "kind": k, "url": url,
                           "detail": f"{item.get('title', '')[:160]} — “{snip}”"}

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


# ---------------- Ulusal CERT'ler (yüksek güven) ----------------

class CertCcCollector(FeedCollector):
    """CERT/CC Vulnerability Notes (Atom). Notun kendi metnindeki sömürü ifadesi sınıflanır."""
    name = "certcc"
    label = "CERT/CC Vulnerability Notes"
    interval_minutes = 60
    feed_url = "https://www.kb.cert.org/vulfeed"

    def process(self, item):
        raw = f"{item.get('title', '')}. {item.get('summary', '')} {item.get('content', '')}"
        text = strip_html(raw)
        cves = {norm_cve(c) for c in CVE_RE.findall(text)}
        return cves, classify_per_cve(text, cves), None, item.get("link", "")


class JpcertCollector(FeedCollector):
    """JPCERT/CC güvenlik uyarıları (RSS 1.0). Beslemede yalnızca başlık olduğu için uyarı sayfası okunur."""
    name = "jpcert"
    label = "JPCERT/CC"
    interval_minutes = 60
    feed_url = "https://www.jpcert.or.jp/english/rss/jpcert-en.rdf"

    def process(self, item):
        url = item.get("link", "")
        if not url.startswith("https://www.jpcert.or.jp/"):
            return set(), None, None, url
        page = http.get(url, timeout=60).content.decode("utf-8", "replace")
        text = strip_html(page)
        # Sayfa altındaki menü ve diğer uyarı başlıkları sınıflamaya karışmasın
        m = re.search(r"(?:&lt;&lt;|<<)\s*Previous", text)
        text = text[:m.start()] if m else text
        cves = {norm_cve(c) for c in CVE_RE.findall(f"{item.get('title', '')} {text}")}
        return cves, classify_per_cve(text, cves), None, url


# ---------------- Tarayıcı / platform vendor'ları ----------------

class ChromeCollector(FeedCollector):
    """Chrome Releases blogu (Atom). Kararlı sürüm notlarındaki
    "Google is aware that an exploit for CVE-… exists in the wild" cümlesi CVE başına sınıflanır."""
    name = "chrome"
    label = "Google Chrome Releases"
    vendor = "Google"
    interval_minutes = 60
    feed_url = "https://chromereleases.googleblog.com/feeds/posts/default"

    def process(self, item):
        text = strip_html(item.get("description", ""))
        cves = {norm_cve(c) for c in CVE_RE.findall(text)}
        return cves, classify_per_cve(text, cves), None, item.get("link", "")


class IvantiCollector(FeedCollector):
    """Ivanti güvenlik güncellemesi blog yazıları. Yazıdaki "exploited" ifadesi ve CVE'ler sayfadan okunur."""
    name = "ivanti"
    label = "Ivanti PSIRT"
    vendor = "Ivanti"
    interval_minutes = 60
    feed_url = "https://www.ivanti.com/blog/topics/security-advisory/rss"

    def process(self, item):
        url = item.get("link", "")
        body = item.get("description", "")
        if url.startswith("https://www.ivanti.com/"):
            page = http.get(url, timeout=60).content.decode("utf-8", "replace")
            m = re.search(r"<article\b.*?</article>", page, re.S)
            body = m.group(0) if m else body
        text = strip_html(body)
        cves = {norm_cve(c) for c in CVE_RE.findall(f"{item.get('title', '')} {text}")}
        return cves, classify_per_cve(text, cves), None, url


# ---------------- Ulusal CERT'ler (devam) ----------------

ICS_CSAF = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white"


ICS_STATEMENT = re.compile(r"public exploit|reported to CISA|exploited in the wild|actively exploited", re.I)
ICS_POC = re.compile(r"\bknown public exploits? (?:\w+ ){0,2}target", re.I)


def ics_statement(doc: dict) -> tuple[set[str], str | None, str | None]:
    """CSAF bildiriminden (CVE'ler, kind, cümle). Yalnızca CISA'nın bildirim düzeyindeki sömürü cümlesine bakılır
    ("No known public exploitation … has been reported to CISA"); açık açıklamaları, kod parçaları ve vendor SSS
    metinleri sınıflanmaz (Siemens bildirimlerindeki çekirdek açığı metinleri yüzlerce CVE'yi yanlışlıkla işaretliyordu)."""
    cves = {norm_cve(v["cve"]) for v in doc.get("vulnerabilities") or [] if CVE_RE.fullmatch(v.get("cve") or "")}
    kind, snippet = None, None
    for n in (doc.get("document") or {}).get("notes") or []:
        if n.get("category") == "legal_disclaimer":
            continue
        for sent in re.split(r"(?<=[.!?])\s+", strip_html(n.get("text") or "")):
            if not ICS_STATEMENT.search(sent):
                continue
            k, snip = classify(sent)
            if k is None and ICS_POC.search(sent) and not NEGATION.search(sent):
                k, snip = "poc", sent
            if k == "active":
                return cves, k, snip
            if k and not kind:
                kind, snippet = k, snip
    return cves, kind, snippet


class CisaIcsCollector(Collector):
    """CISA ICS bildirimleri, CISA'nın GitHub'daki CSAF deposundan (cisa.gov veri merkezi IP'lerine 403 veriyor).

    changes.csv en son değişen bildirimleri listeler; görülmemiş (dosya + sürüm tarihi) olanlar okunur.
    Bildirim düzeyindeki "known public exploitation … has been reported" ifadesi tüm CVE'leri için geçerlidir;
    "No known public exploitation …" olumsuz cümlesi elenir."""
    name = "cisa_ics"
    label = "CISA ICS bildirimleri"
    interval_minutes = 60
    snapshot = False
    first_run_items = 150     # ilk çalıştırmada en yeni bu kadar bildirim
    window = 300              # sonraki turlarda changes.csv'nin yalnız en yeni bu kadar satırına bakılır
    max_items = 200           # bir turda en fazla okunacak bildirim

    def collect(self):
        rows = self.fetch(f"{ICS_CSAF}/changes.csv", timeout=60).text.splitlines()
        if not any(".json" in r for r in rows[:50]):
            raise RuntimeError("changes.csv'de bildirim yok, biçim değişmiş olabilir")
        first = not db.source_has_run(self._conn, self.name)
        self._done = []
        todo = []
        # Sonraki turlarda da yalnız en yeni satırlar: yoksa ilk turda okunmayan ~4.000 eski bildirim
        # saatte 200'er indirilirdi (istenmeyen geçmiş taraması)
        for row in rows[: self.first_run_items if first else self.window]:
            parts = [x.strip().strip('"') for x in row.split(",")]
            if len(parts) < 2 or not parts[0].endswith(".json"):
                continue
            key = f"{parts[0]}|{parts[1]}"
            if self._conn.execute("SELECT 1 FROM feed_items WHERE source=? AND item_key=?", (self.name, key)).fetchone():
                continue
            todo.append((parts[0], key))
            if len(todo) >= self.max_items:
                break
        for path, key in todo:
            try:
                doc = http.get(f"{ICS_CSAF}/{path}", timeout=60).json()
            except Exception as e:
                if self.item_failed(path, e):
                    self._done.append(key)
                continue
            self._done.append(key)
            cves, kind, snippet = ics_statement(doc)
            if not kind or not cves:
                continue
            adv = path.rsplit("/", 1)[-1].removesuffix(".json")
            title = (doc.get("document") or {}).get("title") or adv.upper()
            for cve in cves:
                yield {"cve": cve, "kind": kind, "url": f"https://www.cisa.gov/news-events/ics-advisories/{adv}",
                       "detail": f"{adv.upper()} {title[:140]} — “{snippet}”"}

    def after_sync(self, conn, records):
        conn.executemany("INSERT OR IGNORE INTO feed_items(source, item_key, seen_at) VALUES (?,?,?)",
                         [(self.name, k, db.now()) for k in self._done])
        return set()


CERTFR_ROW = re.compile(r"^\|\s*([^|]+?)\s*\|(.*)$", re.M)


def certfr_table(content: str) -> dict[str, tuple[str, str]]:
    """CERT-FR bildirimindeki zaman çizelgesi tablosu: "| Exploitation | tarih | kaynak | CVE | …" -> active,
    "Publication d'une preuve de concept" satırı -> poc."""
    out: dict[str, tuple[str, str]] = {}
    for m in CERTFR_ROW.finditer(content or ""):
        head, rest = m.group(1).lower(), m.group(2)
        row = strip_html(m.group(0)).strip(" |")
        if head == "exploitation":
            kind = "active"
        elif "preuve de concept" in rest.lower() or "code d'exploitation" in rest.lower():
            kind = "poc"
        else:
            continue
        for c in CVE_RE.findall(rest):
            c = norm_cve(c)
            if out.get(c, ("",))[0] != "active":
                out[c] = (kind, row[:200])
    return out


class CertFrCollector(FeedCollector):
    """CERT-FR (ANSSI) avis ve alertes. Bildirimin JSON hali okunur: CVE listesi, Fransızca metindeki
    "activement exploitée" / "preuve de concept" ifadeleri ve zaman çizelgesi tablosu."""
    name = "certfr"
    label = "CERT-FR (ANSSI)"
    interval_minutes = 60
    feed_url = "https://www.cert.cyber.gouv.fr/avis/feed/"
    feeds = ("https://www.cert.cyber.gouv.fr/avis/feed/", "https://www.cert.cyber.gouv.fr/alerte/feed/")

    def collect(self):
        # İki besleme: biri değişmemişse (NotModified) diğeri yine işlenir
        done, mentions = [], {}
        for self.feed_url in self.feeds:
            self._done, self._mentions = [], {}
            try:
                yield from super().collect()
            except NotModified:
                pass
            done += self._done
            mentions.update(self._mentions)
        self._done, self._mentions = done, mentions

    def process(self, item):
        url = item.get("link", "")
        if not re.match(r"^https://www\.cert\.(?:cyber|ssi)\.gouv\.fr/(?:avis|alerte)/CERTFR-[\w-]+/?$", url):
            return set(), None, None, url
        d = http.get(url.rstrip("/") + "/json/", timeout=60).json()
        content = d.get("content") or ""
        text = strip_html(f"{d.get('summary') or ''}\n{content}")
        cves = {norm_cve(c["name"]) for c in d.get("cves") or [] if CVE_RE.fullmatch(c.get("name") or "")}
        cves |= {norm_cve(c) for c in CVE_RE.findall(text)}
        per = classify_per_cve(text, cves)
        for c, hit in certfr_table(content).items():
            if c in cves and (per.get(c, (None,))[0] != "active"):
                per[c] = hit
        return cves, per, None, url


# ---------------- Haberler (devam, düşük güven) ----------------

class SecurityWeekCollector(NewsCollector):
    name = "securityweek"
    label = "SecurityWeek"
    feed_url = "https://www.securityweek.com/feed/"


class TheRecordCollector(NewsCollector):
    name = "therecord"
    label = "The Record"
    feed_url = "https://therecord.media/feed"


class HelpNetCollector(NewsCollector):
    name = "helpnetsecurity"
    label = "Help Net Security"
    feed_url = "https://www.helpnetsecurity.com/feed/"
