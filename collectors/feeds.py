"""RSS tabanlı kaynaklar: vendor PSIRT bültenleri ve güvenlik haberleri.

Her RSS öğesi (guid + sürüm/tarih) bir kez işlenir. Vendor bültenleri için advisory'nin
makine okunur detayı (CSAF / CVE JSON) çekilir ve resmi exploitation ifadesi sınıflanır.
Vendor ifadeleri yüksek güvenli, haber çıkarımları düşük güvenlidir (seviyeyi yükseltmez).
"""
import logging
import re
import xml.etree.ElementTree as ET

from core import db, http
from core.http import NotModified
from core.exploitability import conflict_events
from core.textclass import NEGATION, NOT_A_CLAIM, classify, classify_per_cve, denial, strip_html
from .base import CVE_RE, Collector, classify_own, norm_cve

log = logging.getLogger("heimdal")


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


def _rss_date(s: str | None) -> str | None:
    """RSS/Atom tarihini 'YYYY-MM-DD'ye çevirir (RFC 822 veya ISO 8601)."""
    if not s:
        return None
    if db.norm_date(s):
        return db.norm_date(s)
    try:
        from email.utils import parsedate_to_datetime
        return parsedate_to_datetime(s).strftime("%Y-%m-%d")
    except (TypeError, ValueError):
        return None


# CISA'nın her bildirimde tekrarlanan genel savunma önerileri geçici çözüm sayılmaz
_GENERIC_MITIGATION = re.compile(
    r"^(?:CISA (?:recommends|reminds)|Minimize network exposure|Locate control system networks|When remote access is required"
    r"|Organizations observing suspected malicious activity"
    # İçi boş yönlendirmeler ("Follow general mitigation factors/workarounds", "See the security bulletin …")
    r"|Follow general|See the (?:security )?(?:bulletin|advisory)|Refer to the (?:security )?(?:bulletin|advisory))", re.I)


def csaf_workarounds(doc: dict) -> dict[str, str]:
    """CSAF belgesindeki CVE başına geçici çözüm/azaltım metni (VulnRadar verification_formats.py'den uyarlandı).

    Önce 'workaround', yoksa 'mitigation' kategorisi; CISA'nın genel savunma önerileri atlanır."""
    out: dict[str, str] = {}
    for v in doc.get("vulnerabilities") or []:
        cve = (v.get("cve") or "").upper()
        if not CVE_RE.fullmatch(cve):
            continue
        rems = v.get("remediations") or []
        for cat in ("workaround", "mitigation"):
            texts = [" ".join(strip_html(r.get("details") or "").split()) for r in rems if r.get("category") == cat]
            texts = [t for t in texts if t and not _GENERIC_MITIGATION.search(t)]
            if texts:
                text = texts[0]
                out[cve] = text if len(text) <= 600 else text[:599].rsplit(" ", 1)[0] + "…"
                break
    return out


class FeedCollector(Collector):
    snapshot = False
    feed_url = ""
    vendor: str | None = None
    # Resmî metindeki "sömürüden haberdar değiliz" / "raporlar yanlıştı" beyanları bağlam olarak kaydedilsin mi
    # (yüksek güvenli vendor ve CERT kaynakları). process() sınıflanan metni self._text'e yazar.
    records_denials = True
    # CVE adı vermeyen sömürü/yalanlama cümlesi en fazla bu kadar CVE'li öğede hepsi için geçerlidir. Tek konulu
    # bültenlerde 99; CVE adı veren cümle her durumda yalnızca adı geçenlere yazılır (base.classify_own).
    page_level = 3
    # process() öğeyi bilerek atladıysa True yapar: "CVE okunamadı" uyarısına girmez
    _skipped = False
    # Yalnızca bazı CVE'ler için karar verildiyse (Ivanti) onlar; yalanlama da aynı kümeye bakar. None: hepsi
    _subjects = None

    def item_key(self, item: dict) -> str:
        return f"{item.get('guid') or item.get('link')}|{item.get('pubVersion') or item.get('pubDate') or ''}"

    def process(self, item: dict) -> tuple[set[str], str | None, str | None, str]:
        """(cve'ler, kind, kanıt cümlesi, url) döner."""
        raise NotImplementedError

    def _missed_cves(self, item: dict, cves: set[str]) -> bool:
        """Öğenin ham metninde (bağlantı adresleri dahil) geçerli bir CVE var ama process() hiç CVE çıkaramadı mı?"""
        raw = CVE_RE.findall(f"{item.get('title') or ''} {item.get('description') or ''}")
        return not cves and not self._skipped and any(db.valid_cve(norm_cve(c)) for c in raw)

    def _speaks_for(self, cve: str) -> bool:
        """Vendor PSIRT'inin "sömürüden haberdar değiliz" beyanı yalnızca kendi ürünleri için geçerlidir: başka bir
        üreticinin CVE'si hakkındaki etki bülteni (ör. Palo Alto'nun "PAN-OS'ta OSS CVE'leri" bildirimi) o açığın
        genel olarak sömürülmediğini söylemez. CERT'ler (vendor=None) tüm CVE'ler için konuşur."""
        if not self.vendor:
            return True
        row = self._conn.execute("SELECT vendor FROM vulns WHERE cve_id = ?", (cve,)).fetchone()
        theirs = (row[0] if row else "") or ""
        if not theirs or theirs.lower() in ("n/a", "unknown"):
            return True   # henüz bilinmiyor: kaydedilir, CONFLICT_SQL sorgu anında vendor eşleşmesi arar
        a, b = theirs.lower(), self.vendor.lower()
        return a in b or b in a or a.split()[0] == b.split()[0]

    def _add_workarounds(self, csaf: dict, url: str, date: str | None) -> None:
        self._context = getattr(self, "_context", [])
        self._context += [(cve, "workaround", text, url, date) for cve, text in csaf_workarounds(csaf).items()]

    def collect(self):
        items = rss_items(self.fetch(self.feed_url).content)
        if not items:  # beslemeler her zaman öğe içerir; boşsa adres/biçim değişmiştir
            raise RuntimeError(f"beslemede öğe yok, biçim değişmiş olabilir: {self.feed_url}")
        self._done, self._mentions = [], {}
        self._context = getattr(self, "_context", [])
        self._own = getattr(self, "_own", set())
        self._affirmed = getattr(self, "_affirmed", set())
        for item in items:
            key = self.item_key(item)
            if self._conn.execute("SELECT 1 FROM feed_items WHERE source=? AND item_key=?",
                                  (self.name, key)).fetchone():
                continue
            self._text, self._skipped, self._subjects = None, False, None
            try:
                cves, kind, snippet, url = self.process(item)
            except Exception as e:  # tek bozuk advisory tüm kaynağı kilitlemesin
                if self.item_failed(item.get("link") or key, e):
                    self._done.append(key)
                continue
            self._done.append(key)
            if self._missed_cves(item, cves):
                self._unread_items = getattr(self, "_unread_items", 0) + 1
                log.warning("%s: %s metninde CVE var ama okunamadı", self.name, item.get("link") or key)
            # process() CVE başına sonuç da döndürebilir: kind = {cve: (kind, snippet)}
            # Değerler (kind, cümle) ya da (kind, cümle, güven) olabilir (ör. Rapid7: kendi gözlemi yüksek güven)
            per = kind if isinstance(kind, dict) else {c: (kind, snippet) for c in cves}
            # Tek konulu advisory (en fazla 3 CVE) veya başlıkta adı geçen CVE kaynağın kendi ürünü sayılır;
            # "PAN-OS'ta OSS CVE'leri" gibi çok CVE'li etki bültenleri yabancı CVE'lere vendor adı yazmaz
            title_cves = {norm_cve(c) for c in CVE_RE.findall(item.get("title") or "")}
            for cve in cves:
                self._mentions.setdefault(cve, item.get("title"))
                if len(cves) <= 3 or cve in title_cves:
                    self._own.add(cve)
                k, snip, *conf = per.get(cve, (None, None))
                if k == "active" and (conf[0] if conf else self.confidence) == "high":
                    self._affirmed.add(cve)
                if k:
                    # Kanıt tarihi: öğenin yayın tarihi; güncellenen bülten yeni sürümüyle (yeni item_key) yeniden
                    # işlendiğinden o sürümün tarihi olur. Heimdal'ın gördüğü an değil, kaynağın yayımladığı an.
                    r = {"cve": cve, "kind": k, "url": url, "detail": f"{item.get('title', '')[:160]} — “{snip}”",
                         "source_date": _rss_date(item.get("pubDate"))}
                    if conf:
                        r["confidence"] = conf[0]
                    yield r
            if self.records_denials and self.confidence == "high" and self._text and cves:
                denied = classify_own(self._text, self._subjects or cves, page_level=self.page_level, fn=denial)
                for cve, (dk, dsnip) in denied.items():
                    if dk and per.get(cve, (None,))[0] != "active" and self._speaks_for(cve):
                        self._context.append((cve, dk, f"{item.get('title', '')[:160]} — “{dsnip}”", url,
                                              item.get("pubDate")))

    def after_sync(self, conn, records):
        ts = db.now()
        conn.executemany("INSERT OR IGNORE INTO feed_items(source, item_key, seen_at) VALUES (?,?,?)",
                         [(self.name, k, ts) for k in self._done])
        own = getattr(self, "_own", set())
        for cve, title in self._mentions.items():
            db.ensure_vuln(conn, cve)
            if self.vendor and cve in own:
                db.update_vuln(conn, cve, {"vendor": self.vendor}, only_if_empty=True)
        # Kaynak artık sömürüyü doğruluyorsa kendi eski "haberdar değiliz" beyanı geçersizdir
        for cve in getattr(self, "_affirmed", set()):
            conn.execute("DELETE FROM context WHERE cve_id = ? AND source = ? AND kind = 'denial'", (cve, self.name))
        self._own, self._affirmed = set(), set()
        new = set()
        for cve, kind, value, url, date in getattr(self, "_context", []):
            if db.add_context(conn, cve, self.name, kind, value, url, _rss_date(date)) and kind in ("denial", "correction"):
                new.add(cve)
        self._context = []
        conflict_events(conn, new, self.name, emit=db.source_has_run(conn, self.name))
        return set()


# ---------------- Vendor PSIRT ----------------

class FortinetCollector(FeedCollector):
    name = "fortinet"
    label = "Fortinet PSIRT"
    vendor = "Fortinet"
    page_level = 99
    feed_url = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"

    def process(self, item):
        url = item.get("link", "")
        csaf_url = next((v for k, v in item.items() if k.endswith("csaf|link")), None)
        text, cves = strip_html(item.get("description", "")), set(CVE_RE.findall(item.get("description", "")))
        if csaf_url:
            d = http.get(csaf_url, max_bytes=http.ITEM_MAX_BYTES).json()
            self._add_workarounds(d, url, item.get("pubDate"))
            notes = [n.get("text", "") for n in d.get("document", {}).get("notes", [])]
            for v in d.get("vulnerabilities", []):
                if v.get("cve"):
                    cves.add(v["cve"])
                notes += [n.get("text", "") for n in v.get("notes", [])]
                notes += [t.get("details", "") for t in v.get("threats", [])]
            text += " " + " ".join(notes)
        self._text = text
        cves = {norm_cve(c) for c in cves}
        return cves, classify_own(text, cves, page_level=self.page_level), None, url


class CiscoCollector(FeedCollector):
    name = "cisco"
    label = "Cisco PSIRT"
    vendor = "Cisco"
    page_level = 99
    feed_url = "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml"
    csaf = "https://sec.cloudapps.cisco.com/security/center/contentjson/CiscoSecurityAdvisory/{id}/csaf/{id}.json"

    def process(self, item):
        guid = item.get("guid") or ""
        adv_id = guid.rstrip("/").split("/")[-1]
        cves = set(CVE_RE.findall(item.get("description", "")))
        text = ""
        try:
            d = http.get(self.csaf.format(id=adv_id), max_bytes=http.ITEM_MAX_BYTES).json()
            self._add_workarounds(d, guid, item.get("pubDate"))
            for n in d.get("document", {}).get("notes", []):
                # Yalnızca resmi exploitation bölümü; "Details" gibi bölümler "could exploit" içerir
                if (n.get("title") or "").lower().startswith("exploitation"):
                    text += " " + n.get("text", "")
            cves |= {v["cve"] for v in d.get("vulnerabilities", []) if v.get("cve")}
        except Exception as e:
            # CSAF yoksa (404) RSS açıklamasıyla devam; geçici hatada öğe sonraki turda yeniden denenir
            if getattr(getattr(e, "response", None), "status_code", None) not in (404, 410):
                raise
            text = strip_html(item.get("description", ""))
        self._text = text
        cves = {norm_cve(c) for c in cves}
        return cves, classify_own(text, cves, page_level=self.page_level), None, guid


class PaloAltoCollector(FeedCollector):
    name = "paloalto"
    label = "Palo Alto PSIRT"
    vendor = "Palo Alto Networks"
    page_level = 99
    feed_url = "https://security.paloaltonetworks.com/rss.xml"

    def process(self, item):
        url = item.get("link") or item.get("guid") or ""
        adv_id = url.rstrip("/").split("/")[-1]
        cves = set(CVE_RE.findall(item.get("title", "")))
        texts: list[str] = []
        try:
            d = http.get(f"https://security.paloaltonetworks.com/json/{adv_id}", max_bytes=http.ITEM_MAX_BYTES).json()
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
        except Exception as e:
            # 404: advisory JSON'u yok, başlıktaki CVE'lerle devam; diğer hatalar öğeyi sonraki turda yeniden denetir
            if getattr(getattr(e, "response", None), "status_code", None) not in (404, 410):
                raise
        self._text = " ".join(dict.fromkeys(texts))
        cves = {norm_cve(c) for c in cves}
        return cves, classify_own(self._text, cves, page_level=self.page_level), None, url


# ---------------- Haberler (düşük güven) ----------------

def news_claim(sentence: str) -> tuple[str | None, str | None]:
    """Belirsiz cümleler ("reportedly exploited", "could be exploited", "according to …") iddia sayılmaz."""
    return classify(sentence, hedge=True)


class NewsCollector(FeedCollector):
    confidence = "low"
    records_denials = False

    def process(self, item):
        text = strip_html(f"{item.get('title', '')}. {item.get('description', '')}")
        cves = {norm_cve(c) for c in CVE_RE.findall(text)}
        self._skipped = not cves      # yalnızca bağlantı adresinde geçen CVE yazının konusu değildir ("ilgili yazılar")
        return cves, classify_per_cve(text, cves, fn=news_claim), None, item.get("link", "")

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
        text = self._text = strip_html(raw)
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
            self._skipped = True
            return set(), None, None, url
        page = http.get(url, timeout=60, max_bytes=http.ITEM_MAX_BYTES).content.decode("utf-8", "replace")
        text = strip_html(page)
        # Sayfa altındaki menü ve diğer uyarı başlıkları sınıflamaya karışmasın
        m = re.search(r"(?:&lt;&lt;|<<)\s*Previous", text)
        text = self._text = text[:m.start()] if m else text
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
        text = self._text = strip_html(item.get("description", ""))
        cves = {norm_cve(c) for c in CVE_RE.findall(text)}
        return cves, classify_per_cve(text, cves), None, item.get("link", "")


class IvantiCollector(FeedCollector):
    """Ivanti güvenlik güncellemesi blog yazıları. Yazıdaki "exploited" ifadesi ve CVE'ler sayfadan okunur;
    CVE numarası çoğu yazıda yalnızca advisory bağlantısının adresinde geçer."""
    name = "ivanti"
    label = "Ivanti PSIRT"
    vendor = "Ivanti"
    interval_minutes = 60
    feed_url = "https://www.ivanti.com/blog/topics/security-advisory/rss"

    def process(self, item):
        url = item.get("link", "")
        body = item.get("description", "")
        if url.startswith("https://www.ivanti.com/"):
            page = http.get(url, timeout=60, max_bytes=http.ITEM_MAX_BYTES).content.decode("utf-8", "replace")
            m = re.search(r"<article\b.*?</article>", page, re.S)
            body = m.group(0) if m else body
        text = self._text = strip_html(body)
        title = item.get("title", "")
        cves = {norm_cve(c) for c in CVE_RE.findall(f"{title} {body}")}
        # Görünür metin 1-3 CVE anıyorsa beyan onlara aittir; bağlantıdakiler sayıyı sınırın üstüne taşımaz
        named = {norm_cve(c) for c in CVE_RE.findall(f"{title} {text}")}
        self._subjects = named if 1 <= len(named) <= self.page_level else cves
        return cves, classify_per_cve(text, self._subjects), None, url


# ---------------- Ulusal CERT'ler (devam) ----------------

ICS_CSAF = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white"


ICS_STATEMENT = re.compile(r"public exploit|reported to CISA|exploited in the wild|actively exploited", re.I)
ICS_POC = re.compile(r"\bknown public exploits? (?:\w+ ){0,2}target", re.I)


def _ics_claim(sentence: str) -> tuple[str | None, str | None]:
    kind, snippet = classify(sentence)
    if kind is None and ICS_POC.search(sentence) and not NEGATION.search(sentence) and not NOT_A_CLAIM.search(sentence):
        return "poc", sentence
    return kind, snippet


def ics_statement(doc: dict) -> dict[str, tuple[str | None, str | None]]:
    """CSAF bildiriminden CVE başına (kind, cümle). Yalnızca CISA'nın bildirim düzeyindeki sömürü cümlesine bakılır
    ("No known public exploitation … has been reported to CISA"); açık açıklamaları, kod parçaları ve vendor SSS
    metinleri sınıflanmaz (Siemens bildirimlerindeki çekirdek açığı metinleri yüzlerce CVE'yi yanlışlıkla işaretliyordu).
    CVE adı veren cümle yalnızca adı geçenler, vermeyen cümle bildirimin tüm CVE'leri için geçerlidir."""
    cves = {norm_cve(v["cve"]) for v in doc.get("vulnerabilities") or [] if CVE_RE.fullmatch(v.get("cve") or "")}
    out: dict[str, tuple[str | None, str | None]] = {c: (None, None) for c in cves}
    for n in (doc.get("document") or {}).get("notes") or []:
        if n.get("category") == "legal_disclaimer":
            continue
        for sent in re.split(r"(?<=[.!?])\s+", strip_html(n.get("text") or "")):
            if not ICS_STATEMENT.search(sent):
                continue
            for cve, (kind, snippet) in classify_own(sent, cves, page_level=len(cves), fn=_ics_claim).items():
                if kind and out[cve][0] != "active" and (kind == "active" or not out[cve][0]):
                    out[cve] = (kind, snippet)
    return out


class CisaIcsCollector(Collector):
    """CISA ICS bildirimleri, CISA'nın GitHub'daki CSAF deposundan (cisa.gov veri merkezi IP'lerine 403 veriyor).

    changes.csv en son değişen bildirimleri listeler; görülmemiş (dosya + sürüm tarihi) olanlar okunur.
    Bildirim düzeyindeki "known public exploitation … has been reported" ifadesi CVE adı vermiyorsa tümü için geçerlidir;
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
        self._done, self._context = [], []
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
                doc = http.get(f"{ICS_CSAF}/{path}", timeout=60, max_bytes=http.ITEM_MAX_BYTES).json()
            except Exception as e:
                if self.item_failed(path, e):
                    self._done.append(key)
                continue
            self._done.append(key)
            adv_url = f"https://www.cisa.gov/news-events/ics-advisories/{path.rsplit('/', 1)[-1].removesuffix('.json')}"
            date = ((doc.get("document") or {}).get("tracking") or {}).get("current_release_date")
            self._context += [(c, "workaround", t, adv_url, date) for c, t in csaf_workarounds(doc).items()]
            adv = path.rsplit("/", 1)[-1].removesuffix(".json")
            title = (doc.get("document") or {}).get("title") or adv.upper()
            for cve, (kind, snippet) in ics_statement(doc).items():
                if not kind:
                    continue
                yield {"cve": cve, "kind": kind, "url": f"https://www.cisa.gov/news-events/ics-advisories/{adv}",
                       "detail": f"{adv.upper()} {title[:140]} — “{snippet}”", "source_date": date}

    def after_sync(self, conn, records):
        conn.executemany("INSERT OR IGNORE INTO feed_items(source, item_key, seen_at) VALUES (?,?,?)",
                         [(self.name, k, db.now()) for k in self._done])
        for cve, kind, value, url, date in self._context:
            db.add_context(conn, cve, self.name, kind, value, url, date)
        self._context = []
        return set()


# Başlığın altındaki "|---|:---:|" satırı; "| - | - |" boş bırakılmış bir satırdır
_TABLE_RULE = re.compile(r"\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)*\|?")
_HEADER_WORDS = {"date", "dates", "référence", "références", "reference", "references", "source", "sources", "confiance",
                 "type", "commentaire", "commentaires", "catégorie", "contenu", "description", "lien", "liens", "cve",
                 "identifiant", "identifiants", "vulnérabilité", "vulnérabilités"}

_NO_CONTENT = re.compile(r"[\s*_–—-]*|n/?a", re.I)
# Sömürünün olmadığını söyleyen ikinci hücre. Yalnızca tarihin ya da ayrıntının bilinmediğini söyleyen değil
# ("Date inconnue", "Inconnue", "Non datée", "Aucune information sur la date", "Pas de détails")
_SEEN = r"(?:connu|confirmé|observé|constaté|signalé|avéré|rapporté|exploité|détecté|recensé|identifié)e?s?\b"
_DETAIL = r"(?:autres? )?(?:dates?|détails?|informations?|infos?|précisions?|données?|éléments?|références?|sources?)\b"
_NOT_EXPLOITED = re.compile(
    rf"[\s*_]*(?:aucune?\b(?! {_DETAIL})|(?:pas|absence) (?:de |d['’])(?!{_DETAIL})"
    rf"|(?:non|pas|jamais) (?:encore |été ){{0,2}}{_SEEN}|non[\s*_.]*$)", re.I)


def certfr_row_kind(row: str, below: str = "") -> str | None:
    """Zaman çizelgesi satırının türü; sütun başlığıysa None. Başlık: "Exploitation" satırında ikinci hücresi başlık
    sözcüğü olan ("Exploitation | Date | Référence") ya da altında ayraç olup hiçbir hücresinde rakam bulunmayan satır.
    Tarihsiz gerçek satırlar ("Depuis plusieurs semaines", "Date inconnue") sayılır; içi boş ya da sömürüyü yadsıyan
    ("Aucune connue", "Non") "Exploitation" satırı sayılmaz."""
    cells = [c.strip().lower() for c in row.strip().strip("|").split("|")]
    exploitation = cells[0] == "exploitation" and len(cells) > 1
    if (_TABLE_RULE.fullmatch(below.strip()) and not re.search(r"\d", row)) or (exploitation and cells[1] in _HEADER_WORDS):
        return None
    if exploitation:
        nothing = all(_NO_CONTENT.fullmatch(c) for c in cells[1:]) or _NOT_EXPLOITED.match(cells[1])
        return None if nothing else "active"
    if any(w in row.lower() for w in ("preuve de concept", "preuves de concept", "code d'exploitation")):
        return "poc"
    return None


def certfr_table(content: str, cves: set[str] | None = None) -> dict[str, tuple[str, str]]:
    """CERT-FR bildirimindeki zaman çizelgesi tablosu: "| Exploitation | tarih | kaynak | CVE | …" -> active,
    "Publication d'une preuve de concept" satırı -> poc. Tablonun başlık satırı atlanır (certfr_row_kind).
    Her satır yalnızca kendi CVE'leri için geçerlidir; CVE adı vermeyen satır, bildirim en fazla 3 CVE içeriyorsa
    (tek konulu) hepsi için geçerlidir."""
    out: dict[str, tuple[str, str]] = {}
    lines = [line.strip() for line in (content or "").splitlines()]
    for line, below in zip(lines, [*lines[1:], ""]):
        kind = certfr_row_kind(line, below) if line.startswith("|") else None
        if not kind:
            continue
        row = strip_html(line).strip(" |")
        named = CVE_RE.findall(line)
        if not named and cves and len(cves) <= 3:
            named = sorted(cves)
        for c in named:
            c = norm_cve(c)
            if out.get(c, ("",))[0] != "active":
                out[c] = (kind, row[:200])
    return out


def _certfr_claim(sentence: str) -> tuple[str | None, str | None]:
    """CVE numarası olmayan yeni açıklar hakkındaki cümle ("de nouvelles vulnérabilités, sans identifiants CVE, … sont
    activement exploitées") bildirimdeki CVE'lerin hiçbirine ait değildir."""
    return (None, None) if re.search(r"\bsans identifiants? CVE\b", sentence, re.I) else classify(sentence)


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
        self._context = []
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
            self._skipped = True
            return set(), None, None, url
        self.page_level = 99 if "/alerte/" in url else 3      # uyarı (alerte) tek konuludur, avis birçok açığı toplar
        d = http.get(url.rstrip("/") + "/json/", timeout=60, max_bytes=http.ITEM_MAX_BYTES).json()
        content = d.get("content") or ""
        # Markdown tabloları (CVSS ve zaman çizelgesi) cümle sınıflamasına girmez: satır sonları silinince tablo tek
        # "cümle" olur ve bir CVE'nin PoC satırı tablodaki diğer CVE'lere de yazılırdı. Tablo certfr_table ile okunur.
        prose = "\n".join(line for line in content.splitlines() if not line.lstrip().startswith("|"))
        text = self._text = strip_html(f"{d.get('summary') or ''}\n{prose}")
        cves = {norm_cve(c["name"]) for c in d.get("cves") or [] if CVE_RE.fullmatch(c.get("name") or "")}
        cves |= {norm_cve(c) for c in CVE_RE.findall(content)}
        # Özet, bildirimin konusu olmayan CVE'leri de anar ("CVE-B'den farklıdır"): yalnızca başka yerde CVE yoksa okunur
        cves = cves or {norm_cve(c) for c in CVE_RE.findall(text)}
        per = classify_own(text, cves, page_level=self.page_level, fn=_certfr_claim)
        for c, hit in certfr_table(content, cves).items():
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
