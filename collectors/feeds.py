"""RSS tabanlı kaynaklar: vendor PSIRT bültenleri ve güvenlik haberleri.

Her RSS öğesi (guid + sürüm/tarih + gövde özeti) bir kez işlenir; `reread_days` veren kaynakların son bültenleri
(değişiklik beslemede görünmediği için) 6 saatte bir yeniden okunur. Vendor bültenleri için advisory'nin
makine okunur detayı (CSAF / CVE JSON) çekilir ve resmi exploitation ifadesi sınıflanır.
Vendor ifadeleri yüksek güvenli, haber çıkarımları düşük güvenlidir (seviyeyi yükseltmez).
"""
import hashlib
import logging
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin, urlsplit

import requests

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


REREAD_HOURS = 6
FIRST_PASS = "body-hash:1"     # eski sürümün okuduğu öğeler gövde özetiyle bir kez (sessizce) yeniden okundu


def _ago(**delta) -> str:
    return (datetime.now(timezone.utc) - timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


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

    # Yayımlandıktan sonraki bu kadar gün boyunca bülten, beslemede değişmese de 6 saatte bir yeniden okunur (0: kapalı)
    reread_days = 0
    # Eski sürümün okuduğu öğelerden bir turda en fazla bu kadarı yeniden okunur; kalanı sonraki tura kalır
    max_silent = 40

    def item_key(self, item: dict) -> str:
        """Özet görünür metinden (ve bağlantılardakiler dahil CVE'lerden) alınır: biçim ve boşluk farkı yeni sürüm değildir."""
        body = item.get("description") or ""
        text = " ".join([*strip_html(body).split(), *sorted({norm_cve(c) for c in CVE_RE.findall(body)})])
        return f"{self._old_key(item)}|{hashlib.sha256(text.encode()).hexdigest()[:12]}"

    @staticmethod
    def _old_key(item: dict) -> str:
        """Gövde özeti eklenmeden önceki sürümlerin anahtarı."""
        return f"{item.get('guid') or item.get('link')}|{item.get('pubVersion') or item.get('pubDate') or ''}"

    def _seen_keys(self, item: dict) -> set[str]:
        """Öğenin (aynı guid) daha önce işlenmiş bütün sürümlerinin anahtarları."""
        guid = str(item.get("guid") or item.get("link"))
        return {r[0] for r in self._conn.execute(      # '}' ASCII'de '|' karakterinden hemen sonra gelir
            "SELECT item_key FROM feed_items WHERE source = ? AND item_key >= ? AND item_key < ?",
            (self.name, f"{guid}|", f"{guid}}}"))}

    def _last_reread(self) -> str:
        """Son yeniden okuma turunun zamanı; hiç yapılmadıysa boş."""
        key = self._conn.execute("SELECT MAX(item_key) FROM feed_items WHERE source = ? AND item_key LIKE 'reread:%'",
                                 (self.name,)).fetchone()[0]
        return (key or "").removeprefix("reread:")

    def run(self, conn):
        self._silent_reads, self._reread = 0, False
        self._first_pass = not self._marked(conn, FIRST_PASS)
        self._unfinished = False           # ilk geçişte okunamayan ya da sınıra takılan eski öğe kaldı mı
        self._retry: set[str] = {r[0] for r in conn.execute(
            "SELECT substr(item_key, 7) FROM feed_items WHERE source = ? AND item_key LIKE 'retry:%'", (self.name,))}
        self._failed_again: set[str] = set()
        self._superseded: set[str] = set()
        self._missed: dict[str, bool] = {}       # bu tur okunan öğeler: CVE'si var ama okunamadı mı
        self._newly_missed: set[str] = set()     # onlardan ilk kez okunanlar (yenilenen öğe yeni uyarı başlatmaz)
        return super().run(conn)

    def _marked(self, conn, key: str) -> bool:
        return conn.execute("SELECT 1 FROM feed_items WHERE source = ? AND item_key = ?", (self.name, key)).fetchone() is not None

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

    def _feed(self) -> bytes:
        try:
            return self.fetch(self.feed_url).content
        except NotModified:
            self._feed_unchanged = True
            # Besleme değişmedi ama bültenlerin kendisi değişmiş, okunamayan bülten kalmış ya da ilk geçiş bitmemiş olabilir
            if not (self._reread or self._retry or self._first_pass):
                raise
            return http.get(self.feed_url).content

    def collect(self):
        self._reread = bool(self.reread_days) and self._last_reread() <= _ago(hours=REREAD_HOURS)
        recent = _ago(days=self.reread_days)[:10]
        items = rss_items(self._feed())
        if not items:  # beslemeler her zaman öğe içerir; boşsa adres/biçim değişmiştir
            raise RuntimeError(f"beslemede öğe yok, biçim değişmiş olabilir: {self.feed_url}")
        self._done, self._mentions = [], {}
        self._context = getattr(self, "_context", [])
        self._own = getattr(self, "_own", set())
        self._affirmed = getattr(self, "_affirmed", set())
        current = {k for item in items for k in (self.item_key(item), self._old_key(item))}
        for item in items:
            key, old, seen = self.item_key(item), self._old_key(item), self._seen_keys(item)
            if key in seen:
                if (self._reread or key in self._retry) and (_rss_date(item.get("pubDate")) or "") >= recent:
                    yield from self._read(item, key, seen=True, again=True)
                continue
            # Bu sürümü gövde özeti tutmayan eski Heimdal okumuş: ne zaman değiştiği bilinmiyor, bildirim üretmez.
            # Yalnızca yükseltmeden sonraki ilk geçişte; geçiş, beslemedeki bütün eski öğeler okununca biter
            silent = self._first_pass and old in seen and not any(k.startswith(f"{old}|") for k in seen)
            if silent and self._silent_reads >= self.max_silent:
                self._unfinished = True
                continue
            self._silent_reads += silent
            yield from self._read(item, key, seen=bool(seen), silent=silent)
            if key in self._done:      # eski sürümlerin anahtarları birikmesin (beslemede hâlâ duranlar kalır)
                self._superseded |= seen - current
            elif silent:
                self._unfinished = True

    def silent_date(self, kind: str, published: str | None) -> str | None:
        return published

    def _read(self, item: dict, key: str, seen: bool = False, silent: bool = False, again: bool = False):
        """Tek öğeyi işler ve kanıt kayıtlarını üretir. seen: öğe (bu ya da önceki sürümü) daha önce okunmuştu;
        again: aynı sürüm yenileniyor; silent: bulunan yenilikler bildirilmez."""
        self._text, self._skipped, self._subjects = None, False, None
        try:
            cves, kind, snippet, url = self.process(item)
        except Exception as e:  # tek bozuk advisory tüm kaynağı kilitlemesin
            if self.item_failed(item.get("link") or key, e, again=again):
                self._done.append(key)
            elif again:
                self._failed_again.add(key)
            return
        self._done.append(key)
        self._missed[key] = self._missed_cves(item, cves)
        if not again and self._missed[key]:      # yenilemede sayılmaz: ilk okunuşunda bildirildi
            self._unread_items = getattr(self, "_unread_items", 0) + 1
            self._newly_missed.add(key)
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
                # Kanıt tarihi: öğenin yayın tarihi (Heimdal'ın gördüğü an değil, kaynağın yayımladığı an). Daha önce
                # okunmuş öğede yeni beliren beyan yayın gününde yoktu: claim_date eklendiği günü verir. Sessiz okumada
                # ne zaman eklendiği bilinmez: ilk kurulumdaki gibi yayın tarihi kalır.
                date = _rss_date(item.get("pubDate"))
                if silent:
                    date = self.silent_date(k, date)
                elif seen:
                    date = self.claim_date(cve, url, date, k, conf[0] if conf else self.confidence)
                r = {"cve": cve, "kind": k, "url": url, "detail": f"{item.get('title', '')[:160]} — “{snip}”",
                     "source_date": date, "silent": silent}
                if conf:
                    r["confidence"] = conf[0]
                yield r
        if self.records_denials and self.confidence == "high" and self._text and cves:
            denied = classify_own(self._text, self._subjects or cves, page_level=self.page_level, fn=denial)
            for cve, (dk, dsnip) in denied.items():
                if dk and per.get(cve, (None,))[0] != "active" and self._speaks_for(cve):
                    self._context.append((cve, dk, f"{item.get('title', '')[:160]} — “{dsnip}”", url,
                                          item.get("pubDate"), silent))

    def after_sync(self, conn, records):
        ts = db.now()
        if self._reread:
            conn.execute("DELETE FROM feed_items WHERE source = ? AND item_key LIKE 'reread:%'", (self.name,))
            self._done.append(f"reread:{ts}")
        if self._first_pass and not self._unfinished:
            self._done.append(FIRST_PASS)
        # Okunamayan yenilemeler başarana (ya da pencereden, beslemeden çıkana) kadar her tur denenir
        conn.execute("DELETE FROM feed_items WHERE source = ? AND item_key LIKE 'retry:%'", (self.name,))
        self._done += [f"retry:{k}" for k in self._failed_again]
        conn.executemany("DELETE FROM feed_items WHERE source = ? AND item_key = ?",
                         [(self.name, k) for k in self._superseded])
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
        for cve, kind, value, url, date, *silent in getattr(self, "_context", []):
            if (db.add_context(conn, cve, self.name, kind, value, url, _rss_date(date))
                    and kind in ("denial", "correction") and not any(silent)):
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
            d = http.get(csaf_url, max_bytes=http.ITEM_MAX_BYTES, deadline=http.ITEM_DEADLINE).json()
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
            d = http.get(self.csaf.format(id=adv_id), max_bytes=http.ITEM_MAX_BYTES, deadline=http.ITEM_DEADLINE).json()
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
            d = http.get(f"https://security.paloaltonetworks.com/json/{adv_id}", max_bytes=http.ITEM_MAX_BYTES, deadline=http.ITEM_DEADLINE).json()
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


def own_site_page(url: str, site: str) -> str | None:
    """Sayfayı yalnızca `site` alan adından (ve alt alanlarından) indirir. Yönlendirmeler tek tek denetlenir: başka bir
    siteye çıkan adrese hiç istek yapılmaz, None döner."""
    for _ in range(5):
        parts = urlsplit(url)
        host = parts.netloc.lower()                     # kullanıcı adı ya da kapı içeren adres de eşleşmez
        if parts.scheme != "https" or not (host == site or host.endswith(f".{site}")) or "\\" in url:
            return None
        r = http.get(url, timeout=60, max_bytes=http.ITEM_MAX_BYTES, deadline=http.ITEM_DEADLINE, allow_redirects=False)
        if not r.is_redirect:
            return r.content.decode("utf-8", "replace")
        url = urljoin(url, r.headers["Location"])
    return None


class NewsCollector(FeedCollector):
    confidence = "low"
    records_denials = False
    # Özetinde CVE vermeyen sitelerde (site dolu) yalnızca başlığı buna uyan yazıların sayfası okunur
    page_title = re.compile(r"exploit|zero[- ]day|0-day|KEV", re.I)
    site = ""

    def _article(self, url: str) -> str:
        """Yazının gövdesi. Site sayfayı vermiyorsa (403, bot denetimi) boş: öğe özetiyle işlenmiş sayılır ve kaynak o tur
        uyarı verir. Yalnızca geçici hata yükselir, öğe sonraki turda yeniden denenir."""
        try:
            page = own_site_page(url, self.site) or ""
        except (requests.RequestException, http.ResponseTooLarge, ValueError) as e:
            status = getattr(getattr(e, "response", None), "status_code", None)
            if (isinstance(e, requests.RequestException) and not isinstance(e, ValueError)
                    and (status is None or status == 429 or status >= 500)):
                raise
            log.warning("%s: %s sayfası okunamadı (%s)", self.name, url, e)
            page = ""
        start = page.find("<article")
        end = page.find("</article>", start)
        if start < 0 or end < 0:
            self._warnings["haber sayfası okunamadı"] += 1
            return ""
        return strip_html(re.split(r'<\w+ [^>]*?class="[^">]*\brelated\b', page[start:end], maxsplit=1)[0])

    def process(self, item):
        text = strip_html(f"{item.get('title', '')}. {item.get('description', '')}")
        cves = {norm_cve(c) for c in CVE_RE.findall(text)}
        if not cves and self.site and self.page_title.search(item.get("title") or ""):
            text = f"{text}\n{self._article(item.get('link', ''))}"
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
    site = "bleepingcomputer.com"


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
    reread_days = 30

    def process(self, item):
        url = item.get("link", "")
        if not url.startswith("https://www.jpcert.or.jp/"):
            self._skipped = True
            return set(), None, None, url
        page = http.get(url, timeout=60, max_bytes=http.ITEM_MAX_BYTES, deadline=http.ITEM_DEADLINE).content.decode("utf-8", "replace")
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
            page = http.get(url, timeout=60, max_bytes=http.ITEM_MAX_BYTES, deadline=http.ITEM_DEADLINE).content.decode("utf-8", "replace")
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
                doc = http.get(f"{ICS_CSAF}/{path}", timeout=60, max_bytes=http.ITEM_MAX_BYTES, deadline=http.ITEM_DEADLINE).json()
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
_YET = r"(?:à ce (?:jour|stade)|pour (?:l['’]instant|le moment)|actuellement|encore)"
_END = r"[\s*_.]*$"
_ANY = r"(?:une |d['’]une |d['’]|des )(?:éventuelles? |possibles? )?(?:cas d['’])?"
_NOT_EXPLOITED = re.compile(
    rf"[\s*_]*(?:aucune?\b(?! {_DETAIL})|(?:pas|absence) (?:de |d['’])(?!{_DETAIL})"
    rf"|(?:non|pas|jamais) (?:encore |été ){{0,2}}{_SEEN}|non{_END}"
    rf"|(?:non,? )?(?:pas|non|jamais),? {_YET}{_END}"
    # Bilgi, sömürünün kendisi hakkında yok ("Aucune information sur une exploitation"); tarihi hakkında değil
    rf"|(?:aucune?|pas d['’]|absence d['’]) ?(?:informations?|infos?|éléments?) (?:(?:publi(?:c|que)s?|officielle?s?|disponibles?|{_YET}) ){{0,2}}"
    rf"(?:(?:sur|concernant|indiquant|confirmant) )?{_ANY}exploitations?\b"
    rf"|aucune? {_DETAIL} (?:(?:publi(?:c|que)s?|officielle?s?|fiables?|{_YET}) ){{0,2}}ne (?:confirme|signale|rapporte|mentionne|indique)"
    rf"(?: {_YET})?(?:{_END}| (?:l['’]|cette |{_ANY})?exploitations?\b)"
    rf"|(?:(?:elle|(?:la|cette|les|ces) (?:vulnérabilités?|failles?)) )?(?:n['’](?:a|est|ont)|ne sont) (?:pas|jamais) "
    rf"(?:encore |été |activement ){{0,3}}{_SEEN}(?!.*\bavant\b)"
    # Açıklamalı "Non": noktalama ya da karşıtlık izler ("Non, mais …", "Non (…)"); "Non datée", "Non-datée" değil
    r"|non(?=[*_]{0,3}(?:\s{0,3}[,;:.(]|\s{1,3}(?:[–—-]|(?:mais|toutefois|cependant|néanmoins)\b)))(?:[*_]{0,3}, pas\b)?)", re.I)

# Yadsıma yalnızca kapsamı daraltıyor ("N'a pas été exploitée massivement, mais une exploitation ciblée a été constatée").
# Kapalı liste: yadsıma ile karşıtlık arasında yalnızca kapsam ve zaman sözleri (_SCOPE), karşıtlıktan hücre sonuna kadar
# yalnızca nitelikli, gerçekleşmiş bir sömürü cümlesi olmalı. Koşul, başka bir açık, laboratuvar, ikinci bir olumsuzluk gibi
# her ek söz hücreyi olumsuz bırakır (yanlış E3, kaçırılandan kötüdür)
_SCOPE = re.compile(
    r"[\s*_]{0,3}(?:(?:cas d['’]|campagnes? d['’])?exploitations?|campagnes?|attaques?)?"
    r"(?:,? (?:massive(?:s|ment)?|massifs?|généralisée?s?|(?:à|de) (?:grande|large) échelle|(?:de|en) masse|largement|étendue?s?"
    r"|publi(?:c|que)s?|publiquement|actives?|activement|initialement|au départ|à l['’]origine|jusqu['’](?:ici|à présent)"
    rf"|(?:de (?:manière|façon) )(?:massive|généralisée|étendue)|{_YET}"
    r"|avant (?:le correctif|la publication(?: du correctif)?|la divulgation)|(?:n['’](?:a|ont) (?:pas |jamais |encore )?été )?"
    rf"{_SEEN})){{0,6}}[\s*_]{{0,3}}", re.I)
_CONTRAST = re.compile(r"[\s,;.(]{1,5}(?:mais|toutefois|cependant|néanmoins),? ")
_HOW = r"(?:ciblée|active|limitée|ponctuelle|isolée|restreinte|sporadique)s?"
_WHEN = (r"(?:(?: (?:le|en|depuis(?: le)?))? (?:\d{1,2}(?:er)?[ /.-])?(?:\d{1,2}[/.-]|(?:janvier|février|mars|avril|mai|juin|juillet"
         r"|août|septembre|octobre|novembre|décembre) )?\d{4})?")
_BY = r"(?: par (?:l['’](?:éditeur|anssi)|le cert-fr|la cisa))?"
_BUT_EXPLOITED = re.compile(
    rf"(?:(?:une|des|l['’]|quelques) ?(?:(?:cas d['’]|tentatives? réussies? d['’])?exploitations?|attaques?) {_HOW}(?: et {_HOW})?"
    r" (?:a|ont) (?:déjà )?été (?:constaté|observé|signalé|confirmé|détecté|rapporté|avéré)e?s?"
    r"|(?:elle|la vulnérabilité|cette vulnérabilité) est (?:désormais |maintenant )?(?:activement exploitée|exploitée (?:activement|de (?:manière|façon) ciblée)))"
    rf"{_WHEN}{_BY}{_WHEN}[\s*_.)]*", re.I)


def _denies_exploitation(cell: str) -> bool:
    """Hücre sömürünün olmadığını söylüyor ve ardından gerçekleşmiş bir sömürü bildirmiyor mu?"""
    m = _NOT_EXPLOITED.match(cell)
    but = m and _CONTRAST.search(cell, m.end())
    return bool(m) and not (but and _SCOPE.fullmatch(cell, m.end(), but.start())
                            and _BUT_EXPLOITED.fullmatch(cell, but.end()))


def certfr_row_kind(row: str, below: str = "") -> str | None:
    """Zaman çizelgesi satırının türü; sütun başlığıysa None. Başlık: "Exploitation" satırında ikinci hücresi başlık
    sözcüğü olan ("Exploitation | Date | Référence") ya da altında ayraç olup hiçbir hücresinde rakam bulunmayan satır.
    Tarihsiz gerçek satırlar ("Depuis plusieurs semaines", "Date inconnue") sayılır; içi boş ya da sömürüyü yadsıyan
    ("Aucune connue", "Non") "Exploitation" satırı sayılmaz (_denies_exploitation)."""
    cells = [c.strip().lower() for c in row.strip().strip("|").split("|")]
    exploitation = cells[0] == "exploitation" and len(cells) > 1
    if (_TABLE_RULE.fullmatch(below.strip()) and not re.search(r"\d", row)) or (exploitation and cells[1] in _HEADER_WORDS):
        return None
    if exploitation:
        nothing = all(_NO_CONTENT.fullmatch(c) for c in cells[1:]) or _denies_exploitation(cells[1])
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


_REVISION_NOTE = {"active": re.compile(r"(?<!code d['’])exploit", re.I),
                  "poc": re.compile(r"preuves? de concept|code d['’]exploitation|\bpoc\b", re.I)}


def _certfr_claim(sentence: str) -> tuple[str | None, str | None]:
    """CVE numarası olmayan yeni açıklar hakkındaki cümle ("de nouvelles vulnérabilités, sans identifiants CVE, … sont
    activement exploitées") bildirimdeki CVE'lerin hiçbirine ait değildir."""
    return (None, None) if re.search(r"\bsans identifiants? CVE\b", sentence, re.I) else classify(sentence)


class CertFrCollector(FeedCollector):
    """CERT-FR (ANSSI) avis ve alertes. Bildirimin JSON hali okunur: CVE listesi, Fransızca metindeki
    "activement exploitée" / "preuve de concept" ifadeleri ve zaman çizelgesi tablosu. Bildirimler sonradan güncellenir
    ama besleme değişmez: son 30 günün bildirimleri düzenli yeniden okunur."""
    name = "certfr"
    label = "CERT-FR (ANSSI)"
    reread_days = 30
    interval_minutes = 60
    feed_url = "https://www.cert.cyber.gouv.fr/avis/feed/"
    feeds = ("https://www.cert.cyber.gouv.fr/avis/feed/", "https://www.cert.cyber.gouv.fr/alerte/feed/")

    def collect(self):
        # İki besleme: biri değişmemişse (NotModified) diğeri yine işlenir; ikisi de değişmediyse tur "değişiklik yok"tur
        done, mentions, unchanged = [], {}, 0
        self._context = []
        self._unread_marks: list[str] = []
        for self.feed_url in self.feeds:
            self._done, self._mentions, self._missed, self._newly_missed = [], {}, {}, set()
            self._feed_unchanged = False
            try:
                yield from super().collect()
            except NotModified:
                unchanged += 1
            self._unread_marks += self._unread_of_feed()
            done += self._done
            mentions.update(self._mentions)
        self._done, self._mentions = done, mentions
        self._unread_items = len(self._unread_marks)
        # Onarımın kanıtını değiştirdiği bildirimler (core/db.py _repair_certfr_headers): beslemeden düşmüş olabilirler
        recheck = self._conn.execute("SELECT item_key FROM feed_items WHERE source = ? AND item_key LIKE 'recheck:%'"
                                     " LIMIT ?", (self.name, self.max_silent)).fetchall()
        if unchanged == len(self.feeds) and not recheck:
            raise NotModified(self.feed_url)
        for (key,) in recheck:
            url = key.removeprefix("recheck:")
            yield from self._read({"guid": url, "link": url}, key, seen=True, silent=True)

    def _unread_of_feed(self) -> list[str]:
        """Beslemenin CVE'si okunamayan öğelerinin işaretleri ('missed:<besleme>|<öğe>'). Besleme 304 verdiyse öncekiler
        durur (uyarı diğer besleme değişti diye kaybolmaz); yalnızca yeniden okunup CVE'si çıkarılabilen kalkar."""
        prefix = f"missed:{self.feed_url}|"
        before = {r[0] for r in self._conn.execute(
            "SELECT item_key FROM feed_items WHERE source = ? AND substr(item_key, 1, ?) = ?",
            (self.name, len(prefix), prefix))} if self._feed_unchanged else set()
        return sorted({m for m in before if self._missed.get(m.removeprefix(prefix), True)}
                      | {prefix + k for k in self._newly_missed})

    def after_sync(self, conn, records):
        touched = super().after_sync(conn, records)
        conn.executemany("DELETE FROM feed_items WHERE source = ? AND item_key = ?",
                         [(self.name, k) for k in self._done if k.startswith("recheck:")])
        conn.execute("DELETE FROM feed_items WHERE source = ? AND item_key LIKE 'missed:%'", (self.name,))
        conn.executemany("INSERT INTO feed_items(source, item_key, seen_at) VALUES (?,?,?)",
                         [(self.name, k, db.now()) for k in self._unread_marks])
        return touched

    def claim_date(self, cve, url, doc_date, kind="active", confidence="high"):
        return super().claim_date(cve, url, doc_date, kind, confidence) or self._revision_date(kind)

    def silent_date(self, kind, published):
        return self._revision_date(kind, all_revisions=True) or published

    def _revision_date(self, kind: str, all_revisions: bool = False) -> str | None:
        """Yeniden okunan bildirimde yeni beliren beyanın revizyonu: son yeniden okumadan beri yapılanlardan, notu bu beyanı
        anan en yenisi; hiçbiri anmıyorsa en yenisi (beyan bundan geç eklenmiş olamaz). all_revisions: bildirimi önceki
        kurallar okumuştu, beyan herhangi bir revizyonda eklenmiş olabilir."""
        last = "" if all_revisions else self._last_reread()[:10]
        since = str(datetime.fromisoformat(last).date() - timedelta(days=1)) if last else ""
        pool = [r for r in self._revisions if r[0] >= since] or self._revisions
        noted = [r for r in pool if _REVISION_NOTE[kind].search(r[1])]
        return max(noted or pool)[0] if pool else None

    def process(self, item):
        url = item.get("link", "")
        if not re.match(r"^https://www\.cert\.(?:cyber|ssi)\.gouv\.fr/(?:avis|alerte)/CERTFR-[\w-]+/?$", url):
            self._skipped = True
            return set(), None, None, url
        self.page_level = 99 if "/alerte/" in url else 3      # uyarı (alerte) tek konuludur, avis birçok açığı toplar
        d = http.get(url.rstrip("/") + "/json/", timeout=60, max_bytes=http.ITEM_MAX_BYTES, deadline=http.ITEM_DEADLINE).json()
        self._revisions = [(date, r.get("description") or "") for r in d.get("revisions") or []
                           if (date := db.norm_date(r.get("revision_date")))]
        # Onarımın yeniden okuttuğu bildirimin besleme öğesi yoktur: başlık ve ilk yayın tarihi JSON'dan alınır
        item.setdefault("title", d.get("title") or "")
        if self._revisions:
            item.setdefault("pubDate", min(self._revisions)[0])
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
    site = "securityweek.com"
