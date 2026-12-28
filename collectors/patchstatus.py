"""Linux dağıtımlarında yama durumu: Red Hat (CSAF/VEX), Ubuntu ve Debian (OSV). Yalnızca bağlam; seviyeyi değiştirmez.

CVE başına istek gerektirdiği için yalnızca E2/E3 CVE'ler, turda en fazla `per_run` CVE ve CVE başına 7 günde bir
kontrol edilir. Sıra: önce hiç okunmayanlar (E3'ler, sonra son yükselenler), ardından en uzun süredir
okunmayanlar. Debian'ın toplu JSON'u ~100 MB olduğu için OSV kullanılır.

context(kind='patch_status', source=redhat|ubuntu|debian, value):
  fixed             etkilenen tüm paket/sürümlerde herkese açık düzeltme var
  fixed_except_eol  düzeltildi; kalan ürünler düzeltme almayacak (destek dışı ya da dağıtım düzeltmeyeceğini bildirdi)
  partial           bazı paket/sürümlerde düzeltildi, bazılarında hâlâ bekliyor (ya da düzeltme yalnız Ubuntu Pro'da)
  pending           dağıtım etkilendiğini kabul ediyor, düzeltme yok
  wont_fix          etkilenen hiçbir ürün düzeltilmeyecek
  investigating     dağıtım etkilenip etkilenmediğini inceliyor (yalnız Red Hat bildirir)
  not_affected      dağıtım etkilenmiyor (yalnız Red Hat bildirir)
  no_record         dağıtımın bu CVE için kaydı yok (404) ya da kaydı geri çekilmiş
Kararsız kalınan her durumda "düzeltildi" değil, daha temkinli durum yazılır. Okunamayan yanıt önceki durumu değiştirmez.
Red Hat'in workaround/mitigation açıklaması da context(kind='workaround') olarak yazılır.
"""
import logging
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone

import requests

from core import db, http
from .base import Collector

log = logging.getLogger("heimdal")
REDHAT = "https://security.access.redhat.com/data/csaf/v2/vex/{year}/{cve}.json"
OSV = "https://api.osv.dev/v1/vulns/{prefix}-{cve}"
PAGES = {"redhat": "https://access.redhat.com/security/cve/{cve}",
         "ubuntu": "https://ubuntu.com/security/{cve}",
         "debian": "https://security-tracker.debian.org/tracker/{cve}"}
RECHECK_DAYS = 7
# Red Hat'in büyük VEX dosyaları (ör. Log4j ~4 MB, çekirdek ~11 MB) için yeterli. Daha büyüğü (CVE-2023-44487: 34 MB) okunmaz:
# önceki durum kalır, her tur yeniden indirilmesin diye o CVE yine 7 gün sonra sorulur.
MAX_BYTES = 20_000_000
TIMEOUT = (10, 30)       # bağlantı, okuma (sn)
DEADLINE = 180           # bir belgenin toplam süresi: 1 MB/s hattı paylaşan 8 işçinin hepsi 20 MB indirse ~160 sn
# Bir dağıtım art arda bu kadar CVE'de yanıt vermezse turun kalanında ona sorulmaz: her istek yeniden denemelerle
# dakikalarca sürebildiği için ağ kesintisinde tur bir saati aşıyordu
# (bu sınırla en çok ~20 dk). Diğer dağıtımlar sürer.
MAX_FAILURES = 16
SOURCES = {"redhat": "Red Hat", "ubuntu": "Ubuntu", "debian": "Debian"}
# Turda ~1.200 istek atılır; birkaç geçici hata (zaman aşımı, 5xx) olağandır. O CVE'ler kaydedilmediği için sonraki
# turda yeniden denenir; kaynak ancak hatalar bu oranı aşarsa (ör. bir dağıtım tamamen erişilemez) "uyarı"ya geçer.
WARN_RATIO = 0.05


class _NoRecord(Exception):
    pass


class _Outage:
    """Turdaki art arda bağlantı hataları, dağıtım başına."""

    def __init__(self):
        self._lock = threading.Lock()
        self._failures = dict.fromkeys(SOURCES, 0)
        self.down: set[str] = set()

    def answered(self, src: str) -> None:
        with self._lock:
            self._failures[src] = 0

    def failed(self, src: str) -> None:
        with self._lock:
            self._failures[src] += 1
            if self._failures[src] >= MAX_FAILURES:
                self.down.add(src)

    def names(self) -> str:
        return ", ".join(name for src, name in SOURCES.items() if src in self.down)


# Büyük belgeler bellekte ~7 kat yer tutar: aynı anda yalnızca biri çözülür
_parsing = threading.Lock()


def _get_json(url: str, parse=lambda doc: doc):
    """404 → _NoRecord. Geçici hatayı http.get kendisi yeniden dener."""
    try:
        r = http.get(url, timeout=TIMEOUT, max_bytes=MAX_BYTES, deadline=DEADLINE)
    except requests.HTTPError as e:
        if getattr(e.response, "status_code", None) == 404:
            raise _NoRecord() from None
        raise
    with _parsing:
        return parse(r.json())


def redhat_status(doc: dict) -> tuple[str, list[str], str | None]:
    """(durum, RHSA bağlantıları, geçici çözüm metni)."""
    vulns = doc.get("vulnerabilities") or [{}]
    st = vulns[0].get("product_status") or {}
    rem = vulns[0].get("remediations") or []
    errata = list(dict.fromkeys(r.get("url") for r in rem if r.get("category") == "vendor_fix" and r.get("url")))
    from .feeds import _GENERIC_MITIGATION
    workaround = next((" ".join((r.get("details") or "").split()) for r in rem
                       if r.get("category") in ("workaround", "mitigation") and r.get("details")
                       and not _GENERIC_MITIGATION.search(" ".join(r["details"].split()))), None)

    def products(category):
        return {p for r in rem if r.get("category") == category for p in r.get("product_ids") or []}
    affected = set(st.get("known_affected") or [])
    # Yalnızca no_fix_planned: "none_available" (henüz yok, ertelendi) düzeltme beklemeyi sürdürür. "Düzeltilmeyecek" notunun
    # yanında düzeltmesi ya da "henüz yok" notu da olan ürün çelişkilidir, bekliyor sayılır.
    waiting = affected - (products("no_fix_planned") - products("vendor_fix") - products("none_available"))
    if st.get("fixed"):
        status = "partial" if waiting or st.get("under_investigation") else "fixed_except_eol" if affected else "fixed"
    elif waiting:
        status = "pending"
    elif st.get("under_investigation"):
        status = "investigating"
    elif affected:
        status = "wont_fix"
    elif st.get("known_not_affected"):
        status = "not_affected"
    else:
        status = "no_record"
    return status, errata, workaround


# Debian'ın düzeltme yayımlamayacağı kayıtlar: sürüm destek dışı ya da sorun Debian paketini pratikte etkilemiyor.
# "no-dsa" (acil güncelleme çıkmayacak) OSV'de yer almaz; düzeltmesi yoksa bekliyor sayılır.
_DEBIAN_NO_FIX = {"end-of-life", "unimportant"}
_UBUNTU_RELEASE = re.compile(r"^Ubuntu:.*?(\d\d)\.(\d\d)(:LTS)?")
_SUBSCRIBER_PRODUCT = re.compile(r"Ubuntu:Pro:\D")       # yalnız abonelere verilen ürün: FIPS, FIPS-updates, Realtime


def _has_fix(entry: dict) -> bool:
    """Her sürüm aralığı bir düzeltmeyle kapanıyor mu? last_affected düzeltme değildir; sonradan yeniden açılan aralık açıktır."""
    ranges = entry.get("ranges") or []
    for r in ranges:
        kinds = [k for ev in r.get("events") or [] for k in ev]
        if "last_affected" in kinds or not kinds.count("fixed") or kinds.count("fixed") < kinds.count("introduced"):
            return False
    return bool(ranges)


def _ubuntu_expired(ecosystem: str, today: date) -> bool:
    """Ubuntu sürümünün herkese açık desteği bitti mi? LTS (çift yılın .04 sürümü) 5 yıl, Mayıs sonu; ara sürüm 9 ay."""
    m = _UBUNTU_RELEASE.match(ecosystem)
    if not m:
        return False
    months = (today.year - 2000 - int(m[1])) * 12 + today.month - int(m[2])
    lts = m[3] or int(m[1]) % 2 == 0 and m[2] == "04"
    return months > (61 if lts else 9)


def _pro_only(entry: dict, ecosystem: str) -> bool:
    """Düzeltme yalnız Ubuntu Pro abonelerine mi?"""
    availability = (entry.get("ecosystem_specific") or {}).get("availability") or ""
    return ecosystem.startswith("Ubuntu:Pro:") or "Ubuntu Pro" in availability


def osv_status(doc: dict, today: date | None = None) -> str:
    affected = doc.get("affected") or []
    if doc.get("withdrawn") or not affected:
        return "no_record"
    today = today or datetime.now(timezone.utc).date()
    names = [(a.get("package") or {}).get("name") or "" for a in affected]
    if "linux" in names:
        # Çekirdekte ana paket belirler: bulut ve donanım türevlerinin (linux-aws, linux-hwe-5.8 …) çoğu bırakılmış
        # sürümlerdir ve OSV'de sonsuza dek açık kalır
        affected = [a for a, n in zip(affected, names) if not n.startswith("linux-") or n.startswith("linux-firmware")]
    kinds, any_fix = set(), False
    for a in affected:
        ecosystem = (a.get("package") or {}).get("ecosystem") or ""
        fix = _has_fix(a)
        any_fix |= fix
        if fix and not _pro_only(a, ecosystem):
            kinds.add("fixed")
        elif fix and _SUBSCRIBER_PRODUCT.match(ecosystem):
            continue                            # herkese açık düzeltme değildir ama başka ürünü de açık bırakmaz
        elif not fix and (a.get("ecosystem_specific") or {}).get("urgency") in _DEBIAN_NO_FIX:
            kinds.add("no_fix")
        else:
            kinds.add("expired" if _ubuntu_expired(ecosystem, today) else "open")
    if "open" not in kinds and "fixed" in kinds:
        return "fixed" if kinds == {"fixed"} else "fixed_except_eol"
    if kinds == {"no_fix"} and not any_fix:
        return "wont_fix"
    return "partial" if any_fix else "pending"


def _parse_redhat(doc):
    if not doc.get("vulnerabilities"):
        raise ValueError("yanıt VEX belgesi değil")
    return redhat_status(doc)


def _parse_osv(doc):
    if not doc.get("id"):
        raise ValueError("yanıt OSV kaydı değil")
    return osv_status(doc), [], None


_REQUESTS = {"redhat": (REDHAT, _parse_redhat), "ubuntu": (OSV, _parse_osv), "debian": (OSV, _parse_osv)}


def check(cve: str, outage: _Outage) -> dict:
    """{kaynak: (durum, url, ek)}. Okunamayan kaynak sonuçta yer almaz; belgesi boyut sınırını aşanın değeri None'dır."""
    out = {}
    for src, (url, parse) in _REQUESTS.items():
        if src in outage.down:
            continue
        try:
            out[src] = _get_json(url.format(year=cve.split("-")[1], cve=cve.lower() if src == "redhat" else cve,
                                            prefix=src.upper()), parse)
        except _NoRecord:
            out[src] = ("no_record", [], None)
        except http.ResponseTooLarge as e:
            log.warning("patchstatus: %s %s belgesi çok büyük, okunmadı (%s)", cve, SOURCES[src], e)
            out[src] = None
        except Exception as e:
            log.warning("patchstatus: %s %s okunamadı (%s: %s)", cve, SOURCES[src], type(e).__name__, str(e)[:200])
            if isinstance(e, requests.RequestException):
                outage.failed(src)
                continue
        outage.answered(src)
    return out


class PatchStatusCollector(Collector):
    name = "patchstatus"
    label = "Linux yama durumu (Red Hat, Ubuntu, Debian)"
    interval_minutes = 60
    evidence_sources = ()        # yalnızca bağlam yazar
    snapshot = False
    slow = True
    per_run = 400
    workers = 8

    def due(self, conn) -> list[str]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=RECHECK_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return [r[0] for r in conn.execute(
            f"SELECT v.cve_id FROM vulns v LEFT JOIN feed_items f ON f.source = 'patchstatus' AND f.item_key = v.cve_id"
            f" WHERE v.e_level >= 2 AND {db.NOT_REJECTED} AND COALESCE(v.record_status, 'ok') = 'ok'"
            f" AND (f.seen_at IS NULL OR f.seen_at < ?)"
            # Hiç okunmayanlar (NULL) başta, sonra en uzun süredir beklenenler. last_change'i olmayanlar (hiç
            # yükselmemiş, ilk taramadan gelen kayıtlar) kendi seviyelerinin sonunda, yayın tarihine göre
            f" ORDER BY f.seen_at, v.e_level DESC, v.last_change DESC NULLS LAST, v.published DESC"
            f" LIMIT ?", (cutoff, self.per_run))]

    def collect(self):
        todo = self.due(self._conn)
        self._idle = not todo
        outage = _Outage()
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            self._results = list(zip(todo, pool.map(lambda cve: check(cve, outage), todo)))
        down = f" · {outage.names()} yanıt vermiyor, kalan CVE'ler bu tur sorulmadı" if outage.down else ""
        # Hiçbir dağıtımdan yanıt alınamadıysa ağ yok demektir. Tek bir dağıtım erişilemezse diğerlerinin
        # sonuçları yine yazılır (eksik CVE'ler okundu sayılmaz, sonraki turlarda yeniden denenir).
        if todo and not any(r for _, r in self._results):
            raise RuntimeError(f"{len(todo)} CVE'nin hiçbiri kontrol edilemedi (ağ hatası?){down}")
        missing = {s: sum(1 for _, r in self._results if s not in r) for s in SOURCES}
        oversized = {s: sum(1 for _, r in self._results if s in r and r[s] is None) for s in SOURCES}
        failed = sum(1 for _, r in self._results if len(r) < len(SOURCES))
        self._checked = len(todo) - failed
        self._note = ""

        def by_source(counts):
            return ", ".join(f"{SOURCES[s]} {n}" for s, n in counts.items() if n)
        if any(oversized.values()):
            self._note += (f" · {sum(oversized.values())} belge boyut sınırını aştığı için okunmadı"
                           f" ({by_source(oversized)}), önceki durum korunur")
        if failed:
            self._note += f"{down} · {failed} CVE okunamadı ({by_source(missing)}), sonraki turlarda yeniden denenecek"
            if failed > max(2, WARN_RATIO * len(todo)):
                self._item_errors += failed       # sistematik sorun: kaynak "uyarı" durumuna geçer
        return iter(())

    def summary(self, new: int) -> str:
        return f"{getattr(self, '_checked', 0)} CVE kontrol edildi"

    def after_sync(self, conn, records):
        ts = db.now()
        # Eksik okunan CVE sonraki turda yeniden sorulur ama hiç okunmayanların önüne geçmez: bir dağıtım günlerce
        # kapalıyken sıra hep aynı CVE'lerde takılırdı
        retry = (datetime.now(timezone.utc) - timedelta(days=RECHECK_DAYS, seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        for cve, res in getattr(self, "_results", []):
            for src, result in res.items():
                if result is None:
                    continue
                status, errata, workaround = result
                conn.execute("DELETE FROM context WHERE cve_id = ? AND source = ? AND kind = 'patch_status'", (cve, src))
                value = status + (f" · {len(errata)} RHSA" if errata else "")
                db.add_context(conn, cve, src, "patch_status", value, (errata[0] if errata else
                                                                       PAGES[src].format(cve=cve)))
                if workaround:
                    db.add_context(conn, cve, src, "workaround", workaround[:600], PAGES[src].format(cve=cve))
            if res:
                conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('patchstatus', ?, ?)"
                             " ON CONFLICT(source, item_key) DO UPDATE SET seen_at = excluded.seen_at",
                             (cve, ts if len(res) == len(SOURCES) else retry))
        self._results = []
        return set()
