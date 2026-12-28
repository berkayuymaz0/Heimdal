"""CIRCL'in yayımladığı KEV katalogları (CISA, ENISA, Shadowserver, CIRCL ve ticari/topluluk listeleri) -> E3.

Katalogların tamamı her turda okunur: geri çekilen kayıt (`exploited: false`) listede görünür ya da listeden çıkar, kanıtı
silinir. Kanıt kayıt başınadır (uuid): bir katalog CVE'yi çıkarınca diğerinin kaydı durur. Kaydı hangi kurumun yaptığı
`gcve.origin_uuid`'den okunur; CIRCL yalnızca aktarır (core/provenance.py).
"""
import re
from datetime import date, datetime, timedelta, timezone

from core import db, http
from core.exploitability import recompute
from .base import CVE_RE, Collector, deletion_allowed, norm_cve

API = "https://vulnerability.circl.lu/api/kev/"
PER_PAGE = 1000
MAX_PAGES = 200
READ_ATTEMPTS = 3
# Kurumsal kataloglar yüksek güvenli; ticari/topluluk katalogları (doğrulanamayan) düşük güvenli: gösterilir ama
# seviyeyi yükseltmez.
KEV_CATALOGS = {
    "1a89b78e-f703-45f3-bb86-59eb712668bd": ("CIRCL", "high"),
    "405284c2-e461-4670-8979-7fd2c9755a60": ("CISA", "high"),
    "cce329bf-df49-4c6e-a027-80be2e6483bd": ("ENISA", "high"),
    "c8fb6bf1-f81f-4cb8-95b1-eadbb3b54ee8": ("Shadowserver", "high"),
    "caeb2787-0d58-4236-9039-7c86c3e566f3": ("Previdian", "low"),
    "fc16d4f5-594d-5807-9bf1-71af4407c589": ("SiberKapan", "low"),
}
SUSPECTED = " · şüpheli"
# Bu kaynaktan önce KEV katalogları CIRCL sighting'lerinden okunuyordu: o kanıtlar ilk eksiksiz turda silinir
OLD_EVIDENCE = "source = 'circl' AND kind = 'active' AND detail LIKE 'KEV kataloğu:%'"
_UUID = re.compile(r"[\w-]{1,64}", re.A)


class ListChanged(Exception):
    """Liste sayfa sayfa okunurken değişti: baştan okunur."""


def _field(entry, group: str, name: str):
    part = entry.get(group) if isinstance(entry, dict) else None
    return part.get(name) if isinstance(part, dict) else None


def entry_uuid(entry) -> str | None:
    uuid = entry.get("uuid") if isinstance(entry, dict) else None
    return uuid if isinstance(uuid, str) and _UUID.fullmatch(uuid) else None


def asserted_date(entry) -> str | None:
    """Kaydın bildirildiği gün (UTC); yok, bozuk ya da olanaksızsa (sıfır tarih, gelecek) None."""
    try:
        at = datetime.fromisoformat(_field(entry, "timestamps", "asserted_at"))
        at = at.replace(tzinfo=timezone.utc) if at.tzinfo is None else at.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None
    return str(at.date()) if at.year >= 2000 and at <= datetime.now(timezone.utc) + timedelta(days=1) else None


def is_readable(entry) -> bool:
    """Kaydın beklenen alanları yerinde mi? Geri çekilmiş kayıtta yalnızca kimliğe ve duruma bakılır."""
    exploited = _field(entry, "status", "exploited")
    if entry_uuid(entry) is None or not isinstance(exploited, bool):
        return False
    return not exploited or (isinstance(_field(entry, "vulnerability", "vulnId"), str)
                             and isinstance(_field(entry, "gcve", "origin_uuid"), str)
                             and asserted_date(entry) is not None)


def parse_entry(entry) -> dict | None:
    """Katalog kaydını kanıta çevirir. Geri çekilmiş, CVE'si, kimliği ya da `exploited: true` işareti olmayan kayıt
    atlanır (None). Yüksek güven için her şey tam olmalıdır: tanınan kurumsal katalog, "confirmed" durumu ve geçerli
    tarih; biri eksikse kayıt düşük güvenlidir."""
    uuid, cve = entry_uuid(entry), _field(entry, "vulnerability", "vulnId")
    if uuid is None or _field(entry, "status", "exploited") is not True or not isinstance(cve, str):
        return None
    cve = norm_cve(cve)
    if not CVE_RE.fullmatch(cve) or not db.valid_cve(cve):
        return None
    origin, reason = _field(entry, "gcve", "origin_uuid"), _field(entry, "status", "status_reason")
    name, confidence = KEV_CATALOGS.get(origin.strip().lower() if isinstance(origin, str) else "", ("bilinmeyen", "low"))
    day = asserted_date(entry)
    if reason != "confirmed" or day is None:
        confidence = "low"
    return {"cve": cve, "kind": "active", "url": API + uuid, "confidence": confidence, "source_date": day,
            "undated": day is None,
            "detail": f"KEV kataloğu: {name} (CIRCL)" + (SUSPECTED if reason == "suspected" else "")}


class CirclKevCollector(Collector):
    name = "circl_kev"
    label = "CIRCL KEV katalogları"
    interval_minutes = 60
    min_records = 5000   # mevcut kayıt sayısının ~yarısı; altı liste/biçim bozukluğu sayılır

    def _read_all(self) -> list:
        """Bütün sayfalar. Kayıt sayısı okurken değişirse, bir kayıt iki kez gelirse ya da toplam bildirilen sayıyı
        tutmazsa sayfalar kaymıştır, arada atlanan kayıt olabilir: ListChanged."""
        entries, seen, count = [], set(), None
        for page in range(1, MAX_PAGES + 1):
            body = http.get(API, params={"per_page": PER_PAGE, "page": page}, timeout=120).json()
            data, total = body.get("data") if isinstance(body, dict) else None, _field(body, "metadata", "count")
            if not isinstance(data, list) or type(total) is not int:
                raise RuntimeError("CIRCL KEV yanıtının biçimi değişmiş")
            if count is not None and total != count:
                raise ListChanged(f"kayıt sayısı okurken değişti ({count} → {total})")
            count = total
            for uuid in filter(None, map(entry_uuid, data)):
                if uuid in seen:
                    raise ListChanged(f"bir kayıt iki kez geldi ({uuid})")
                seen.add(uuid)
            entries += data
            if not data or len(entries) >= count:
                break
        if len(entries) != count:
            raise ListChanged(f"{len(entries)}/{count} kayıt")
        if not entries:
            raise RuntimeError("CIRCL KEV listesi boş")
        return entries

    def collect(self):
        for attempt in range(1, READ_ATTEMPTS + 1):
            try:
                entries = self._read_all()
                break
            except ListChanged as e:
                if attempt == READ_ATTEMPTS:
                    raise RuntimeError(f"CIRCL KEV eksik alındı: {e}") from e
        unreadable = sum(not is_readable(e) for e in entries)
        if not deletion_allowed(unreadable, len(entries)):
            raise RuntimeError(f"CIRCL KEV kayıtlarının biçimi değişmiş: {unreadable}/{len(entries)} kayıt okunamadı")
        if unreadable:
            self._warnings["KEV kaydı eksik ya da beklenmeyen biçimde"] += unreadable
        return [r for r in map(parse_entry, entries) if r]

    def _store(self, conn, records, first_run) -> dict:
        self._check_loss(conn, records)
        old = conn.execute(f"SELECT MAX(substr(first_seen, 1, 10)) FROM evidence WHERE {OLD_EVIDENCE}").fetchone()[0]
        if old:
            # Sürüm geçişi: eski kaynağın okuduğu günlerden kalan kayıtlar yeni gelişme değildir, sessizce yazılır.
            # Onun son okumasından sonra (bir gün pay) bildirilenler her zamanki gibi olay üretir.
            first_run = False
            since = str(date.fromisoformat(old) - timedelta(days=1))
            for r in records:
                r["silent"] = (r["source_date"] or "") < since
        return super()._store(conn, records, first_run)

    def _check_loss(self, conn, records) -> None:
        """Alanlar okunabilir ama değerleri değişmişse (yeni durum adı, yeni kurum kimliği) kayıtlar silinmez, güveni
        düşer. Yüksek güvenli CVE'lerin çoğu bir turda kaybolacaksa liste geçerli sayılmaz ve hiçbir şey yazılmaz."""
        had = {r[0] for r in conn.execute("SELECT cve_id FROM evidence WHERE confidence = 'high'"
                                          f" AND (source = ? OR ({OLD_EVIDENCE}))", (self.name,))}
        lost = had - {r["cve"] for r in records if r["confidence"] == "high"}
        if not deletion_allowed(len(lost), len(had)):
            raise RuntimeError(f"CIRCL KEV: {len(lost)}/{len(had)} CVE yüksek güvenli kaydını bir turda kaybediyor, liste"
                               " eksik ya da biçimi değişmiş olabilir: hiçbir şey değiştirilmedi")

    def _add(self, conn, r: dict, first_run: bool) -> bool:
        """Kayıt sonradan değişebilir: katalog doğrulamayı geri alır (güven düşer) ya da kurum düzeltilir. Şüpheli iken
        doğrulanan kaydın bildirim tarihi eskidir; yeni gelişme doğrulamadır, görüldüğü günle yazılır."""
        key = (r["cve"], self.name, r["url"])
        old = conn.execute("SELECT detail, confidence FROM evidence WHERE cve_id = ? AND source = ? AND url = ?",
                           key).fetchone()
        if old and old["confidence"] == "low" and r["confidence"] == "high" and old["detail"].endswith(SUSPECTED) \
                and not r.get("silent"):
            r = {**r, "source_date": None}
        if super()._add(conn, r, first_run):
            return True
        if old is None or tuple(old) == (r["detail"], r["confidence"]):
            return False
        conn.execute("UPDATE evidence SET detail = ?, confidence = ? WHERE cve_id = ? AND source = ? AND url = ?",
                     (r["detail"], r["confidence"], *key))
        return True

    def after_sync(self, conn, records) -> set[str]:
        """İlk eksiksiz turda eski `circl` KEV kanıtlarını siler. Yeni kanıtlar önce yazılır ve hepsi aynı işlemdedir:
        seviye arada düşmez. Liste kısa geldiyse ya da silme atlandıysa eskiler durur ve sayılmaya devam eder."""
        old = {r[0] for r in conn.execute(f"SELECT cve_id FROM evidence WHERE {OLD_EVIDENCE}")}
        keep = {(r["cve"], r["url"]) for r in records}
        if not old or len(records) < self.min_records or db.missing_evidence(conn, self.name, keep)[0]:
            return set()
        added = {r["cve"] for r in records if r["silent"] and self._add(conn, r, False)}
        # Aynı CVE'ye gelen gerçekten yeni kaydın bildirimi susturulmaz; onun seviyesini çağıran hesaplar
        recompute(conn, added - {r["cve"] for r in records if not r["silent"]}, emit_events=False, source=self.name)
        conn.execute(f"DELETE FROM evidence WHERE {OLD_EVIDENCE}")
        return old | added
