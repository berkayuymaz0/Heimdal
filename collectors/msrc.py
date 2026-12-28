"""Microsoft MSRC (Patch Tuesday CVRF): Exploited:Yes -> E3. Microsoft beyanı geri çekerse (Exploited:No) kanıt silinir."""
import re
from datetime import datetime, timedelta, timezone

from core import db, http
from core.http import NotModified
from .base import CVE_RE, Collector, norm_cve

UPDATES = "https://api.msrc.microsoft.com/cvrf/v3.0/updates"
JSON = {"Accept": "application/json"}
EXPLOITED_NO = re.compile(r"Exploited:\s*No\b", re.I)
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
    snapshot = False   # yalnızca değişen belgeler okunur
    months = 3         # bu kadar son ayın belgeleri her turda (ETag ile) denetlenir
    max_docs = 6       # bir turda okunan en fazla belge
    max_recent = 4     # son ayların payı: toplu güncellemede eski belgelere de yer kalsın
    window_days = 30   # güncellemesi bundan eski, hiç okunmamış belge okunmaz (geçmiş taraması yapılmaz)

    @staticmethod
    def _marker(doc: dict) -> str:
        return f"doc:{doc['ID']}|{doc.get('CurrentReleaseDate') or ''}"

    def _pick(self, docs: list[dict], seen: set[str]) -> tuple[list[dict], list[dict]]:
        """(son ayların belgeleri, güncellenmiş ama bu sürümü okunmamış diğerleri): en yeni güncelleme önce."""
        docs = sorted(docs, key=lambda d: d.get("CurrentReleaseDate") or "", reverse=True)
        month = lambda d: (d.get("InitialReleaseDate") or "")[:7]
        months = sorted({month(d) for d in docs}, reverse=True)[: self.months]
        recent = sorted((d for d in docs if month(d) in months), key=lambda d: self._marker(d) in seen)[: self.max_recent]
        since = str((datetime.now(timezone.utc) - timedelta(days=self.window_days)).date())
        rest = [d for d in docs if d not in recent and self._marker(d) not in seen
                and (d.get("CurrentReleaseDate") or since) >= since]
        return recent, rest[: self.max_docs - len(recent)]

    def collect(self):
        docs = http.get(UPDATES, headers=JSON).json()["value"]
        if not docs:
            raise RuntimeError("MSRC belge listesi boş, biçim değişmiş olabilir")
        seen = {r[0] for r in self._conn.execute("SELECT item_key FROM feed_items WHERE source = ? AND item_key LIKE 'doc:%'",
                                                 (self.name,))}
        read_ids = {k[4:].split("|")[0] for k in seen}
        self._done, self._withdrawn = [], []
        changed = False
        recent, rest = self._pick(docs, seen)
        for doc in recent + rest:
            # Hiç okunmamış eski belge (işaret de ETag kaydı da yok): içindeki tarihsiz beyanlar yeni gelişme değildir
            backlog = doc not in recent and doc["ID"] not in read_ids and not self._conn.execute(
                "SELECT 1 FROM http_cache WHERE url = ?", (doc["CvrfUrl"],)).fetchone()
            try:
                cvrf = self.fetch(doc["CvrfUrl"], headers=JSON, timeout=120).json()
            except NotModified:
                self._done.append(self._marker(doc))
                continue
            except Exception as e:                       # tek belge diğerlerini kilitlemesin
                if self.item_failed(doc["ID"], e):
                    self._done.append(self._marker(doc))
                continue
            changed = True
            self._done.append(self._marker(doc))
            for v in cvrf.get("Vulnerability") or []:
                cve = v.get("CVE") or ""
                if not CVE_RE.fullmatch(cve):
                    continue
                cve = norm_cve(cve)
                texts = [(t.get("Description") or {}).get("Value") or "" for t in v.get("Threats") or []
                         if t.get("Type") == 1]
                if any("Exploited:Yes" in t for t in texts):
                    url = f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}"
                    noted = exploited_date(v)
                    yield {
                        "cve": cve, "kind": "active",
                        "url": url,
                        "detail": f"MSRC {doc['ID']}: {(v.get('Title') or {}).get('Value', '')} (Exploited:Yes)",
                        "title": (v.get("Title") or {}).get("Value"),
                        "source_date": noted or self.claim_date(cve, url, published_date(v)) or latest_revision(v),
                        "silent": backlog and not noted,
                    }
                elif any(EXPLOITED_NO.search(t) for t in texts):
                    self._withdrawn.append((cve, doc["ID"]))
        # Okunan belge yoksa bile yeni işaretler ve okunamayan belge uyarısı kaydedilmeli
        if not changed and not self._item_errors and set(self._done) <= seen:
            raise NotModified(UPDATES)

    def after_sync(self, conn, records):
        for r in records:
            db.update_vuln(conn, r["cve"], {"title": r.get("title"), "vendor": "Microsoft"}, only_if_empty=True)
        # Beyanı geri çekilen kanıt silinir; başka bir aylık belgeden gelen kanıta o belge karar verir
        exploited, dropped = {r["cve"] for r in records}, set()
        for cve, doc_id in self._withdrawn:
            if cve not in exploited and conn.execute(
                    "DELETE FROM evidence WHERE cve_id = ? AND source = ? AND (COALESCE(detail, '') NOT LIKE 'MSRC %:%'"
                    " OR detail LIKE ?)", (cve, self.name, f"MSRC {doc_id}:%")).rowcount:
                dropped.add(cve)
        for key in self._done:
            conn.execute("DELETE FROM feed_items WHERE source = ? AND item_key LIKE ?",
                         (self.name, f"{key.split('|')[0]}|%"))
            conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES (?,?,?)", (self.name, key, db.now()))
        return dropped
