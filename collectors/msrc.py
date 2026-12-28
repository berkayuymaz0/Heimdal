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

    def _pick(self, docs: list[dict], seen: set[str], fails: dict[str, int]) -> tuple[list[dict], list[dict]]:
        """(son ayların belgeleri, güncellenmiş ama bu sürümü okunmamış diğerleri): en yeni güncelleme önce. Okunamayan
        belgeler deneme sayısına göre sona kalır; yoksa hep aynı belgeler denenir, eskilere sıra gelmezdi."""
        docs = sorted(docs, key=lambda d: d.get("CurrentReleaseDate") or "", reverse=True)
        month = lambda d: (d.get("InitialReleaseDate") or "")[:7]
        months = sorted({month(d) for d in docs}, reverse=True)[: self.months]
        recent = sorted((d for d in docs if month(d) in months), key=lambda d: self._marker(d) in seen)[: self.max_recent]
        since = str((datetime.now(timezone.utc) - timedelta(days=self.window_days)).date())
        rest = [d for d in docs if d not in recent and self._marker(d) not in seen
                and (d.get("CurrentReleaseDate") or since) >= since]
        rest.sort(key=lambda d: fails.get(self._marker(d), 0))
        free = self.max_docs - len(recent)
        waiting = sum(self._marker(d) in fails for d in rest[free:])
        if waiting:
            self._warnings["belge önceki turlarda okunamadı, sırası gelince yeniden denenecek"] += waiting
        return recent, rest[:free]

    def _markers(self, prefix: str) -> set[str]:
        n = len(prefix)
        return {r[0] for r in self._conn.execute("SELECT substr(item_key, ?) FROM feed_items WHERE source = ?"
                                                 " AND substr(item_key, 1, ?) = ?", (n + 1, self.name, n, prefix))}

    def collect(self):
        docs = http.get(UPDATES, headers=JSON).json()["value"]
        if not docs:
            raise RuntimeError("MSRC belge listesi boş, biçim değişmiş olabilir")
        read = self._markers("doc:")
        seen = {f"doc:{k}" for k in read | self._markers("gone:")}
        read_ids = {k.split("|")[0] for k in read}
        fails = {f"doc:{k}": int(n) for k, n in (x.rsplit("|", 1) for x in self._markers("fail:"))}
        self._done, self._failures, self._confirmed, self._withdrawn = [], {}, set(), set()
        self._gone = set()           # kalıcı olarak yok (404/410): yeniden istenmez ama okunmuş sayılmaz
        changed = False
        recent, rest = self._pick(docs, seen, fails)
        for doc in recent + rest:
            # Bu ya da önceki sürüm (yalnızca ETag kaydı bırakıyordu) belgeyi başarıyla okudu mu?
            read_before = doc["ID"] in read_ids or self._conn.execute(
                "SELECT 1 FROM http_cache WHERE url = ?", (doc["CvrfUrl"],)).fetchone() is not None
            backlog = doc not in recent and not read_before      # içindeki tarihsiz beyanlar yeni gelişme değildir
            try:
                cvrf = self.fetch(doc["CvrfUrl"], headers=JSON, timeout=120).json()
            except NotModified:
                self._done.append(self._marker(doc))
                continue
            except Exception as e:                       # tek belge diğerlerini kilitlemesin
                if self.item_failed(doc["ID"], e):
                    self._done.append(self._marker(doc))
                    self._gone.add(self._marker(doc))
                else:
                    self._failures[self._marker(doc)] = fails.get(self._marker(doc), 0) + 1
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
                    self._confirmed.add((cve, doc["ID"]))
                    yield {
                        "cve": cve, "kind": "active",
                        "url": url,
                        "detail": f"MSRC {doc['ID']}: {(v.get('Title') or {}).get('Value', '')} (Exploited:Yes)",
                        "title": (v.get("Title") or {}).get("Value"),
                        "source_date": noted or self._claimed(cve, url, v, backlog, read_before),
                        "silent": backlog and not noted,
                    }
                elif any(EXPLOITED_NO.search(t) for t in texts):
                    self._withdrawn.add((cve, doc["ID"]))
        # Okunan belge yoksa bile yeni işaretler ve okunamayan belge uyarısı kaydedilmeli. Önceki tur uyarı ya da hata
        # verdiyse de tur işlenir: bütün belgeler denetlendi, durumu bu tur belirler (304'teki gibi eski uyarı sürdürülmez)
        state = self._conn.execute("SELECT status FROM source_state WHERE source = ?", (self.name,)).fetchone()
        if (not changed and not self._item_errors and not self._warnings and set(self._done) <= seen
                and state and state["status"] == "ok"):
            raise NotModified(UPDATES)

    def _claimed(self, cve: str, url: str, v: dict, backlog: bool, read_before: bool) -> str | None:
        """Revizyon notu sömürüyü anmıyorsa beyanın tarihi. Belgeyi daha önce okuduysak yeni beyan iki okuma arasında
        eklenmiştir: None, yani bugün. Okumadıysak ne zaman eklendiği bilinmez, en geç son revizyondadır; birikmiş eski
        belgede ilk kurulumdaki gibi yayın tarihi alınır."""
        if backlog:
            return published_date(v)
        return self.claim_date(cve, url, published_date(v)) or (None if read_before else latest_revision(v))

    def after_sync(self, conn, records):
        for r in records:
            db.update_vuln(conn, r["cve"], {"title": r.get("title"), "vendor": "Microsoft"}, only_if_empty=True)
        dropped = self._withdraw(conn)
        for key in [*self._done, *self._failures]:
            doc_id = key.removeprefix("doc:").split("|")[0]
            conn.execute("DELETE FROM feed_items WHERE source = ? AND item_key LIKE ?", (self.name, f"fail:{doc_id}|%"))
            if key in self._failures:
                self._mark(conn, f"fail:{key.removeprefix('doc:')}|{self._failures[key]}")
                continue
            conn.execute("DELETE FROM feed_items WHERE source = ? AND item_key LIKE ?", (self.name, f"gone:{doc_id}|%"))
            if key in self._gone:          # önceki sürümü okunduysa "doc:" işareti kalır
                self._mark(conn, f"gone:{key.removeprefix('doc:')}")
            else:
                conn.execute("DELETE FROM feed_items WHERE source = ? AND item_key LIKE ?", (self.name, f"doc:{doc_id}|%"))
                self._mark(conn, key)
        return dropped

    def _mark(self, conn, key: str) -> None:
        conn.execute("INSERT OR REPLACE INTO feed_items(source, item_key, seen_at) VALUES (?,?,?)", (self.name, key, db.now()))

    def _withdraw(self, conn) -> set[str]:
        """Beyanı geri çekilen kanıtları siler, silinen CVE'leri döner. Aynı CVE birkaç aylık belgede olabilir: hangi
        belgenin son sözünün "Yes" olduğu 'yes:<CVE>|<belge>' işaretiyle tutulur, biri kaldıkça kanıt da kalır."""
        for cve, doc_id in self._confirmed:
            self._mark(conn, f"yes:{cve}|{doc_id}")
        dropped = set()
        for cve, doc_id in self._withdrawn - self._confirmed:
            conn.execute("DELETE FROM feed_items WHERE source = ? AND item_key = ?", (self.name, f"yes:{cve}|{doc_id}"))
            still = conn.execute("SELECT substr(item_key, ?) FROM feed_items WHERE source = ? AND item_key LIKE ?",
                                 (len(f"yes:{cve}|") + 1, self.name, f"yes:{cve}|%")).fetchone()
            if still:      # kanıt artık onaylayan belgeyi ansın
                conn.execute("UPDATE evidence SET detail = replace(detail, ?, ?) WHERE cve_id = ? AND source = ?",
                             (f"MSRC {doc_id}:", f"MSRC {still[0]}:", cve, self.name))
            elif conn.execute(      # işaretlerden önceki sürümün başka belgeden yazdığı kanıta o belge karar verir
                    "DELETE FROM evidence WHERE cve_id = ? AND source = ? AND (COALESCE(detail, '') NOT LIKE 'MSRC %:%'"
                    " OR detail LIKE ?)", (cve, self.name, f"MSRC {doc_id}:%")).rowcount:
                dropped.add(cve)
        return dropped
