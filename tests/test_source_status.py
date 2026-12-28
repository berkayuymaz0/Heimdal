"""Kaynak durumunun dürüstlüğü: 304'te uyarı kaybolmaz, deltaLog boşluğu telafi edilir, EPSS'in tarihi denetlenir,
kanıt sayıları doğru satırda görünür."""
import gzip
import json
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest
import requests

from collectors import ALL, BY_NAME, cvelist, epss, feeds, msrc
from collectors.base import Collector
from core import db, http
from core.exploitability import recompute
from tests.test_feeds_accuracy import CERTFR_URL, _certfr_doc, _msrc, _msrc_doc
from tests.test_integrity import CVE, _ok, _rec, dbx, level, level_events, state  # noqa: F401


def ago(**delta):
    return (datetime.now(timezone.utc) - timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Site:
    """Tek adresli sunucu: içerik değişmediyse ETag'e 304 verir. down: bağlantı hatası."""

    def __init__(self, monkeypatch, body=b""):
        self.body, self.down, self.full, self.asked = body, False, 0, 0
        monkeypatch.setattr(http._session, "get", self.get)

    def get(self, url, headers, **kw):
        self.asked += 1
        if self.down:
            raise requests.ConnectionError("ağ yok")
        etag = f'"{hash(self.body)}"'
        r = requests.Response()
        r.url, r.status_code, r.headers["ETag"] = url, 200, etag
        if headers.get("If-None-Match") == etag:
            r.status_code = 304
        else:
            self.full += 1
        r.iter_content, r.raw = lambda n: [self.body], mock.Mock()
        return r


# ---------------- 304 ----------------

class Listing(Collector):
    """Tam liste kaynağı; gövde CVE'lerin JSON listesidir."""
    name = label = "listing"
    broken = False

    def collect(self):
        for cve in self.fetch("https://liste.test/").json():
            yield {"cve": cve, "kind": "active", "url": "u"}

    def after_sync(self, conn, records):
        if self.broken:
            raise RuntimeError("yazma hatası")
        return set()


def listing(n):
    return json.dumps([f"CVE-2026-{10000 + i}" for i in range(n)]).encode()


@pytest.fixture
def short(dbx, monkeypatch):
    """200 kayıtlık liste 100'e düşmüş: silme atlandı, kaynak uyarıda."""
    site, col = Site(monkeypatch, listing(200)), Listing()
    assert col.run(dbx)["status"] == "ok"
    site.body = listing(100)
    assert col.run(dbx)["status"] == "warn"
    return site, col


def test_not_modified_keeps_previous_warning(dbx, short):
    site, col = short
    before = tuple(state(dbx, "listing"))
    assert "100/200 kayıt kaynaktan kayboldu" in before[1]
    for _ in range(2):
        dbx.execute("UPDATE source_state SET last_ok = '2026-01-01T00:00:00Z'")
        r = col.run(dbx)
        assert r["unchanged"] and r["status"] == "warn"
        assert tuple(state(dbx, "listing")) == before
        assert dbx.execute("SELECT last_ok FROM source_state WHERE source='listing'").fetchone()[0] > "2026-01-01T00:00:00Z"


def test_warning_ends_when_content_is_whole_again(dbx, short):
    site, col = short
    site.body = listing(199)
    assert col.run(dbx)["status"] == "ok"
    assert col.run(dbx).get("unchanged") and tuple(state(dbx, "listing")) == ("ok", "değişiklik yok")


@pytest.mark.parametrize("healthy", [True, False])
def test_error_then_304_restores_state_of_processed_content(dbx, short, healthy):
    """Ağ hatasından sonraki 304 yeni bir şey okumaz: son işlenen içeriğin durumu geri gelir."""
    site, col = short
    if healthy:
        site.body = listing(200)
        col.run(dbx)
    site.down = True
    assert col.run(dbx)["status"] == "error" and state(dbx, "listing")["status"] == "error"
    site.down = False
    r = col.run(dbx)
    assert r["unchanged"] and r["status"] == state(dbx, "listing")["status"] == ("ok" if healthy else "warn")
    assert ("100/200" in state(dbx, "listing")["message"]) is not healthy


def test_unprocessed_content_is_never_ok_by_304(dbx, monkeypatch):
    """İçerik işlenemediyse ETag'i saklanmaz: sonraki tur 304 değil, içeriğin kendisini alır."""
    site, col = Site(monkeypatch, listing(3)), Listing()
    col.broken = True
    assert [col.run(dbx)["status"] for _ in range(2)] == ["error", "error"] and site.full == 2
    col.broken = False
    r = col.run(dbx)
    assert r["status"] == "ok" and "unchanged" not in r


def test_upgrade_remembers_current_warning(tmp_path, monkeypatch):
    """Eski sürümün 'warn' bıraktığı kaynak yükseltmeden sonraki ilk 304'te 'ok' olmaz."""
    c = db.connect(tmp_path / "old.db")
    c.execute("ALTER TABLE source_state DROP COLUMN warning")
    c.execute("INSERT INTO source_state(source, last_ok, status, message) VALUES ('a', 'x', 'warn', 'eksik'), ('b', 'x', 'ok', 'm')")
    c.commit()
    db._migrate(c)
    assert [db.set_source_unchanged(c, s) for s in "ab"] == ["warn", "ok"]
    assert [state(c, s)["message"] for s in "ab"] == ["eksik", "değişiklik yok"]


def test_msrc_transient_warning_ends_with_unmodified_document(dbx, monkeypatch):
    """MSRC her tur bütün belgeleri denetler: belge okunabildiyse (304) uyarının nedeni kalmamıştır."""
    db.set_source_state(dbx, "msrc", "ok")
    doc, body = _msrc_doc(9)
    _msrc(monkeypatch, (doc, body))[0].run(dbx)
    assert _msrc(monkeypatch, (doc, ConnectionError("x")))[0].run(dbx)["status"] == "warn"
    assert _msrc(monkeypatch, (doc, msrc.NotModified("x")))[0].run(dbx)["status"] == "ok"
    assert _msrc(monkeypatch, (doc, msrc.NotModified("x")))[0].run(dbx).get("unchanged")
    assert state(dbx, "msrc")["status"] == "ok"


def test_certfr_keeps_warning_when_both_feeds_unchanged(dbx, monkeypatch):
    db.set_source_state(dbx, "certfr", "ok")
    c = feeds.CertFrCollector()
    page = lambda link: (f"<rss><channel><item><title>x CVE-2026-0100</title><link>{link}</link><guid>{link}</guid>"
                         f"<pubDate>{ago(days=3)[:10]}</pubDate></item></channel></rss>").encode()
    monkeypatch.setattr(feeds.http, "get", lambda url, **kw: mock.Mock(json=lambda: _certfr_doc("x") | {"cves": [], "content": ""}))
    monkeypatch.setattr(c, "fetch", lambda url, **kw: mock.Mock(content=page(CERTFR_URL)))
    assert c.run(dbx)["status"] == "warn"
    before = tuple(state(dbx, "certfr"))

    def unchanged(url, **kw):
        raise http.NotModified(url)
    monkeypatch.setattr(c, "fetch", unchanged)
    assert c.run(dbx).get("unchanged") and tuple(state(dbx, "certfr")) == before


@pytest.fixture
def certfr(dbx, monkeypatch):
    """İki CERT-FR beslemesi: pages[tür] değişince besleme yenidir, yoksa 304. Belgenin CVE'leri `cves`'ten gelir."""
    db.set_source_state(dbx, "certfr", "ok")
    site = mock.Mock(pages={}, cves={})

    def item(link, cve):
        return (f"<item><title>x {cve}</title><link>{link}</link><guid>{link}</guid><pubDate>{ago(days=3)[:10]}</pubDate></item>")

    def publish(kind, *nums):
        links = [f"https://www.cert.cyber.gouv.fr/{kind}/CERTFR-2026-{kind[:3].upper()}-{n:03}/" for n in nums]
        body = "".join(item(link, f"CVE-2026-{1000 + n}") for link, n in zip(links, nums))
        site.pages[kind] = f"<rss><channel>{body}</channel></rss>".encode()
        return links
    site.publish = publish
    site.fresh = set()

    def fetch(url, **kw):
        kind = url.split("/")[3]
        if kind not in site.fresh:
            raise http.NotModified(url)
        site.fresh.discard(kind)
        return mock.Mock(content=site.pages[kind])

    def get(url, **kw):
        if url.endswith("/feed/"):
            return mock.Mock(content=site.pages[url.split("/")[3]])
        names = [{"name": c} for c in site.cves.get(url.removesuffix("json/"), [])]
        return mock.Mock(json=lambda: _certfr_doc("x") | {"cves": names, "content": ""})
    monkeypatch.setattr(feeds.http, "get", get)

    def run(*fresh):
        site.fresh = set(fresh)
        c = feeds.CertFrCollector()
        monkeypatch.setattr(c, "fetch", fetch)
        c.run(dbx)
        return tuple(state(dbx, "certfr"))
    site.run = run
    return site


def test_certfr_unchanged_feed_keeps_its_unread_items(dbx, certfr):
    """Bir besleme 304, diğeri yeni: 304 verenin okunamayan öğesi uyarıda kalır, kendi beslemesi değişince biter."""
    alert, = certfr.publish("alerte", 1)
    good = certfr.publish("avis", 2, 3)
    certfr.cves = {u: ["CVE-2026-0002"] for u in good}
    status, msg = certfr.run("avis", "alerte")
    assert status == "warn" and "1 öğede CVE okunamadı" in msg
    certfr.publish("avis", 2, 3, 4)                                            # 4. bildirim de okunamıyor
    assert "2 öğede CVE okunamadı" in certfr.run("avis")[1]
    assert "2 öğede CVE okunamadı" in certfr.run()[1]
    certfr.publish("avis", 2, 3)
    status, msg = certfr.run("avis")
    assert status == "warn" and "1 öğede CVE okunamadı" in msg
    certfr.publish("alerte", 5)
    certfr.cves["https://www.cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-005/"] = ["CVE-2026-0005"]
    assert certfr.run("alerte")[0] == "ok" and certfr.run()[0] == "ok"


def test_certfr_unread_item_repaired_on_reread_ends_warning(dbx, certfr):
    """Besleme aylarca değişmeyebilir: yeniden okunan bildirim artık okunabiliyorsa uyarı beslemeyi beklemez."""
    alert, = certfr.publish("alerte", 1)
    certfr.publish("avis", 2)
    certfr.cves = {"https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-002/": ["CVE-2026-0002"]}
    assert certfr.run("avis", "alerte")[0] == "warn"

    def reread():
        dbx.execute("UPDATE feed_items SET item_key = 'reread:2026-01-01T00:00:00Z' WHERE item_key LIKE 'reread:%'")
        dbx.commit()
        return certfr.run()
    assert "1 öğede CVE okunamadı" in reread()[1]
    certfr.cves[alert] = ["CVE-2026-0001"]
    assert reread()[0] == "ok" and certfr.run()[0] == "ok"


# ---------------- Kanıt sayıları ----------------

def test_sources_count_includes_derived_sources(dbx):
    from fastapi.testclient import TestClient
    from api.app import app
    for source, n in (("cisa_ssvc", 3), ("cna_exploits", 2), ("circl", 1), ("shadowserver", 4), ("circl_kev", 5), ("cisa_kev", 1)):
        for i in range(n):
            db.add_evidence(dbx, f"CVE-2026-{1000 + i}", source, "active", "u")
    db.set_source_state(dbx, "cisa_kev", "warn", message="m")
    dbx.commit()
    got = {s["source"]: s for s in TestClient(app).get("/api/sources").json()}
    total = {k: v["evidence_total"] for k, v in got.items()}
    assert (total["cvelist"], total["circl"], total["circl_kev"], total["cisa_kev"], total["euvd"]) == (5, 5, 5, 1, 0)
    none = {k for k, v in total.items() if v is None}
    assert none == {"epss", "nvd", "zdi", "poc_trust", "patchstatus", "vulnrichment", "cvemon", "ycombinator"}
    assert "warning" not in got["cisa_kev"] and got["cisa_kev"]["message"] == "m"


def test_every_evidence_source_is_counted_once():
    names = [s for c in ALL for s in c.evidence_sources]
    assert len(names) == len(set(names)) and {"cisa_ssvc", "cna_exploits", "shadowserver", "circl_kev"} <= set(names)
    assert BY_NAME["exploitdb"].evidence_sources == ("exploitdb",)


def test_patchstatus_declares_its_own_evidence_sources():
    import inspect
    from collectors import patchstatus
    assert "evidence_sources = ()" in inspect.getsource(patchstatus.PatchStatusCollector)


# ---------------- CVE Program: deltaLog ----------------

def cves(n, start=1000):
    return [f"CVE-2026-{start + i}" for i in range(n)]


def track(c, ids, enriched="2026-11-01T00:00:00Z", status="ok", evidence="poc"):
    for i, cve in enumerate(ids):
        db.ensure_vuln(c, cve)
        if evidence:
            db.add_evidence(c, cve, "exploitdb", evidence, "u")
        stamp = enriched if enriched is None or len(enriched) == 20 else f"{enriched}T00:00:{i % 60:02}Z"
        c.execute("UPDATE vulns SET enriched_at = ?, record_status = ? WHERE cve_id = ?", (stamp, status, cve))
    recompute(c, ids, emit_events=False)


def cursor(c, at):
    c.execute("DELETE FROM feed_items WHERE item_key LIKE 'delta:%'")
    c.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('cvelist', ?, 'x')", (f"delta:{at}",))
    db.set_source_state(c, "cvelist", "ok")
    c.commit()


def delta_log(*entries):
    """entries: (fetchTime, CVE'ler)"""
    return json.dumps([{"fetchTime": at, "new": [], "updated": [{"cveId": c} for c in ids]} for at, ids in entries]).encode()


@pytest.fixture
def program(monkeypatch):
    """CVE kayıtlarının sunucusu: istenen CVE'ler sırayla `asked`'a yazılır."""
    p = mock.Mock(asked=[], answer=_ok)
    monkeypatch.setattr(cvelist, "_fetch", lambda cve: (p.asked.append(cve), p.answer(cve))[1])
    return p


def gap_key(c):
    r = c.execute("SELECT item_key FROM feed_items WHERE source='cvelist' AND item_key LIKE 'gap:%'").fetchone()
    return r and r[0]


@pytest.fixture
def small_rounds(monkeypatch):
    monkeypatch.setattr(cvelist.CveListCollector, "enrich_limit", 4)
    monkeypatch.setattr(cvelist.CveListCollector, "refresh_limit", 0)


def test_cvelist_gap_beyond_deltalog_requeues(dbx, monkeypatch, program, small_rounds):
    old, e0, changed = cves(10), cves(2, 5000), "CVE-2026-9000"
    track(dbx, old, ago(hours=1))
    track(dbx, e0, ago(hours=1), evidence=None)
    cursor(dbx, ago(days=45))
    Site(monkeypatch, delta_log((ago(hours=1), [changed]), (ago(days=30), [])))
    col = cvelist.CveListCollector()
    assert col.run(dbx)["status"] == "warn"
    waiting = [r[0] for r in dbx.execute("SELECT cve_id FROM vulns WHERE enriched_at IS NULL")]
    assert len(waiting) == 6 and set(waiting) < set(old)                       # E0'a dokunulmaz, turda en fazla 4
    assert len(program.asked) == 5 and changed in program.asked
    assert "6 kayıt yeniden okunmayı bekliyor" in state(dbx, "cvelist")["message"]
    assert level_events(dbx) == [changed]                                      # yalnız şimdi değişen kayıt
    # Yeniden başlatma: yeni nesne kaldığı yerden sürer; 304 telafiyi durdurmaz; uyarı bitince kalkar
    assert [cvelist.CveListCollector().run(dbx)["status"] for _ in range(3)] == ["warn", "ok", "ok"]
    assert sorted(program.asked) == sorted([*old, changed]) and gap_key(dbx) is None
    assert level_events(dbx) == [changed] and level(dbx, old[0]) == 3


def test_new_cves_go_before_gap_catch_up(dbx, monkeypatch, program, small_rounds):
    track(dbx, cves(10), ago(hours=1), evidence="active")
    cursor(dbx, ago(days=45))
    Site(monkeypatch, delta_log((ago(days=30), [])))
    cvelist.CveListCollector().run(dbx)
    program.asked.clear()
    new = cves(3, 7000)
    for cve in new:
        db.add_evidence(dbx, cve, "poc_github", "poc", "u")
    cvelist.CveListCollector().run(dbx)
    assert set(program.asked[:3]) == set(new) and len(program.asked) == 4


def test_interrupted_gap_round_does_not_start_over(dbx, monkeypatch, program, small_rounds):
    """Süreç, imleç ilerlemeden ölür: sonraki tur boşluğu yeniden görür ama okunmuş kayıtları baştan sıraya almaz."""
    track(dbx, cves(10), ago(hours=1))
    cursor(dbx, ago(days=45))
    Site(monkeypatch, delta_log((ago(days=30), [])))
    with monkeypatch.context() as m:
        m.setattr(cvelist.CveListCollector, "_gap_note", mock.Mock(side_effect=KeyboardInterrupt))
        with pytest.raises(KeyboardInterrupt):
            cvelist.CveListCollector().run(dbx)
    dbx.rollback()
    assert gap_key(dbx)
    for _ in range(3):
        cvelist.CveListCollector().run(dbx)
    assert sorted(program.asked) == cves(10) and gap_key(dbx) is None


@pytest.mark.parametrize("answer, status", [
    (lambda c: (c, {"cveMetadata": {"state": "PUBLISHED", "cveId": c}, "containers": {"cna": {"affected": 5}}}, None), "ok"),
    (lambda c: (c, None, "429"), "warn")], ids=["malformed", "unreachable"])
def test_gap_waits_for_unreachable_but_not_for_malformed_record(dbx, monkeypatch, program, small_rounds, answer, status):
    track(dbx, cves(3), ago(hours=1))
    cursor(dbx, ago(days=45))
    Site(monkeypatch, delta_log((ago(days=30), [])))
    # Uydurma numaralı eski kayıt günlük bakımda silinir; o zamana kadar hiçbir şey yazılamaz
    dbx.execute("INSERT INTO vulns(cve_id, first_seen, e_level, record_status) VALUES ('CVE-1234-12345', 'x', 3, 'ok')")
    program.answer = lambda c: answer(c) if c == "CVE-2026-1000" else _ok(c)
    assert [cvelist.CveListCollector().run(dbx)["status"] for _ in range(2)] == ["warn", status]


def test_cursor_inside_deltalog_is_no_gap(dbx, monkeypatch, program):
    track(dbx, cves(3), ago(hours=1))
    cursor(dbx, ago(days=29))
    Site(monkeypatch, delta_log((ago(hours=1), []), (ago(days=30), [])))
    assert cvelist.CveListCollector().run(dbx)["status"] == "ok" and program.asked == []


def test_first_run_is_no_gap(dbx, monkeypatch, program):
    track(dbx, cves(3), ago(hours=1))
    Site(monkeypatch, delta_log((ago(hours=1), [])))
    assert cvelist.CveListCollector().run(dbx)["status"] == "ok" and program.asked == []


def test_cvelist_refreshes_oldest_records(dbx, monkeypatch, program):
    """Her turda en eski 100 kayıt yenilenir: değişen kayıtların ve birikimin yerini almaz, olay üretmez."""
    oldest, newer, changed = cves(100), cves(50, 3000), cves(200, 5000)
    track(dbx, newer, "2026-11-05")
    track(dbx, oldest, "2026-10-01")
    track(dbx, cves(5, 8000), ago(hours=1))
    track(dbx, cves(5, 8100), "2026-09-01T00:00:00Z", status="missing")        # kendi 7 günlük sırası var
    waiting = cves(30, 6000)
    track(dbx, waiting, None, status=None)
    cursor(dbx, ago(hours=1))
    monkeypatch.setattr(cvelist.CveListCollector, "enrich_limit", 30)
    site = Site(monkeypatch, delta_log((ago(minutes=5), changed), (ago(days=30), [])))
    col = cvelist.CveListCollector()
    assert col.run(dbx)["status"] == "ok"
    assert set(program.asked) == {*changed, *waiting, *oldest} and level_events(dbx) == changed
    program.asked.clear()
    col.run(dbx)                                                               # deltaLog değişmedi: sıra yine ilerler
    assert site.full == 1 and set(newer) < set(program.asked)


@pytest.mark.parametrize("answer", [
    lambda c: (c, {"cveMetadata": {"state": "REJECTED", "cveId": c}}, None),
    lambda c: (c, {"cveMetadata": {"state": "PUBLISHED", "cveId": c}, "containers": {"cna": {"affected": 5}}}, None)],
    ids=["rejected", "malformed"])
def test_unusable_records_do_not_hold_the_refresh_queue(dbx, monkeypatch, program, answer):
    bad, good = cves(3), cves(2, 5000)
    track(dbx, bad, "2026-10-01")
    dbx.execute("UPDATE vulns SET title = 'REJECTED', record_status = 'rejected'")
    track(dbx, good, "2026-11-01")
    cursor(dbx, ago(hours=1))
    monkeypatch.setattr(cvelist.CveListCollector, "refresh_limit", 3)
    Site(monkeypatch, delta_log((ago(days=30), [])))
    program.answer = lambda c: answer(c) if c in bad else _ok(c)
    cvelist.CveListCollector().run(dbx)
    assert sorted(program.asked) == bad
    cvelist.CveListCollector().run(dbx)
    assert set(good) <= set(program.asked)


def test_unchanged_deltalog_still_processes_retries_and_backlog(dbx, monkeypatch, program):
    cursor(dbx, ago(hours=1))
    site = Site(monkeypatch, delta_log((ago(minutes=5), [CVE]), (ago(days=30), [])))
    program.answer = lambda c: (c, None, "429")
    col = cvelist.CveListCollector()
    col.run(dbx)
    db.add_evidence(dbx, "CVE-2026-1001", "exploitdb", "poc", "u")
    program.answer = _ok
    program.asked.clear()
    assert col.run(dbx)["status"] == "ok" and site.full == 1
    assert sorted(program.asked) == [CVE, "CVE-2026-1001"] and level_events(dbx) == [CVE]


def test_failed_round_does_not_save_deltalog_etag(dbx, monkeypatch, program):
    cursor(dbx, ago(hours=1))
    site = Site(monkeypatch, delta_log((ago(minutes=5), [CVE]), (ago(days=30), [])))
    with monkeypatch.context() as m:
        m.setattr(cvelist, "refresh_speed", mock.Mock(side_effect=KeyboardInterrupt))
        with pytest.raises(KeyboardInterrupt):
            cvelist.CveListCollector().run(dbx)
    dbx.rollback()
    cvelist.CveListCollector().run(dbx)
    assert site.full == 2 and level_events(dbx) == [CVE]


@pytest.mark.parametrize("body", [b"[]", b"{}", b'[{"new": []}]'])
def test_empty_deltalog_is_an_error(dbx, monkeypatch, program, body):
    cursor(dbx, ago(hours=1))
    Site(monkeypatch, body)
    assert cvelist.CveListCollector().run(dbx)["status"] == "error"


@pytest.fixture
def refresh_three(dbx, monkeypatch):
    track(dbx, cves(9), "2026-10-01")
    cursor(dbx, ago(hours=1))
    monkeypatch.setattr(cvelist.CveListCollector, "refresh_limit", 3)
    return Site(monkeypatch, delta_log((ago(days=30), [])))


def test_refresh_pauses_for_one_round_after_throttling(dbx, program, refresh_three):
    """429'dan sonraki tur eski kayıtları yenilemez (yeni nesne: yeniden başlatma); değişen kayıtlar yine okunur."""
    program.answer = lambda c: (c, None, "429") if c == "CVE-2026-1001" else _ok(c)
    cvelist.CveListCollector().run(dbx)
    assert len(program.asked) == 3
    program.asked.clear()
    program.answer = _ok
    refresh_three.body = delta_log((ago(minutes=1), [CVE]), (ago(days=30), []))
    cvelist.CveListCollector().run(dbx)
    assert program.asked == [CVE]
    cvelist.CveListCollector().run(dbx)
    assert len(program.asked) == 4


def test_throttled_deltalog_also_pauses_refresh(dbx, monkeypatch, program, refresh_three):
    error = requests.HTTPError("429", response=mock.Mock(status_code=429))
    with monkeypatch.context() as m:
        m.setattr(cvelist.http, "get_conditional", mock.Mock(side_effect=error))
        assert cvelist.CveListCollector().run(dbx)["status"] == "error"
    cvelist.CveListCollector().run(dbx)
    assert program.asked == []
    cvelist.CveListCollector().run(dbx)
    assert len(program.asked) == 3


@pytest.mark.parametrize("status, err", [(429, "429"), (404, "404"), (500, "x")])
def test_fetch_reports_the_status(monkeypatch, status, err):
    monkeypatch.setattr(cvelist, "http_get", mock.Mock(side_effect=requests.HTTPError("x", response=mock.Mock(status_code=status))))
    assert cvelist._fetch(CVE) == (CVE, None, err)


def _body(content):
    r = requests.Response()
    r.status_code, r._content = 200, content
    return r


@pytest.mark.parametrize("content", [b"<html>", b"{", b"\xff\xfe\x00", b"null", b"[]", b""])
@pytest.mark.parametrize("broken_net", [False, True])
def test_undecodable_record_leaves_the_refresh_queue_but_unreachable_stays(dbx, monkeypatch, refresh_three, content, broken_net):
    asked = []

    def get(url, **kw):
        cve = url.rsplit("/", 1)[1].removesuffix(".json")
        asked.append(cve)
        if cve > "CVE-2026-1002":
            return _body(json.dumps(_ok(cve)[1]).encode())
        if broken_net:
            raise requests.ConnectionError("yok")
        return _body(content)
    monkeypatch.setattr(cvelist, "http_get", get)
    for _ in range(2):
        cvelist.CveListCollector().run(dbx)
    assert sorted(asked[:3]) == cves(3) and sorted(asked[3:]) == (cves(3) if broken_net else cves(3, 1003))


def test_undecodable_record_does_not_prolong_gap_and_changed_one_is_retried(dbx, monkeypatch, small_rounds):
    track(dbx, cves(2), ago(hours=1))
    cursor(dbx, ago(days=45))
    Site(monkeypatch, delta_log((ago(hours=1), [CVE]), (ago(days=30), [])))
    monkeypatch.setattr(cvelist, "http_get", lambda url, **kw: _body(b"<html>"))
    assert [cvelist.CveListCollector().run(dbx)["status"] for _ in range(2)] == ["warn", "ok"]
    assert dbx.execute("SELECT item_key FROM feed_items WHERE item_key LIKE 'retry:%'").fetchall()[0][0] == f"retry:{CVE}"


BAD_TIMES = ["yok", "", None, 5, "2026-12-28", "2026-13-45T00:00:00.000Z", "2026-1-2T03:04:05.000Z"]


def stored_cursor(c):
    return [r[0][6:] for r in c.execute("SELECT item_key FROM feed_items WHERE source='cvelist' AND item_key LIKE 'delta:%'")]


@pytest.mark.parametrize("bad", BAD_TIMES)
def test_unparsable_fetch_time_is_ignored(dbx, monkeypatch, program, bad):
    track(dbx, cves(2), ago(hours=1))
    cursor(dbx, ago(hours=2))
    newest = ago(minutes=5)
    Site(monkeypatch, delta_log((newest, [CVE]), (bad, ["CVE-2026-9000"]), (ago(days=30), [])))
    assert cvelist.CveListCollector().run(dbx)["status"] == "ok"
    assert program.asked == [CVE] and stored_cursor(dbx) == [newest] and gap_key(dbx) is None
    Site(monkeypatch, delta_log((bad, [CVE])))
    assert cvelist.CveListCollector().run(dbx)["status"] == "error" and stored_cursor(dbx) == [newest]


@pytest.mark.parametrize("bad", ["yok", "", "2026-13-45T00:00:00.000Z"])
def test_unparsable_stored_cursor_recovers(dbx, monkeypatch, program, bad):
    """Eski sürümün sakladığı bozuk imleç yerine son başarılı tur kullanılır."""
    track(dbx, cves(2), ago(hours=1))
    cursor(dbx, bad)
    dbx.execute("UPDATE source_state SET last_ok = ?", (ago(hours=3),))
    newest = ago(minutes=5)
    Site(monkeypatch, delta_log((newest, [CVE]), (ago(hours=9), ["CVE-2026-9000"]), (ago(days=30), [])))
    assert cvelist.CveListCollector().run(dbx)["status"] == "ok"
    assert program.asked == [CVE] and stored_cursor(dbx) == [newest] and gap_key(dbx) is None


# ---------------- EPSS ----------------

def scores(day, *ids, header="#model_version:v2025.03.14,score_date:{}T12:55:00Z\n"):
    return gzip.compress((header.format(day) + "cve,epss,percentile\n"
                          + "".join(f"{c},0.5,0.9\n" for c in ids or ("CVE-2020-0001",))).encode())


def epss_of(c, cve):
    return c.execute("SELECT epss FROM vulns WHERE cve_id = ?", (cve,)).fetchone()[0]


@pytest.mark.parametrize("days, status", [(0, "ok"), (3, "ok"), (4, "warn")])
def test_epss_stale_score_date_warns(dbx, monkeypatch, days, status):
    Site(monkeypatch, scores(ago(days=days)[:10]))
    assert epss.EpssCollector().run(dbx)["status"] == status
    assert ("gündür yenilenmedi" in state(dbx, "epss")["message"]) is (status == "warn")


def test_epss_staleness_follows_the_calendar_not_the_download(dbx, monkeypatch):
    """304 eski dosyayı ok göstermez; aynı dosya günler geçince uyarı verir, yenisi gelince uyarı kalkar."""
    site, col = Site(monkeypatch, scores(ago(days=2)[:10])), epss.EpssCollector()
    assert col.run(dbx)["status"] == "ok"
    dbx.execute("UPDATE feed_items SET item_key = ? WHERE source = 'epss'", (f"scores:{ago(days=5)[:10]}",))
    for _ in range(2):
        r = col.run(dbx)
        assert r["unchanged"] and r["status"] == state(dbx, "epss")["status"] == "warn"
    site.body = scores(ago(days=0)[:10])
    assert col.run(dbx)["status"] == "ok" and state(dbx, "epss")["message"] == "0 CVE güncellendi"


def test_epss_skips_download_when_unchanged_and_no_new_cve(dbx, monkeypatch):
    day = ago(days=1)[:10]
    unknown, late, tracked = "CVE-2026-1000", "CVE-2026-1001", "CVE-2026-1002"
    db.ensure_vuln(dbx, unknown)                                               # dosyada hiç yok
    dbx.execute("UPDATE vulns SET first_seen = ?", (ago(hours=3),))
    site, col = Site(monkeypatch, scores(day, tracked)), epss.EpssCollector()
    col.run(dbx)
    db.update_vuln(dbx, late, {"published": ago(hours=0)})                     # skor tarihinden sonra yayımlandı
    assert col.run(dbx).get("unchanged") and site.full == 1
    assert state(dbx, "epss")["message"] == "değişiklik yok"
    db.ensure_vuln(dbx, tracked)
    assert col.run(dbx)["records"] == 1 and site.full == 2 and epss_of(dbx, tracked) == 0.5


@pytest.mark.parametrize("body, status", [
    (gzip.compress(b"cve,epss,percentile\n"), "error"), (gzip.compress(b"<html>"), "error"), (b"x", "error"),
    (scores("x", header="#model_version:v2025\n"), "warn")], ids=["skorsuz", "html", "bozuk", "tarihsiz"])
def test_epss_unexpected_content(dbx, monkeypatch, body, status):
    Site(monkeypatch, body)
    assert epss.EpssCollector().run(dbx)["status"] == status


def test_epss_error_then_304_is_ok(dbx, monkeypatch):
    site, col = Site(monkeypatch, scores(ago(days=0)[:10])), epss.EpssCollector()
    col.run(dbx)
    site.down = True
    assert col.run(dbx)["status"] == "error"
    site.down = False
    assert col.run(dbx)["status"] == state(dbx, "epss")["status"] == "ok"
