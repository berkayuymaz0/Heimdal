"""CIRCL'in yayımladığı KEV katalogları: tam liste okuma, geri çekilen kayıt, eski `circl` kanıtlarından geçiş."""
from datetime import datetime, timedelta, timezone

import pytest

from collectors import circl_kev
from collectors.circl_kev import CirclKevCollector, parse_entry
from core import db, notifier
from core.exploitability import recompute
from core.provenance import cve_groups, groups
from tests.test_integrity import CVE, dbx, level  # noqa: F401

CISA, ENISA = "405284c2-e461-4670-8979-7fd2c9755a60", "cce329bf-df49-4c6e-a027-80be2e6483bd"
CIRCL, PREVIDIAN = "1a89b78e-f703-45f3-bb86-59eb712668bd", "caeb2787-0d58-4236-9039-7c86c3e566f3"
CVE2 = "CVE-2026-1001"
OLD = "2026-01-10"


def entry(origin=CISA, exploited=True, reason="confirmed", cve="CVE-2026-80325", uuid="u1", at="2026-12-10T00:00:00+00:00"):
    return {"uuid": uuid, "vulnerability": {"vulnId": cve}, "gcve": {"origin_uuid": origin},
            "status": {"exploited": exploited, "status_reason": reason},
            "timestamps": {"asserted_at": at}}


def today(days=0):
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()


def feed(monkeypatch, *entries, count=None):
    """API'nin sayfalı yanıtı. count: metadata.count (sayı ya da istek sırasına göre liste). Yapılan istekleri döner."""
    calls = []

    def get(url, params, timeout):
        calls.append((params["page"], params["per_page"]))
        n = count[min(len(calls), len(count)) - 1] if isinstance(count, list) else len(entries) if count is None else count
        lo = (params["page"] - 1) * params["per_page"]
        return Reply({"data": list(entries[lo:lo + params["per_page"]]), "metadata": {"count": n}})
    monkeypatch.setattr(circl_kev.http, "get", get)
    return calls


class Reply:
    def __init__(self, body): self.body = body
    def json(self): return self.body


@pytest.fixture
def col(monkeypatch):
    monkeypatch.setattr(CirclKevCollector, "min_records", 1)
    return CirclKevCollector()


def legacy(c, cve, name="CISA", uuid="old", conf="high", seen=None, date=OLD):
    """Eski sürümün circl sighting'inden yazdığı KEV kanıtı."""
    db.add_evidence(c, cve, "circl", "active", f"https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/{uuid}",
                    f"KEV kataloğu: {name} (CIRCL)", conf, source_date=date)
    if seen:
        c.execute("UPDATE evidence SET first_seen = ? WHERE source = 'circl'", (seen,))
    recompute(c, {cve}, emit_events=False)
    c.commit()


def rows(c, source="circl_kev"):
    return [tuple(r) for r in c.execute("SELECT cve_id, confidence, detail FROM evidence WHERE source = ?"
                                        " ORDER BY cve_id, url", (source,))]


def events(c):
    return [tuple(r) for r in c.execute("SELECT cve_id, kind, new_level, notified FROM events ORDER BY id")]


def ran(c):
    """Kaynak daha önce başarıyla çalışmış."""
    db.set_source_state(c, "circl_kev", "ok")
    c.commit()


# ---------------- Tek kayıt ----------------

def test_origin_and_confidence():
    r = parse_entry(entry())
    assert (r["cve"], r["confidence"], r["source_date"]) == ("CVE-2026-80325", "high", "2026-12-10")
    assert r["detail"] == "KEV kataloğu: CISA (CIRCL)"
    assert r["url"] == "https://vulnerability.circl.lu/api/kev/u1" and r["kind"] == "active"


def test_withdrawn_and_non_cve_skipped():
    assert parse_entry(entry(exploited=False, reason="withdrawn")) is None
    assert parse_entry(entry(reason="withdrawn")) is None
    assert parse_entry(entry(cve="GHSA-xxxx")) is None


def test_suspected_and_unknown_origin_are_low():
    assert parse_entry(entry(reason="suspected"))["confidence"] == "low"
    assert parse_entry(entry(origin="bilinmeyen"))["confidence"] == "low"
    assert parse_entry(entry(origin=PREVIDIAN))["confidence"] == "low"


@pytest.mark.parametrize("change", [
    {"status": None}, {"status": "confirmed"}, {"status": {}}, {"status": {"status_reason": "confirmed"}},
    {"status": {"exploited": "true", "status_reason": "confirmed"}}, {"status": {"exploited": 1, "status_reason": "confirmed"}},
    {"vulnerability": None}, {"vulnerability": {}}, {"vulnerability": {"vulnId": 5}}, {"vulnerability": {"vulnId": "CVE-2026-1"}},
    {"vulnerability": {"vulnId": "CVE-2077-1234"}}, {"uuid": None}, {"uuid": ""}, {"uuid": "../../x y"}])
def test_unreadable_entry_is_skipped(change):
    assert parse_entry(entry() | change) is None


@pytest.mark.parametrize("change", [
    {"status": {"exploited": True}}, {"status": {"exploited": True, "status_reason": None}}, {"gcve": None}, {"gcve": {}}, {"gcve": {"origin_uuid": 7}},
    {"timestamps": None}, {"timestamps": {}}, {"timestamps": {"asserted_at": "dün"}}, {"timestamps": {"asserted_at": 1765324800}},
    {"timestamps": {"asserted_at": "2026-99-10"}}, {"timestamps": {"asserted_at": "0001-01-01T00:00:00Z"}},
    {"timestamps": {"asserted_at": "2098-01-01T00:00:00Z"}}])
def test_missing_or_malformed_fields_are_low(change):
    assert parse_entry(entry() | change)["confidence"] == "low"


@pytest.mark.parametrize("value", [None, "x", 3, []])
def test_non_object_entry_is_skipped(value):
    assert parse_entry(value) is None


# ---------------- Geri çekilme ve değişen kayıt ----------------

def test_circl_kev_withdrawn_removes_evidence(dbx, col, monkeypatch):
    feed(monkeypatch, entry(cve=CVE), entry(cve=CVE2, uuid="u2"))
    assert col.run(dbx)["status"] == "ok"
    assert level(dbx) == level(dbx, CVE2) == 3 and events(dbx) == []
    feed(monkeypatch, entry(cve=CVE, exploited=False, reason="withdrawn"), entry(cve=CVE2, uuid="u2"))
    assert col.run(dbx)["status"] == "ok"
    assert [r[0] for r in rows(dbx)] == [CVE2] and level(dbx) == 0 and level(dbx, CVE2) == 3
    assert events(dbx) == [(CVE, "drop", 0, 1)]


def test_withdrawal_keeps_other_catalogue(dbx, col, monkeypatch):
    feed(monkeypatch, entry(cve=CVE), entry(cve=CVE, uuid="u2", origin=ENISA))
    col.run(dbx)
    assert len(rows(dbx)) == 2
    feed(monkeypatch, entry(cve=CVE, exploited=False, reason="withdrawn"), entry(cve=CVE, uuid="u2", origin=ENISA))
    col.run(dbx)
    assert rows(dbx) == [(CVE, "high", "KEV kataloğu: ENISA (CIRCL)")] and level(dbx) == 3 and events(dbx) == []


def test_entry_downgraded_to_suspected_lowers_level(dbx, col, monkeypatch):
    feed(monkeypatch, entry(cve=CVE))
    col.run(dbx)
    feed(monkeypatch, entry(cve=CVE, reason="suspected"))
    col.run(dbx)
    assert [r[:2] for r in rows(dbx)] == [(CVE, "low")] and level(dbx) == 0


def test_suspected_entry_confirmed_later_is_notified_once(dbx, col, monkeypatch):
    """Kaydın tarihi eski olsa da doğrulama yenidir; sonraki turlar tekrarlamaz."""
    feed(monkeypatch, entry(cve=CVE, reason="suspected", at=OLD))
    col.run(dbx)
    feed(monkeypatch, entry(cve=CVE, at=OLD))
    col.run(dbx)
    col.run(dbx)
    assert level(dbx) == 3 and events(dbx) == [(CVE, "level", 3, 0)] and len(rows(dbx)) == 1


def test_corrected_origin_renames_institution(dbx, col, monkeypatch):
    feed(monkeypatch, entry(cve=CVE, origin=CIRCL))
    col.run(dbx)
    assert cve_groups(dbx, CVE) == ["CIRCL"]
    feed(monkeypatch, entry(cve=CVE))
    col.run(dbx)
    assert cve_groups(dbx, CVE) == ["CISA"]
    assert dbx.execute("SELECT e3_basis FROM vulns WHERE cve_id=?", (CVE,)).fetchone()[0] is None


def test_new_entry_notifies_and_old_one_does_not(dbx, col, monkeypatch):
    ran(dbx)
    feed(monkeypatch, entry(cve=CVE, at=today()), entry(cve=CVE2, uuid="u2", at=OLD))
    col.run(dbx)
    assert sorted(events(dbx)) == [(CVE, "level", 3, 0), (CVE2, "late", 3, 1)]


# ---------------- Eksik, değişen ve biçimi bozuk liste ----------------

def _unchanged_after(c, col, message):
    """Tur hata verir; eski ve yeni kanıt, seviye ve olaylar olduğu gibi kalır."""
    before = rows(c), rows(c, "circl"), events(c)
    r = col.run(c)
    assert r["status"] == "error" and message in r["error"], r
    assert (rows(c), rows(c, "circl"), events(c)) == before
    assert c.execute("SELECT status FROM source_state WHERE source='circl_kev'").fetchone()[0] == "error"


@pytest.mark.parametrize("count", [2, 0, 5000])
def test_incomplete_pages_fail(dbx, col, monkeypatch, count):
    db.add_evidence(dbx, CVE, "circl_kev", "active", "https://vulnerability.circl.lu/api/kev/x", "KEV kataloğu: CISA (CIRCL)")
    recompute(dbx, {CVE}, emit_events=False)
    legacy(dbx, CVE2)
    ran(dbx)
    feed(monkeypatch, entry(), count=count)
    _unchanged_after(dbx, col, f"1/{count}")
    assert level(dbx) == level(dbx, CVE2) == 3


def test_all_pages_are_read(dbx, col, monkeypatch):
    entries = [entry(cve=f"CVE-2026-{10000 + i}", uuid=f"u{i}") for i in range(2350)]
    calls = feed(monkeypatch, *entries)
    assert col.run(dbx)["records"] == 2350
    assert calls == [(1, 1000), (2, 1000), (3, 1000)]


def test_server_side_page_cap_is_followed(dbx, col, monkeypatch):
    """Sunucu per_page'i daha küçük tutsa da liste sonuna kadar okunur."""
    entries = [entry(cve=f"CVE-2026-{10000 + i}", uuid=f"u{i}") for i in range(250)]
    monkeypatch.setattr(circl_kev.http, "get", lambda url, params, timeout: Reply(
        {"data": entries[(params["page"] - 1) * 100:params["page"] * 100], "metadata": {"count": 250}}))
    assert col.run(dbx)["records"] == 250


def _shifting(monkeypatch, rounds):
    """rounds: her okuma denemesinin sayfaları [(kayıtlar, count), …]."""
    pages, calls = [p for r in rounds for p in r], []

    def get(url, params, timeout):
        calls.append(params["page"])
        data, n = pages[len(calls) - 1]
        return Reply({"data": data, "metadata": {"count": n}})
    monkeypatch.setattr(circl_kev.http, "get", get)
    return calls


def test_list_changing_while_read_is_read_again(dbx, col, monkeypatch):
    a, b, c = (entry(cve=f"CVE-2026-200{i}", uuid=f"n{i}") for i in range(3))
    calls = _shifting(monkeypatch, [
        [([a, b], 3), ([b], 3)],            # başa kayıt eklendi: b ikinci sayfaya kaydı
        [([a], 2), ([b], 3)],               # sayı okurken değişti
        [([a, b], 3), ([c], 3)]])
    r = col.run(dbx)
    assert r["status"] == "ok" and r["records"] == 3 and calls == [1, 2, 1, 2, 1, 2]


def test_list_that_keeps_changing_is_an_error(dbx, col, monkeypatch):
    legacy(dbx, CVE)
    a = entry(cve=CVE, exploited=False)
    calls = _shifting(monkeypatch, [[([a], 2), ([a], 2)]] * 3)
    _unchanged_after(dbx, col, "iki kez")
    assert len(calls) == 6


@pytest.mark.parametrize("body", [
    None, [], {}, {"data": []}, {"data": {}, "metadata": {"count": 1}}, {"data": [], "metadata": {"count": 0}},
    {"data": [entry()], "metadata": {}}, {"data": [entry()], "metadata": {"count": "1"}}, {"data": [entry()], "metadata": None},
    {"error": "x"}])
def test_changed_envelope_is_an_error(dbx, col, monkeypatch, body):
    legacy(dbx, CVE)
    monkeypatch.setattr(circl_kev.http, "get", lambda *a, **k: Reply(body))
    _unchanged_after(dbx, col, "")


@pytest.mark.parametrize("rename", ["uuid", "status", "gcve", "timestamps", "vulnerability"])
def test_renamed_entry_field_is_an_error(dbx, col, monkeypatch, rename):
    """Alan adı değişirse binlerce kayıt atlanır ya da düşük güvene iner: liste geçerli sayılmaz."""
    legacy(dbx, CVE)
    entries = [entry(cve=f"CVE-2026-{10000 + i}", uuid=f"u{i}") for i in range(60)] + [entry(cve=CVE, uuid="x")]
    feed(monkeypatch, *({(k + "2" if k == rename else k): v for k, v in e.items()} for e in entries))
    _unchanged_after(dbx, col, "biçim")


SIBERKAPAN = "fc16d4f5-594d-5807-9bf1-71af4407c589"


def test_entries_without_asserted_date_are_normal(dbx, col, monkeypatch):
    """SiberKapan kayıtlarında ve birkaç CIRCL kaydında asserted_at hiç yoktur: tarihsiz ve düşük güvenli, uyarısız."""
    e = {"uuid": "643938d1-8199-4137-8d21-18b0137272a1", "vulnerability": {"vulnId": CVE, "altId": []},
         "gcve": {"origin_uuid": SIBERKAPAN, "gna": 1, "object_uuid": "643938d1-8199-4137-8d21-18b0137272a1"},
         "status": {"exploited": True, "status_reason": "confirmed", "status_updated_at": "2026-12-26T18:07:04+00:00"},
         "timestamps": {"recorded_at": "2026-12-27T01:00:01+00:00", "last_seen_at": "2026-12-23T17:52:32+00:00",
                        "first_seen_at": "2026-12-16T13:59:57+00:00"}, "scope": {"notes": "x"}, "evidence": []}
    ran(dbx)
    feed(monkeypatch, e, e | {"uuid": "c1", "vulnerability": {"vulnId": CVE2}, "gcve": {"origin_uuid": CIRCL}})
    assert col.run(dbx)["status"] == "ok"
    got = dbx.execute("SELECT cve_id, confidence, source_date FROM evidence ORDER BY cve_id").fetchall()
    assert [tuple(r) for r in got] == [(CVE, "low", None), (CVE2, "low", None)] and level(dbx) == level(dbx, CVE2) == 0


def test_few_unreadable_entries_warn(dbx, col, monkeypatch):
    feed(monkeypatch, entry(cve=CVE), entry(cve=CVE2, uuid="u2", at="dün"))
    r = col.run(dbx)
    msg = dbx.execute("SELECT message FROM source_state WHERE source='circl_kev'").fetchone()[0]
    assert r["status"] == "warn" and "1 KEV kaydı" in msg
    assert level(dbx) == 3 and level(dbx, CVE2) == 0


# ---------------- Katalog başına: yenilenen uuid, ayrılan katalog, açık geri çekme ----------------

SHADOW = "c8fb6bf1-f81f-4cb8-95b1-eadbb3b54ee8"


def many(origin, n=60, tag="a", **kw):
    """Kataloğun n kaydı; CVE'ler kataloğa özgü, tag değişince uuid'ler yenilenir."""
    base = {CISA: 10000, PREVIDIAN: 20000, SHADOW: 30000, SIBERKAPAN: 40000, CIRCL: 50000}[origin]
    return [entry(cve=f"CVE-2026-{base + i}", uuid=f"{tag}{base + i}", origin=origin, **kw) for i in range(n)]


def catalogues(c):
    out = {}
    for r in c.execute("SELECT detail FROM evidence WHERE source = 'circl_kev'"):
        name = r[0].split(": ")[1].split(" (")[0]
        out[name] = out.get(name, 0) + 1
    return out


def message(c):
    return c.execute("SELECT message FROM source_state WHERE source='circl_kev'").fetchone()[0]


@pytest.mark.parametrize("origin", [PREVIDIAN, CISA])
@pytest.mark.parametrize("same_round", [True, False])
def test_reissued_uuids_replace_rows_and_do_not_block_withdrawal(dbx, col, monkeypatch, origin, same_round):
    first = {CISA: many(CISA), PREVIDIAN: many(PREVIDIAN)}
    feed(monkeypatch, *first[CISA], *first[PREVIDIAN])
    col.run(dbx)
    dbx.execute("UPDATE evidence SET first_seen = '2026-02-02T00:00:00Z'")
    dbx.commit()
    lists = first | {origin: many(origin, tag="b")}
    if not same_round:
        feed(monkeypatch, *lists[CISA], *lists[PREVIDIAN])
        assert col.run(dbx)["status"] == "ok" and events(dbx) == []
    feed(monkeypatch, *lists[CISA][1:], *lists[PREVIDIAN])            # CISA bir kaydı listeden çıkardı
    assert col.run(dbx)["status"] == "ok"
    gone = "CVE-2026-10000"
    assert level(dbx, gone) == 0 and events(dbx) == [(gone, "drop", 0, 1)]
    assert catalogues(dbx) == {"CISA": 59, "Previdian": 60}
    got = dbx.execute("SELECT url, first_seen FROM evidence WHERE source='circl_kev'").fetchall()
    assert {r[1] for r in got} == {"2026-02-02T00:00:00Z"}
    assert {r[0].rsplit("/", 1)[1] for r in got} == {e["uuid"] for e in lists[CISA][1:] + lists[PREVIDIAN]}


def test_catalogue_that_leaves_keeps_evidence_and_does_not_block_others(dbx, col, monkeypatch, caplog):
    feed(monkeypatch, *many(CISA), *many(SHADOW))
    col.run(dbx)
    new = entry(cve=CVE, uuid="n1", at=today())
    feed(monkeypatch, *many(CISA)[1:], new)
    for _ in range(2):
        caplog.clear()
        assert col.run(dbx)["status"] == "warn"
        assert "60 kayıt Shadowserver kataloğundan" in message(dbx) and "KEV_CATALOGS" in message(dbx)
        assert "Shadowserver kataloğunun 60/60 kaydı" in caplog.text
        assert catalogues(dbx) == {"CISA": 60, "Shadowserver": 60}
    assert level(dbx, "CVE-2026-10000") == 0 and level(dbx) == 3
    assert sorted(events(dbx)) == [(CVE, "level", 3, 0), ("CVE-2026-10000", "drop", 0, 1)]
    # Katalog yeni uuid'lerle ve bir kaydı eksik geri gelir: uyarı kalkar, olağan silme işler
    feed(monkeypatch, *many(CISA)[1:], new, *many(SHADOW, tag="b")[1:])
    assert col.run(dbx)["status"] == "ok"
    assert catalogues(dbx) == {"CISA": 60, "Shadowserver": 59} and len(events(dbx)) == 3


def test_low_confidence_catalogue_may_leave(dbx, col, monkeypatch):
    """Seviyeyi değiştiremeyen katalog kalıcı bir uyarı bırakmaz."""
    feed(monkeypatch, *many(CISA), *many(PREVIDIAN))
    col.run(dbx)
    feed(monkeypatch, *many(CISA))
    assert col.run(dbx)["status"] == "ok" and catalogues(dbx) == {"CISA": 60} and events(dbx) == []


@pytest.mark.parametrize("listed", [False, True])
def test_catalogue_removed_from_table_is_cleared(dbx, col, monkeypatch, listed):
    """Kalıcı kalkan katalogun belgelenen çözümü: satırı tablodan çıkarılır. listed: kayıtlar hâlâ geliyorsa düşük güvenlidir."""
    feed(monkeypatch, *many(CISA), *many(SHADOW))
    col.run(dbx)
    feed(monkeypatch, *many(CISA), *(many(SHADOW) if listed else []))
    monkeypatch.delitem(circl_kev.KEV_CATALOGS, SHADOW)
    assert col.run(dbx)["status"] == "ok"
    assert catalogues(dbx) == {"CISA": 60} | ({"bilinmeyen": 60} if listed else {})
    assert level(dbx, "CVE-2026-30000") == 0 and level(dbx, "CVE-2026-10000") == 3


def test_catalogue_losing_its_dates_keeps_evidence(dbx, col, monkeypatch):
    """Bir kurumun bütün tarihleri kaybolursa yalnızca o katalog korunur, diğeri işlenmeye devam eder."""
    feed(monkeypatch, *many(CISA), *many(SHADOW, 12))
    col.run(dbx)
    feed(monkeypatch, *({**e, "timestamps": {"first_seen_at": OLD}} for e in many(CISA)), *many(SHADOW, 12)[1:])
    assert col.run(dbx)["status"] == "warn" and "60 kayıt CISA" in message(dbx)
    assert level(dbx, "CVE-2026-10000") == 3 and level(dbx, "CVE-2026-30000") == 0


def test_undated_catalogue_does_not_fail_the_round(dbx, col, monkeypatch):
    """Tarihsiz kayıtlar (SiberKapan) listenin beşte birini geçse de biçim değişmiş sayılmaz."""
    undated = [{**e, "timestamps": {}} for e in many(SIBERKAPAN, 100)]
    feed(monkeypatch, *many(CISA), *undated)
    assert col.run(dbx)["status"] == "ok" and catalogues(dbx) == {"CISA": 60, "SiberKapan": 100}


def test_kept_catalogue_is_not_reported_as_short_list(dbx, col, monkeypatch):
    feed(monkeypatch, *many(CISA), *many(SHADOW))
    col.run(dbx)
    monkeypatch.setattr(CirclKevCollector, "min_records", 100)
    feed(monkeypatch, *many(CISA, reason="suspected"), *many(SHADOW))      # 120 kayıt geldi, 60'ı korunduğundan yazılmaz
    assert col.run(dbx)["status"] == "warn"
    assert "60 kayıt CISA" in message(dbx) and "beklenenden az" not in message(dbx)


def test_rotated_uuids_colliding_with_kept_row(dbx, col, monkeypatch):
    """Korunan satırın adresini alacak kayıt yerinde kalır; onun adresini alacak kayıt da ona çarpmaz."""
    ids = {CISA: "u1", SHADOW: "u2", CIRCL: "u3"}
    feed(monkeypatch, *many(CISA), *(entry(cve=CVE, uuid=u, origin=o) for o, u in ids.items()))
    col.run(dbx)
    feed(monkeypatch, *many(CISA, reason="suspected"), entry(cve=CVE, uuid="u9", reason="suspected"),
         entry(cve=CVE, uuid="u1", origin=SHADOW), entry(cve=CVE, uuid="u2", origin=CIRCL))
    assert col.run(dbx)["status"] == "warn", message(dbx)
    assert level(dbx) == 3 and events(dbx) == [] and catalogues(dbx) == {"CISA": 61, "Shadowserver": 1, "CIRCL": 1}
    feed(monkeypatch, *many(CISA), entry(cve=CVE, uuid="u9"), entry(cve=CVE, uuid="u1", origin=SHADOW),
         entry(cve=CVE, uuid="u2", origin=CIRCL))
    assert col.run(dbx)["status"] == "ok"
    got = dbx.execute("SELECT detail, url FROM evidence WHERE cve_id = ?", (CVE,)).fetchall()
    assert {r[0].split(": ")[1].split(" (")[0]: r[1].rsplit("/", 1)[1] for r in got} == {
        "CISA": "u9", "Shadowserver": "u1", "CIRCL": "u2"}


def test_explicit_withdrawal_ignores_the_limit(dbx, col, monkeypatch):
    feed(monkeypatch, *many(CISA))
    col.run(dbx)
    left = many(CISA, 5) + [{**e, "status": {"exploited": True, "status_reason": "withdrawn"}} for e in many(CISA, 6)[5:]]
    feed(monkeypatch, {**left[0], "status": {"exploited": False}}, *left[1:])
    assert col.run(dbx)["status"] == "warn" and "54 kayıt CISA" in message(dbx)
    assert [level(dbx, f"CVE-2026-{10000 + i}") for i in (0, 1, 5, 40)] == [0, 3, 0, 3]
    assert catalogues(dbx) == {"CISA": 58}


def test_withdrawal_in_short_list_is_applied(dbx, monkeypatch):
    legacy_free = CirclKevCollector()
    feed(monkeypatch, entry(cve=CVE), entry(cve=CVE2, uuid="u2"))
    legacy_free.run(dbx)
    feed(monkeypatch, entry(cve=CVE, exploited=False))
    assert legacy_free.run(dbx)["status"] == "warn"
    assert level(dbx) == 0 and level(dbx, CVE2) == 3


def test_mass_explicit_withdrawal_is_applied(dbx, col, monkeypatch):
    feed(monkeypatch, *many(CISA))
    col.run(dbx)
    feed(monkeypatch, *many(CISA, exploited=False))
    col.run(dbx)
    assert catalogues(dbx) == {} and level(dbx, "CVE-2026-10000") == 0


@pytest.mark.parametrize("change", [{"reason": "verified"}, {"origin": "yeni-kimlik"}, {"reason": "suspected"}])
def test_mass_downgrade_keeps_catalogue(dbx, col, monkeypatch, change):
    """Alanlar okunabilir ama değerler değişmiş (yeni durum adı, yeni kurum kimliği): kataloğun kanıtı olduğu gibi kalır."""
    feed(monkeypatch, *many(CISA))
    col.run(dbx)
    before = rows(dbx)
    feed(monkeypatch, *({**e, **{k: v for k, v in entry(**change).items() if k in ("status", "gcve")}} for e in many(CISA)))
    assert col.run(dbx)["status"] == "warn" and "60 kayıt CISA" in message(dbx)
    assert rows(dbx) == before and level(dbx, "CVE-2026-10000") == 3 and events(dbx) == []


@pytest.mark.parametrize("lost, status, left", [(10, "ok", 11), (11, "warn", 21)])
def test_small_catalogue_limit(dbx, col, monkeypatch, lost, status, left):
    feed(monkeypatch, *many(CIRCL, 21))
    col.run(dbx)
    feed(monkeypatch, *many(CIRCL, 21)[lost:])
    assert col.run(dbx)["status"] == status and catalogues(dbx) == {"CIRCL": left}


def test_strongest_entry_is_kept_when_catalogue_lists_cve_twice(dbx, col, monkeypatch):
    ran(dbx)
    pair = [entry(cve=CVE, uuid="s", reason="suspected", at=today()), entry(cve=CVE, uuid="c", at=today())]
    for order in (pair, pair[::-1], pair):
        feed(monkeypatch, *order)
        assert col.run(dbx)["status"] == "ok"
        assert rows(dbx) == [(CVE, "high", "KEV kataloğu: CISA (CIRCL)")]
    assert events(dbx) == [(CVE, "level", 3, 0)]
    feed(monkeypatch, pair[0], entry(cve=CVE, uuid="c", exploited=False))
    col.run(dbx)
    assert [r[1] for r in rows(dbx)] == ["low"] and level(dbx) == 0


def test_uuids_swapped_between_catalogues(dbx, col, monkeypatch):
    """Aynı CVE'de kurumlar yer değiştirir ya da bir kayıt var olan kuruma geçer: tekil anahtar çakışmaz."""
    feed(monkeypatch, entry(cve=CVE, uuid="a"), entry(cve=CVE, uuid="b", origin=CIRCL))
    col.run(dbx)
    feed(monkeypatch, entry(cve=CVE, uuid="b"), entry(cve=CVE, uuid="a", origin=CIRCL))
    assert col.run(dbx)["status"] == "ok" and catalogues(dbx) == {"CISA": 1, "CIRCL": 1}
    feed(monkeypatch, entry(cve=CVE, uuid="a"))
    assert col.run(dbx)["status"] == "ok" and catalogues(dbx) == {"CISA": 1}
    assert level(dbx) == 3 and events(dbx) == []


def test_switch_keeps_overall_loss_check(dbx, col, monkeypatch):
    for i in range(60):
        legacy(dbx, f"CVE-2026-{10000 + i}", uuid=f"o{i}")
    feed(monkeypatch, *many(CISA, 5))
    _unchanged_after(dbx, col, "yüksek güven")


# ---------------- Eski circl kanıtından geçiş ----------------

def test_switch_from_sightings_emits_no_events(dbx, col, monkeypatch):
    """Aynı bilgi circl'den zaten vardı: ilk başarılı tur olay üretmez, seviye arada düşmez, eski satır silinir."""
    legacy(dbx, CVE, name="CIRCL")
    levels = []
    real = circl_kev.recompute
    monkeypatch.setattr(circl_kev, "recompute", lambda conn, *a, **k: (real(conn, *a, **k), levels.append(level(conn)))[0])
    feed(monkeypatch, entry(cve=CVE, at=today()))
    assert col.run(dbx)["status"] == "ok"
    assert rows(dbx) == [(CVE, "high", "KEV kataloğu: CISA (CIRCL)")] and rows(dbx, "circl") == []
    assert level(dbx) == 3 and set(levels) == {3} and events(dbx) == []
    assert cve_groups(dbx, CVE) == ["CISA"]


def test_switch_is_silent_for_missed_old_entries_only(dbx, col, monkeypatch):
    """Eski kaynağın kaçırdığı kayıt sessizce gelir; eski kaynağın son okumasından sonra bildirilen CVE yenidir."""
    legacy(dbx, CVE, seen=today(-5)[:19] + "Z")
    feed(monkeypatch, entry(cve=CVE), entry(cve="CVE-2026-3001", uuid="u2", at=today(-20)),
         entry(cve="CVE-2026-3002", uuid="u3", at=today(-1)), entry(cve="CVE-2026-3003", uuid="u4", at=OLD))
    col.run(dbx)
    assert [level(dbx, f"CVE-2026-300{i}") for i in (1, 2, 3)] == [3, 3, 3]
    assert events(dbx) == [("CVE-2026-3002", "level", 3, 0)]
    col.run(dbx)
    assert len(events(dbx)) == 1


def test_switch_drops_withdrawn_entry_without_notification(dbx, col, monkeypatch):
    """D2: KEV'den çıkarılan CVE, eski kopya yüzünden E3 kalmaz. Ortak katalog dışındaki circl kanıtına dokunulmaz."""
    legacy(dbx, CVE)
    legacy(dbx, CVE2, uuid="o2")
    db.add_evidence(dbx, CVE, "circl", "active", "https://t.me/x/1", "Sömürü bildirimi: t.me", "low")
    db.add_evidence(dbx, CVE, "circl", "poc", "https://github.com/a/b", "Public PoC: github.com", source_date=OLD)
    dbx.commit()
    feed(monkeypatch, entry(cve=CVE, exploited=False, reason="withdrawn"), entry(cve=CVE2, uuid="u2"))
    col.run(dbx)
    assert level(dbx) == 1 and level(dbx, CVE2) == 3
    assert {r[2] for r in rows(dbx, "circl")} == {"Sömürü bildirimi: t.me", "Public PoC: github.com"}
    assert events(dbx) == [(CVE, "drop", 1, 1)]


def test_switch_waits_for_complete_list(dbx, monkeypatch):
    """Beklenenden kısa liste ilk tur da olsa eski kanıtı silmez; sonraki tam tur geçişi yine sessiz tamamlar."""
    legacy(dbx, CVE)
    col = CirclKevCollector()
    old = [entry(cve=CVE), entry(cve=CVE2, uuid="u2", at=OLD)]
    feed(monkeypatch, *old)
    assert col.run(dbx)["status"] == "warn"
    assert len(rows(dbx, "circl")) == 1 and level(dbx) == level(dbx, CVE2) == 3 and events(dbx) == []
    monkeypatch.setattr(CirclKevCollector, "min_records", 1)
    feed(monkeypatch, *old, entry(cve="CVE-2026-3001", uuid="u3", at=OLD))
    assert col.run(dbx)["status"] == "ok"
    assert rows(dbx, "circl") == [] and level(dbx, "CVE-2026-3001") == 3 and events(dbx) == []


def test_old_evidence_counts_while_source_never_succeeds(dbx, col, monkeypatch):
    legacy(dbx, CVE)

    def down(*a, **k):
        raise RuntimeError("503")
    monkeypatch.setattr(circl_kev.http, "get", down)
    for _ in range(3):
        _unchanged_after(dbx, col, "503")
    assert level(dbx) == 3


def test_failure_after_deleting_old_rows_restores_them(dbx, col, monkeypatch):
    """Silme, yeni kanıt ve seviye aynı işlemdedir."""
    legacy(dbx, CVE)
    feed(monkeypatch, entry(cve=CVE))

    def boom(*a, **k):
        raise RuntimeError("disk dolu")
    monkeypatch.setattr("collectors.base.refresh_speed", boom)
    _unchanged_after(dbx, col, "disk dolu")
    assert level(dbx) == 3


def test_circl_no_longer_writes_catalogue_evidence(dbx, monkeypatch):
    from collectors.circl import CirclCollector
    db.set_source_state(dbx, "circl", "ok")
    c = CirclCollector()
    src = "https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/x"
    monkeypatch.setattr(c, "_pages", lambda typ, since: iter([[{
        "uuid": "s1", "vulnerability": CVE, "type": "exploited", "source": src, "creation_timestamp": db.now(),
        "vulnerability_lookup_origin": CISA}]] if typ == "exploited" else []))
    assert c.run(dbx)["status"] == "ok"
    assert rows(dbx, "circl") == [] and events(dbx) == []


# ---------------- Kaynak adları ----------------

def test_groups_name_the_institution_behind_the_copy():
    cisa, enisa, own = (("circl_kev", f"KEV kataloğu: {n} (CIRCL)") for n in ("CISA", "ENISA", "CIRCL"))
    assert groups([cisa, ("cisa_kev", "")]) == ["CISA"]
    assert groups([enisa, ("euvd", "")]) == ["ENISA"]
    assert groups([("circl_kev", "KEV kataloğu: Shadowserver (CIRCL)"), ("shadowserver", "")]) == ["Shadowserver"]
    assert groups([own, cisa]) == ["CISA"] and groups([own]) == ["CIRCL"]


@pytest.mark.parametrize("copy, other, more", [
    ("CISA", "cisa_kev", 0), ("ENISA", "cisa_kev", 0), ("ENISA", "euvd", 0), ("Shadowserver", "cisa_kev", 1),
    ("CISA", "msrc", 1), ("CIRCL", "cisa_kev", 1)])
def test_copy_is_not_counted_as_confirmation(dbx, copy, other, more):
    """Bildirimdeki "➕ N kaynak daha doğruluyor": kurumun CIRCL'deki kopyası o kurumu doğrulamaz."""
    db.add_evidence(dbx, CVE, other, "active", "a", "x")
    db.add_evidence(dbx, CVE, "circl_kev", "active", "b", f"KEV kataloğu: {copy} (CIRCL)")
    for trigger in (other, "circl_kev"):
        assert notifier.reason_parts(dbx, CVE, 3, trigger=trigger)["more"] == more


@pytest.mark.parametrize("copies, more", [
    (("CISA", "Shadowserver"), 1), (("CISA", "ENISA"), 0), (("CISA", "CIRCL"), 0), (("ENISA", "Shadowserver"), 1)])
def test_institutions_seen_only_through_circl_are_counted(dbx, copies, more):
    for name in copies:
        db.add_evidence(dbx, CVE, "circl_kev", "active", name, f"KEV kataloğu: {name} (CIRCL)")
    assert notifier.reason_parts(dbx, CVE, 3)["more"] == more
    db.add_evidence(dbx, CVE, "cisa_kev", "active", "k", "KEV")
    assert notifier.reason_parts(dbx, CVE, 3)["more"] == ("Shadowserver" in copies or "CIRCL" in copies)


def test_kev_lead_ignores_cisa_copy(dbx):
    from api.routes.stats import kev_lead
    for cve, name in ((CVE, "CISA"), (CVE2, "Shadowserver")):
        db.add_evidence(dbx, cve, "circl_kev", "active", "b", f"KEV kataloğu: {name} (CIRCL)", source_date="2026-12-01")
        dbx.execute("UPDATE vulns SET kev_date = '2026-12-10' WHERE cve_id = ?", (cve,))
    assert [i["cve_id"] for i in kev_lead(dbx, "2026-11-20")["items"]] == [CVE2]


def test_registered_and_named_everywhere():
    import pathlib
    from api import filters
    from collectors import ALL, BY_NAME
    c = BY_NAME["circl_kev"]
    assert (c.label, c.interval_minutes, c.snapshot, c.min_records) == ("CIRCL KEV katalogları", 60, False, 2000)
    assert [x.name for x in ALL].index("circl_kev") < [x.name for x in ALL].index("epss")
    assert filters.parse({"sources": "circl,circl_kev"}).sources == ("circl", "circl_kev")
    web = pathlib.Path(__file__).resolve().parent.parent / "web"
    for page in ("index.js", "nasil.js", "istatistik.js"):
        assert "circl_kev:" in (web / page).read_text(), page
