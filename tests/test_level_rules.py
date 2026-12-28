"""Seviye motoru kuralları: güven yükselmesi, titreşim, aynı turda düşüş, çelişki ve kurum grupları."""
import pytest

from core import db
from core.exploitability import already_reached, conflict_events, in_conflict, raised_since, recompute
from core.provenance import group_of
from tests.test_integrity import CVE, dbx  # noqa: F401


def lvl(c):
    return c.execute("SELECT e_level FROM vulns WHERE cve_id=?", (CVE,)).fetchone()[0]


def kinds(c):
    return [r[0] for r in c.execute("SELECT kind FROM events WHERE cve_id=? ORDER BY id", (CVE,))]


def last_change(c):
    return c.execute("SELECT last_change FROM vulns WHERE cve_id=?", (CVE,)).fetchone()[0]


def pending(c):
    return [tuple(r) for r in c.execute("SELECT kind, new_level FROM events WHERE notified=0 ORDER BY id")]


def add_drop(c, source, old=2, new=1, at=None):
    db.ensure_vuln(c, CVE)
    c.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind, source, notified)"
              " VALUES (?,?,?,?,'drop',?,1)", (CVE, old, new, at or db.now(), source))


# ---------------- Güven yükselmesi ----------------

def test_active_low_to_high_same_url_raises(dbx):
    db.add_evidence(dbx, CVE, "rapid7", "active", "u", "aktarma", confidence="low", source_date="2026-01-05")
    assert db.add_evidence(dbx, CVE, "rapid7", "active", "u", "MDR gözlemi", confidence="high", seen_is_date=True)
    row = dbx.execute("SELECT detail, confidence, source_date FROM evidence").fetchall()
    assert [tuple(r) for r in row] == [("MDR gözlemi", "high", db.now()[:10])]   # tarih yükselmenin tarihi
    recompute(dbx, {CVE})
    assert lvl(dbx) == 3
    # Aynı kayıt yeniden okununca değişiklik sayılmaz, düşük güvenle gelince de geri düşmez
    assert not db.add_evidence(dbx, CVE, "rapid7", "active", "u", "MDR gözlemi", confidence="high")
    assert not db.add_evidence(dbx, CVE, "rapid7", "active", "u", "aktarma", confidence="low")
    recompute(dbx, {CVE})
    assert lvl(dbx) == 3


def test_suspicious_poc_not_repromoted_by_list(dbx):
    db.add_evidence(dbx, CVE, "poc_github", "poc", "u", confidence="low")
    assert not db.add_evidence(dbx, CVE, "poc_github", "poc", "u", confidence="high")
    recompute(dbx, {CVE})
    assert lvl(dbx) == 0


# ---------------- Titreşim ----------------

def test_bootstrap_evidence_flap_not_notified(dbx):
    db.add_evidence(dbx, CVE, "metasploit", "weaponized", "u")
    recompute(dbx, {CVE}, emit_events=False)
    dbx.execute("DELETE FROM evidence")
    recompute(dbx, {CVE})
    db.add_evidence(dbx, CVE, "metasploit", "weaponized", "u", seen_is_date=True)
    recompute(dbx, {CVE})
    assert kinds(dbx) == ["drop", "restore"]


@pytest.mark.parametrize("source", ["exploitdb", "onarım"])
def test_corrective_drop_does_not_mute_real_rise(dbx, source):
    """Tür çevirme ve onarım yanlış bir seviyeyi kaldırır; sonraki gerçek yükselme bildirilir."""
    add_drop(dbx, source)
    assert not already_reached(dbx, CVE, 2, db.now())
    assert not already_reached(dbx, CVE, 2, db.now(), source)


def test_drop_without_source_counts_as_reached(dbx):
    add_drop(dbx, None)
    assert already_reached(dbx, CVE, 2, db.now())
    assert not already_reached(dbx, CVE, 3, db.now())             # daha yüksek seviye yeni gelişmedir


@pytest.mark.parametrize("again, expected", [("vulncheck_kev", ("restore", 0, 3, 1)), ("cisa_kev", ("level", 0, 3, 0))])
def test_drop_mutes_only_its_own_source(dbx, again, expected):
    """Geç bulunduğu için bildirilmemiş E3 düştü: aynı kaynağın geri eklemesi titreşim, başka kaynağınki yeni gelişme."""
    db.add_evidence(dbx, CVE, "vulncheck_kev", "active", "u", source_date="2024-05-01")
    recompute(dbx, {CVE}, source="vulncheck_kev")
    dbx.execute("DELETE FROM evidence")
    recompute(dbx, {CVE}, source="vulncheck_kev")
    db.add_evidence(dbx, CVE, again, "active", "u", seen_is_date=True)
    recompute(dbx, {CVE}, source=again)
    assert events(dbx) == [("late", 0, 3, 1), ("drop", 3, 0, 1), expected]


def test_drop_older_than_flap_window_is_ignored(dbx):
    add_drop(dbx, "metasploit", at="2026-12-01T00:00:00Z")
    assert already_reached(dbx, CVE, 2, "2026-12-15T00:00:00Z", "metasploit")
    assert not already_reached(dbx, CVE, 2, "2026-12-16T00:00:00Z", "metasploit")


# ---------------- Aynı turda düşüş ----------------

@pytest.mark.parametrize("emit", [True, False])
def test_drop_cancels_pending_notification_and_last_change(dbx, emit):
    db.add_evidence(dbx, CVE, "poc_github", "poc", "u", seen_is_date=True)
    recompute(dbx, {CVE})
    assert pending(dbx) == [("level", 1)]
    dbx.execute("UPDATE evidence SET confidence='low'")
    recompute(dbx, {CVE}, emit_events=emit)
    assert pending(dbx) == []
    assert last_change(dbx) is None
    assert kinds(dbx) == (["level", "drop"] if emit else ["level"])


def test_drop_keeps_pending_event_at_or_below_new_level(dbx):
    """Aynı turda 0→1, 1→3, 3→1: E3 bildirimi iptal, hâlâ geçerli E1 bildirimi durur."""
    db.add_evidence(dbx, CVE, "poc_github", "poc", "p", seen_is_date=True)
    recompute(dbx, {CVE})
    dbx.execute("UPDATE events SET at = '2026-12-20T00:00:00Z'")
    db.add_evidence(dbx, CVE, "cisa_kev", "active", "k", seen_is_date=True)
    recompute(dbx, {CVE})
    dbx.execute("DELETE FROM evidence WHERE source='cisa_kev'")
    recompute(dbx, {CVE})
    assert lvl(dbx) == 1 and pending(dbx) == [("level", 1)]
    assert last_change(dbx) == "2026-12-20T00:00:00Z"


def test_drop_leaves_other_cves_and_kinds_pending(dbx):
    other = "CVE-2026-1001"
    for cve in (CVE, other):
        db.add_evidence(dbx, cve, "cisa_kev", "active", "k", seen_is_date=True)
    recompute(dbx, {CVE, other})
    dbx.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind) VALUES (?,3,3,?,'trend')", (CVE, db.now()))
    dbx.execute("DELETE FROM evidence WHERE cve_id=?", (CVE,))
    recompute(dbx, {CVE})
    assert sorted(tuple(r) for r in dbx.execute("SELECT cve_id, kind FROM events WHERE notified=0")) == [
        (CVE, "trend"), (other, "level")]


def events(c):
    return [tuple(r) for r in c.execute("SELECT kind, old_level, new_level, notified FROM events ORDER BY id")]


def _active(c, source):
    db.add_evidence(c, CVE, source, "active", source, seen_is_date=True)
    recompute(c, {CVE}, source=source)


@pytest.mark.parametrize("emit", [True, False])
def test_cancelled_rise_does_not_mute_next_real_rise(dbx, emit):
    """SSVC'nin E3'ü gönderilmeden düştü, sonra CISA KEV'e eklendi: kullanıcı E3'ü ilk kez duyar."""
    _active(dbx, "cisa_ssvc")
    dbx.execute("DELETE FROM evidence")
    recompute(dbx, {CVE}, emit_events=emit, source="cvelist")
    _active(dbx, "cisa_kev")
    drop = [("drop", 3, 0, 2)] if emit else []
    assert events(dbx) == [("level", 0, 3, 2), *drop, ("level", 0, 3, 0)]


def test_sent_rise_then_drop_is_restore(dbx):
    _active(dbx, "cisa_ssvc")
    dbx.execute("UPDATE events SET notified = 1")                 # tur sonunda gönderildi
    dbx.execute("DELETE FROM evidence")
    recompute(dbx, {CVE}, source="cvelist")
    _active(dbx, "cisa_kev")
    assert events(dbx) == [("level", 0, 3, 1), ("drop", 3, 0, 1), ("restore", 0, 3, 1)]


@pytest.mark.parametrize("emit", [True, False])
def test_cancelled_rise_is_not_last_change(dbx, emit):
    """İptal edilmiş E1 yükselmesi, sonraki 3→1 düşüşünde "son yükselme" olarak geri gelmez."""
    db.add_evidence(dbx, CVE, "poc_github", "poc", "p", seen_is_date=True)
    recompute(dbx, {CVE})
    dbx.execute("DELETE FROM evidence")
    recompute(dbx, {CVE})
    dbx.execute("UPDATE events SET at = '2026-12-20T00:00:00Z'")
    _active(dbx, "cisa_kev")
    db.add_evidence(dbx, CVE, "poc_github", "poc", "p2", seen_is_date=True)
    dbx.execute("DELETE FROM evidence WHERE kind='active'")
    recompute(dbx, {CVE}, emit_events=emit)
    # Bildirimli turda iptal edilen E3'ün yerine şimdiki E1 yükselmesi yazılır; son yükselme odur
    now_at = dbx.execute("SELECT at FROM events WHERE notified = 0").fetchone()
    assert lvl(dbx) == 1 and last_change(dbx) == (now_at[0] if emit else None) != "2026-12-20T00:00:00Z"


# ---------------- İptal edilen yükselmeden geriye kalan ----------------

def _to(c, level, source="cisa_kev", emit=True, date=None):
    """E3 kanıtını siler, alt seviyenin kanıtını bırakır ya da ekler."""
    c.execute("DELETE FROM evidence")
    if level:
        db.add_evidence(c, CVE, "metasploit", {1: "poc", 2: "weaponized"}[level], "m", seen_is_date=date is None,
                        source_date=date)
    return recompute(c, {CVE}, emit_events=emit, source=source)


@pytest.mark.parametrize("level", [2, 1])
def test_remaining_rise_is_announced(dbx, level):
    _active(dbx, "cisa_kev")
    assert _to(dbx, level) == 1
    assert events(dbx) == [("level", 0, 3, 2), ("drop", 3, level, 2), ("level", 0, level, 0)]
    # Kaynak: bu seviyenin kanıtını veren (iptal edileni tetikleyen CISA değil)
    assert dbx.execute("SELECT source FROM events WHERE notified = 0").fetchone()[0] == "metasploit"
    assert last_change(dbx) is not None and raised_since(dbx, "2000-01-01T00:00:00Z") == {CVE: level}


def test_remaining_rise_keeps_cancelled_source_if_it_supports_level(dbx):
    _active(dbx, "circl")
    db.add_evidence(dbx, CVE, "metasploit", "poc", "m", seen_is_date=True)
    db.add_evidence(dbx, CVE, "circl", "poc", "p", seen_is_date=True)
    dbx.execute("DELETE FROM evidence WHERE kind = 'active'")
    recompute(dbx, {CVE}, source="circl")
    assert dbx.execute("SELECT source FROM events WHERE notified = 0").fetchone()[0] == "circl"


def test_remaining_rise_written_once_from_lowest_level(dbx):
    db.add_evidence(dbx, CVE, "nuclei", "weaponized", "n", seen_is_date=True)
    recompute(dbx, {CVE})
    _active(dbx, "cisa_kev")
    _to(dbx, 1)
    assert events(dbx) == [("level", 0, 2, 2), ("level", 2, 3, 2), ("drop", 3, 1, 2), ("level", 0, 1, 0)]


def test_no_remaining_rise_at_or_below_start(dbx):
    _to(dbx, 1)
    dbx.execute("UPDATE events SET notified = 1")
    _active(dbx, "cisa_kev")
    _to(dbx, 1)
    assert pending(dbx) == [] and lvl(dbx) == 1
    _active(dbx, "cisa_kev")
    _to(dbx, 0)
    assert pending(dbx) == [] and lvl(dbx) == 0


def test_no_remaining_rise_when_already_announced(dbx):
    _to(dbx, 2)
    dbx.execute("UPDATE events SET notified = 1")
    _to(dbx, 0)
    _active(dbx, "cisa_kev")
    _to(dbx, 2)
    assert pending(dbx) == [] and lvl(dbx) == 2


def _swap(c, source, kind=None, emit=True, by=None):
    """source'un kanıtını siler, kind verilirse yenisini ekler. by: taramayı yapan toplayıcı (varsayılan source)."""
    c.execute("DELETE FROM evidence WHERE source = ?", (source,))
    if kind:
        db.add_evidence(c, CVE, source, kind, source, seen_is_date=True)
    recompute(c, {CVE}, emit_events=emit, source=by or source)


def test_remaining_rise_is_silent_when_supporter_only_flapped(dbx):
    """Bildirimsiz E2'yi veren kaynak kanıtını silip geri ekledi; aradaki başka kaynağın E3'ü bunu yeni yapmaz."""
    _swap(dbx, "metasploit", "weaponized", emit=False)
    _swap(dbx, "metasploit")
    _swap(dbx, "vulncheck_kev", "active")
    _swap(dbx, "metasploit", "weaponized")
    _swap(dbx, "vulncheck_kev")
    assert lvl(dbx) == 2 and pending(dbx) == []


def test_remaining_rise_from_new_supporter_is_announced(dbx):
    """İptal edilen E3'ün kaynağı daha önce bildirimsiz bir E2 düşürmüştü; şimdiki E2 başka bir kaynağın yeni kanıtı."""
    _swap(dbx, "vulncheck_kev", "weaponized", emit=False)
    _swap(dbx, "vulncheck_kev")
    _swap(dbx, "vulncheck_kev", "active")
    _swap(dbx, "metasploit", "weaponized")
    _swap(dbx, "vulncheck_kev")
    assert lvl(dbx) == 2 and pending(dbx) == [("level", 2)]
    assert dbx.execute("SELECT source FROM events WHERE notified = 0").fetchone()[0] == "metasploit"


def test_remaining_rise_matches_collector_of_cve_record_evidence(dbx):
    """SSVC kanıtını cvelist yazar, olayların kaynağı da odur: poc -> yok -> active -> poc titreşimi bildirilmez."""
    _swap(dbx, "cisa_ssvc", "poc", emit=False, by="cvelist")
    _swap(dbx, "cisa_ssvc", by="cvelist")
    _swap(dbx, "cisa_ssvc", "active", by="cvelist")
    _swap(dbx, "cisa_ssvc", "poc", by="cvelist")
    assert lvl(dbx) == 1 and pending(dbx) == []


@pytest.mark.parametrize("newest", ["metasploit", "nuclei"])
def test_remaining_rise_names_new_supporter_beside_flapped_one(dbx, newest):
    """E2'yi iki kaynak veriyor: biri yalnızca titreşti, diğeri gerçekten yeni. Yeni olan duyurulur."""
    _swap(dbx, "metasploit", "weaponized", emit=False)
    _swap(dbx, "metasploit")
    _swap(dbx, "vulncheck_kev", "active")
    _swap(dbx, "nuclei", "weaponized")
    _swap(dbx, "metasploit", "weaponized")
    dbx.execute("UPDATE evidence SET first_seen = '2099-01-01T00:00:00Z' WHERE source = ?", (newest,))
    _swap(dbx, "vulncheck_kev")
    assert [tuple(r) for r in dbx.execute("SELECT new_level, source FROM events WHERE notified = 0")] == [(2, "nuclei")]


@pytest.mark.parametrize("source", ["poc_github", "trickest", "circl"])
def test_remaining_rise_is_silent_when_poc_trust_restored_it(dbx, source):
    """Bildirimsiz E1'i depo güven analizi (poc_trust) düşürüp geri verdi; kanıtın kaynağı listeyi veren kaynaktır."""
    def trust(confidence):
        dbx.execute("UPDATE evidence SET confidence = ? WHERE source = ?", (confidence, source))
        recompute(dbx, {CVE}, source="poc_trust")
    _swap(dbx, source, "poc", emit=False)
    trust("low")
    _swap(dbx, "vulncheck_kev", "active")
    trust("high")
    _swap(dbx, "vulncheck_kev")
    assert lvl(dbx) == 1 and pending(dbx) == []


@pytest.mark.parametrize("kw", [{"emit": False}, {"source": "onarım"}, {"source": "exploitdb"}, {"date": "2020-01-01"}])
def test_no_remaining_rise_in_silent_corrective_or_old(dbx, kw):
    """Sessiz tur, onarım/göç ve eski tarihli kanıt bildirim üretmez."""
    _active(dbx, "cisa_kev")
    _to(dbx, 2, **kw)
    assert pending(dbx) == [] and lvl(dbx) == 2 and raised_since(dbx, "2000-01-01T00:00:00Z") == {}


# ---------------- Çelişki ----------------

def test_correction_needs_high_confidence_active(dbx):
    db.add_evidence(dbx, CVE, "thehackernews", "active", "u", confidence="low")
    db.add_context(dbx, CVE, "certcc", "correction", "x", "c", "2026-12-01")
    assert not in_conflict(dbx, CVE)


def _denied_then_active(c):
    db.set_source_state(c, "cisa_kev", "ok")
    db.add_context(c, CVE, "certcc", "denial", "x", "c", "2026-12-10")
    db.add_evidence(c, CVE, "cisa_kev", "active", "u", source_date="2026-12-01")


def test_conflict_event_when_evidence_arrives_after_denial(dbx):
    _denied_then_active(dbx)
    recompute(dbx, {CVE}, source="cisa_kev")
    assert kinds(dbx).count("conflict") == 1
    assert conflict_events(dbx, {CVE}, "certcc") == 0             # CVE başına bir kez


@pytest.mark.parametrize("emit", [True, False])
def test_cancelled_conflict_is_not_sent_and_can_recur(dbx, emit):
    """E3 gönderilmeden düşünce çelişki uyarısı da iptal olur; CVE yeniden E3 olunca uyarı yeniden yazılır."""
    db.add_context(dbx, CVE, "certcc", "denial", "x", "c", db.now())
    _active(dbx, "cisa_ssvc")
    assert pending(dbx) == [("level", 3), ("conflict", 3)]
    dbx.execute("DELETE FROM evidence")
    recompute(dbx, {CVE}, emit_events=emit, source="cvelist")
    assert not in_conflict(dbx, CVE) and pending(dbx) == []
    _active(dbx, "cisa_kev")
    assert in_conflict(dbx, CVE) and pending(dbx) == [("level", 3), ("conflict", 3)]


def test_cancelled_conflict_does_not_unmute_sent_level(dbx):
    """Yalnızca çelişki iptal edildiyse düşüş olağan düşüştür (notified=1): "iptal" seviye olaylarına bakar."""
    _active(dbx, "cisa_ssvc")
    dbx.execute("UPDATE events SET notified = 1")
    db.add_context(dbx, CVE, "certcc", "denial", "x", "c", db.now())
    conflict_events(dbx, {CVE}, "certcc")
    dbx.execute("DELETE FROM evidence")
    recompute(dbx, {CVE}, source="cvelist")
    assert events(dbx) == [("level", 0, 3, 1), ("conflict", 3, 3, 2), ("drop", 3, 0, 1)]


def test_silent_rise_writes_no_conflict_event(dbx):
    _denied_then_active(dbx)
    recompute(dbx, {CVE}, emit_events=False)
    assert lvl(dbx) == 3 and kinds(dbx) == []


def test_denial_before_first_exploitation_is_not_conflict(dbx):
    """İlk sömürü tarihi olaydan önce güncellenir: yalanlama sömürüden eskiyse çelişki olayı yazılmaz."""
    db.add_context(dbx, CVE, "certcc", "denial", "x", "c", "2026-12-10")
    db.add_evidence(dbx, CVE, "cisa_kev", "active", "u", source_date="2026-12-20")
    recompute(dbx, {CVE}, source="cisa_kev")
    assert "conflict" not in kinds(dbx)
    assert dbx.execute("SELECT first_active_at FROM vulns").fetchone()[0] == "2026-12-20"


def test_recompute_does_not_commit(dbx):
    _denied_then_active(dbx)
    dbx.commit()
    recompute(dbx, {CVE}, source="cisa_kev")
    dbx.rollback()
    assert lvl(dbx) == 0 and kinds(dbx) == []


# ---------------- Kurum grupları ----------------

def test_groups_own_observation_and_vendor_citing_cisa():
    assert group_of("rapid7", "x — “Rapid7 MDR has observed exploitation; Cisco has confirmed it.”") == "Rapid7"
    assert group_of("rapid7", "x — “Rapid7 observed exploitation; it was added to CISA KEV.”") == "Rapid7"
    assert group_of("fortinet", "x — “exploited in the wild, see CISA KEV”") == "Fortinet"
    assert group_of("certcc", "x — “added to CISA's KEV”") == "CISA"        # aktaran CERT'te kural aynı


# ---------------- Aynı adreste düşük güvenli sömürü bildirimi ve yüksek güvenli PoC ----------------

REPO = "https://github.com/a/cve-2026-1000-poc"


def _report(uuid, typ, source=REPO):
    return {"uuid": uuid, "vulnerability": CVE, "type": typ, "source": source, "creation_timestamp": db.now()}


def _circl_round(c, monkeypatch, *reports):
    from collectors.circl import CirclCollector
    col = CirclCollector()
    monkeypatch.setattr(col, "_pages", lambda typ, date_from: iter([[r for r in reports if r["type"] == typ]]))
    assert col.run(c)["status"] == "ok"
    return [tuple(r) for r in c.execute("SELECT kind, confidence FROM evidence WHERE source='circl'")]


@pytest.mark.parametrize("same_round", [True, False])
def test_high_poc_wins_over_low_active_report_at_same_url(dbx, monkeypatch, same_round):
    db.set_source_state(dbx, "circl", "ok")
    exploited, poc = _report("s1", "exploited"), _report("s2", "published-proof-of-concept")
    if same_round:
        rows = _circl_round(dbx, monkeypatch, exploited, poc)
    else:
        assert _circl_round(dbx, monkeypatch, exploited) == [("active", "low")] and lvl(dbx) == 0
        rows = _circl_round(dbx, monkeypatch, poc)
    assert rows == [("poc", "high")] and lvl(dbx) == 1
    # Aynı bildirimler ve aynı adresi veren yeni bir sömürü bildirimi: satır, seviye ve olay değişmez, E3 olmaz
    rows = _circl_round(dbx, monkeypatch, exploited, poc, _report("s3", "exploited"), _report("s4", poc["type"]))
    assert rows == [("poc", "high")] and lvl(dbx) == 1 and pending(dbx) == [("level", 1)]


def test_suspicious_poc_stays_low_after_exploited_report(dbx):
    db.add_evidence(dbx, CVE, "circl", "poc", REPO, "PoC", confidence="low")       # depo analizinin kararı
    assert not db.add_evidence(dbx, CVE, "circl", "active", REPO, "bildirim", confidence="low")
    assert not db.add_evidence(dbx, CVE, "circl", "poc", REPO, "PoC", confidence="high")
    assert dbx.execute("SELECT kind, confidence FROM evidence").fetchone()[:] == ("poc", "low")
