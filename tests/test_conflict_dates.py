"""CNA'nın "sömürüden haberdar değiliz" beyanının tarihi: kaydın her dokunuşta kayan tarihi çelişki doğurmaz."""
import sqlite3

import pytest

from api import filters
from collectors import cvelist
from core import db
from core.exploitability import in_conflict, recompute, refresh_speed
from tests.test_integrity import dbx  # noqa: F401

CVE = "CVE-2024-20399"
DENIAL = "The Cisco PSIRT is not aware of any malicious use of the vulnerability that is described in this advisory."
NEW_DENIAL = "After investigation, Cisco PSIRT is not aware of any malicious use of this vulnerability in the wild."
OLD_DAY, KEV_DAY, TOUCH = "2024-07-01", "2025-09-01", "2026-12-21T23:04:24Z"


def _write(c, exploits, updated="2024-07-02T00:00:00Z", cna_at="2024-07-01T16:00:00Z", published="2024-07-01T16:00:00Z",
           fresh=True):
    provider = {"shortName": "cisco"} | ({"dateUpdated": cna_at} if cna_at else {})
    cvelist._write(c, CVE, {
        "cveMetadata": {"cveId": CVE, "state": "PUBLISHED", "datePublished": published, "dateUpdated": updated},
        "containers": {"cna": {"providerMetadata": provider, "descriptions": [{"lang": "en", "value": "x"}],
                               "affected": [{"vendor": "Cisco", "product": "NX-OS"}],
                               "exploits": [{"lang": "en", "value": exploits}] if exploits else []}}}, fresh)
    recompute(c, {CVE}, source="cvelist")
    refresh_speed(c, {CVE})
    c.commit()


def _kev(c, day=KEV_DAY):
    db.add_evidence(c, CVE, "cisa_kev", "active", "k", "KEV", source_date=day)
    recompute(c, {CVE}, source="cisa_kev")
    refresh_speed(c, {CVE})
    c.commit()


def _denials(c):
    return [tuple(r) for r in c.execute("SELECT kind, source_date FROM context WHERE source = 'cna_exploits'")]


def _conflicts(c):
    return c.execute("SELECT COUNT(*) FROM events WHERE kind = 'conflict'").fetchone()[0]


def test_touch_outside_the_cna_container_does_not_move_the_denial(dbx):  # noqa: F811
    _write(dbx, DENIAL)
    _kev(dbx)
    _write(dbx, DENIAL, updated=TOUCH)                             # yalnızca ADP kapsayıcısı değişti
    assert _denials(dbx) == [("denial", OLD_DAY)] and not in_conflict(dbx, CVE) and not _conflicts(dbx)


@pytest.mark.parametrize("cna_at", ["2024-07-01T16:00:00Z", None])
def test_first_read_of_an_old_record(dbx, cna_at):  # noqa: F811
    """CNA tarihi yoksa yayın günü; kaydın son dokunulduğu gün hiçbir zaman."""
    _kev(dbx)
    _write(dbx, DENIAL, updated=TOUCH, cna_at=cna_at)
    assert _denials(dbx) == [("denial", OLD_DAY)] and not in_conflict(dbx, CVE) and not _conflicts(dbx)


@pytest.mark.parametrize("text", [DENIAL, DENIAL.replace("Cisco PSIRT", "Cisco\u00a0 PSIRT")])
def test_bulk_edit_with_unchanged_text_keeps_the_date(dbx, text):  # noqa: F811
    _write(dbx, DENIAL)
    _kev(dbx)
    _write(dbx, text, updated=TOUCH, cna_at=TOUCH)
    assert _denials(dbx) == [("denial", OLD_DAY)] and not in_conflict(dbx, CVE) and not _conflicts(dbx)


@pytest.mark.parametrize("before", [None, DENIAL])
def test_new_later_denial_is_a_conflict(dbx, before):  # noqa: F811
    """Kayıtta beyan yokken ya da başka bir beyan varken sömürüden sonra yazılan yalanlama."""
    _write(dbx, before)
    _kev(dbx)
    _write(dbx, NEW_DENIAL, updated=TOUCH, cna_at=TOUCH)
    assert _denials(dbx) == [("denial", TOUCH[:10])] and in_conflict(dbx, CVE) and _conflicts(dbx) == 1
    _write(dbx, NEW_DENIAL, updated="2026-12-27T00:00:00Z", cna_at="2026-12-27T00:00:00Z")
    assert _denials(dbx) == [("denial", TOUCH[:10])] and _conflicts(dbx) == 1


# ---------------- Tek seferlik düzeltme ----------------

MARK = "cna-denial-date:1"


def _stored_by_old_version(tmp_path, notified=0):
    """Eski sürümün yazdığı gibi: yalanlama kaydın son dokunulduğu günle tarihli, sahte çelişki olayı da var."""
    p = tmp_path / "eski.db"
    c = db.connect(p)
    for cve, kind in ((CVE, "denial"), ("CVE-2024-1111", "correction"), ("CVE-2024-2222", "denial")):
        db.update_vuln(c, cve, {"vendor": "Cisco", "published": "2024-07-01T16:00:00Z", "updated": TOUCH})
        db.add_context(c, cve, "cna_exploits", kind, f"cisco beyanı — “{DENIAL}”", "u", TOUCH)
        db.add_evidence(c, cve, "cisa_kev", "active", "k", "KEV", source_date=KEV_DAY)
    # Bu CVE'de çelişkiyi Cisco'nun kendi bülteni de doğuruyor
    db.add_context(c, "CVE-2024-2222", "cisco", "denial", "bülten", "b", "2026-01-01")
    db.add_context(c, CVE, "paloalto", "denial", "başka kaynak", "b", "2024-01-01")
    cves = [r[0] for r in c.execute("SELECT cve_id FROM vulns")]
    recompute(c, cves, emit_events=False)
    refresh_speed(c)
    c.executemany("INSERT INTO events(cve_id, old_level, new_level, at, kind, source, notified)"
                  " VALUES (?,3,3,?,'conflict','cvelist',?)", [(cve, TOUCH, notified) for cve in cves])
    c.execute("DELETE FROM feed_items WHERE item_key = ?", (MARK,))
    c.commit()
    c.close()
    db._initialized.clear()
    return p


def _dump(p):
    raw = sqlite3.connect(p)
    try:
        return list(raw.iterdump())
    finally:
        raw.close()


@pytest.mark.parametrize("notified", [0, 1])
def test_stored_dates_and_false_conflicts_are_corrected_once(tmp_path, notified):
    p = _stored_by_old_version(tmp_path, notified)
    c = db.connect(p)
    dates = {tuple(r) for r in c.execute("SELECT source, source_date FROM context")}
    assert dates == {("cna_exploits", OLD_DAY), ("cisco", "2026-01-01"), ("paloalto", "2024-01-01")}
    assert not in_conflict(c, CVE) and in_conflict(c, "CVE-2024-1111") and in_conflict(c, "CVE-2024-2222")
    where, args, _ = filters.build(filters.parse({"conflict": "1"}))
    listed = {r[0] for r in c.execute(f"SELECT cve_id FROM vulns v WHERE {' AND '.join(where)}", args)}
    assert listed == {"CVE-2024-1111", "CVE-2024-2222"}
    # Sahte olay silinir (bekleyen gitmez, gerçek bir çelişki ileride bildirilebilir); gerçekleri olduğu gibi durur
    assert {tuple(r) for r in c.execute("SELECT cve_id, notified FROM events")} == {
        ("CVE-2024-1111", notified), ("CVE-2024-2222", notified)}
    assert c.execute("SELECT COUNT(*) FROM vulns WHERE e_level = 3").fetchone()[0] == 3
    c.close()
    before = _dump(p)
    db._initialized.clear()
    db.connect(p).close()                                          # ikinci açılış hiçbir şeyi değiştirmez
    assert _dump(p) == before


def test_interrupted_correction_leaves_nothing_behind(tmp_path, monkeypatch):
    p = _stored_by_old_version(tmp_path)
    before = _dump(p)
    with monkeypatch.context() as m:
        m.setattr(db, "_sync_vendor_keys", lambda conn: 1 / 0)     # düzeltme yazıldıktan sonra, işlem bitmeden
        with pytest.raises(ZeroDivisionError):
            db.connect(p)
    assert _dump(p) == before
    c = db.connect(p)
    assert not in_conflict(c, CVE) and c.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2
    c.close()
