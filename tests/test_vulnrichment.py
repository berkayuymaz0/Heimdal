"""CISA Vulnrichment arşivi (SSVC kararlarının toplu taranması) ve CVE numarası doğrulaması."""
import io
import json
import tarfile
from unittest import mock

import pytest

from core import db


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    return db.connect()


def _rec(cve, ssvc=None, updated="2025-05-22T00:00:00Z", ts="2025-05-22T14:44:56Z"):
    adp = []
    if ssvc:
        adp = [{"providerMetadata": {"shortName": "CISA-ADP", "dateUpdated": updated},
                "metrics": [{"other": {"type": "ssvc", "content": {"timestamp": ts, "options": [
                    {"Exploitation": ssvc}, {"Automatable": "no"}, {"Technical Impact": "partial"}]}}}]}]
    return {"cveMetadata": {"cveId": cve, "state": "PUBLISHED", "datePublished": "2022-01-02T00:00:00Z",
                            "dateUpdated": updated},
            "containers": {"cna": {"descriptions": [{"lang": "en", "value": f"{cve} açıklaması"}],
                                   "affected": [{"vendor": "acme", "product": "w"}]}, "adp": adp}}


def _archive(recs) -> io.BytesIO:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for r in recs:
            data = json.dumps(r).encode()
            y = r["cveMetadata"]["cveId"].split("-")[1]
            info = tarfile.TarInfo(f"vulnrichment-develop/{y}/0xxx/{r['cveMetadata']['cveId']}.json")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    buf.seek(0)
    return buf


def _run(conn, recs, monkeypatch):
    from collectors import vulnrichment
    monkeypatch.setattr(vulnrichment, "MIN_RECORDS", 1)
    resp = mock.Mock(raw=_archive(recs))
    with mock.patch.object(vulnrichment.http, "get", return_value=resp):
        return vulnrichment.VulnrichmentCollector().run(conn)


def test_archive_adds_missing_ssvc_poc_silently_first_run(conn, monkeypatch):
    r = _run(conn, [_rec("CVE-2022-0080", "poc"), _rec("CVE-2022-0081", "none"), _rec("CVE-2022-0082")], monkeypatch)
    assert r["status"] == "ok" and r["records"] == 1
    v = conn.execute("SELECT e_level, ssvc_exploitation, title, record_status FROM vulns WHERE cve_id='CVE-2022-0080'").fetchone()
    assert tuple(v) == (1, "poc", "CVE-2022-0080 açıklaması", "ok")
    ev = conn.execute("SELECT source, source_date FROM evidence WHERE cve_id='CVE-2022-0080'").fetchone()
    assert tuple(ev) == ("cisa_ssvc", "2025-05-22")      # SSVC kararının tarihi, taramanın değil
    # Kanıtsız kayıtlar eklenmez; ilk taramada olay yok
    assert conn.execute("SELECT COUNT(*) FROM vulns").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0


def test_archive_later_run_emits_late_event(conn, monkeypatch):
    _run(conn, [_rec("CVE-2022-0001", "none")], monkeypatch)
    _run(conn, [_rec("CVE-2022-0080", "poc")], monkeypatch)
    assert [tuple(e) for e in conn.execute("SELECT cve_id, kind FROM events")] == [("CVE-2022-0080", "late")]


def test_archive_never_overrides_existing_decision(conn, monkeypatch):
    """Arşiv resmi kayıttan geri olabilir (aynı dateUpdated, eski karar): mevcut karar değişmez."""
    from collectors.cvelist import parse_record, store_parsed
    store_parsed(conn, parse_record(_rec("CVE-2026-4123", "active")))
    store_parsed(conn, parse_record(_rec("CVE-2024-0002", "none")))
    _run(conn, [_rec("CVE-2026-4123", "none"), _rec("CVE-2024-0002", "poc")], monkeypatch)
    assert dict(conn.execute("SELECT cve_id, ssvc_exploitation FROM vulns").fetchall()) == {
        "CVE-2026-4123": "active", "CVE-2024-0002": "none"}


def test_archive_decision_queued_for_official_record(conn, monkeypatch):
    """Eklenen CVE cvelist kuyruğuna girer; resmi kayıt açık karar verirse o geçerli olur."""
    from collectors.cvelist import parse_record, store_parsed
    _run(conn, [_rec("CVE-2022-0080", "poc")], monkeypatch)
    assert conn.execute("SELECT enriched_at FROM vulns").fetchone()[0] is None
    store_parsed(conn, parse_record(_rec("CVE-2022-0080", "none", updated="2026-12-01T00:00:00Z")))
    assert conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 0


def test_record_without_ssvc_keeps_archive_decision(conn):
    """CVE kaydında CISA-ADP yoksa arşivden gelen SSVC kanıtı silinmez; açık 'none' kararı siler."""
    from collectors.cvelist import parse_record, store_parsed
    store_parsed(conn, parse_record(_rec("CVE-2024-55410", "poc")))
    store_parsed(conn, parse_record(_rec("CVE-2024-55410", None, updated="2026-12-01T00:00:00Z")))
    assert conn.execute("SELECT COUNT(*) FROM evidence WHERE source='cisa_ssvc'").fetchone()[0] == 1
    store_parsed(conn, parse_record(_rec("CVE-2024-55410", "none", updated="2026-12-02T00:00:00Z")))
    assert conn.execute("SELECT COUNT(*) FROM evidence WHERE source='cisa_ssvc'").fetchone()[0] == 0


def test_short_archive_is_error(conn, monkeypatch):
    from collectors import vulnrichment
    monkeypatch.setattr(vulnrichment, "MIN_RECORDS", 5)
    with mock.patch.object(vulnrichment.http, "get", return_value=mock.Mock(raw=_archive([_rec("CVE-2022-0080", "poc")]))):
        assert vulnrichment.VulnrichmentCollector().run(conn)["status"] == "error"
    assert not db.source_has_run(conn, "vulnrichment")


@pytest.mark.parametrize("cve,ok", [("CVE-2024-3094", True), ("CVE-1999-0001", True), ("CVE-1234-12345", False),
                                    ("CVE-2077-00666", False), ("CVE-4045-2021", False), ("CVE-1998-0001", False)])
def test_valid_cve(cve, ok):
    assert db.valid_cve(cve) is ok


def test_invalid_cves_rejected_and_purged(conn):
    from collectors.base import CVE_RE
    assert CVE_RE.findall("bkz. CVE-4045-2021 ve CVE-2024-3094") == ["CVE-2024-3094"]
    assert db.add_evidence(conn, "CVE-2077-00666", "circl", "poc", "u") is False
    assert conn.execute("SELECT COUNT(*) FROM vulns").fetchone()[0] == 0
    # Eski sürümden kalmış sahte kayıtlar bakımda silinir
    conn.execute("INSERT INTO vulns(cve_id, first_seen, e_level) VALUES ('CVE-1234-12345', '2026-12-18T00:00:00Z', 1)")
    conn.execute("INSERT INTO evidence(cve_id, source, kind, url, confidence, first_seen) VALUES"
                 " ('CVE-1234-12345', 'circl', 'poc', 'u', 'high', '2026-12-18T00:00:00Z')")
    conn.execute("INSERT INTO sightings(uuid, cve_id, type, source, ts) VALUES ('s', 'CVE-2032-1234', 'seen', 'x', 't')")
    db.add_evidence(conn, "CVE-2024-3094", "circl", "poc", "u")
    assert db.purge_invalid_cves(conn) == 2
    assert [r[0] for r in conn.execute("SELECT cve_id FROM vulns")] == ["CVE-2024-3094"]
    assert conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM sightings").fetchone()[0] == 0
