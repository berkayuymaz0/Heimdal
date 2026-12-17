import json
from pathlib import Path

import pytest

from collectors.base import Collector
from collectors.cvelist import parse_record, record_url, store_parsed
from core import db
from core.exploitability import level_from_evidence

FIX = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize("evidence,level", [
    ([], 0),
    ([("poc", "high")], 1),
    ([("weaponized", "high")], 2),
    ([("poc", "high"), ("weaponized", "high")], 2),
    ([("active", "high"), ("poc", "high")], 3),
    ([("active", "low")], 0),                      # haber çıkarımı seviyeyi yükseltmez
    ([("active", "low"), ("poc", "high")], 1),
])
def test_level_table(evidence, level):
    assert level_from_evidence(evidence) == level


def test_record_url():
    assert record_url("CVE-2021-44228").endswith("/2021/44xxx/CVE-2021-44228.json")
    assert record_url("CVE-2026-151627").endswith("/2026/151xxx/CVE-2026-151627.json")
    assert record_url("CVE-2024-0012").endswith("/2024/0xxx/CVE-2024-0012.json")


def test_parse_log4shell():
    p = parse_record(json.loads((FIX / "CVE-2021-44228.json").read_text()))
    assert p["cve_id"] == "CVE-2021-44228"
    assert p["cvss"] == 10.0
    assert p["ssvc_exploitation"] == "active"
    assert p["ssvc_automatable"] == "yes"
    assert p["vendor"] == "Apache Software Foundation"


def test_parse_rejected():
    assert parse_record({"cveMetadata": {"state": "REJECTED", "cveId": "CVE-2020-0001"}}) is None


class FakeCollector(Collector):
    name = "fake"

    def __init__(self, records):
        self.records = records

    def collect(self):
        return self.records


def test_collector_sync_and_events(tmp_path):
    conn = db.connect(tmp_path / "t.db")
    # İlk çalıştırma (bootstrap): seviye hesaplanır, olay üretilmez
    FakeCollector([{"cve": "CVE-2024-0001", "kind": "poc", "url": "u1"}]).run(conn)
    assert conn.execute("SELECT e_level FROM vulns").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
    # Sonraki çalıştırma: yeni silahlanmış kanıt -> E1->E2 olayı
    FakeCollector([{"cve": "CVE-2024-0001", "kind": "poc", "url": "u1"},
                   {"cve": "CVE-2024-0001", "kind": "weaponized", "url": "u2"}]).run(conn)
    assert conn.execute("SELECT e_level FROM vulns").fetchone()[0] == 2
    assert [tuple(r) for r in conn.execute("SELECT old_level, new_level FROM events")] == [(1, 2)]
    # Snapshot kaynakta kanıt kaybolursa seviye düşer
    FakeCollector([{"cve": "CVE-2024-0001", "kind": "poc", "url": "u1"}]).run(conn)
    assert conn.execute("SELECT e_level FROM vulns").fetchone()[0] == 1


def test_ssvc_evidence_upgrade(tmp_path):
    conn = db.connect(tmp_path / "t.db")
    rec = json.loads((FIX / "CVE-2021-44228.json").read_text())
    p = parse_record(rec)
    store_parsed(conn, p | {"ssvc_exploitation": "poc"})
    assert conn.execute("SELECT kind FROM evidence WHERE source='cisa_ssvc'").fetchone()[0] == "poc"
    store_parsed(conn, p)
    assert conn.execute("SELECT kind FROM evidence WHERE source='cisa_ssvc'").fetchone()[0] == "active"
    assert conn.execute("SELECT COUNT(*) FROM affected").fetchone()[0] >= 1
