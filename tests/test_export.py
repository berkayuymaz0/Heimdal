import json

from core import db, export


class C:
    def __init__(self, name):
        self.name, self.label, self.interval_minutes, self.confidence = name, name.upper(), 60, "high"


def test_export_static_site(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    conn = db.connect()
    db.ensure_vuln(conn, "CVE-2021-44228")
    conn.execute("UPDATE vulns SET e_level=3, title='Log4Shell', cvss_vector='CVSS:3.1/AV:N/AC:L/PR:N/UI:N'"
                 " WHERE cve_id='CVE-2021-44228'")
    db.add_evidence(conn, "CVE-2021-44228", "cisa_kev", "active", "https://k")
    db.add_evidence(conn, "CVE-2021-44228", "circl", "active", "https://c", confidence="low")
    db.ensure_vuln(conn, "CVE-2024-0005")
    conn.execute("UPDATE vulns SET title='REJECTED' WHERE cve_id='CVE-2024-0005'")
    conn.execute("INSERT INTO settings(key, value, updated_at) VALUES ('GITHUB_TOKEN', 'gizli-deger', 'x')")
    conn.execute("INSERT INTO events(cve_id, old_level, new_level, at) VALUES ('CVE-2021-44228', 0, 3, '2026-01-01T00:00:00Z')")
    conn.commit()
    conn.close()

    out = tmp_path / "site"
    r = export.export(out, [C("cisa_kev")])
    assert r["rows"] == 1
    assert (out / "index.html").exists() and (out / "data.js").exists() and (out / "nasil.html").exists()
    idx = json.loads((out / "data" / "index.json").read_text())
    row = dict(zip(idx["columns"], idx["rows"][0]))
    src = idx["sources"]
    assert row["cve_id"] == "CVE-2021-44228" and row["remote_noauth"] == 1
    assert row["last_change"] == "2026-01-01T00:00:00Z"
    assert [src[i] for i in row["filter_sources"]] == ["cisa_kev"]          # düşük güvenli circl filtrede yok
    assert {src[row["evidence"][i]]: row["evidence"][i + 1] for i in range(0, len(row["evidence"]), 2)} == \
        {"circl": 1, "cisa_kev": 1}
    shard = json.loads((out / "data" / "cve" / "228.json").read_text())
    d = shard["CVE-2021-44228"]
    assert d["level_label"] and len(d["evidence"]) == 2 and d["events"][0]["new_level"] == 3
    meta = json.loads((out / "data" / "meta.json").read_text())
    assert meta["stats"]["levels"]["3"] == 1 and meta["sources"][0]["source"] == "cisa_kev"
    assert meta["events"][0]["cve_id"] == "CVE-2021-44228"
    everything = "".join(p.read_text() for p in (out / "data").rglob("*.json"))
    assert "gizli-deger" not in everything and "REJECTED" not in everything

    export.export(out, [C("cisa_kev")])                                      # tekrar üretim eskisinin yerine geçer
    assert not (tmp_path / "site.tmp").exists()


def test_shard_of():
    assert export.shard_of("CVE-2021-44228") == "228"
    assert export.shard_of("CVE-2024-5") == "005"
