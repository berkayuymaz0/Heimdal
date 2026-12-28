from datetime import datetime, timezone

import pytest

from api import filters
from core import db

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)


def P(**kw):
    return filters.parse({k: str(v) for k, v in kw.items()})


# ---------------- parse ----------------

def test_defaults():
    f = P()
    assert f.levels == (3, 2, 1) and f.sort == "published" and f.date_field == "change" and f.kev is None


@pytest.mark.parametrize("params,levels", [
    ({"levels": "2"}, (2,)), ({"levels": "1,3,3"}, (3, 1)), ({"min_level": "2"}, (3, 2)), ({"min_level": "0"}, (3, 2, 1, 0)),
])
def test_levels(params, levels):
    assert filters.parse(params).levels == levels


@pytest.mark.parametrize("params", [
    {"levels": "9"}, {"levels": "a"}, {"levels": ","}, {"date_field": "foo"}, {"days": "0"}, {"kev": "maybe"},
    {"poc": "bad"}, {"min_level": "7"},
])
def test_invalid(params):
    with pytest.raises(ValueError):
        filters.parse(params)


def test_legacy_and_unknown_sort():
    assert P(sort="newest").sort == "published"
    assert P(sort="DROP TABLE").sort == "published"
    assert P(kev="true").kev == "yes"
    assert P(source="cisa_kev").sources == ("cisa_kev",)


@pytest.mark.parametrize("field,fragment", [
    ("change", "v.last_change >= ?"), ("published", "v.published >= ?"), ("kev", "v.kev_date >= ?"),
    ("any", "v.published >= ? OR v.kev_date >= ?"),
])
def test_date_field_targets(field, fragment):
    where, _, applied = filters.build(P(days=7, date_field=field), now=NOW)
    assert any(fragment in w for w in where)
    assert applied[-1]["key"] == "days" and filters.DATE_LABELS[field] in applied[-1]["label"]


def test_exact_cve_search_uses_equality():
    where, args, _ = filters.build(P(q="cve-2021-44228"))
    assert "v.cve_id = ?" in where and "CVE-2021-44228" in args


# ---------------- uçtan uca (küçük veritabanı) ----------------

@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "t.db")
    rows = [
        # cve, level, kev_date, vector, vendor, published, ransomware, automatable
        ("CVE-2026-0001", 3, "2026-12-15", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N", "Cisco", "2026-12-10T00:00:00Z", 1, "yes"),
        ("CVE-2026-0002", 2, None, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N", "cisco", "2026-12-16T00:00:00Z", 0, "yes"),
        ("CVE-2026-0003", 2, "2026-01-01", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N", "Microsoft", "2025-01-01T00:00:00Z", 0, None),
        ("CVE-2026-0004", 1, None, "CVSS:3.1/AV:N/AC:L/PR:H/UI:N", "Apache", "2026-12-14T00:00:00Z", 0, None),
        ("CVE-2026-0005", 0, None, None, "Apache", "2026-12-16T00:00:00Z", 0, None),
    ]
    for cve, lvl, kev, vec, vendor, pub, rw, auto in rows:
        db.ensure_vuln(c, cve)
        c.execute("UPDATE vulns SET e_level=?, kev_date=?, cvss_vector=?, vendor=?, published=?, ransomware=?,"
                  " ssvc_automatable=? WHERE cve_id=?", (lvl, kev, vec, vendor, pub, rw, auto, cve))
    c.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind) VALUES ('CVE-2026-0001', 2, 3, '2026-12-16T00:00:00Z', 'level')")
    c.execute("INSERT INTO events(cve_id, old_level, new_level, at, kind) VALUES ('CVE-2026-0003', 1, 2, '2026-11-01T00:00:00Z', 'level')")
    c.execute("UPDATE vulns SET last_change = (SELECT MAX(at) FROM events e WHERE e.cve_id = vulns.cve_id)")
    db.ensure_vuln(c, "CVE-2026-9999")                     # CVE Program'da kaydı yok
    c.execute("UPDATE vulns SET e_level = 1, record_status = 'missing' WHERE cve_id = 'CVE-2026-9999'")
    db.add_evidence(c, "CVE-2026-0002", "metasploit", "weaponized", "u1")
    db.add_evidence(c, "CVE-2026-0004", "thehackernews", "active", "u2", confidence="low")
    db.add_evidence(c, "CVE-2026-0004", "circl", "active", "u3", confidence="low")
    c.execute("INSERT INTO poc_repos(url, cve_id, verdict) VALUES ('https://github.com/a/b', 'CVE-2026-0004', 'supheli')")
    c.execute("INSERT INTO poc_repos(url, cve_id, verdict) VALUES ('https://github.com/c/d', 'CVE-2026-0002', 'guvenilir')")
    return c


def run(conn, include_levels=True, **kw):
    where, args, _ = filters.build(P(**kw), include_levels=include_levels, now=NOW)
    return sorted(r[0] for r in conn.execute(f"SELECT cve_id FROM vulns v WHERE {' AND '.join(where)}", args))


def test_early_warning_excludes_kev(conn):
    assert run(conn, levels="2", kev="no") == ["CVE-2026-0002"]


def test_remote_noauth_legacy_maps_to_exposure_open(conn):
    assert P(remote_noauth="1").exposure == "open"
    assert run(conn, levels="3,2,1,0", remote_noauth=1) == ["CVE-2026-0001", "CVE-2026-0002"]


def test_exposure_filter(conn):
    c = conn
    db.ensure_vuln(c, "CVE-2026-0006")                      # hesap gerekir
    c.execute("UPDATE vulns SET e_level=2, cvss_vector='CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H' WHERE cve_id='CVE-2026-0006'")
    db.ensure_vuln(c, "CVE-2026-0007")                      # vektör yok, honeypot gözlemi
    c.execute("UPDATE vulns SET e_level=3 WHERE cve_id='CVE-2026-0007'")
    db.add_evidence(c, "CVE-2026-0007", "shadowserver", "active", "hp")
    db.ensure_vuln(c, "CVE-2026-0008")                      # phishing: kullanıcı tıklaması gerekir
    c.execute("UPDATE vulns SET e_level=2, cvss_vector='CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H' WHERE cve_id='CVE-2026-0008'")
    assert run(c, levels="3,2,1,0", exposure="open") == ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0007"]
    assert run(c, levels="3,2,1,0", exposure="any") == ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0006", "CVE-2026-0007"]
    with pytest.raises(ValueError):
        filters.parse({"exposure": "bad"})


def test_poc_trust_filters(conn):
    assert run(conn, levels="3,2,1,0", poc="suspicious") == ["CVE-2026-0004"]
    assert run(conn, levels="3,2,1,0", poc="trusted") == ["CVE-2026-0002"]


def test_vendor_case_insensitive(conn):
    assert run(conn, vendor="CISCO") == ["CVE-2026-0001", "CVE-2026-0002"]


def test_date_fields(conn):
    assert run(conn, days=7, date_field="change") == ["CVE-2026-0001"]               # 0003'ün olayı eski
    assert run(conn, days=7, date_field="published") == ["CVE-2026-0002", "CVE-2026-0004"]
    assert run(conn, days=7, date_field="kev") == ["CVE-2026-0001"]
    assert run(conn, days=7, date_field="any") == ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0004"]


def test_sources_high_confidence_only_except_news(conn):
    assert run(conn, sources="circl") == []                       # circl kanıtı düşük güvenli
    assert run(conn, sources="thehackernews") == ["CVE-2026-0004"]   # haber kaynağı: düşük güven sayılır
    assert run(conn, sources="metasploit,circl") == ["CVE-2026-0002"]


def test_facets_ignore_level_filter(conn):
    where, args, _ = filters.build(P(levels="3", vendor="apache"), include_levels=False, now=NOW)
    counts = dict(conn.execute(f"SELECT e_level, COUNT(*) FROM vulns v WHERE {' AND '.join(where)} GROUP BY 1", args)
                  .fetchall())
    assert counts == {1: 1, 0: 1}


def test_flags(conn):
    assert run(conn, ransomware=1) == ["CVE-2026-0001"]
    assert run(conn, automatable=1) == ["CVE-2026-0001", "CVE-2026-0002"]
    assert run(conn, kev="yes", levels="3,2,1,0") == ["CVE-2026-0001", "CVE-2026-0003"]


def test_all_sorts_are_valid_sql(conn):
    where, args, _ = filters.build(P(), now=NOW)
    for name, order in filters.SORTS.items():
        conn.execute(f"SELECT cve_id FROM vulns v WHERE {' AND '.join(where)} ORDER BY {order}", args).fetchall()


def test_missing_records_hidden_by_default(conn):
    assert "CVE-2026-9999" not in run(conn, levels="3,2,1,0")
    assert "CVE-2026-9999" in run(conn, levels="3,2,1,0", include_missing=1)
    assert run(conn, q="CVE-2026-9999") == ["CVE-2026-9999"]          # tam CVE aramasında bulunur


def test_days_chip_says_rise():
    _, _, applied = filters.build(filters.parse({"days": "7"}))
    assert applied[0]["label"] == "Son 7 gün (seviye yükselmesi)"
