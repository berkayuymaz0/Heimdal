"""İnternetten sömürülebilirlik etiketi: CVSS v2/v3/v4, yardımcı sinyaller ve Python/SQL eşliği."""
import pytest

from core import db, exposure
from core.exposure import ACCOUNT, OPEN

CASES = [
    # (vektör, ssvc_automatable, honeypot, beklenen)
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", None, False, OPEN),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:L/A:N", None, False, OPEN),          # AC:H yine internetten
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", None, False, ACCOUNT),
    ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", None, False, None),          # yönetici yetkisi
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", None, False, None),          # phishing tıklaması
    ("CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", None, False, None),          # aynı ağ
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", None, False, None),          # yerel
    ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", None, False, OPEN),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", None, False, OPEN),
    ("CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", None, False, ACCOUNT),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", None, False, None),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", None, False, None),
    # v4 ek alanı AU:N (Automatable) v2'nin Au:N'si sanılmamalı
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:N", None, False, ACCOUNT),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:N", None, False, None),
    ("AV:N/AC:L/Au:N/C:P/I:P/A:P", None, False, OPEN),                             # CVSS v2
    ("AV:N/AC:L/Au:S/C:P/I:P/A:P", None, False, ACCOUNT),
    ("AV:L/AC:L/Au:N/C:C/I:C/A:C", None, False, None),
    (None, "yes", False, OPEN),                                                     # vektör yok: SSVC
    (None, "no", False, None),
    ("", "yes", False, OPEN),
    (None, None, False, None),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", None, True, OPEN),           # honeypot gözlemi üstün
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "yes", False, None),         # vektör varsa SSVC'ye bakılmaz
]


@pytest.mark.parametrize("vector,ssvc,honeypot,expected", CASES)
def test_classify(vector, ssvc, honeypot, expected):
    tag, reason = exposure.classify(vector, ssvc, honeypot)
    assert tag == expected and bool(reason) == bool(expected)


def test_reasons():
    assert exposure.classify(CASES[0][0])[1] == exposure.R_OPEN
    assert exposure.classify(None, "yes")[1] == exposure.R_SSVC
    assert exposure.classify(None, None, True)[1] == exposure.R_HONEYPOT


def test_sql_matches_python(tmp_path):
    conn = db.connect(tmp_path / "t.db")
    for i, (vector, ssvc, honeypot, _) in enumerate(CASES):
        cve = f"CVE-2026-{i + 1:04d}"
        db.ensure_vuln(conn, cve)
        conn.execute("UPDATE vulns SET cvss_vector=?, ssvc_automatable=? WHERE cve_id=?", (vector, ssvc, cve))
        if honeypot:
            db.add_evidence(conn, cve, "shadowserver", "active", "hp")
    got = dict(conn.execute(f"SELECT v.cve_id, {exposure.EXPOSURE_SQL} FROM vulns v").fetchall())
    for i, (*_, expected) in enumerate(CASES):
        cve = f"CVE-2026-{i + 1:04d}"
        assert got[cve] == expected, (cve, CASES[i])
        assert exposure.for_cve(conn, cve)[0] == expected
