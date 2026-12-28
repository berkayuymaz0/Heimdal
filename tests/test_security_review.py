"""2026-12-20 güvenlik incelemesi: push SSRF, yerel uç noktalar, Exploit-DB seviyesi, PoC kuyruğu, derleyici E3."""
import base64
from unittest import mock

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from core import db, notifier
from core.exploitability import recompute


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    return db.connect()


# --- push aboneliği yalnızca tarayıcı push servislerine ---

@pytest.mark.parametrize("url,ok", [
    ("https://fcm.googleapis.com/fcm/send/abc", True),
    ("https://updates.push.services.mozilla.com/wpush/v2/abc", True),
    ("https://web.push.apple.com/QOx", True),
    ("https://wns2-db5p.notify.windows.com/w/?token=x", True),
    ("https://evil.example/x", False),
    ("https://fcm.googleapis.com:8443/fcm/send/abc", False),       # port: iç servislere yönlendirme
    ("http://fcm.googleapis.com/fcm/send/abc", False),
    ("https://fcm.googleapis.com.evil.example/x", False),
    ("https://user@fcm.googleapis.com/x", False),
    ("https://169.254.169.254/latest", False),
    (None, False), (123, False),
])
def test_push_endpoint_allowlist(url, ok):
    assert notifier.allowed_endpoint(url) is ok


def test_subscribe_rejects_foreign_host(conn):
    keys = {"p256dh": base64.urlsafe_b64encode(b"\x04" + b"k" * 64).decode(),
            "auth": base64.urlsafe_b64encode(b"a" * 16).decode()}
    with pytest.raises(ValueError):
        notifier.subscribe(conn, {"endpoint": "https://evil.example/x", "keys": keys}, 3)
    notifier.subscribe(conn, {"endpoint": "https://fcm.googleapis.com/fcm/send/1", "keys": keys}, 3)
    assert conn.execute("SELECT COUNT(*) FROM push_subscriptions").fetchone()[0] == 1


def test_stored_foreign_subscription_is_dropped_without_request(conn):
    conn.execute("INSERT INTO push_subscriptions(endpoint, p256dh, auth, min_level, created)"
                 " VALUES ('https://evil.example/x', 'k', 'a', 1, 'x')")
    row = conn.execute("SELECT * FROM push_subscriptions").fetchone()
    with mock.patch("core.notifier.webpush") as wp:
        assert notifier.send(conn, row, {"title": "t"}) is False
    wp.assert_not_called()
    assert conn.execute("SELECT COUNT(*) FROM push_subscriptions").fetchone()[0] == 0


# --- yerel yönetim uçları: Host/Origin (DNS rebinding, ters vekil) ---

def _req(client="127.0.0.1", host="localhost:8000", origin=None):
    headers = [(b"host", host.encode())] + ([(b"origin", origin.encode())] if origin else [])
    return Request({"type": "http", "method": "PUT", "path": "/api/settings/X", "headers": headers,
                    "client": (client, 5555), "query_string": b""})


@pytest.mark.parametrize("kw,ok", [
    ({}, True),
    ({"host": "127.0.0.1:8000"}, True),
    ({"host": "[::1]:8000", "client": "::1"}, True),
    ({"origin": "http://localhost:8000"}, True),
    ({"host": "evil.example:8000"}, False),                  # DNS rebinding: localhost'a çözülen yabancı ad
    ({"origin": "http://evil.example"}, False),              # siteler arası istek
    ({"client": "10.0.0.5"}, False),
    ({"host": ""}, False),
])
def test_require_local(kw, ok):
    from api.app import _require_local
    if ok:
        _require_local(_req(**kw))
    else:
        with pytest.raises(HTTPException) as e:
            _require_local(_req(**kw))
        assert e.value.status_code == 403


def test_manual_scan_requires_local(monkeypatch):
    import importlib
    from fastapi.testclient import TestClient
    import api.app as appmod
    monkeypatch.setenv("HEIMDAL_PUBLIC", "0")
    monkeypatch.setenv("HEIMDAL_SCANNER", "0")
    appmod = importlib.reload(appmod)
    assert TestClient(appmod.app).post("/api/scan").status_code == 403   # TestClient istemcisi loopback değil


# --- Exploit-DB: doğrulanmış girdi E2 değil E1 ---

def test_exploitdb_verified_is_poc():
    from collectors.exploitdb import ExploitDbCollector
    csv = ("id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes\n"
           "1,a,Foo RCE,2010-01-01,x,remote,linux,,,,1,CVE-2010-0001\n"
           "2,b,Bar,2011-01-01,x,webapps,php,,,,0,CVE-2011-0002\n")
    col = ExploitDbCollector()
    with mock.patch.object(col, "fetch", return_value=mock.Mock(text=csv)):
        items = list(col.collect())
    assert [i["kind"] for i in items] == ["poc", "poc"]
    assert items[0]["detail"].endswith("· doğrulanmış") and "doğrulanmış" not in items[1]["detail"]


def test_demote_exploitdb_migration(conn):
    cve = "CVE-2010-0001"
    db.add_evidence(conn, cve, "exploitdb", "weaponized", "https://www.exploit-db.com/exploits/1", "EDB-1: Foo")
    db.add_evidence(conn, "CVE-2010-0002", "nuclei", "weaponized", "https://n/1", "Nuclei şablonu: X (high)")
    recompute(conn, {cve, "CVE-2010-0002"}, emit_events=False)
    conn.execute("DELETE FROM feed_items WHERE source = 'heimdal' AND item_key = 'edb-poc:1'")
    db._demote_exploitdb(conn)
    assert conn.execute("SELECT e_level FROM vulns WHERE cve_id = ?", (cve,)).fetchone()[0] == 1
    ev = conn.execute("SELECT kind, detail FROM evidence WHERE cve_id = ?", (cve,)).fetchone()
    assert tuple(ev) == ("poc", "EDB-1: Foo · doğrulanmış")
    events = conn.execute("SELECT kind, notified FROM events WHERE cve_id = ?", (cve,)).fetchall()
    assert [tuple(e) for e in events] == [("drop", 1)]                 # iz kalır, bildirim gitmez
    nuc = conn.execute("SELECT detail FROM evidence WHERE source = 'nuclei'").fetchone()[0]
    assert nuc == "Nuclei tarama şablonu (toplu tespit; sömürü kodu içermeyebilir): X (high)"
    assert conn.execute("SELECT e_level FROM vulns WHERE cve_id = 'CVE-2010-0002'").fetchone()[0] == 2
    db._demote_exploitdb(conn)                                         # ikinci kez iş yapmaz
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1


# --- PoC güven analizi kuyruğu: yalnız GitHub'a dayanan ve yüksek EPSS'li depolar önce ---

def test_poctrust_queue_priority(conn):
    from collectors.poctrust import PocTrustCollector
    add = lambda cve, repo: db.add_evidence(conn, cve, "poc_github", "poc", f"https://github.com/{repo}", "PoC")
    add("CVE-2026-0001", "a/new-but-backed")                                # KEV de var: son
    db.add_evidence(conn, "CVE-2026-0001", "cisa_kev", "active", "k", "KEV")
    add("CVE-2026-0002", "b/only-github-low-epss")
    add("CVE-2026-0003", "c/only-github-high-epss")
    conn.execute("UPDATE vulns SET epss = 0.9 WHERE cve_id = 'CVE-2026-0003'")
    conn.execute("UPDATE vulns SET epss = 0.01 WHERE cve_id = 'CVE-2026-0002'")
    conn.execute("UPDATE vulns SET epss = 0.99 WHERE cve_id = 'CVE-2026-0001'")
    q = PocTrustCollector().queue(conn, 10)
    assert [r for r, _ in q] == ["https://github.com/c/only-github-high-epss",
                                 "https://github.com/b/only-github-low-epss",
                                 "https://github.com/a/new-but-backed"]


def test_detail_marks_unanalyzed_repo(conn):
    from fastapi.testclient import TestClient
    import api.app as appmod
    cve = "CVE-2026-0004"
    db.add_evidence(conn, cve, "poc_github", "poc", "https://github.com/a/done", "PoC")
    db.add_evidence(conn, cve, "poc_github", "poc", "https://github.com/a/todo", "PoC")
    db.add_evidence(conn, cve, "exploitdb", "poc", "https://www.exploit-db.com/exploits/9", "EDB-9")
    conn.execute("INSERT INTO poc_repos(url, cve_id, verdict, analyzed_at) VALUES"
                 " ('https://github.com/a/done', ?, 'belirsiz', '2026-12-20T00:00:00Z')", (cve,))
    conn.commit()
    ev = {e["url"]: e.get("unanalyzed") for e in TestClient(appmod.app).get(f"/api/vulns/{cve}").json()["evidence"]}
    assert ev == {"https://github.com/a/done": False, "https://github.com/a/todo": True,
                  "https://www.exploit-db.com/exploits/9": None}


# --- yalnızca derleyiciye dayanan E3 ---

def test_e3_basis_and_urgent_sort(conn):
    from fastapi.testclient import TestClient
    import api.app as appmod
    db.add_evidence(conn, "CVE-2026-0010", "vulncheck_kev", "active", "v", "VulnCheck KEV")
    db.add_evidence(conn, "CVE-2026-0011", "vulncheck_kev", "active", "v", "VulnCheck KEV")
    db.add_evidence(conn, "CVE-2026-0011", "cisa_kev", "active", "k", "KEV")
    recompute(conn, {"CVE-2026-0010", "CVE-2026-0011"}, emit_events=False)
    conn.execute("UPDATE vulns SET last_change = CASE cve_id WHEN 'CVE-2026-0010' THEN '2026-12-20T10:00:00Z'"
                 " ELSE '2026-12-19T10:00:00Z' END")
    conn.commit()
    basis = dict(conn.execute("SELECT cve_id, e3_basis FROM vulns").fetchall())
    assert basis == {"CVE-2026-0010": "VulnCheck", "CVE-2026-0011": None}
    c = TestClient(appmod.app)
    changed = [i["cve_id"] for i in c.get("/api/vulns?levels=3&sort=changed").json()["items"]]
    urgent = c.get("/api/vulns?levels=3&sort=urgent").json()["items"]
    assert changed == ["CVE-2026-0010", "CVE-2026-0011"]
    assert [i["cve_id"] for i in urgent] == ["CVE-2026-0011", "CVE-2026-0010"]
    assert urgent[1]["e3_basis"] == "VulnCheck"
    # CISA eklenince derleyici notu kalkar
    db.add_evidence(conn, "CVE-2026-0010", "cisa_kev", "active", "k", "KEV")
    recompute(conn, {"CVE-2026-0010"}, emit_events=False)
    assert conn.execute("SELECT e3_basis FROM vulns WHERE cve_id = 'CVE-2026-0010'").fetchone()[0] is None


# --- Linux yama durumu: geçici hatalar kaynağı "uyarı"ya düşürmez, tek dağıtımın kesintisi diğerlerini silmez ---

def _e3(conn, n):
    cves = [f"CVE-2026-{7000 + i}" for i in range(n)]
    for c in cves:
        db.add_evidence(conn, c, "cisa_kev", "active", "k")
    recompute(conn, set(cves), emit_events=False)
    return cves


def _state(conn):
    return tuple(conn.execute("SELECT status, message FROM source_state WHERE source = 'patchstatus'").fetchone())


def test_patchstatus_few_failures_stay_ok(conn, monkeypatch):
    from collectors import patchstatus
    cves = _e3(conn, 50)
    ok = {"redhat": ("fixed", [], None), "ubuntu": ("fixed", [], None), "debian": ("fixed", [], None)}
    monkeypatch.setattr(patchstatus, "check", lambda c: {"ubuntu": ok["ubuntu"]} if c == cves[0] else ok)
    patchstatus.PatchStatusCollector().run(conn)
    assert _state(conn) == ("ok", "49 CVE kontrol edildi · 1 CVE okunamadı (Red Hat 1, Debian 1), sonraki turda yeniden denenecek")
    assert patchstatus.PatchStatusCollector().due(conn) == [cves[0]]          # eksik olan sonraki turda


def test_patchstatus_one_distro_down_keeps_others(conn, monkeypatch):
    from collectors import patchstatus
    _e3(conn, 10)
    monkeypatch.setattr(patchstatus, "check", lambda c: {"ubuntu": ("fixed", [], None), "debian": ("pending", [], None)})
    patchstatus.PatchStatusCollector().run(conn)
    status, msg = _state(conn)
    assert status == "warn" and "Red Hat 10" in msg
    assert conn.execute("SELECT COUNT(*) FROM context WHERE kind = 'patch_status'").fetchone()[0] == 20


def test_patchstatus_network_down_is_error(conn, monkeypatch):
    from collectors import patchstatus
    _e3(conn, 3)
    monkeypatch.setattr(patchstatus, "check", lambda c: {})
    assert patchstatus.PatchStatusCollector().run(conn)["status"] == "error"


def test_patchstatus_retries_transient(monkeypatch):
    import requests
    from collectors import patchstatus
    monkeypatch.setattr(patchstatus, "RETRY_DELAY", 0)
    calls = []

    def get(url, **kw):
        calls.append(url)
        if len(calls) == 1:
            raise requests.ConnectionError("reset")
        return mock.Mock(json=lambda: {"ok": 1})
    monkeypatch.setattr(patchstatus.http, "get", get)
    assert patchstatus._get_json("https://x") == {"ok": 1} and len(calls) == 2
    e403 = requests.HTTPError("forbidden")
    e403.response = mock.Mock(status_code=403)
    calls.clear()
    monkeypatch.setattr(patchstatus.http, "get", lambda url, **kw: calls.append(url) or (_ for _ in ()).throw(e403))
    with pytest.raises(requests.HTTPError):
        patchstatus._get_json("https://x")
    assert len(calls) == 1                                                  # kalıcı hata tekrar denenmez
