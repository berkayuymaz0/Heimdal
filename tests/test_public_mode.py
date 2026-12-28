"""Herkese açık modda yönetim uç noktaları tanımlı olmamalı."""
import base64
import importlib

import pytest

pytest.importorskip("httpx2")
from fastapi.testclient import TestClient  # noqa: E402

K = base64.urlsafe_b64encode(b"\x04" + b"k" * 64).rstrip(b"=").decode()
AU = base64.urlsafe_b64encode(b"a" * 16).rstrip(b"=").decode()


def _load(monkeypatch, tmp_path, **env):
    monkeypatch.setenv("HEIMDAL_SCANNER", "0")
    monkeypatch.delenv("RAILWAY_ENVIRONMENT", raising=False)
    monkeypatch.delenv("RAILWAY_ENVIRONMENT_NAME", raising=False)
    monkeypatch.delenv("HEIMDAL_PUBLIC", raising=False)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    from core import db
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    import api.app as appmod
    return importlib.reload(appmod)


@pytest.mark.parametrize("env", [{"HEIMDAL_PUBLIC": "1"}, {"RAILWAY_ENVIRONMENT": "production"}])
def test_public_hides_admin(monkeypatch, tmp_path, env):
    m = _load(monkeypatch, tmp_path, **env)
    c = TestClient(m.app)
    cfg = c.get("/api/config").json()
    assert {k: cfg[k] for k in ("public", "manual_scan", "settings")} == {"public": True, "manual_scan": False,
                                                                          "settings": False}
    for method, path in [("get", "/api/settings"), ("put", "/api/settings/GITHUB_TOKEN"),
                         ("delete", "/api/settings/GITHUB_TOKEN"), ("post", "/api/settings/GITHUB_TOKEN/test"),
                         ("post", "/api/scan")]:
        r = getattr(c, method)(path, **({"json": {"value": "x"}} if method in ("put", "post") else {}))
        assert r.status_code in (404, 405), (method, path, r.status_code)
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert c.get(path).status_code == 404
    assert c.get("/api/scan").status_code == 200


@pytest.mark.parametrize("railway", [False, True])
@pytest.mark.parametrize("value,expected", [
    (None, None), ("", None), ("  ", None), ('""', None), ('" "', None), ("' '", None),
    ("0", False), (" 0 ", False), ('"0"', False), ('" 0 "', False), ("1", True), ('" 1 "', True), ("true", True),
    ("off", None), ("no", None), ("false", None), ("2", None), ("00", None), ("acik", None)])
def test_public_setting_values(monkeypatch, tmp_path, value, expected, railway):
    """Railway'de yalnızca 0 kapatır, başka yerde yalnızca 1 (true/yes/on) açar. Boş ya da tanınmayan değer (None) kurulumun
    varsayılanını değiştirmez: Railway'de bir yazım hatası yönetim uçlarını dışarıya açmaz."""
    env = {} if value is None else {"HEIMDAL_PUBLIC": value}
    m = _load(monkeypatch, tmp_path, **env, **({"RAILWAY_ENVIRONMENT": "production"} if railway else {}))
    public = railway if expected is None else expected
    c = TestClient(m.app)
    assert c.get("/api/config").json()["public"] is public
    assert (c.get("/api/settings").status_code == 404) is public


@pytest.mark.parametrize("railway", [False, True])
def test_unknown_public_value_is_logged_once(monkeypatch, tmp_path, caplog, railway):
    from core import settings
    monkeypatch.setattr(settings, "_public_warned", False)
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "e" * 36)
    env = {"RAILWAY_ENVIRONMENT": "production"} if railway else {}
    for value in ("", "0", "1", "true", '" 1 "'):
        _load(monkeypatch, tmp_path, HEIMDAL_PUBLIC=value, **env)
    assert "HEIMDAL_PUBLIC" not in caplog.text
    _load(monkeypatch, tmp_path, HEIMDAL_PUBLIC="kapat-ghp_x", **env)
    assert settings.public_mode() is railway and settings.public_mode() is railway
    assert caplog.text.count("HEIMDAL_PUBLIC") == 1 and ("mod açık" if railway else "mod kapalı") in caplog.text
    assert "ghp_" not in caplog.text and "GITHUB_TOKEN" not in caplog.text       # değer yanlış yapıştırılmış bir token olabilir


def test_public_subscription_cap(monkeypatch, tmp_path):
    m = _load(monkeypatch, tmp_path, HEIMDAL_PUBLIC="1", HEIMDAL_MAX_SUBSCRIPTIONS="1")
    c = TestClient(m.app)
    sub = lambda n: {"subscription": {"endpoint": f"https://fcm.googleapis.com/fcm/send/{n}",
                                      "keys": {"p256dh": K, "auth": AU}}}
    assert c.post("/api/push/subscribe", json=sub(1)).status_code == 200
    assert c.post("/api/push/subscribe", json=sub(1)).status_code == 200  # mevcut abonelik güncellenebilir
    assert c.post("/api/push/subscribe", json=sub(2)).status_code == 503


def test_local_mode_keeps_admin(monkeypatch, tmp_path):
    m = _load(monkeypatch, tmp_path, HEIMDAL_PUBLIC="0")
    c = TestClient(m.app)
    assert c.get("/api/config").json()["settings"] is True
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert c.get(path).status_code == 404
    assert c.get("/api/settings").status_code in (200, 403)


def _local_client(m):
    return TestClient(m.app, base_url="http://localhost", client=("127.0.0.1", 5555))


@pytest.mark.parametrize("header", ["X-Real-IP", "X-Forwarded-For", "Forwarded", "Via"])
def test_settings_refuse_proxied_requests(monkeypatch, tmp_path, header):
    """Host'u localhost'a çeviren (varsayılan nginx) ters vekilin eklediği başlık, isteğin dışarıdan geldiğini gösterir."""
    c = _local_client(_load(monkeypatch, tmp_path, HEIMDAL_PUBLIC="0"))
    assert c.get("/api/settings").status_code == 200
    assert c.get("/api/settings", headers={header: "127.0.0.1"}).status_code == 403
    assert c.post("/api/scan", headers={header: "127.0.0.1"}).status_code == 403


@pytest.mark.parametrize("public", ["0", "1"])
def test_list_limits(monkeypatch, tmp_path, public):
    c = TestClient(_load(monkeypatch, tmp_path, HEIMDAL_PUBLIC=public).app)
    assert c.get("/api/vulns?offset=99999999999999999999").status_code == 422
    assert c.get("/api/vulns?offset=1000001").status_code == 422
    assert c.get("/api/vulns?offset=1000000").status_code == 200
    for url, detail in (("/api/vulns?limit=0", "limit en az 1 olmalı"), ("/api/vulns?limit=501", "limit en çok 500 olabilir"),
                        ("/api/vulns?offset=-1", "offset en az 0 olmalı"), ("/api/vulns?offset=1000001", "offset en çok 1000000 olabilir"),
                        ("/api/vulns?offset=abc", "offset bir tam sayı olmalı"), ("/api/vulns?limit=1.5", "limit bir tam sayı olmalı"),
                        ("/api/vulns?offset=" + "9" * 5000, "offset"), ("/api/stats/series?days=6", "days en az 7 olmalı"),
                        ("/api/facets/vendors?limit=101", "limit en çok 100 olabilir"), ("/api/events?limit=x&a=1", "limit bir tam sayı olmalı"),
                        ("/api/vulns?limit=0&offset=-1", "limit en az 1 olmalı; offset en az 0 olmalı")):
        r = c.get(url)
        assert r.status_code == 422 and r.json()["detail"].startswith(detail) and len(r.text) < 200, url
    for path in ("/api/vulns", "/api/facets/vendors"):
        r = c.get(path, params={"q": "a" * 50001})
        assert r.status_code == 422 and "200 karakter" in r.json()["detail"], path
    r = c.get("/api/vulns", params={"sources": ",".join(f"x{i}" for i in range(400))})
    assert r.status_code == 422 and "kaynak" in r.json()["detail"]


def test_vendor_facet_escapes_wildcards(monkeypatch, tmp_path):
    m = _load(monkeypatch, tmp_path, HEIMDAL_PUBLIC="1")
    from core import db
    conn = db.connect()
    for cve, vendor in (("CVE-2026-0001", "a_b"), ("CVE-2026-0002", "axb")):
        db.ensure_vuln(conn, cve)
        conn.execute("UPDATE vulns SET vendor = ?, e_level = 1 WHERE cve_id = ?", (vendor, cve))
    conn.commit()
    conn.close()
    assert [v["vendor"] for v in TestClient(m.app).get("/api/facets/vendors?q=a_b").json()] == ["a_b"]


def test_cache_key_uses_only_known_params(monkeypatch, tmp_path):
    m = _load(monkeypatch, tmp_path, HEIMDAL_PUBLIC="1")
    c = TestClient(m.app)
    hit = lambda url: c.get(url).headers["X-Cache"]
    assert hit("/api/vulns?limit=5&levels=3") == "MISS"
    assert hit("/api/vulns?levels=3&limit=5") == "HIT"                       # sıra önemsiz
    assert hit("/api/vulns?levels=3&limit=5&cb=123") == "HIT"                # bilinmeyen parametre delmez
    assert hit("/api/vulns?levels=3&limit=6") == "MISS"
    assert hit("/api/vulns?levels=2&limit=5") == "MISS"
    assert hit("/api/stats?x=1") == "MISS" and hit("/api/stats?x=2") == "HIT"
    # Yinelenen parametrede uç nokta da anahtar da sonuncuyu kullanır
    assert c.get("/api/vulns?levels=3&levels=1").json()["levels"] == [1]
    assert c.get("/api/vulns?levels=1&levels=3").json()["levels"] == [3]


def test_cached_params_match_endpoints(monkeypatch, tmp_path):
    """Önbelleğe alınan uca eklenen her parametre anahtara da girmeli; girmezse yanlış yanıt döner."""
    from api.routes import stats, system, vulns
    m = _load(monkeypatch, tmp_path, HEIMDAL_PUBLIC="1")
    seen = {}
    for module in (stats, system, vulns):
        for r in module.router.routes:
            if r.path in m.CACHED_PARAMS and "GET" in r.methods:
                seen[r.path] = {p.alias for p in r.dependant.query_params}
    assert seen.keys() == m.CACHED_PARAMS.keys()
    for path, params in seen.items():
        assert params <= set(m.CACHED_PARAMS[path]), path


SECRET = "HTTPSConnectionPool(host='10.1.2.3'): /srv/heimdal/data"


@pytest.mark.parametrize("public", [True, False])
def test_error_text_only_for_owner(monkeypatch, tmp_path, public):
    m = _load(monkeypatch, tmp_path, HEIMDAL_PUBLIC="1" if public else "0")
    from core import db, telegram
    conn = db.connect()
    db.set_source_state(conn, "epss", "error", message=SECRET)
    db.set_source_state(conn, "nvd", "warn", message="3 öğe okunamadı")
    db.ensure_vuln(conn, "CVE-2026-0001")
    conn.execute("INSERT INTO poc_repos(url, cve_id, verdict, reasons, error) VALUES"
                 " ('https://github.com/a/b', 'CVE-2026-0001', 'belirsiz', '[]', ?)", (SECRET,))
    conn.commit()
    conn.close()
    monkeypatch.setenv("HEIMDAL_SCANNER", "1")            # sağlık, motorun sorunlarını da göstersin (motor başlatılmaz)
    m.scanner.consecutive_failures = 3
    m.scanner.last_error = m.scanner.backup_error = SECRET
    m.scanner.last_results = [{"source": "epss", "status": "error", "error": SECRET}, {"source": "nvd", "status": "ok"}]
    monkeypatch.setattr(telegram, "configured", lambda: True)
    monkeypatch.setattr(telegram, "last_error", SECRET)
    c = TestClient(m.app)
    health = c.get("/api/health")
    assert health.status_code == 503 and "art arda 3 tarama başarısız" in health.json()["problems"][0]
    hidden = "ayrıntı sunucu günlüğünde"
    for path in ("/api/health", "/api/sources", "/api/scan", "/api/vulns/CVE-2026-0001"):
        text = c.get(path).text
        assert (SECRET not in text and hidden in text) if public else (SECRET in text and hidden not in text), path
    states = {s["source"]: s.get("message") for s in c.get("/api/sources").json()}
    assert states["nvd"] == "3 öğe okunamadı"             # kendi yazdığımız uyarı herkese açık kalır
    assert m.scanner.last_results[0]["error"] == SECRET   # gizleme motorun durumunu değiştirmez
    assert SECRET in str(m.health_state())                # sahibinin Telegram durum mesajı ayrıntılı kalır


def test_no_error_no_placeholder(monkeypatch, tmp_path):
    body = TestClient(_load(monkeypatch, tmp_path, HEIMDAL_PUBLIC="1").app).get("/api/health").json()
    assert body["last_error"] is None and body["backup_error"] is None
