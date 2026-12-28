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
    assert c.get("/openapi.json").status_code == 200
    assert c.get("/api/settings").status_code in (200, 403)
