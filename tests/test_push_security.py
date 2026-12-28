"""Push uçlarının sertleştirilmesi: adres denetimi (SSRF), abonelik biçimi, yönlendirme ve istek gövdesi sınırı."""
import asyncio
import base64
import json
from http.client import HTTPMessage
from types import SimpleNamespace

import pytest
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from requests.adapters import BaseAdapter

pytest.importorskip("httpx2")
from fastapi.testclient import TestClient  # noqa: E402

from core import db, notifier  # noqa: E402
from tests.test_public_mode import _load  # noqa: E402

K = base64.urlsafe_b64encode(b"\x04" + b"k" * 64).rstrip(b"=").decode()
AU = base64.urlsafe_b64encode(b"a" * 16).rstrip(b"=").decode()
OK = "https://fcm.googleapis.com/fcm/send/1"


def _sub(endpoint=OK, p256dh=K, auth=AU):
    return {"endpoint": endpoint, "keys": {"p256dh": p256dh, "auth": auth}}


# ---------------- adres ----------------

@pytest.mark.parametrize("url", [
    "https://evil.example\\.push.apple.com/x", "https://169.254.169.254\\.push.apple.com/latest",
    "https://web.push.apple.com /x", "https://web.push.apple.com\t/x", "https://evil.example#.push.apple.com",
    "http://fcm.googleapis.com/x", "https://fcm.googleapis.com:8443/x", "https://a@fcm.googleapis.com/x",
    "https://evil.example%5c.push.apple.com/x", "https://evil.example?.push.apple.com/x",
    " https://web.push.apple.com/x", "https://web.push.apple.com/x\n", "https://web.push.apple.com/\x7f",
    "https://web.push.apple.com/\ud800", "https://web.push.apple.com/\u00a0x", "https://ⅇvil.push.apple.com/x",
    "https://[::1].push.apple.com/x", "https://[::1", "", None, [OK],
    "https://.push.apple.com/", "https://a..push.apple.com/", "https://..notify.windows.com/x"])
def test_bad_endpoints_rejected(url):
    assert not notifier.allowed_endpoint(url)


def test_good_endpoint():
    assert notifier.allowed_endpoint(OK)


@pytest.mark.parametrize("url", [
    "https://fcm.googleapis.com/fcm/send/dQw4w9WgXcQ:APA91bH_x-Yz0~a%3Ab=",
    "https://fcm.googleapis.com/wp/dQw4w9WgXcQ:APA91bGk-3_x",
    "https://android.googleapis.com/gcm/send/dQw4w9WgXcQ:APA91bGk",
    "https://updates.push.services.mozilla.com/wpush/v2/gAAAAABl-Zk_x9%3D%3D",
    "https://updates.push.services.mozilla.com/wpush/v2/gAAAAABl-Zk_x9==",
    "https://web.push.apple.com/QGuQyavXutnMH8:x~y_z-A",
    "https://api.push.apple.com/3/device/abc",
    "https://wns2-db5p.notify.windows.com/w/?token=BQYAAAD%2bx%2f7Q%3d%3d&a=b~c:d",
])
def test_browser_endpoint_formats_accepted(url):
    assert notifier.valid_subscription(_sub(url)) == (url, K, AU)


# ---------------- abonelik biçimi ----------------

@pytest.mark.parametrize("sub", [
    {"endpoint": [OK], "keys": {"p256dh": K, "auth": AU}}, {"endpoint": OK, "keys": {"p256dh": {}, "auth": AU}},
    {"endpoint": OK, "keys": {"p256dh": "!!!", "auth": AU}}, {"endpoint": OK, "keys": {"p256dh": K, "auth": "YQ"}},
    {"endpoint": OK + "x" * 3000, "keys": {"p256dh": K, "auth": AU}}, {"endpoint": OK, "keys": 5},
    {"endpoint": OK}, {}, None, [OK], _sub(p256dh=None), _sub(auth=7), _sub(p256dh=K + "\n"), _sub(auth="é" * 22),
    _sub(p256dh=K + "AAAA"), _sub(auth=AU[:-1]), _sub(p256dh="A" * 87)])   # sonuncusu 65 bayt ama 0x04 ile başlamıyor
def test_malformed_subscription(sub):
    with pytest.raises(ValueError):
        notifier.valid_subscription(sub)


def test_keys_accepted_with_and_without_padding():
    assert notifier.valid_subscription(_sub(p256dh=K + "=", auth=AU + "==")) == (OK, K, AU)
    assert notifier.valid_subscription(_sub()) == (OK, K, AU)
    p, a = b"\x04" + b"\xfb\xff" * 32, b"\xfb\xff" * 8            # base64url'e özgü '-' ve '_'
    enc = [base64.urlsafe_b64encode(x).decode() for x in (p, a)]
    assert "-" in enc[0] and "_" in enc[0]
    assert notifier.valid_subscription(_sub(p256dh=enc[0], auth=enc[1]))[1:] == tuple(x.rstrip("=") for x in enc)


# ---------------- gönderim ----------------

class FakePushService(BaseAdapter):
    """Ağ yerine geçer; istenen durum kodunu döner ve istekleri kaydeder."""

    def __init__(self, status, headers=None, body=b""):
        super().__init__()
        self.status, self.headers, self.body, self.calls = status, headers or {}, body, []

    def send(self, request, **kw):
        self.calls.append(request.url)
        r = requests.Response()
        r.status_code, r.url, r.request, r._content = self.status, request.url, request, self.body
        r.headers.update(self.headers)
        return r

    def close(self):
        pass


@pytest.fixture
def push_service(tmp_path, monkeypatch):
    """Gerçek webpush akışı, sahte taşıma katmanı ve geçici VAPID anahtarı."""
    monkeypatch.setattr(notifier, "KEY_PATH", tmp_path / "vapid.pem")
    notifier._vapid()

    def make(status, headers=None, body=b""):
        fake = FakePushService(status, headers, body)
        monkeypatch.setattr(notifier._PUSH_SESSION, "adapters", {"https://": fake, "http://": fake})
        return fake
    return make


def _real_key() -> str:
    raw = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return base64.urlsafe_b64encode(raw).decode()                 # dolgulu: eski kayıtlar böyle olabilir


def _store(conn, endpoint, p256dh, auth, fail_count=0):
    conn.execute("INSERT INTO push_subscriptions(endpoint, p256dh, auth, min_level, created, fail_count)"
                 " VALUES (?, ?, ?, 1, 'x', ?)", (endpoint, p256dh, auth, fail_count))
    conn.commit()


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_push_does_not_follow_redirects(push_service, status):
    fake = push_service(status, {"Location": "http://169.254.169.254/latest"})
    row = {"endpoint": OK, "p256dh": _real_key(), "auth": AU}
    assert notifier._push(row, {"title": "t"}) == (False, status)
    assert fake.calls == [OK]


def test_push_url_reaches_service_unchanged(push_service):
    fake = push_service(201)
    url = "https://wns2-db5p.notify.windows.com/w/?token=BQYAAAD%2Bx%3D%3D&a=b~c:d"
    assert notifier._push({"endpoint": url, "p256dh": _real_key(), "auth": AU}, {"title": "t"}) == (True, None)
    assert fake.calls == [url]


def test_push_session_keeps_no_cookies(push_service):
    """Bir push servisinin çerezi sonraki gönderimlere eklenmez (aboneleri birbirine bağlardı)."""
    fake, sent = push_service(201), []
    plain = fake.send

    def send(request, **kw):
        sent.append(request.headers.get("Cookie"))
        r = plain(request, **kw)
        msg = HTTPMessage()
        msg["Set-Cookie"] = "iz=1; Path=/"
        r.raw = SimpleNamespace(_original_response=SimpleNamespace(msg=msg))
        return r
    fake.send = send
    for _ in range(2):
        assert notifier._push({"endpoint": OK, "p256dh": _real_key(), "auth": AU}, {"title": "t"}) == (True, None)
    assert sent == [None, None] and len(notifier._PUSH_SESSION.cookies) == 0


def test_dispatch_survives_invalid_stored_rows(push_service):
    fake = push_service(201)
    conn = db.connect()
    db.ensure_vuln(conn, "CVE-2026-0001")
    conn.execute("INSERT INTO events(cve_id, old_level, new_level, at) VALUES ('CVE-2026-0001', 1, 3, ?)", (db.now(),))
    base = "https://fcm.googleapis.com/fcm/send/"
    _store(conn, "https://evil.example\\.push.apple.com/x", K, AU)       # servis değil: isteksiz silinir
    _store(conn, base + "bozuk", "!!!", AU)
    _store(conn, base + "kisa", _real_key(), "YQ")
    _store(conn, base + "egri-disi", K, AU)                              # biçim doğru, nokta eğri üzerinde değil
    _store(conn, base + "x" * 3000, _real_key(), AU)
    _store(conn, base + "besinci", b"\xff\x00", AU, fail_count=notifier.MAX_FAILS - 1)
    _store(conn, base + "saglam", _real_key(), AU)
    r = notifier.dispatch(conn)
    assert r["subscribers"] == 7 and r["sent"] == 1
    assert fake.calls == [base + "saglam"]
    left = dict(conn.execute("SELECT endpoint, fail_count FROM push_subscriptions").fetchall())
    assert left == {base + "bozuk": 1, base + "kisa": 1, base + "egri-disi": 1, base + "x" * 3000: 1,
                    base + "saglam": 0}


# ---------------- uçlar ----------------

@pytest.fixture(params=["0", "1"], ids=["yerel", "herkese-acik"])
def mod(request, monkeypatch, tmp_path):
    return _load(monkeypatch, tmp_path, HEIMDAL_PUBLIC=request.param)


def _count():
    conn = db.connect()
    try:
        return conn.execute("SELECT COUNT(*) FROM push_subscriptions").fetchone()[0]
    finally:
        conn.close()


@pytest.mark.parametrize("sub", [
    _sub([OK]), _sub({"a": 1}), _sub(None), _sub(p256dh={}), _sub(auth=[1]), _sub(OK + "\ud800"),
    _sub("https://evil.example\\.push.apple.com/x"), {"endpoint": OK, "keys": 5}, {}])
def test_subscribe_malformed_is_400_not_500(mod, sub):
    c = TestClient(mod.app, raise_server_exceptions=False)
    r = c.post("/api/push/subscribe", content=json.dumps({"subscription": sub}),
               headers={"Content-Type": "application/json"})
    assert r.status_code == 400, r.text
    assert _count() == 0


@pytest.mark.parametrize("path,body", [
    ("/api/push/subscribe", '{"subscription": NaN}'), ("/api/push/subscribe", '{"subscription": "\\ud800"}'),
    ("/api/push/test", '{"endpoint": NaN}'), ("/api/push/test", '{"endpoint": "\\ud800"}'),
    ("/api/push/unsubscribe", '{"endpoint": [NaN]}'), ("/api/push/unsubscribe", '{"endpoint": "\\ud800"}'),
    ("/api/push/unsubscribe", "[" * 15000)])
def test_push_bodies_never_500(mod, path, body):
    r = TestClient(mod.app, raise_server_exceptions=False).post(path, content=body,
                                                               headers={"Content-Type": "application/json"})
    assert 400 <= r.status_code < 500, r.text


# ---------------- gövde sınırı ----------------

BIG = b"x" * (17 * 1024)


@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "DELETE", "PATCH"])
def test_body_limit_413(mod, method):
    r = TestClient(mod.app).request(method, "/api/push/subscribe", content=BIG)
    assert r.status_code == 413 and r.json() == {"detail": "İstek çok büyük"}
    assert r.headers["X-Content-Type-Options"] == "nosniff"


def test_body_limit_413_streamed(mod):
    r = TestClient(mod.app).post("/api/push/subscribe", content=(BIG[i:i + 1024] for i in range(0, len(BIG), 1024)),
                                 headers={"Content-Type": "application/json"})
    assert "content-length" not in r.request.headers
    assert r.status_code == 413 and r.json() == {"detail": "İstek çok büyük"}


def test_body_limit_applies_to_cached_get(mod):
    c = TestClient(mod.app)
    assert c.get("/api/stats").status_code == 200 and c.get("/api/stats").headers["X-Cache"] == "HIT"
    assert c.request("GET", "/api/stats", content=BIG).status_code == 413


def test_body_at_limit_accepted(mod):
    body = json.dumps({"subscription": _sub(), "min_level": 3}).encode()
    body += b" " * (mod.MAX_BODY - len(body))
    c, h = TestClient(mod.app), {"Content-Type": "application/json"}
    assert mod.MAX_BODY == 16 * 1024
    assert c.post("/api/push/subscribe", content=body, headers=h).status_code == 200
    assert c.post("/api/push/subscribe", content=iter([body]), headers=h).status_code == 200
    assert c.post("/api/push/subscribe", content=iter([body, b" "]), headers=h).status_code == 413
    assert _count() == 1


def test_body_limit_only_under_api(mod):
    assert TestClient(mod.app).request("GET", "/", content=BIG).status_code == 200


def _asgi(app, chunks, headers=(), path="/api/x", method="POST"):
    """Uygulamayı doğrudan ASGI ile çalıştırır: (gönderilen mesajlar, okunan parça sayısı)."""
    out, read = [], [0]

    async def receive():
        read[0] += 1
        i = read[0]
        return {"type": "http.request", "body": chunks[i - 1], "more_body": i < len(chunks)}

    async def send(m):
        out.append(m)
    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1",
             "method": method, "path": path, "raw_path": path.encode(), "root_path": "", "scheme": "http",
             "query_string": b"", "headers": list(headers), "client": ("127.0.0.1", 1), "server": ("localhost", 80)}
    asyncio.run(app(scope, receive, send))
    return out, read[0]


def test_streamed_body_not_read_past_limit(mod):
    out, read = _asgi(mod.app, [b"x" * 4096] * 100, [(b"content-type", b"application/json")], "/api/push/subscribe")
    assert out[0]["status"] == 413 and read == 5                   # 16 KB dolduktan sonraki ilk parça
    out, read = _asgi(mod.app, [b"x"], [(b"content-length", b"99999999")], "/api/push/subscribe")
    assert out[0]["status"] == 413 and read == 0


def test_misleading_content_length_is_still_counted(mod):
    for value in (b"5", b"abc", b"-1"):
        out, _ = _asgi(mod.app, [b"x" * 4096] * 6, [(b"content-length", value)], "/api/push/subscribe")
        assert out[0]["status"] == 413, value


def test_oversized_chunked_body_unread_by_route_is_ignored(mod):
    """Gövdeyi okumayan uç normal yanıtını verir: sınır yalnızca gerçekten okunan baytları sayar."""
    out, _ = _asgi(mod.app, [b"x" * 4096] * 100, path="/api/config", method="GET")
    assert out[0]["status"] == 200 and "public" in json.loads(b"".join(m.get("body", b"") for m in out[1:]))


def test_body_limit_does_not_break_started_response(mod):
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        more = True
        while more:
            m = await receive()
            more = m["more_body"]
            await send({"type": "http.response.body", "body": m["body"][:1], "more_body": more})

    out, read = _asgi(mod.BodyLimit(app), [b"x" * 4096] * 6)
    assert [m["type"] for m in out] == ["http.response.start"] + ["http.response.body"] * 6
    assert out[0]["status"] == 200 and out[-1]["more_body"] is False and read == 6


def test_unrelated_app_error_is_not_hidden(mod):
    async def app(scope, receive, send):
        raise RuntimeError("uygulama hatası")
    with pytest.raises(RuntimeError):
        _asgi(mod.BodyLimit(app), [b"x"])
