"""Sayfaların başlık etiketleri (paylaşım önizlemesi), erişilebilir adları ve sunucunun sayfa yanıtı."""
import re
import struct
from html.parser import HTMLParser
from pathlib import Path

import pytest

WEB = Path(__file__).resolve().parent.parent / "web"
PAGES = {"/": "index.html", "/index.html": "index.html", "/istatistik.html": "istatistik.html", "/nasil.html": "nasil.html"}


@pytest.fixture
def client(monkeypatch):
    pytest.importorskip("httpx2")
    from fastapi.testclient import TestClient

    import api.app as appmod
    site = {"url": "https://heimdal.example.com"}
    monkeypatch.setattr(appmod.telegram, "site_url", lambda: site["url"])
    c = TestClient(appmod.app)
    c.site = site
    return c


def _meta(html: str) -> dict:
    return dict(re.findall(r'<meta (?:property|name)="([^"]+)" content="([^"]*)">', html))


@pytest.mark.parametrize("path", PAGES)
def test_share_preview_has_absolute_image(client, path):
    r = client.get(path)
    m = _meta(r.text)
    assert r.status_code == 200 and r.headers["content-type"] == "text/html; charset=utf-8"
    assert m["og:image"] == "https://heimdal.example.com/paylasim.png"
    assert m["og:title"] == re.search("<title>(.*?)</title>", r.text).group(1)
    assert m["og:description"] == m["description"] != ""
    assert m["twitter:card"] == "summary_large_image"
    assert r.text.replace("https://heimdal.example.com/paylasim.png", "/paylasim.png") == (WEB / PAGES[path]).read_text("utf-8")


def test_share_image_matches_declared_size(client):
    r = client.get("/paylasim.png")
    assert r.headers["content-type"] == "image/png" and len(r.content) < 300_000
    m = _meta(client.get("/").text)
    assert struct.unpack(">II", r.content[16:24]) == (int(m["og:image:width"]), int(m["og:image:height"])) == (1200, 630)


def test_page_without_known_address_and_escaping(client):
    client.site["url"] = None
    assert _meta(client.get("/").text)["og:image"] == "/paylasim.png"
    client.site["url"] = 'https://x"><script>'
    assert "<script>" not in client.get("/").text


def test_page_revalidation(client):
    first = client.get("/")
    tag = first.headers["etag"]
    assert first.headers["cache-control"] == "no-cache"
    for value in (tag, f"W/{tag}", f'"eski", {tag}'):        # Caddy sıkıştırınca etiketi zayıflatabilir
        r = client.get("/", headers={"If-None-Match": value})
        assert r.status_code == 304 and not r.content and r.headers["etag"] == tag, value
        assert r.headers["cache-control"] == "no-cache"
    assert client.get("/", headers={"If-None-Match": '"eski"'}).status_code == 200
    client.site["url"] = "https://yeni.example.com"           # adres değişince eski kopya kullanılmaz
    assert client.get("/", headers={"If-None-Match": tag}).status_code == 200
    head = client.head("/")
    assert head.status_code == 200 and not head.content


class _Controls(HTMLParser):
    """Adı olmayan giriş alanlarını toplar: ne aria-label ne de saran <label> var."""

    def __init__(self):
        super().__init__()
        self.label, self.unnamed, self.seen = 0, [], 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.label += tag == "label"
        if tag in ("input", "select", "textarea"):
            self.seen += 1
            if not self.label and not a.get("aria-label"):
                self.unnamed.append(a.get("id"))

    def handle_endtag(self, tag):
        self.label -= tag == "label"


def test_every_filter_has_an_accessible_name():
    p = _Controls()
    p.feed((WEB / "index.html").read_text("utf-8"))
    assert p.seen > 15 and p.unnamed == []
