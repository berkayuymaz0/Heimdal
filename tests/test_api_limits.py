"""Liste ucunun girdi sınırları, yanıt önbelleği ve hız sınırı anahtarı."""
import re
import threading
from pathlib import Path

import pytest

from api import filters
from api.guard import RateLimiter, ResponseCache, rate_key
from collectors import ALL
from core import db
from tests.test_filters import NOW, conn, run  # noqa: F401  (conn: fikstür)

WEB = Path(__file__).resolve().parent.parent / "web"


# ---------------- süzgeç girdileri ----------------

def test_unknown_source_rejected():
    with pytest.raises(ValueError, match="kaynak"):
        filters.parse({"sources": "cisa_kev,uydurma"})
    with pytest.raises(ValueError) as e:                  # yanıt, gönderilen metni sınırsız yinelemez
        filters.parse({"sources": "x" * 5000})
    assert len(str(e.value)) < 100


def test_known_sources_cover_collectors_and_removed_ones():
    assert {c.name for c in ALL} | {"cisa_ssvc", "shadowserver", "cna_exploits", "therecord",
                                    "helpnetsecurity"} <= filters.KNOWN_SOURCES


def test_ui_source_labels_are_accepted():
    """web/index.js'teki SRC etiketleri ile API'nin kabul ettiği kaynaklar birbirinden kopmasın."""
    js = (WEB / "index.js").read_text()
    keys = set(re.findall(r"(\w+):\s*\"", re.search(r"const SRC = \{(.*?)\};", js, re.S).group(1)))
    keys -= set(re.findall(r'"([^"]+)"', re.search(r"const LABEL_ONLY = new Set\(\[(.*?)\]\)", js, re.S).group(1)))
    assert len(keys) > 25 and {"therecord", "helpnetsecurity", "cisa_ssvc"} <= keys
    assert keys <= filters.KNOWN_SOURCES
    assert set(filters.parse({"sources": ",".join(sorted(keys))}).sources) == keys
    # Arayüz LABEL_ONLY kaynaklarını süzgece almaz (cleanState): dışarıda kalanlar kanıt üretmeyen toplayıcılardır
    assert filters.KNOWN_SOURCES - keys == {"cvelist", "epss", "nvd", "patchstatus", "poc_trust", "vulnrichment", "zdi"}


def test_ui_choices_are_accepted():
    """web/index.js'teki izin listesinin her değeri sunucuda geçerli olmalı; sıralama ve CWE türleri eksiksiz olmalı."""
    block = re.search(r"const CHOICES = \{(.*?)\};", (WEB / "index.js").read_text(), re.S).group(1)
    choices = {k: re.findall(r'"([^"]+)"', v) for k, v in re.findall(r"(\w+): \[(.*?)\]", block, re.S)}
    assert set(choices) == {"date_field", "kev", "poc", "kev_due", "fast", "exposure", "cwe_type", "sort"}
    for name, values in choices.items():
        for v in values:
            assert str(getattr(filters.parse({name: v}), name)) == v
    assert set(choices["sort"]) == set(filters.SORTS) and set(choices["cwe_type"]) == set(filters.CWE_TYPES)


def test_sources_query_is_uncorrelated():
    where, _, _ = filters.build(filters.parse({"sources": "cisa_kev,euvd"}))
    assert any("v.cve_id IN (SELECT" in w for w in where)


def test_sources_query_uses_index(conn):  # noqa: F811
    where, args, _ = filters.build(filters.parse({"sources": "cisa_kev,euvd"}))
    plan = [r[3] for r in conn.execute(
        f"EXPLAIN QUERY PLAN SELECT COUNT(*) FROM vulns v WHERE {' AND '.join(where)}", args)]
    assert any("SEARCH e USING COVERING INDEX ix_evidence_source" in p for p in plan), plan
    assert not any("CORRELATED" in p for p in plan), plan


def test_all_real_sources_same_result(conn):  # noqa: F811
    """Yeni alt sorgu, eski ilişkili EXISTS sorgusuyla aynı kümeyi verir."""
    for i, source in enumerate(sorted(filters.KNOWN_SOURCES)):
        for confidence in ("high", "low"):
            cve = f"CVE-2026-{20000 + i * 2 + (confidence == 'low')}"
            db.ensure_vuln(conn, cve)
            db.add_evidence(conn, cve, source, "active", "u", confidence=confidence)

    def old(sources):
        low = [s for s in sources if s in filters.LOW_ONLY_SOURCES]
        cond = "e.confidence = 'high'" + (f" OR e.source IN ({','.join('?' * len(low))})" if low else "")
        return sorted(r[0] for r in conn.execute(
            "SELECT cve_id FROM vulns v WHERE COALESCE(v.record_status, '') != 'missing' AND EXISTS (SELECT 1 FROM"
            f" evidence e WHERE e.cve_id = v.cve_id AND e.source IN ({','.join('?' * len(sources))}) AND ({cond}))",
            [*sources, *low]))

    every = sorted(filters.KNOWN_SOURCES)
    result = run(conn, levels="3,2,1,0", sources=",".join(every))
    assert result == old(every) and len(result) > len(every)
    for source in every:
        assert run(conn, levels="3,2,1,0", sources=source) == old([source]), source


@pytest.mark.parametrize("p", [{"days": "abc"}, {"min_level": "x"}, {"days": "²"}, {"kev_due": "²"}, {"fast": "²"},
                               {"fast": "-1"}, {"days": "9" * 5000}, {"days": "0"}, {"kev_due": "0"}])
def test_number_errors_are_turkish(p):
    with pytest.raises(ValueError, match="sayı"):
        filters.parse(p)


@pytest.mark.parametrize("name", ["q", "vendor"])
def test_text_length_limit(name):
    assert getattr(filters.parse({name: "x" * 200}), name) == "x" * 200
    with pytest.raises(ValueError, match="200 karakter"):
        filters.parse({name: "x" * 201})


def test_like_escapes_wildcards(conn):  # noqa: F811
    assert filters.like("100%_a\\b") == "%100\\%\\_a\\\\b%"
    conn.execute("UPDATE vulns SET title = 'yük %50 a_b c\\d' WHERE cve_id = 'CVE-2026-0002'")
    conn.execute("UPDATE vulns SET title = 'yük 150 axb cd' WHERE cve_id = 'CVE-2026-0004'")
    assert run(conn, q="yük") == ["CVE-2026-0002", "CVE-2026-0004"]
    for q in ("%50", "a_b", "c\\d", "%"):
        assert run(conn, q=q) == ["CVE-2026-0002"], q


def test_parse_only_reads_declared_params():
    """Önbellek anahtarı PARAMS'tan üretilir: orada olmayan bir parametre sonucu değiştirememeli."""
    class Spy(dict):
        def __init__(self, *a):
            super().__init__(*a)
            self.asked = set()

        def get(self, k, d=None):
            self.asked.add(k)
            return super().get(k, d)

        def __getitem__(self, k):
            self.asked.add(k)
            return super().__getitem__(k)

    for given in ({}, {"levels": "3", "days": "7", "fast": "7"}, {"min_level": "2"}):
        spy = Spy(given)
        filters.parse(spy)
        assert spy.asked and spy.asked <= filters.PARAMS


# ---------------- önbellek ----------------

def test_cache_byte_limit_and_expiry_eviction():
    c = ResponseCache(ttl=10, max_items=500, max_bytes=100, max_item_bytes=60)
    c.put("a", b"x" * 50, now=0)
    c.put("b", b"x" * 50, now=0)
    c.put("c", b"x" * 50, now=1)
    assert c.get("a", now=2) is None and c.get("c", now=2)
    c.put("big", b"x" * 61, now=2)
    assert c.get("big", now=2) is None
    c.put("d", b"x", now=100)
    assert c.size == 1


def test_cache_size_exact_on_overwrite_and_expired_get():
    c = ResponseCache(ttl=10, max_items=2, max_bytes=100, max_item_bytes=60)
    c.put("a", b"x" * 50, now=0)
    c.put("a", b"x" * 10, now=0)
    assert c.size == 10
    c.put("a", b"x" * 61, now=0)                      # sığmayan yeni yanıt eskisini de geçersiz kılar
    assert c.size == 0 and c.get("a", now=0) is None
    c.put("a", b"x" * 5, now=0)
    assert c.get("a", now=11) is None and c.size == 0
    for k in "abc":                                   # adet sınırı da baytı düşürür
        c.put(k, b"x" * 7, now=20)
    assert c.size == 14


def test_cache_is_thread_safe():
    c = ResponseCache(ttl=60, max_items=20, max_bytes=2000, max_item_bytes=300)
    errors = []

    def work(seed):
        try:
            for i in range(2000):
                c.put((seed * i) % 37, b"x" * ((seed + i) % 320))
                c.get(i % 37)
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=work, args=(n,)) for n in range(1, 9)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert c.size == sum(len(body) for _, body in c._d.values()) <= 2000 and len(c._d) <= 20


# ---------------- hız sınırı anahtarı ----------------

def test_ipv6_prefix():
    assert rate_key("2001:db8:1:2::5") == rate_key("2001:db8:1:2:ffff::9") != rate_key("2001:db8:1:3::5")


def test_rate_key_other_addresses():
    assert rate_key("1.2.3.4") == "1.2.3.4" and rate_key("?") == "?" and rate_key("testclient") == "testclient"
    # IPv4 eşlemeli adresler tek bir /64'e düşüp birbirinin hakkını yemesin
    assert rate_key("::ffff:1.2.3.4") == "1.2.3.4" != rate_key("::ffff:1.2.3.5")
    assert rate_key("fe80::1%en0") == rate_key("fe80::2%en0")


def test_rate_key_ignores_port_and_brackets():
    """Port her bağlantıda değişir; anahtara girseydi sınıra hiç takılınmazdı."""
    assert rate_key("1.2.3.4:5678") == rate_key("1.2.3.4:9") == "1.2.3.4"
    assert rate_key("[2001:db8:1:2::5]:443") == rate_key("[2001:db8:1:2::9]:80") == rate_key("2001:db8:1:2::1") == "2001:db8:1:2::/64"
    assert rate_key("[::ffff:1.2.3.4]:443") == "1.2.3.4"


def test_varying_malformed_headers_share_one_limit(monkeypatch):
    pytest.importorskip("httpx2")
    from fastapi.testclient import TestClient
    import api.app as appmod
    monkeypatch.setattr(appmod, "PUBLIC", True)
    monkeypatch.setattr(appmod, "limiter", RateLimiter(3))
    c = TestClient(appmod.app)
    codes = [c.get("/api/config", headers={"X-Real-IP": f"uydurma-{i}"}).status_code for i in range(4)]
    assert codes == [200, 200, 200, 429]
    codes = [c.get("/api/config", headers={"X-Real-IP": f"[2001:db8::{i}]:{1000 + i}"}).status_code for i in range(1, 5)]
    assert codes == [200, 200, 200, 429]


# ---------------- herkese açık yanıtta gizlenen hata günlükte ----------------

@pytest.mark.parametrize("module,cls,target", [
    ("collectors.epss", "EpssCollector", "collectors.epss.http.get_conditional"),
    ("collectors.nvd", "NvdCollector", "collectors.nvd.http.get"),
    ("collectors.cvelist", "CveListCollector", "collectors.cvelist.CveListCollector._delta_cves"),
])
def test_collector_error_reaches_log(conn, monkeypatch, caplog, module, cls, target):  # noqa: F811
    import importlib

    def fail(*a, **kw):
        raise RuntimeError("gizli ayrıntı")

    monkeypatch.setattr(target, fail)
    res = getattr(importlib.import_module(module), cls)().run(conn)
    assert res["status"] == "error" and "gizli ayrıntı" in caplog.text


def test_repo_analysis_error_reaches_log(conn, monkeypatch, caplog):  # noqa: F811
    from collectors.poctrust import PocTrustCollector

    def fail(*a, **kw):
        raise RuntimeError("gizli ayrıntı")

    c = PocTrustCollector()
    monkeypatch.setattr(c, "queue", lambda *a: [("https://github.com/x/y", "CVE-2026-0002")])
    monkeypatch.setattr(c, "analyze_repo", fail)
    c.run(conn)
    assert conn.execute("SELECT error FROM poc_repos WHERE url = 'https://github.com/x/y'").fetchone()[0] == "gizli ayrıntı"
    assert "gizli ayrıntı" in caplog.text


def test_telegram_error_logged_once(tmp_path, monkeypatch, caplog):
    """Kuyruk aynı hatayı her denemede günlüğe yinelemez."""
    from datetime import datetime, timedelta, timezone
    from types import SimpleNamespace

    from core import settings, telegram
    reply = SimpleNamespace(status_code=400, ok=False, headers={"content-type": "application/json"},
                            json=lambda: {"ok": False, "description": "gizli ayrıntı"})
    monkeypatch.setattr(telegram.requests, "post", lambda *a, **kw: reply)
    monkeypatch.setattr(telegram, "last_error", None)
    monkeypatch.setattr(settings, "get", lambda k: {"TELEGRAM_BOT_TOKEN": "t", "TELEGRAM_CHAT_ID": "1"}.get(k))
    conn = db.connect(tmp_path / "t.db")
    telegram.enqueue(conn, "x")
    for i in range(3):
        assert telegram.flush(conn, datetime.now(timezone.utc) + timedelta(minutes=10 * i)) == 0
    assert conn.execute("SELECT attempts FROM telegram_outbox").fetchone()[0] == 3
    assert caplog.text.count("gizli ayrıntı") == 1
