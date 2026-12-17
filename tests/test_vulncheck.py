from collectors import vulncheck


class R:
    def __init__(self, j): self.j = j
    def json(self): return self.j


def page(cves, nxt, total=3):
    return R({"_meta": {"total_documents": total, **({"next_cursor": nxt} if nxt else {})},
              "data": [{"cve": [c], "date_added": "2026-01-01T00:00:00Z"} for c in cves]})


def run(monkeypatch, pages):
    calls = []
    def fake_get(url, headers=None, params=None, timeout=None):
        calls.append(dict(params))
        return pages[len(calls) - 1]
    monkeypatch.setattr(vulncheck.http, "get", fake_get)
    monkeypatch.setattr(vulncheck.settings, "get", lambda k: "tok")
    return calls, list(vulncheck.VulnCheckKevCollector().collect())


def test_cursor_pagination(monkeypatch):
    calls, recs = run(monkeypatch, [page(["CVE-2026-0001", "CVE-2026-0002"], "abc"), page(["CVE-2026-0003"], None)])
    assert calls == [{"limit": 1000, "start_cursor": "true"}, {"limit": 1000, "cursor": "abc"}]
    assert [r["cve"] for r in recs] == ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"]


def test_incomplete_catalog_raises(monkeypatch):
    import pytest
    with pytest.raises(RuntimeError, match="eksik"):
        run(monkeypatch, [page(["CVE-2026-0001"], None, total=5)])
