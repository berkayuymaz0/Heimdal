import collectors.base as base
from core import db, notifier
from core.scanner import Scanner
from collectors.feeds import rss_items


class Fake(base.Collector):
    name = "fake"
    label = "Fake"
    interval_minutes = 60

    def __init__(self):
        self.calls = 0
        self.records = []

    def collect(self):
        self.calls += 1
        return self.records


def test_scanner_due_and_force(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(notifier, "dispatch", lambda conn: {"status": "ok"})
    c = Fake()
    s = Scanner([c], interval=300)
    s.scan()
    s.scan()                      # periyot dolmadı -> çalışmaz
    assert c.calls == 1
    s.scan(force=True)            # manuel tarama -> çalışır
    assert c.calls == 2
    assert s.status()["running"] is False and s.status()["last_finished"]


def test_dispatch_marks_events_without_subscribers(tmp_path):
    conn = db.connect(tmp_path / "t.db")
    db.ensure_vuln(conn, "CVE-2024-0001")
    conn.execute("INSERT INTO events(cve_id, old_level, new_level, at) VALUES ('CVE-2024-0001', 1, 3, ?)", (db.now(),))
    r = notifier.dispatch(conn)
    assert r == {"status": "ok", "events": 1, "stale": 0, "subscribers": 0, "sent": 0, "telegram": 0}
    assert conn.execute("SELECT notified FROM events").fetchone()[0] == 1


def test_dispatch_filters_by_threshold(tmp_path, monkeypatch):
    conn = db.connect(tmp_path / "t.db")
    for cve, lvl in [("CVE-2024-0001", 3), ("CVE-2024-0002", 1)]:
        db.ensure_vuln(conn, cve)
        conn.execute("INSERT INTO events(cve_id, old_level, new_level, at) VALUES (?, 0, ?, ?)", (cve, lvl, db.now()))
    conn.execute("INSERT INTO push_subscriptions(endpoint, p256dh, auth, min_level, created)"
                 " VALUES ('https://fcm.googleapis.com/fcm/send/1', 'k', 'a', 3, 'x')")
    sent = []
    monkeypatch.setattr(notifier, "_vapid", lambda: None)
    monkeypatch.setattr(notifier, "_push", lambda s, p: (sent.append(p), (True, None))[1])
    notifier.dispatch(conn)
    assert [p["tag"] for p in sent] == ["CVE-2024-0001"]


def test_summary_payload():
    evs = [{"cve_id": f"CVE-2024-{i:04d}", "new_level": 2, "vendor": None, "product": None, "title": None,
            "at": "2026-12-17T10:00:00Z"} for i in range(10)]
    p = notifier._payloads(evs)
    assert len(p) == 1 and p[0]["tag"] == "heimdal-summary" and "10 zafiyet" in p[0]["title"]


def test_rss_items_namespaced_link():
    xml = b"""<?xml version='1.0'?><rss xmlns:csaf="https://fortiguard.fortinet.com/rss/ns/csaf"><channel>
      <item><title>T</title><link>https://a/1</link><guid>g1</guid><csaf:link>https://a/1.json</csaf:link></item>
    </channel></rss>"""
    it = rss_items(xml)[0]
    assert it["link"] == "https://a/1"
    assert it["https://fortiguard.fortinet.com/rss/ns/csaf|link"] == "https://a/1.json"


def test_poc_readme_parse():
    from collectors.pocgithub import parse_readme
    text = """# PoC in GitHub
## 2026
### CVE-2026-0006 (2026-03-02)
<code>desc</code>
- [a/poc1](https://github.com/a/poc1)
- [b/poc2](https://github.com/b/poc2)

### CVE-2026-0009 (2026-06-01)
- [c/x](https://github.com/c/x)
"""
    assert list(parse_readme(text)) == [
        ("CVE-2026-0006", [("a/poc1", "https://github.com/a/poc1"), ("b/poc2", "https://github.com/b/poc2")]),
        ("CVE-2026-0009", [("c/x", "https://github.com/c/x")]),
    ]
