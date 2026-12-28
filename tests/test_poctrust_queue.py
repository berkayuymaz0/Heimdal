"""PoC güven analizi: GitHub hatası kararı değiştirmez, yeni depolar bekletilmez, aynı depo tek adresle tutulur."""
import json
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest
import requests

from collectors import poctrust as pt
from collectors.circl import classify_sighting
from collectors.pocgithub import PocGithubCollector
from core import db, http, poctrust
from core.exploitability import recompute, refresh_speed
from tests.test_integrity import CVE, dbx, level, state  # noqa: F401
from tests.test_resilience import _other_writer_ok

URL = "https://github.com/a/cve-2026-1000"
OLD = "2026-01-01T00:00:00Z"
TOKEN = "ghp_" + "g" * 36
OK_RES = {"verdict": poctrust.BELIRSIZ, "score": 60, "reasons": []}


def _suspicious(c):
    db.add_evidence(c, CVE, "poc_github", "poc", URL, confidence="low")
    c.execute("INSERT INTO poc_repos(url, cve_id, verdict, analyzed_at) VALUES (?,?,'supheli',?)", (URL, CVE, OLD))
    recompute(c, {CVE}, emit_events=False)
    c.commit()


def _repos(c, n, first_seen=None, verdict=None, epss=None, prefix="r", start=0, dated=None):
    """n depo ve CVE; verdict verilirse 30 günden eski analizleriyle. dated: kanıtın tarihi görüldüğü gün mü (varsayılan:
    first_seen verilmediyse), yoksa boş mu (kaynağın sessiz ilk taraması)."""
    dated = first_seen is None if dated is None else dated
    urls = []
    for i in range(start, start + n):
        cve, url = f"CVE-2025-{10000 + i}", f"https://github.com/{prefix}/poc-{i}"
        db.add_evidence(c, cve, "poc_github", "poc", url, seen_is_date=dated)
        if first_seen:
            c.execute("UPDATE evidence SET first_seen = ? WHERE url = ?", (first_seen, url))
        if epss is not None:
            c.execute("UPDATE vulns SET epss = ? WHERE cve_id = ?", (epss, cve))
        if verdict:
            c.execute("INSERT INTO poc_repos(url, cve_id, verdict, analyzed_at) VALUES (?,?,?,?)", (url, cve, verdict, OLD))
        urls.append(url)
    recompute(c, {r[0] for r in c.execute("SELECT cve_id FROM vulns")}, emit_events=False)
    c.commit()
    return urls


def _response(status=200, body="", headers=None):
    r = requests.Response()
    r.status_code = status
    r._content = (body if isinstance(body, str) else json.dumps(body)).encode()
    r._content_consumed = True
    r.headers.update(headers or {})
    return r


def _github(monkeypatch, answer):
    """http.get yerine answer(url): Response döner ya da hata fırlatır. İstenen adresleri döner."""
    asked = []

    def get(url, **kw):
        asked.append(url)
        r = answer(url)
        r.url = url
        r.raise_for_status()
        return r
    monkeypatch.setattr(http, "get", get)
    return asked


def _repo_api(files=("README.md",), stars=500, raw=None, truncated=False, full_name="a/cve-2026-1000"):
    """Köklü ve temiz bir deponun cevapları; raw(url) dosya isteğini karşılar."""
    def answer(url):
        if url.startswith("https://raw."):
            return raw(url) if raw else _response(body="temiz")
        if "/users/" in url:
            return _response(body={"created_at": "2012-01-01T00:00:00Z"})
        if "/git/trees/" in url:
            return _response(body={"tree": [{"type": "blob", "path": f, "size": 10} if isinstance(f, str) else f for f in files],
                                   "truncated": truncated})
        return _response(body={"name": "x", "full_name": full_name, "owner": {"login": "a"}, "stargazers_count": stars, "forks_count": 1,
                               "created_at": "2024-01-01T00:00:00Z", "default_branch": "main"})
    return answer


# ---------------- Hata karar değildir ----------------

@pytest.mark.parametrize("exc", [requests.ConnectionError("ağ"), requests.Timeout("t"), pt.RepoError("403")])
def test_error_keeps_previous_verdict(dbx, monkeypatch, exc):  # noqa: F811
    _suspicious(dbx)
    monkeypatch.setattr(pt.PocTrustCollector, "analyze_repo", mock.Mock(side_effect=exc))
    pt.PocTrustCollector().run(dbx)
    row = dbx.execute("SELECT * FROM poc_repos").fetchone()
    assert row["verdict"] == "supheli" and row["analyzed_at"] == OLD and row["error"]
    left = datetime.fromisoformat(row["retry_at"]) - datetime.now(timezone.utc)
    assert timedelta(hours=5.9) < left <= timedelta(hours=6)
    assert dbx.execute("SELECT confidence FROM evidence").fetchone()[0] == "low"
    assert dbx.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
    assert pt.PocTrustCollector().queue(dbx, 10) == []                     # süresi dolana kadar yeniden denenmez
    dbx.execute("UPDATE poc_repos SET retry_at = ?", (OLD,))
    assert pt.PocTrustCollector().queue(dbx, 10) == [(URL, CVE)]


@pytest.mark.parametrize("status", [500, 502, 503])
def test_server_error_is_not_removed_repo(dbx, monkeypatch, status):  # noqa: F811
    _suspicious(dbx)
    _github(monkeypatch, lambda url: _response(status))
    pt.PocTrustCollector().run(dbx)
    assert dbx.execute("SELECT verdict FROM poc_repos").fetchone()[0] == "supheli"


def test_success_clears_error(dbx, monkeypatch):  # noqa: F811
    _suspicious(dbx)
    dbx.execute("UPDATE poc_repos SET error = 'eski', retry_at = ?", (OLD,))
    monkeypatch.setattr(pt.PocTrustCollector, "analyze_repo", lambda *a: OK_RES)
    pt.PocTrustCollector().run(dbx)
    row = dbx.execute("SELECT verdict, error, retry_at FROM poc_repos").fetchone()
    assert tuple(row) == ("belirsiz", None, None) and level(dbx) == 1


def test_401_stops_round(dbx, monkeypatch):  # noqa: F811
    _suspicious(dbx)
    _repos(dbx, 3)
    before = [tuple(r) for r in dbx.execute("SELECT * FROM poc_repos ORDER BY url")]
    monkeypatch.setattr(pt.settings, "get", lambda k: TOKEN if k == "GITHUB_TOKEN" else None)
    asked = _github(monkeypatch, lambda url: _response(401, {"message": "Bad credentials"}))
    r = pt.PocTrustCollector().run(dbx)
    status, message = state(dbx, "poc_trust")
    assert status == r["status"] == "error" and "GitHub token geçersiz" in message
    assert TOKEN not in message and len(asked) == 1
    assert [tuple(r) for r in dbx.execute("SELECT * FROM poc_repos ORDER BY url")] == before


def test_three_consecutive_network_errors_stop_round(dbx, monkeypatch):  # noqa: F811
    _repos(dbx, 6)
    monkeypatch.setattr(pt.PocTrustCollector, "analyze_repo", fail := mock.Mock(side_effect=requests.ConnectionError("ağ")))
    pt.PocTrustCollector().run(dbx)
    assert fail.call_count == 3 and state(dbx, "poc_trust")["status"] == "error"


def test_success_resets_network_error_count(dbx, monkeypatch):  # noqa: F811
    _repos(dbx, 6)
    down = requests.ConnectionError("ağ")
    monkeypatch.setattr(pt.PocTrustCollector, "analyze_repo",
                        run := mock.Mock(side_effect=[down, down, OK_RES, down, down, OK_RES]))
    pt.PocTrustCollector().run(dbx)
    status, message = state(dbx, "poc_trust")
    assert run.call_count == 6 and status == "ok" and "4 depo okunamadı" in message


def test_403_blocked_repo_does_not_stall_queue(dbx, monkeypatch):  # noqa: F811
    first, second = _repos(dbx, 1, epss=0.9) + _repos(dbx, 1, epss=0.1, start=1)
    ok = _repo_api()
    _github(monkeypatch, lambda url: _response(403, {"message": "Repository access blocked"},
                                               {"X-RateLimit-Remaining": "4900"}) if "poc-0" in url else ok(url))
    pt.PocTrustCollector().run(dbx)
    assert dict(dbx.execute("SELECT url, verdict FROM poc_repos")) == {first: "kaldirilmis", second: "guvenilir"}
    assert (level(dbx, "CVE-2025-10000"), level(dbx, "CVE-2025-10001")) == (0, 1)


def test_other_403_is_error_of_that_repo_only(dbx, monkeypatch):  # noqa: F811
    first, second = _repos(dbx, 1, epss=0.9) + _repos(dbx, 1, epss=0.1, start=1)
    ok = _repo_api()
    _github(monkeypatch, lambda url: _response(403, "forbids access via a fine-grained token",
                                               {"X-RateLimit-Remaining": "4900"}) if "poc-0" in url else ok(url))
    pt.PocTrustCollector().run(dbx)
    assert dict(dbx.execute("SELECT url, verdict FROM poc_repos")) == {first: None, second: "guvenilir"}


@pytest.mark.parametrize("status,headers,body", [
    (403, {"X-RateLimit-Remaining": "0"}, ""), (429, {"Retry-After": "60"}, ""),
    (403, {"X-RateLimit-Remaining": "4000"}, "You have exceeded a secondary rate limit")])
def test_rate_limit_ends_round_without_error(dbx, monkeypatch, status, headers, body):  # noqa: F811
    _repos(dbx, 3)
    asked = _github(monkeypatch, lambda url: _response(status, body, headers))
    pt.PocTrustCollector().run(dbx)
    st, message = state(dbx, "poc_trust")
    assert st == "ok" and "GitHub API limiti doldu" in message and len(asked) == 1
    assert dbx.execute("SELECT COUNT(*) FROM poc_repos").fetchone()[0] == 0


def test_unreadable_files_never_trusted(dbx, monkeypatch):  # noqa: F811
    c = pt.PocTrustCollector()
    _github(monkeypatch, _repo_api())
    assert c.analyze_repo(URL, CVE)["verdict"] == "guvenilir"
    _github(monkeypatch, _repo_api(raw=lambda url: _response(404)))
    assert c.analyze_repo(URL, CVE)["verdict"] == "belirsiz"
    _suspicious(dbx)
    c.run(dbx)                                                     # okunamayan dosya şüpheli kararını kaldırmaz
    assert dbx.execute("SELECT verdict FROM poc_repos").fetchone()[0] == "supheli"
    _github(monkeypatch, _repo_api(raw=lambda url: _response(503)))
    with pytest.raises(requests.HTTPError):
        c.analyze_repo(URL, CVE)


def test_tree_error_is_not_empty_repo(monkeypatch):
    ok, tree = _repo_api(), {}
    _github(monkeypatch, lambda url: _response(tree["status"]) if "/git/trees/" in url else ok(url))
    tree["status"] = 409                                           # gerçekten boş depo: incelenecek kod yok
    assert pt.PocTrustCollector().analyze_repo(URL, CVE)["verdict"] == "belirsiz"
    tree["status"] = 502
    with pytest.raises(requests.HTTPError):
        pt.PocTrustCollector().analyze_repo(URL, CVE)


BIG = {"type": "blob", "path": "exploit.py", "size": poctrust.MAX_FILE_BYTES + 1}


@pytest.mark.parametrize("api", [{"truncated": True}, {"files": ("README.md", BIG)},
                                 {"files": ("README.md", {**BIG, "path": "package.json"})}])
def test_partly_read_repo_never_trusted(dbx, monkeypatch, api):  # noqa: F811
    _github(monkeypatch, _repo_api(**api))
    res = pt.PocTrustCollector().analyze_repo(URL, CVE)
    assert res["verdict"] == "belirsiz" and "tamamı okunamadı" in res["reasons"][0]


@pytest.mark.parametrize("api", [{"truncated": True}, {"files": ("README.md", BIG)},
                                 {"files": ("README.md", BIG), "raw": lambda url: _response(404)}])
@pytest.mark.parametrize("requeued", [False, True])
def test_partly_read_repo_keeps_real_suspicion(dbx, monkeypatch, api, requeued):  # noqa: F811
    """Zararlı kodu büyük bir dosyaya taşımak depoyu aklamaz; boyut kalıcı olduğundan 6 saatte bir de denenmez.
    Eski kuralla şüpheli bulunup onarımın sıraya aldığı (analyzed_at boş) depo ise aklanabilir."""
    _suspicious(dbx)
    dbx.execute("UPDATE poc_repos SET reasons = '[\"eski neden\"]', score = 5" + (", analyzed_at = NULL" if requeued else ""))
    dbx.commit()
    _github(monkeypatch, _repo_api(**api))
    c = pt.PocTrustCollector()
    c.run(dbx)
    row = dbx.execute("SELECT * FROM poc_repos").fetchone()
    if requeued:
        assert row["verdict"] == ("supheli" if "raw" in api else "belirsiz")      # eksik (404) dosya kararı yine tutar
        return
    note, old = json.loads(row["reasons"])
    assert (row["verdict"], row["score"], row["error"], row["retry_at"]) == ("supheli", 5, None, None)
    assert "tamamı okunamadı" in note and old == "eski neden" and row["analyzed_at"] > OLD and level(dbx) == 0
    assert c.queue(dbx, 10) == []
    dbx.execute("UPDATE poc_repos SET analyzed_at = ?", (OLD,))
    c.run(dbx)
    assert json.loads(dbx.execute("SELECT reasons FROM poc_repos").fetchone()[0]) == [note, old]      # not birikmez


YOUNG = [f"{poctrust.YOUNG_OWNER} (5 gün)", f"{poctrust.YOUNG_REPO} ve hiç yıldızı yok"]


@pytest.mark.parametrize("api", [{"files": ("README.md", BIG)}, {"raw": lambda url: _response(404)}])
@pytest.mark.parametrize("extra,verdict", [([], "belirsiz"), (["README/kodda CVE-2026-1000 geçmiyor"], "supheli"),
                                           (["Deponun tamamı okunamadı, önceki şüpheli kararı korunuyor"], "belirsiz"),
                                           (["Depo 3 günden yeni/install.sh: kodlanmış PowerShell komutu (-enc)"], "supheli"),
                                           (["Sahip hesabı çok yeni (5 gün): veri sızdırma göstergesi (transfer.sh/)"], "supheli")])
def test_age_only_suspicion_does_not_outlive_the_age(dbx, monkeypatch, api, extra, verdict):  # noqa: F811
    """Yalnızca yeni hesap ve yeni depo yüzünden şüpheli bulunan depo eskiyince, büyük dosyası var diye şüpheli kalmaz."""
    _suspicious(dbx)
    dbx.execute("UPDATE poc_repos SET reasons = ?", (json.dumps(extra + YOUNG),))
    dbx.commit()
    _github(monkeypatch, _repo_api(**api))
    pt.PocTrustCollector().run(dbx)
    assert dbx.execute("SELECT verdict FROM poc_repos").fetchone()[0] == verdict


def test_age_reasons_come_from_the_shared_constants():
    now = datetime(2026, 12, 28, tzinfo=timezone.utc)
    new = {"created_at": "2026-12-27T00:00:00Z"}
    reasons = poctrust.analyze({"name": CVE, **new}, new, [], {}, CVE, now)[2]
    assert len(reasons) == 2 and all(map(poctrust.is_temporary, reasons))


def test_unexpected_analysis_error_is_that_repos_error(dbx, monkeypatch):  # noqa: F811
    first, second = _repos(dbx, 1, epss=0.9) + _repos(dbx, 1, epss=0.1, start=1)
    _github(monkeypatch, _repo_api())
    monkeypatch.setattr(pt.poctrust, "analyze", mock.Mock(side_effect=[RuntimeError("desen"), (poctrust.BELIRSIZ, 60, [])]))
    assert pt.PocTrustCollector().run(dbx)["status"] == "ok"
    rows = {r["url"]: r for r in dbx.execute("SELECT * FROM poc_repos")}
    assert (rows[first]["verdict"], rows[first]["error"]) == (None, "desen") and rows[first]["retry_at"]
    assert (rows[second]["verdict"], rows[second]["error"]) == ("belirsiz", None)


def test_big_non_code_file_does_not_matter(monkeypatch):
    _github(monkeypatch, _repo_api(files=("README.md", {**BIG, "path": "demo.gif"})))
    assert pt.PocTrustCollector().analyze_repo(URL, CVE)["verdict"] == "guvenilir"


def test_renamed_repo_files_are_read_from_new_name(monkeypatch):
    asked = _github(monkeypatch, _repo_api(full_name="B/New-Name"))
    pt.PocTrustCollector().analyze_repo(URL, CVE)
    assert asked[-1] == "https://raw.githubusercontent.com/B/New-Name/main/README.md"


def test_round_where_every_repo_failed_warns(dbx, monkeypatch):  # noqa: F811
    _repos(dbx, 2)
    monkeypatch.setattr(pt.PocTrustCollector, "analyze_repo", mock.Mock(side_effect=pt.RepoError("403")))
    assert pt.PocTrustCollector().run(dbx)["status"] == "warn"
    status, message = state(dbx, "poc_trust")
    assert status == "warn" and "2 depo okunamadı" in message


def test_file_names_are_quoted(monkeypatch):
    asked = _github(monkeypatch, _repo_api(files=("a b#1.py",)))
    pt.PocTrustCollector().analyze_repo(URL, CVE)
    assert asked[-1].endswith("/main/a%20b%231.py")


# ---------------- İşlem sınırları ----------------

def test_no_write_lock_during_any_request(dbx, monkeypatch):  # noqa: F811
    _suspicious(dbx)
    db.add_evidence(dbx, CVE, "trickest", "poc", URL)              # başka kaynaktan yüksek güvenle yeniden geldi
    _repos(dbx, 2)
    free = []

    def analyze(self, root, cve):
        free.append(_other_writer_ok(db.DB_PATH))
        return OK_RES
    monkeypatch.setattr(pt.PocTrustCollector, "analyze_repo", analyze)
    pt.PocTrustCollector().run(dbx)
    assert free == [True] * 3


def test_kill_after_any_commit_leaves_level_consistent(dbx, monkeypatch):  # noqa: F811
    """Her depo tek birimdir: ikinci depoda ölen süreçten ilk deponun kararı, seviyesi ve olayı birlikte kalır."""
    _suspicious(dbx)
    other = _repos(dbx, 1)[0]

    class Killed(BaseException):
        pass

    def analyze(self, root, cve):
        if root == other:
            raise Killed
        return OK_RES
    monkeypatch.setattr(pt.PocTrustCollector, "queue", lambda *a: [(URL, CVE), (other, "CVE-2025-10000")])
    monkeypatch.setattr(pt.PocTrustCollector, "analyze_repo", analyze)
    with pytest.raises(Killed):
        pt.PocTrustCollector().run(dbx)
    dbx.rollback()
    assert level(dbx) == 1 and dbx.execute("SELECT confidence FROM evidence WHERE cve_id = ?", (CVE,)).fetchone()[0] == "high"
    assert [tuple(r) for r in dbx.execute("SELECT kind, source, notified FROM events")] == [("level", "poc_trust", 0)]


def test_apply_verdict_noop_opens_no_transaction(dbx):  # noqa: F811
    _suspicious(dbx)
    assert pt.apply_verdict(dbx, URL, "supheli") == set() and not dbx.in_transaction


def test_apply_verdict_uses_url_index(dbx):  # noqa: F811
    seen = []
    dbx.set_trace_callback(seen.append)
    pt.apply_verdict(dbx, URL, "supheli")
    dbx.set_trace_callback(None)
    plan = " ".join(r[3] for r in dbx.execute("EXPLAIN QUERY PLAN " + seen[0]))
    assert "ix_evidence_url" in plan and "SCAN" not in plan


# ---------------- Kuyruk ----------------

def test_queue_new_repos_not_starved(dbx):  # noqa: F811
    _repos(dbx, 100, first_seen=OLD, verdict="belirsiz", epss=0.9)
    new = _repos(dbx, 1, start=500)[0]
    assert new in [r for r, _ in pt.PocTrustCollector().queue(dbx, 10)]


def test_queue_shares(dbx):  # noqa: F811
    new = _repos(dbx, 20)
    backlog = _repos(dbx, 20, first_seen=OLD, epss=0.5, start=100)
    due = _repos(dbx, 20, first_seen=OLD, verdict="belirsiz", epss=0.9, start=200)
    c = pt.PocTrustCollector()

    def split(limit):
        got = {r for r, _ in c.queue(dbx, limit)}
        return len(got & set(new)), len(got & set(backlog)), len(got & set(due))
    assert split(10) == (5, 4, 1) and c.waiting == 60
    assert split(50) == (20, 20, 10)                               # yeni ve birikimin boş payları sıradakine geçer
    dbx.execute("DELETE FROM evidence WHERE first_seen = ?", (OLD,))
    assert split(10) == (10, 0, 0)                                 # sonrakiler boşsa pay başa döner


def test_silent_import_does_not_make_todays_repo_wait(dbx):  # noqa: F811
    """Yeni kaynağın sessiz ilk taraması binlerce depoyu bugün "görür" ama tarihsiz yazar: onlar birikimdir."""
    imported = _repos(dbx, 60, epss=0.9, dated=False)
    today = _repos(dbx, 1, start=500)[0]
    got = [r for r, _ in pt.PocTrustCollector().queue(dbx, 10)]
    assert today in got and set(got) - {today} <= set(imported)


def test_undated_repo_behind_a_real_e1_event_is_new(dbx):  # noqa: F811
    """Eski sürümün tarihsiz yazdığı ama E1 bildirimini doğurmuş depo birikimi beklemez. Olaydan sonra sessizce
    aktarılan, eski ya da iptal edilmiş olayın deposu ise yeni sayılmaz."""
    _repos(dbx, 60, epss=0.9, dated=False)
    behind, imported, cancelled, higher = _repos(dbx, 4, start=500, dated=False)
    old = _repos(dbx, 1, start=600, first_seen=OLD)[0]
    day = db.now()[:10]
    for i, (at, level, notified) in enumerate([("T12:00:00Z", 1, 1), ("T09:00:00Z", 1, 1), ("T12:00:00Z", 1, 2),
                                               ("T12:00:00Z", 3, 1)]):
        cve = f"CVE-2025-{10500 + i}"
        dbx.execute("UPDATE evidence SET first_seen = ? WHERE cve_id = ?", (day + "T12:00:00Z", cve))
        dbx.execute("INSERT INTO events(cve_id, old_level, new_level, at, notified) VALUES (?,0,?,?,?)",
                    (cve, level, day + at, notified))
    dbx.execute("INSERT INTO events(cve_id, old_level, new_level, at, notified) VALUES ('CVE-2025-10600',0,1,?,1)", (OLD,))
    got = [r for r, _ in pt.PocTrustCollector().queue(dbx, 10)]
    assert behind in got and not {imported, cancelled, higher, old} & set(got)


def test_always_failing_repos_leave_head_of_due_share(dbx):  # noqa: F811
    failing, waiting = _repos(dbx, 3, verdict="belirsiz"), _repos(dbx, 3, verdict="belirsiz", start=10)
    dbx.executemany("UPDATE poc_repos SET analyzed_at = NULL, retry_at = '2026-01-02T00:00:00Z' WHERE url = ?",
                    [(u,) for u in failing])
    assert {r for r, _ in pt.PocTrustCollector().queue(dbx, 3)} == set(waiting)


def test_repaired_error_rows_use_due_share(dbx):  # noqa: F811
    broken = _repos(dbx, 20, verdict="belirsiz", epss=0.9)
    dbx.execute("UPDATE poc_repos SET analyzed_at = NULL, error = 'x'")
    new = _repos(dbx, 20, start=100)
    got = [r for r, _ in pt.PocTrustCollector().queue(dbx, 10)]
    # Eski hata satırları "hiç analiz edilmemiş" sayılmaz: yeni depoların payını almaz
    assert got[0] in new and len(set(got) & set(new)) == len(set(got) & set(broken)) == 5


def test_message_tells_waiting_and_days(dbx, monkeypatch):  # noqa: F811
    _repos(dbx, 400)
    monkeypatch.setattr(pt.PocTrustCollector, "analyze_repo", lambda *a: OK_RES)
    pt.PocTrustCollector().run(dbx)
    assert "390 depo bekliyor, yaklaşık 2 gün" in state(dbx, "poc_trust")["message"]     # tokensız günde 360


# ---------------- Tek adres biçimi ----------------

@pytest.mark.parametrize("url,stored", [
    ("https://github.com/A/CVE-2026-1/", "https://github.com/a/cve-2026-1"),
    ("http://www.GitHub.com/A/Repo.git", "https://github.com/a/repo"),
    ("https://github.com/A/Repo?tab=readme-ov-file", "https://github.com/a/repo"),
    ("https://github.com/A/Repo/#readme", "https://github.com/a/repo"),
    ("https://github.com/A/Repo/tree/Main/Dir", "https://github.com/a/repo/tree/Main/Dir"),
    ("https://github.com/A/Repo/blob/Main/X.py", "https://github.com/A/Repo/blob/Main/X.py"),
    ("https://github.com/A/Repo/security/advisories/GHSA-Ab", "https://github.com/A/Repo/security/advisories/GHSA-Ab"),
    ("https://github.com/advisories/GHSA-Ab", "https://github.com/advisories/GHSA-Ab"),
    ("https://gist.github.com/A/Bc", "https://gist.github.com/A/Bc"),
    ("https://gitlab.com/A/B/", "https://gitlab.com/A/B/"), ("", ""), (None, "")])
def test_evidence_url(url, stored):
    assert poctrust.evidence_url(url) == stored and poctrust.evidence_url(stored) == stored


def test_apply_verdict_trailing_slash_and_case(dbx):  # noqa: F811
    db.add_evidence(dbx, CVE, "circl", "poc", "https://github.com/A/CVE-2026-1000/")
    db.add_evidence(dbx, CVE, "trickest", "poc", "https://github.com/a/Cve-2026-1000/tree/main/Sub")
    db.add_evidence(dbx, CVE, "poc_github", "poc", "https://github.com/a/cve-2026-1000-other")
    assert pt.apply_verdict(dbx, "https://github.com/A/cve-2026-1000/", "supheli") == {CVE}
    assert {r[0]: r[1] for r in dbx.execute("SELECT source, confidence FROM evidence")} == {
        "circl": "low", "trickest": "low", "poc_github": "high"}


def test_next_collection_adds_and_deletes_nothing(dbx, monkeypatch):  # noqa: F811
    text = "\n".join(f"### CVE-2025-{10000 + i}\n- [X/P{i}](https://github.com/X/P{i})\n" for i in range(1001))
    monkeypatch.setattr(PocGithubCollector, "fetch", lambda *a, **k: mock.Mock(text=text))
    c = PocGithubCollector()
    assert c.run(dbx)["new"] == 1001
    dbx.execute("UPDATE evidence SET confidence = 'low'")
    assert c.run(dbx)["new"] == 0
    assert [tuple(r) for r in dbx.execute("SELECT COUNT(*), SUM(confidence = 'low'), MIN(url) FROM evidence")] == [
        (1001, 1001, "https://github.com/x/p0")]


def test_circl_repo_link_keeps_confidence():
    r = classify_sighting({"type": "published-proof-of-concept", "source": "http://www.github.com/A/Poc/"})
    assert (r["url"], r["confidence"]) == ("https://github.com/a/poc", "high")


def test_shared_repo_verdict_visible_for_all_cves(dbx, monkeypatch):  # noqa: F811
    from fastapi.testclient import TestClient
    import api.app as appmod
    monkeypatch.setattr(appmod.limiter, "limit", 0)                # önceki testlerin istekleri sınırı doldurmuş olabilir
    monkeypatch.setattr(appmod, "cache", appmod.ResponseCache(ttl=60, max_items=5))
    for cve in (CVE, "CVE-2026-1001"):
        db.add_evidence(dbx, cve, "poc_github", "poc", "https://github.com/A/Tool")
    db.add_evidence(dbx, "CVE-2026-1002", "poc_github", "poc", "https://github.com/a/other")
    dbx.execute("INSERT INTO poc_repos(url, cve_id, verdict, analyzed_at, repo_created) VALUES"
                " ('https://github.com/a/tool', ?, 'guvenilir', ?, '2026-02-03T00:00:00Z')", (CVE, db.now()))
    dbx.execute("INSERT INTO poc_repos(url, cve_id, error) VALUES ('https://github.com/a/other', 'CVE-2026-1002', 'x')")
    recompute(dbx, {CVE, "CVE-2026-1001", "CVE-2026-1002"}, emit_events=False)
    refresh_speed(dbx)
    dbx.commit()
    client = TestClient(appmod.app)
    items = {i["cve_id"]: i["poc_trust"] for i in client.get("/api/vulns").json()["items"]}
    assert items == {CVE: {"guvenilir": 1}, "CVE-2026-1001": {"guvenilir": 1}, "CVE-2026-1002": {}}
    trusted = client.get("/api/vulns", params={"poc": "trusted"}).json()["items"]
    assert {i["cve_id"] for i in trusted} == {CVE, "CVE-2026-1001"}
    assert [r["url"] for r in client.get("/api/vulns/CVE-2026-1001").json()["poc_repos"]] == ["https://github.com/a/tool"]
    db.add_evidence(dbx, "CVE-2026-1003", "circl", "poc", "https://github.com/A/Tool/tree/main/CVE-2026-1003-poc")
    db.add_evidence(dbx, "CVE-2026-1003", "trickest", "poc", "https://github.com/A/Tool/tree/main/x")
    dbx.commit()
    assert len(client.get("/api/vulns/CVE-2026-1003").json()["poc_repos"]) == 1      # klasör bağlantısı
    # Yalnızca hatası olan depo analiz edilmiş sayılmaz
    d = client.get("/api/vulns/CVE-2026-1002").json()
    assert d["poc_repos"] == [] and d["evidence"][0]["unanalyzed"] is True
    assert client.get("/api/stats").json()["poc_repos"] == {"guvenilir": 1}
    assert [r[0] for r in dbx.execute("SELECT first_poc_at FROM vulns ORDER BY cve_id LIMIT 3")] == ["2026-02-03", "2026-02-03", None]


# ---------------- Tek seferlik onarımlar ----------------

def _raw(c, cve, source, url, kind="poc", conf="high", seen=OLD, date=None):
    c.execute("INSERT OR IGNORE INTO vulns(cve_id, first_seen) VALUES (?, ?)", (cve, seen))
    c.execute("INSERT INTO evidence(cve_id, source, kind, url, confidence, first_seen, source_date) VALUES (?,?,?,?,?,?,?)",
              (cve, source, kind, url, conf, seen, date))


def _redo(c, key):
    recompute(c, {r[0] for r in c.execute("SELECT cve_id FROM vulns")}, emit_events=False)
    c.execute("DELETE FROM feed_items WHERE source = 'heimdal' AND item_key = ?", (key,))


def test_github_url_repair(dbx):  # noqa: F811
    _raw(dbx, CVE, "circl", "https://github.com/A/Poc/", seen="2026-03-01T00:00:00Z", date="2026-02-02")
    _raw(dbx, CVE, "circl", "https://github.com/a/poc", seen="2026-01-01T00:00:00Z", date="2026-02-05")
    _raw(dbx, CVE, "poc_github", "https://github.com/A/Poc", conf="low")
    _raw(dbx, "CVE-2026-1001", "circl", "https://github.com/A/Poc", kind="active", conf="low", date="2020-01-01")
    _raw(dbx, "CVE-2026-1001", "circl", "https://github.com/a/poc", date="2026-02-05")
    _raw(dbx, "CVE-2026-1002", "metasploit", "https://github.com/Rapid7/M/blob/Master/X.rb", kind="weaponized")
    dbx.execute("INSERT INTO poc_repos(url, cve_id, verdict, analyzed_at) VALUES ('https://github.com/A/Poc', ?, 'supheli', ?)",
                (CVE, OLD))
    dbx.execute("INSERT INTO poc_repos(url, cve_id, verdict, analyzed_at) VALUES"
                " ('https://github.com/a/poc', ?, 'belirsiz', '2026-02-01T00:00:00Z')", (CVE,))
    _redo(dbx, "github-url:1")
    before = list(map(tuple, dbx.execute("SELECT cve_id, e_level FROM vulns ORDER BY 1")))
    db._repair_github_urls(dbx)
    ev = "SELECT cve_id, source, kind, url, confidence, first_seen, source_date FROM evidence ORDER BY 1, 2"
    after = list(map(tuple, dbx.execute(ev)))
    assert after == [
        (CVE, "circl", "poc", "https://github.com/a/poc", "high", OLD, "2026-02-02"),
        (CVE, "poc_github", "poc", "https://github.com/a/poc", "low", OLD, None),
        ("CVE-2026-1001", "circl", "poc", "https://github.com/a/poc", "high", OLD, "2026-02-05"),
        ("CVE-2026-1002", "metasploit", "weaponized", "https://github.com/Rapid7/M/blob/Master/X.rb", "high", OLD, None)]
    # En yeni karar kalır; kararlar farklı olduğu için depo yeniden analiz edilir
    assert [tuple(r) for r in dbx.execute("SELECT url, verdict, analyzed_at FROM poc_repos")] == [
        ("https://github.com/a/poc", "belirsiz", None)]
    recompute(dbx, {r[0] for r in before}, emit_events=True)
    assert list(map(tuple, dbx.execute("SELECT cve_id, e_level FROM vulns ORDER BY 1"))) == before
    assert dbx.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
    db._repair_github_urls(dbx)                                    # ikinci kez iş yapmaz
    assert list(map(tuple, dbx.execute(ev))) == after


def test_clear_error_repos(dbx):  # noqa: F811
    _repos(dbx, 2, verdict="belirsiz")
    dbx.execute("UPDATE poc_repos SET error = 'x' WHERE url LIKE '%poc-0'")
    _redo(dbx, db.CLEAR_ERROR_REPOS)
    db._clear_error_repos(dbx)
    q = "SELECT verdict, analyzed_at FROM poc_repos ORDER BY url"
    assert [tuple(r) for r in dbx.execute(q)] == [("belirsiz", None), ("belirsiz", OLD)]
    dbx.execute("UPDATE poc_repos SET analyzed_at = ?", (OLD,))
    db._clear_error_repos(dbx)
    assert [tuple(r) for r in dbx.execute(q)] == [("belirsiz", OLD)] * 2
