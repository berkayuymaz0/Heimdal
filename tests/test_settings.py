import os
import stat

import pytest

from core import db, settings

GH = "ghp_" + "a" * 36


@pytest.fixture(autouse=True)
def tmp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "t.db")
    for k in settings.SPECS:
        monkeypatch.delenv(k, raising=False)
    settings.invalidate()
    yield
    settings.invalidate()


def test_precedence_ui_over_env(monkeypatch):
    assert settings.get("GITHUB_TOKEN") is None and settings.source("GITHUB_TOKEN") is None
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "e" * 36)
    assert settings.source("GITHUB_TOKEN") == "env"
    settings.set_value("GITHUB_TOKEN", GH)
    assert settings.get("GITHUB_TOKEN") == GH and settings.source("GITHUB_TOKEN") == "ui"
    settings.delete("GITHUB_TOKEN")
    assert settings.source("GITHUB_TOKEN") == "env"


def test_default_vapid_sub():
    assert settings.get("HEIMDAL_VAPID_SUB") == "mailto:heimdal@example.com"
    assert settings.source("HEIMDAL_VAPID_SUB") == "default"


@pytest.mark.parametrize("key,value", [
    ("GITHUB_TOKEN", "hello"), ("GITHUB_TOKEN", "ghp_short"), ("HEIMDAL_VAPID_SUB", "admin@x.com"),
    ("VULNCHECK_API_TOKEN", "  "), ("VULNCHECK_API_TOKEN", "x" * 501),
])
def test_invalid_values_rejected(key, value):
    with pytest.raises(ValueError):
        settings.set_value(key, value)


def test_describe_never_leaks_secret():
    settings.set_value("GITHUB_TOKEN", GH)
    d = {x["key"]: x for x in settings.describe()}
    assert d["GITHUB_TOKEN"]["masked"] == "ghp_…aaaa" and GH not in str(d)
    assert d["HEIMDAL_VAPID_SUB"]["masked"] == "mailto:heimdal@example.com"   # gizli değil


def test_db_file_permissions_restricted():
    settings.set_value("GITHUB_TOKEN", GH)
    mode = stat.S_IMODE(os.stat(db.DB_PATH).st_mode)
    assert mode == 0o600


def test_unknown_key():
    with pytest.raises(KeyError):
        settings.set_value("AWS_SECRET", "x" * 20)


# ---------------- Herkese açık modda öncelik ----------------

ENV = "ghp_" + "e" * 36


@pytest.mark.parametrize("public", ["1", None])
def test_public_mode_env_overrides_stored_setting(monkeypatch, caplog, public):
    monkeypatch.delenv("HEIMDAL_PUBLIC", raising=False)
    monkeypatch.setenv(*(("HEIMDAL_PUBLIC", public) if public else ("RAILWAY_ENVIRONMENT", "production")))
    settings.set_value("GITHUB_TOKEN", GH)
    settings.set_value("TELEGRAM_CHAT_ID", "-100222")
    monkeypatch.setenv("GITHUB_TOKEN", f' "{ENV}" ')
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "-100222")             # aynı değer: yazılacak bir şey yok
    monkeypatch.setenv("TELEGRAM_MIN_LEVEL", " ")                 # boş değişken verilmemiş sayılır
    settings.set_value("TELEGRAM_MIN_LEVEL", "3")
    for _ in range(3):
        assert settings.get("GITHUB_TOKEN") == ENV and settings.get("TELEGRAM_CHAT_ID") == "-100222"
    assert settings.get("TELEGRAM_MIN_LEVEL") == "3" and settings.source("TELEGRAM_MIN_LEVEL") == "ui"
    assert caplog.text.count("GITHUB_TOKEN") == 1 and "TELEGRAM_CHAT_ID" not in caplog.text
    assert GH not in caplog.text and ENV not in caplog.text and ENV[-4:] not in caplog.text
    d = {x["key"]: x for x in settings.describe()}
    assert d["GITHUB_TOKEN"]["source"] == "env" and d["GITHUB_TOKEN"]["masked"] == "ghp_…eeee"


def test_local_mode_keeps_ui_first(monkeypatch, caplog):
    monkeypatch.setenv("RAILWAY_ENVIRONMENT", "production")
    monkeypatch.setenv("HEIMDAL_PUBLIC", "0")
    settings.set_value("GITHUB_TOKEN", GH)
    monkeypatch.setenv("GITHUB_TOKEN", ENV)
    assert settings.get("GITHUB_TOKEN") == GH and settings.source("GITHUB_TOKEN") == "ui" and caplog.text == ""


def test_public_mode_env_works_without_database(monkeypatch):
    monkeypatch.setenv("HEIMDAL_PUBLIC", "1")
    monkeypatch.setenv("GITHUB_TOKEN", ENV)
    monkeypatch.setattr(db, "connect", lambda *a: 1 / 0)
    assert settings.get("GITHUB_TOKEN") == ENV
