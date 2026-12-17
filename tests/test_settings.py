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
