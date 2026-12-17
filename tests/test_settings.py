from core import settings


def test_env_only(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert settings.get("GITHUB_TOKEN") is None
    monkeypatch.setenv("GITHUB_TOKEN", "  ")
    assert settings.get("GITHUB_TOKEN") is None
    monkeypatch.setenv("GITHUB_TOKEN", " abc ")
    assert settings.get("GITHUB_TOKEN") == "abc"
