"""Hiçbir test gerçek veritabanına (data/heimdal.db) dokunmasın: varsayılan yol her test için geçici dosyadır.

Testler kendi yollarını ayrıca verebilir; bu yalnızca yol verilmeyen db.connect() çağrılarını (ör. settings.get)
gerçek veriden uzak tutar. VAPID anahtarı da öyledir: yedekleme onu okur, geri yükleme yazabilir. Gerçek veritabanına bağlanmak migrasyonları canlı veride çalıştırırdı.
"""
import pytest

from core import db, notifier


@pytest.fixture(autouse=True)
def _isolated_db(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "isolated.db")
    monkeypatch.setattr(notifier, "KEY_PATH", tmp_path / "vapid_private.pem")
