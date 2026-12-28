"""API uç noktaları, konuya göre APIRouter modülleri. Uygulamayı api/app.py kurar."""
from datetime import datetime, timedelta, timezone


HIDDEN_ERROR = "ayrıntı sunucu günlüğünde"


def error_text(text: str | None, public: bool) -> str | None:
    """Ham hata metni (iç adres, dosya yolu, sorgu içerebilir) yalnızca yerelde sahibine gösterilir."""
    return HIDDEN_ERROR if public and text else text


def iso_since(hours: float) -> str:
    """Şimdiden `hours` saat önceki an, veritabanındaki biçimde (UTC, 'YYYY-MM-DDTHH:MM:SSZ')."""
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
