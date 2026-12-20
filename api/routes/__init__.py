"""API uç noktaları, konuya göre APIRouter modülleri. Uygulamayı api/app.py kurar."""
from datetime import datetime, timedelta, timezone


def iso_since(hours: float) -> str:
    """Şimdiden `hours` saat önceki an, veritabanındaki biçimde (UTC, 'YYYY-MM-DDTHH:MM:SSZ')."""
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
