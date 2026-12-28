"""API uç noktaları, konuya göre APIRouter modülleri. Uygulamayı api/app.py kurar."""
import json
from datetime import datetime, timedelta, timezone

from fastapi.responses import JSONResponse


HIDDEN_ERROR = "ayrıntı sunucu günlüğünde"


class SafeJSONResponse(JSONResponse):
    """Veritabanında JSON olarak saklanan dış metin (ör. PoC gerekçeleri) yarım Unicode karakteri taşıyabilir; UTF-8'e
    yazılamadığı için yanıt 500 olurdu. O karakter yerine "?" gider."""

    def render(self, content) -> bytes:
        return json.dumps(content, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8", "replace")


def error_text(text: str | None, public: bool) -> str | None:
    """Ham hata metni (iç adres, dosya yolu, sorgu içerebilir) yalnızca yerelde sahibine gösterilir."""
    return HIDDEN_ERROR if public and text else text


def iso_since(hours: float) -> str:
    """Şimdiden `hours` saat önceki an, veritabanındaki biçimde (UTC, 'YYYY-MM-DDTHH:MM:SSZ')."""
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
