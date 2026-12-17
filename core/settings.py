"""API anahtarları: yalnızca ortam değişkenlerinden okunur (GitHub Actions'ta repository secrets).

Anahtarlar hiçbir zaman veritabanına veya yayınlanan statik dosyalara yazılmaz.
"""
import os

SPECS = {
    "GITHUB_TOKEN": {
        "label": "GitHub token",
        "help": "PoC güven analizi ve PoC-in-GitHub için. Actions'ta otomatik verilen token kullanılır; "
                "isterseniz HEIMDAL_GITHUB_TOKEN secret'ı ile kendi token'ınızı verebilirsiniz.",
    },
    "VULNCHECK_API_TOKEN": {
        "label": "VulnCheck API token",
        "help": "VulnCheck KEV kaynağını açar. Ücretsiz community hesabı yeterli. Secret adı: VULNCHECK_API_TOKEN.",
    },
}


def get(key: str) -> str | None:
    return (os.environ.get(key) or "").strip() or None
