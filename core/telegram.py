"""Telegram grubu/kanalı bildirimleri (Bot API).

Ayarlar (API anahtarları paneli veya ortam değişkeni):
  TELEGRAM_BOT_TOKEN   @BotFather'dan alınan bot token'ı
  TELEGRAM_CHAT_ID     grup/kanal kimliği (ör. -1001234567890) veya @kanaladi
  TELEGRAM_MIN_LEVEL   bildirilecek en düşük seviye (3: yalnız E3, 2: E2+, 1: E1+); varsayılan 3
Web Push ile aynı olaylar gider (notifier.dispatch çağırır): seviye yükselmesi; düşüş, geri yükselme ve
gündem olayları gitmez. Gönderim hatası taramayı durdurmaz, yalnızca günlüğe yazılır.
"""
import html
import logging
import os

import requests

from core import settings
from core.exploitability import LEVEL_LABEL

log = logging.getLogger("heimdal")
API = "https://api.telegram.org"
MAX_SINGLE = 5    # bundan fazla olayda tek özet mesaj (grup limiti: dakikada 20 mesaj)
SUMMARY_IDS = 20
TIMEOUT = 15


def configured() -> bool:
    return bool(settings.get("TELEGRAM_BOT_TOKEN") and settings.get("TELEGRAM_CHAT_ID"))


def min_level() -> int:
    try:
        return min(3, max(1, int(settings.get("TELEGRAM_MIN_LEVEL") or 3)))
    except ValueError:
        return 3


def site_url() -> str | None:
    """Mesajdaki bağlantılar için sitenin adresi: HEIMDAL_PUBLIC_URL, yoksa Railway'in verdiği alan adı."""
    url = settings.get("HEIMDAL_PUBLIC_URL")
    if not url and os.environ.get("RAILWAY_PUBLIC_DOMAIN"):
        url = "https://" + os.environ["RAILWAY_PUBLIC_DOMAIN"]
    return url.rstrip("/") if url else None


def _cve_link(cve: str, base: str | None) -> str:
    return f'<a href="{html.escape(base)}/?cve={cve}">{cve}</a>' if base else f"<b>{cve}</b>"


def messages(events: list, base: str | None = None) -> list[str]:
    """Olaylardan (en yüksek seviye önce, CVE başına bir kez) HTML mesaj metinleri."""
    if not events:
        return []
    if len(events) <= MAX_SINGLE:
        out = []
        for e in events:
            prod = " · ".join(x for x in (e["vendor"], e["product"]) if x)
            lines = [f"🚨 <b>E{e['new_level']} {html.escape(LEVEL_LABEL[e['new_level']])}</b>: {_cve_link(e['cve_id'], base)}"]
            if prod:
                lines.append(html.escape(prod))
            if e["title"]:
                lines.append(html.escape(e["title"][:300]))
            out.append("\n".join(lines))
        return out
    top = max(e["new_level"] for e in events)
    ids = ", ".join(_cve_link(e["cve_id"], base) for e in events[:SUMMARY_IDS])
    more = f" … (+{len(events) - SUMMARY_IDS})" if len(events) > SUMMARY_IDS else ""
    tail = f'\n<a href="{html.escape(base)}/?preset=urgent">Tümünü gör</a>' if base else ""
    return [f"🚨 <b>{len(events)} zafiyetin seviyesi yükseldi</b> (en yüksek E{top})\n{ids}{more}{tail}"]


def send_text(text: str, token: str | None = None, chat_id: str | None = None) -> tuple[bool, str]:
    token = token or settings.get("TELEGRAM_BOT_TOKEN")
    chat_id = chat_id or settings.get("TELEGRAM_CHAT_ID")
    try:
        r = requests.post(f"{API}/bot{token}/sendMessage", timeout=TIMEOUT, json={
            "chat_id": chat_id, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True})
        body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        if r.ok and body.get("ok"):
            return True, "gönderildi"
        return False, body.get("description") or f"HTTP {r.status_code}"
    except requests.RequestException as e:
        return False, type(e).__name__


def notify(events: list) -> int:
    """Taze seviye olaylarını gruba gönderir; gönderilen mesaj sayısını döner."""
    if not configured():
        return 0
    lvl, seen, mine = min_level(), set(), []
    for e in events:
        if e["kind"] == "level" and e["new_level"] >= lvl and e["cve_id"] not in seen:
            seen.add(e["cve_id"])
            mine.append(e)
    sent = 0
    for text in messages(mine, site_url()):
        ok, why = send_text(text)
        if not ok:
            # Token'ı içeren URL günlüğe yazılmaz; yalnızca Telegram'ın açıklaması
            log.warning("telegram gönderimi başarısız: %s", why)
            break
        sent += 1
    return sent
