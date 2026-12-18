"""Telegram grubu/kanalı bildirimleri (Bot API).

Ayarlar (API anahtarları paneli veya ortam değişkeni):
  TELEGRAM_BOT_TOKEN   @BotFather'dan alınan bot token'ı
  TELEGRAM_CHAT_ID     grup/kanal kimliği (ör. -1001234567890) veya @kanaladi
  TELEGRAM_MIN_LEVEL   bildirilecek en düşük seviye (3: yalnız E3, 2: E2+, 1: E1+); varsayılan 2
  TELEGRAM_TRENDING    gündem (sosyal medyada ani artış) olaylarını da gönder (1/0); varsayılan 1
  TELEGRAM_HEARTBEAT_MINUTES  durum mesajı aralığı (core/heartbeat.py); varsayılan 15, 0 kapalı
Web Push ile aynı taze olaylar gider (notifier.dispatch çağırır): seviye yükselmesi ve gündem; düşüş, geri
yükselme ve eski kanıtla yükselme gitmez. Gönderim hatası taramayı durdurmaz, yalnızca günlüğe yazılır.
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


last_error: str | None = None   # son gönderim hatası (Telegram'ın açıklaması); /api/health uyarısında görünür


def chat_hint(why: str, chat_id: str | None) -> str:
    """Telegram hatasını kullanıcıya yol gösteren bir metne çevirir."""
    if "chat not found" in why.lower():
        if chat_id and chat_id.lstrip("-").startswith("100") and not chat_id.startswith("-"):
            return f"{why}: grup kimliği eksi ile başlamalı (-{chat_id})"
        return f"{why}: grup kimliğini getUpdates çıktısındaki chat.id ile birebir girin ve botun grupta olduğundan emin olun"
    if "unauthorized" in why.lower():
        return f"{why}: bot token geçersiz veya iptal edilmiş (@BotFather → /token)"
    if "not enough rights" in why.lower() or "forbidden" in why.lower():
        return f"{why}: bot gruptan çıkarılmış veya mesaj yazma izni yok"
    return why


def configured() -> bool:
    return bool(settings.get("TELEGRAM_BOT_TOKEN") and settings.get("TELEGRAM_CHAT_ID"))


def min_level() -> int:
    try:
        return min(3, max(1, int(settings.get("TELEGRAM_MIN_LEVEL") or 2)))
    except ValueError:
        return 2


def trending_enabled() -> bool:
    return (settings.get("TELEGRAM_TRENDING") or "1").strip() != "0"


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
            prod = " · ".join(x for x in (e["vendor"], e["product"]) if x and x.lower() != "n/a")
            icon = "🚨" if e["new_level"] >= 3 else "🟠" if e["new_level"] == 2 else "🟡"
            lines = [f"{icon} <b>E{e['new_level']} {html.escape(LEVEL_LABEL[e['new_level']])}</b>: {_cve_link(e['cve_id'], base)}"]
            if prod:
                lines.append(html.escape(prod))
            if e["title"]:
                lines.append(html.escape(e["title"][:300]))
            if e.get("why"):
                was = f"E{e['old_level']} → E{e['new_level']}" if e.get("old_level") is not None else ""
                lines.append(f"<i>Neden{' (' + was + ')' if was else ''}:</i> {html.escape(e['why'])}")
            out.append("\n".join(lines))
        return out
    top = max(e["new_level"] for e in events)
    # Özet: her CVE yanında seviyesi ve tetikleyen kaynak, ör. "CVE-… E3 (CISA KEV)"
    ids = "\n".join(
        f"• {_cve_link(e['cve_id'], base)} E{e['new_level']}"
        + (f" ({html.escape(e['why'].split(':')[0].split(' (+')[0])})" if e.get("why") else "")
        for e in events[:SUMMARY_IDS])
    more = f" … (+{len(events) - SUMMARY_IDS})" if len(events) > SUMMARY_IDS else ""
    tail = f'\n<a href="{html.escape(base)}/?preset=urgent">Tümünü gör</a>' if base else ""
    return [f"🚨 <b>{len(events)} zafiyetin seviyesi yükseldi</b> (en yüksek E{top})\n{ids}{more}{tail}"]


def trend_messages(events: list, base: str | None = None) -> list[str]:
    """Gündem olayları: sosyal medyada son 24 saatte ani artış."""
    if not events:
        return []
    if len(events) <= MAX_SINGLE:
        out = []
        for e in events:
            prod = " · ".join(x for x in (e["vendor"], e["product"]) if x and x.lower() != "n/a")
            lines = [f"🔥 <b>Gündemde</b>: {_cve_link(e['cve_id'], base)} · 24 saatte {e.get('seen_24h') or '?'} bahsetme",
                     f"E{e['new_level']} {html.escape(LEVEL_LABEL[e['new_level']])}" + (f" · {html.escape(prod)}" if prod else "")]
            if e["title"]:
                lines.append(html.escape(e["title"][:300]))
            out.append("\n".join(lines))
        return out
    ids = ", ".join(_cve_link(e["cve_id"], base) for e in events[:SUMMARY_IDS])
    more = f" … (+{len(events) - SUMMARY_IDS})" if len(events) > SUMMARY_IDS else ""
    tail = f'\n<a href="{html.escape(base)}/?preset=trending">Gündemi gör</a>' if base else ""
    return [f"🔥 <b>{len(events)} zafiyet gündemde</b>\n{ids}{more}{tail}"]


def send_text(text: str, token: str | None = None, chat_id: str | None = None,
              silent: bool = False) -> tuple[bool, str]:
    """silent: bildirim sesi/titreşim olmadan (durum mesajları için)."""
    token = token or settings.get("TELEGRAM_BOT_TOKEN")
    chat_id = chat_id or settings.get("TELEGRAM_CHAT_ID")
    try:
        r = requests.post(f"{API}/bot{token}/sendMessage", timeout=TIMEOUT, json={
            "chat_id": chat_id, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True,
            "disable_notification": silent})
        body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        global last_error
        if r.ok and body.get("ok"):
            last_error = None
            return True, "gönderildi"
        last_error = chat_hint(body.get("description") or f"HTTP {r.status_code}", chat_id)
        return False, last_error
    except requests.RequestException as e:
        return False, type(e).__name__


def notify(events: list) -> int:
    """Taze seviye ve gündem olaylarını gruba gönderir; gönderilen mesaj sayısını döner."""
    if not configured():
        return 0
    lvl, trends = min_level(), trending_enabled()
    seen, seen_t, mine, trending = set(), set(), [], []
    for e in events:
        if e["kind"] == "level" and e["new_level"] >= lvl and e["cve_id"] not in seen:
            seen.add(e["cve_id"])
            mine.append(e)
        elif e["kind"] == "trend" and trends and e["cve_id"] not in seen_t:
            seen_t.add(e["cve_id"])
            trending.append(e)
    base = site_url()
    sent = 0
    for text in messages(mine, base) + trend_messages(trending, base):
        ok, why = send_text(text)
        if not ok:
            # Token'ı içeren URL günlüğe yazılmaz; yalnızca Telegram'ın açıklaması
            log.warning("telegram gönderimi başarısız: %s", why)
            break
        sent += 1
    return sent
