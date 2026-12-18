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

from core import exposure, settings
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


def _cve_head(cve: str, base: str | None) -> str:
    """Başlıktaki kalın CVE (bağlantılı ya da değil); iç içe <b> üretmez."""
    return f"<b>{_cve_link(cve, base)}</b>" if base else _cve_link(cve, base)


def _cve_link(cve: str, base: str | None) -> str:
    return f'<a href="{html.escape(base)}/?cve={cve}">{cve}</a>' if base else f"<b>{cve}</b>"


LEVEL_ICON = {3: "🔴", 2: "🟠", 1: "🟡", 0: "⚪"}
LEVEL_HEAD = {3: "AKTİF SÖMÜRÜ", 2: "SİLAHLANMIŞ EXPLOIT", 1: "PUBLIC PoC", 0: "KANIT YOK"}


def _esc(s) -> str:
    return html.escape(str(s or ""))


def _product(e, limit: int | None = None) -> str:
    s = " · ".join(x for x in (e.get("vendor"), e.get("product")) if x and x.lower() != "n/a")
    return s if not limit or len(s) <= limit else s[:limit - 1] + "…"


def _title(e, limit: int = 220) -> str:
    t = " ".join((e.get("title") or "").split())
    return t if len(t) <= limit else t[:limit - 1] + "…"


def _cvss_word(score: float) -> str:
    return "kritik" if score >= 9 else "yüksek" if score >= 7 else "orta" if score >= 4 else "düşük"


def _risk_line(e, with_level: bool = False) -> str | None:
    """Tek satır risk özeti: [seviye] · CVSS 9.8 (kritik) · EPSS %87 · CISA KEV'de"""
    parts = []
    if with_level:
        parts.append(f"{LEVEL_ICON[e['new_level']]} E{e['new_level']} {_esc(LEVEL_LABEL[e['new_level']])}")
    if e.get("cvss") is not None:
        parts.append(f"CVSS <b>{e['cvss']:.1f}</b> ({_cvss_word(e['cvss'])})")
    if e.get("epss") is not None:
        pct = e["epss"] * 100
        parts.append(f"EPSS <b>%{pct:.0f}</b>" if pct >= 1 else f"EPSS %{pct:.1f}")
    if e.get("kev_date"):
        parts.append("CISA KEV'de")
    return "📊 " + " · ".join(parts) if parts else None


def _open_link(cve: str, base: str | None) -> str | None:
    return f'🔗 <a href="{_esc(base)}/?cve={cve}">Heimdal\'da aç</a>' if base else None


def _exposure_lines(e) -> list[str]:
    """🌐 etiketi ve kısa nedeni (internetten sömürülebilirlik); etiket yoksa boş."""
    t = e.get("exposure")
    if not t:
        return []
    return [f"🌐 <b>{exposure.LABEL[t]}</b>", f"<i>{_esc(e.get('exposure_reason') or '')}</i>"]


def _single_level(e, base: str | None) -> str:
    lvl = e["new_level"]
    out = [f"{LEVEL_ICON[lvl]} <b>{LEVEL_HEAD[lvl]}</b> · E{lvl}", *_exposure_lines(e),
           _cve_head(e['cve_id'], base)]
    if _product(e):
        out.append(f"🏷 {_esc(_product(e))}")
    if _title(e):
        out.append(f"<i>{_esc(_title(e))}</i>")
    p = e.get("why_parts")
    if p or e.get("why"):
        was = f" · E{e['old_level']} → E{lvl}" if e.get("old_level") is not None else ""
        out += ["", f"📈 <b>Neden yükseldi?</b>{was}"]
        if p:
            detail, label = p["detail"] or "", p["label"]
            if detail.lower().startswith(label.lower()):
                # "VulnCheck KEV (2026-12-17)": kaynak adı açıklamanın başında, tek satır yeterli
                body = f"<b>{_esc(label)}</b>{_esc(detail[len(label):])}"
            else:
                body = f"<b>{_esc(label)}</b>" + (f"\n{_esc(detail)}" if detail else "")
            out.append(f"<blockquote>{body}</blockquote>")
            if p["more"] > 0:
                out.append(f"➕ {p['more']} kaynak daha doğruluyor")
        else:
            out.append(f"<blockquote>{_esc(e['why'])}</blockquote>")
    tail = [x for x in (_risk_line(e), _open_link(e["cve_id"], base)) if x]
    if tail:
        out += [""] + tail
    return "\n".join(out)


def _legend(events: list) -> list[str]:
    """Özet mesajda 🌐 işaretleri kullanıldıysa tek satırlık açıklama."""
    tags = {e.get("exposure") for e in events} - {None}
    if not tags:
        return []
    parts = []
    if exposure.OPEN in tags:
        parts.append("🌐 internetten, giriş gerektirmeden sömürülebilir")
    if exposure.ACCOUNT in tags:
        parts.append("🌐🔑 internetten, sıradan bir hesapla")
    return ["", "<i>" + " · ".join(parts) + "</i>"]


def _why_source(e) -> str:
    p = e.get("why_parts")
    if p:
        return p["label"]
    return (e.get("why") or "").split(":")[0].split(" (+")[0]


def messages(events: list, base: str | None = None) -> list[str]:
    """Seviye yükselmeleri (en yüksek seviye önce, CVE başına bir kez) için HTML mesajlar."""
    if not events:
        return []
    if len(events) <= MAX_SINGLE:
        return [_single_level(e, base) for e in events]
    # Özet: seviyeye göre gruplu, her satırda CVE, ürün ve tetikleyen kaynak
    out = [f"🚨 <b>{len(events)} zafiyetin seviyesi yükseldi</b>"]
    shown = 0
    for lvl in (3, 2, 1):
        group = [e for e in events if e["new_level"] == lvl]
        if not group or shown >= SUMMARY_IDS:
            continue
        out += ["", f"{LEVEL_ICON[lvl]} <b>E{lvl} · {_esc(LEVEL_LABEL[lvl])}</b> ({len(group)})"]
        for e in group[:SUMMARY_IDS - shown]:
            prod, src = _product(e, 45), _why_source(e)
            line = f"• {_cve_link(e['cve_id'], base)}" + (f" {exposure.SHORT[e['exposure']]}" if e.get("exposure") else "")
            if prod:
                line += f" — {_esc(prod)}"
            if src:
                line += f" · <i>{_esc(src)}</i>"
            out.append(line)
            shown += 1
    if len(events) > shown:
        out.append(f"… ve {len(events) - shown} zafiyet daha")
    out += _legend(events[:shown])
    if base:
        out += ["", f'🔗 <a href="{_esc(base)}/?preset=urgent">Tümünü Heimdal\'da gör</a>']
    return ["\n".join(out)]


def trend_messages(events: list, base: str | None = None) -> list[str]:
    """Gündem olayları: sosyal medyada son 24 saatte ani artış."""
    if not events:
        return []
    if len(events) <= MAX_SINGLE:
        out = []
        for e in events:
            lines = [f"🔥 <b>GÜNDEMDE</b> · son 24 saatte {_esc(e.get('seen_24h') or '?')} bahsetme",
                     *_exposure_lines(e), _cve_head(e['cve_id'], base)]
            if _product(e):
                lines.append(f"🏷 {_esc(_product(e))}")
            if _title(e):
                lines.append(f"<i>{_esc(_title(e))}</i>")
            tail = [x for x in (_risk_line(e, with_level=True), _open_link(e["cve_id"], base)) if x]
            out.append("\n".join(lines + [""] + tail))
        return out
    lines = [f"🔥 <b>{len(events)} zafiyet gündemde</b>", ""]
    for e in events[:SUMMARY_IDS]:
        lines.append(f"• {_cve_link(e['cve_id'], base)}"
                     + (f" {exposure.SHORT[e['exposure']]}" if e.get("exposure") else "")
                     + f" {LEVEL_ICON[e['new_level']]} E{e['new_level']}"
                     f" — {_esc(e.get('seen_24h') or '?')} bahsetme" + (f" · {_esc(_product(e, 45))}" if _product(e) else ""))
    if len(events) > SUMMARY_IDS:
        lines.append(f"… ve {len(events) - SUMMARY_IDS} zafiyet daha")
    lines += _legend(events[:SUMMARY_IDS])
    if base:
        lines += ["", f'🔗 <a href="{_esc(base)}/?preset=trending">Gündemi Heimdal\'da gör</a>']
    return ["\n".join(lines)]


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
