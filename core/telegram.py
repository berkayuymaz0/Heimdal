"""Telegram grubu/kanalı bildirimleri (Bot API).

Ayarlar (API anahtarları paneli veya ortam değişkeni):
  TELEGRAM_BOT_TOKEN   @BotFather'dan alınan bot token'ı
  TELEGRAM_CHAT_ID     grup/kanal kimliği (ör. -1001234567890) veya @kanaladi
  TELEGRAM_MIN_LEVEL   bildirilecek en düşük seviye (3: yalnız E3, 2: E2+, 1: E1+); varsayılan 2
  TELEGRAM_TRENDING    gündem (sosyal medyada ani artış) olaylarını da gönder (1/0); varsayılan 1
  TELEGRAM_HEARTBEAT_MINUTES  durum mesajı aralığı (core/heartbeat.py); varsayılan 15, 0 kapalı
Web Push ile aynı taze olaylar gider (notifier.dispatch çağırır): seviye yükselmesi ve gündem; düşüş, geri
yükselme ve eski kanıtla yükselme gitmez. Ayrıca yalnız Telegram'a: E3 bir CVE'nin sömürüsünü resmî bir kaynağın
sonradan reddetmesi veya düzeltmesi (⚖ çelişki). Gönderim hatası taramayı durdurmaz, yalnızca günlüğe yazılır.
"""
import html
import logging
import os
import re
import threading
from datetime import datetime, timedelta, timezone
from typing import NamedTuple

import requests

from core import db, exposure, settings
from core.exploitability import LEVEL_LABEL

log = logging.getLogger("heimdal")
API = "https://api.telegram.org"
MAX_SINGLE = 5    # bundan fazla olayda tek özet mesaj (grup limiti: dakikada 20 mesaj)
SUMMARY_IDS = 20
TIMEOUT = 15


# Kuyruğun son gönderim hatası (Telegram'ın açıklaması); /api/health uyarısında görünür. Yalnızca flush yazar,
# Telegram ayarı değişince silinir.
last_error: str | None = None
OUTBOX_MAX_HOURS = 6             # bundan uzun süre gönderilemeyen mesaj bayattır, atılır
MIGRATED = "Grup süper gruba taşındı; yeni kimlik"
# 400'ün mesajın kendisinden kaynaklandığını gösteren açıklamalar (biçim, uzunluk, boş metin, kodlama)
MESSAGE_ERRORS = ("entit", "message is too long", "message_too_long", "text is empty", "message_empty",
                  "must be non-empty", "utf-8")
# Sohbetten kaynaklandığı kesin olanlar. İkisine de uymayan 400'de suçlu, sıradaki mesaj denenerek bulunur.
CHAT_ERRORS = ("chat not found", "chat_id", "not enough rights", "no rights", "administrator rights", "admin_required",
               "deactivated", "_forbidden", "chat_restricted", "peer_id_invalid", "topic_closed",
               "upgraded to a supergroup", MIGRATED.lower())


class Suspect(NamedTuple):
    id: int
    created: str
    probed: int     # karşılaştırma için kullanılmış en büyük mesaj numarası


# Tanınmayan 400 aldığı için kuyruğu bekleten mesaj. Bellektedir: süreç yeniden başlarsa yeni mesajla erken
# karşılaştırma yapılmaz, beklemenin sonunda mesaj yeniden denenir ve karşılaştırma o zaman olur.
_suspect: Suspect | None = None
_flush_lock = threading.Lock()   # tarama ve bot iş parçacıkları aynı mesajı iki kez göndermesin
_setting_changed = threading.Event()   # token/kimlik değişti: sonraki flush beklemeyi kaldırır
_sent_undeleted: set[tuple[int, str]] = set()   # gönderildi ama kuyruktan silinemedi (veritabanı kilitli)


def chat_hint(why: str, chat_id: str | None) -> str:
    """Telegram hatasını kullanıcıya yol gösteren bir metne çevirir."""
    if "chat not found" in why.lower():
        # Kimliğin kendisi yazılmaz: bu metin herkese açık /api/health çıktısında görünür
        if chat_id and chat_id.lstrip("-").startswith("100") and not chat_id.startswith("-"):
            return f"{why}: grup kimliği eksi ile başlamalı (-100… biçiminde)"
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


def summary_url(levels, missing: bool = False) -> str:
    """Özet bildiriminin açtığı liste: son 24 saatte yükselen CVE'ler, yalnızca özetteki seviyeler.
    missing: özette CVE Program'da kaydı olmayan ID var (liste onları varsayılan olarak gizler)."""
    lv = ",".join(str(x) for x in sorted(set(levels), reverse=True))
    return f"/?levels={lv}&date_field=change&days=1&sort=changed" + ("&include_missing=1" if missing else "")


def events_url(events: list) -> str:
    return summary_url((e["new_level"] for e in events), any(e.get("record_status") == "missing" for e in events))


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
    """"Vendor · Ürün"; biri diğerinin başıysa yalnızca ürün ("Red Hat · Red Hat Enterprise Linux" ->
    "Red Hat Enterprise Linux", "open5gs · open5gs" -> "open5gs", "PHP Group · PHP" -> "PHP")."""
    vendor, product = (x if x and x.strip().lower() != "n/a" else None for x in (e.get("vendor"), e.get("product")))
    if vendor and product and product.lower().startswith(vendor.lower()):
        vendor = None
    elif vendor and product and vendor.lower().startswith(product.lower()):
        vendor = None                            # "PHP Group · PHP" -> "PHP" (ürün asıl bilgi)
    s = " · ".join(x for x in (vendor, product) if x)
    return s if not limit or len(s) <= limit else s[:limit - 1] + "…"


def _product_line(e) -> str | None:
    """Etkilenen vendor/ürün, mesajın en görünür satırı: "🏢 <b>Palo Alto Networks · PAN-OS</b> (+2 ürün)"."""
    prod = _product(e, 80)
    if not prod:
        return None
    extra = (e.get("affected_n") or 0) - 1
    return f"🏢 <b>{_esc(prod)}</b>" + (f" (+{extra} ürün)" if extra > 0 else "")


def _lead(e, limit: int = 45) -> str:
    """Özet satırının başı: ürün (kalın) önde, yoksa boş."""
    prod = _product(e, limit)
    return f"<b>{_esc(prod)}</b> — " if prod else ""


def warnings(e, short: bool = False) -> list[str]:
    """Bildirime güveni azaltan durumlar, düz metin (Telegram ve push ortak). short: özet satırına sığan hali."""
    out = []
    if e["new_level"] == 3 and e.get("e3_basis"):
        out.append("⚠️ resmî doğrulama yok" if short else f"⚠️ Yalnız {e['e3_basis']} bildiriyor · resmî doğrulama yok")
    if e.get("record_status") == "missing":
        out.append("👻 CVE kaydı yok" if short else "👻 CVE Program'da kaydı yok (RESERVED veya hatalı ID olabilir)")
    return out


def _warning_lines(e) -> list[str]:
    return [html.escape(w, quote=False) for w in warnings(e)]


def _warning_tail(e) -> str:
    return "".join(f" · {html.escape(w, quote=False)}" for w in warnings(e, short=True))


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


EXPOSURE_TEXT = {exposure.OPEN: "🌐 <b>İnternetten sömürülebilir</b>",
                 exposure.ACCOUNT: "🌐🔑 <b>İnternetten · hesap gerekir</b>"}


def _exposure_lines(e) -> list[str]:
    """Tek satır 🌐 etiketi; gerekçe yalnızca gözlem temelliyse (honeypot) kısa ek olarak. Etiket yoksa boş."""
    t = e.get("exposure")
    if not t:
        return []
    seen = " · <i>honeypot'ta görüldü</i>" if e.get("exposure_reason") == exposure.R_HONEYPOT else ""
    return [EXPOSURE_TEXT[t] + seen]


def _single_level(e, base: str | None) -> str:
    lvl = e["new_level"]
    out = [f"{LEVEL_ICON[lvl]} <b>{LEVEL_HEAD[lvl]}</b> · E{lvl}"]
    if _product_line(e):
        out.append(_product_line(e))
    out += [*_exposure_lines(e), _cve_head(e['cve_id'], base)]
    if _title(e):
        out.append(f"<i>{_esc(_title(e))}</i>")
    out += _warning_lines(e)
    if e.get("trend_merged"):
        out.append(f"🔥 <b>Gündemde</b> · son 24 saatte {_esc(e.get('seen_24h') or '?')} kişi bahsetti")
    elif e.get("mentioned"):
        out.append(f"💬 Son 24 saatte {_esc(e['seen_24h'])} kişi bahsetti")
    p = e.get("why_parts")
    if p or e.get("why"):
        was = f" · E{e['old_level']} → E{lvl}" if e.get("old_level") is not None else ""
        out += ["", f"📈 <b>{e.get('why_head') or 'Neden yükseldi?'}</b>{was}"]
        if p:
            detail, label = p["detail"] or "", p["label"]
            short = label.split(" (")[0]          # "CISA SSVC (CVE kaydı)" -> "CISA SSVC"
            if detail.lower().startswith(label.lower()):
                # "VulnCheck KEV (2026-12-17)": kaynak adı açıklamanın başında, tek satır yeterli
                body = f"<b>{_esc(label)}</b>{_esc(detail[len(label):])}"
            elif detail.lower().startswith(short.split()[-1].lower() + " "):
                # "SSVC Exploitation: poc": kaynak adı açıklamada tekrar ediyor
                body = f"<b>{_esc(short)}</b> — {_esc(detail.split(' ', 1)[1])}"
            elif detail and len(detail) <= 60:
                body = f"<b>{_esc(short)}</b> — {_esc(detail)}"
            else:
                body = f"<b>{_esc(label)}</b>" + (f"\n{_esc(detail)}" if detail else "")
            out.append(f"<blockquote>{body}</blockquote>")
            if p["more"] > 0:
                verb = "bildiriyor" if lvl == 3 and e.get("e3_basis") else "doğruluyor"
                out.append(f"➕ {p['more']} kaynak daha {verb}")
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
        parts.append("🌐 internetten, girişsiz")
    if exposure.ACCOUNT in tags:
        parts.append("🌐🔑 internetten · hesap gerekir")
    return ["", "<i>" + " · ".join(parts) + "</i>"]


def _why_source(e) -> str:
    """Kısa kaynak adı: "CISA SSVC (CVE kaydı)" -> "CISA SSVC"."""
    p = e.get("why_parts")
    s = p["label"] if p else (e.get("why") or "").split(":")[0].split(" (+")[0]
    return s.split(" (")[0].strip()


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
        # En sık kaynak grup başlığına bir kez yazılır; satırlarda yalnızca ondan farklı olanlar görünür
        srcs = [_why_source(e) for e in group]
        top = max(set(srcs), key=srcs.count) if srcs else ""
        common = top if top and srcs.count(top) * 2 > len(srcs) else None
        head = "" if not common else f" · <i>{_esc(common)}</i>" if srcs.count(top) == len(srcs) else f" · <i>çoğu {_esc(common)}</i>"
        out += ["", f"{LEVEL_ICON[lvl]} <b>E{lvl} · {_esc(LEVEL_LABEL[lvl])}</b> ({len(group)}){head}"]
        for e in group[:SUMMARY_IDS - shown]:
            src = _why_source(e)
            src = None if src == common else src
            line = (f"• {_lead(e)}{_cve_link(e['cve_id'], base)}"
                    + (f" {exposure.SHORT[e['exposure']]}" if e.get("exposure") else "")
                    + (" 🔥" if e.get("trend_merged") else ""))
            if src:
                line += f" · <i>{_esc(src)}</i>"
            out.append(line + _warning_tail(e))
            shown += 1
    if len(events) > shown:
        out.append(f"… ve {len(events) - shown} zafiyet daha")
    out += _legend(events[:shown])
    if base:
        out += ["", f'🔗 <a href="{_esc(base + events_url(events))}">Tümünü Heimdal\'da gör</a>']
    return ["\n".join(out)]


def trend_messages(events: list, base: str | None = None) -> list[str]:
    """Gündem olayları: sosyal medyada son 24 saatte ani artış."""
    if not events:
        return []
    if len(events) <= MAX_SINGLE:
        out = []
        for e in events:
            lines = [f"🔥 <b>GÜNDEMDE</b> · son 24 saatte {_esc(e.get('seen_24h') or '?')} kişi bahsetti",
                     *([_product_line(e)] if _product_line(e) else []), *_exposure_lines(e), _cve_head(e['cve_id'], base)]
            if _title(e):
                lines.append(f"<i>{_esc(_title(e))}</i>")
            lines += _warning_lines(e)
            tail = [x for x in (_risk_line(e, with_level=True), _open_link(e["cve_id"], base)) if x]
            out.append("\n".join(lines + [""] + tail))
        return out
    lines = [f"🔥 <b>{len(events)} zafiyet gündemde</b>", ""]
    for e in events[:SUMMARY_IDS]:
        lines.append(f"• {_lead(e)}{_cve_link(e['cve_id'], base)}"
                     + (f" {exposure.SHORT[e['exposure']]}" if e.get("exposure") else "")
                     + (f" {LEVEL_ICON[e['new_level']]} E{e['new_level']}" if e["new_level"] else "")
                     + f" · {_esc(e.get('seen_24h') or '?')} kişi" + _warning_tail(e))
    if len(events) > SUMMARY_IDS:
        lines.append(f"… ve {len(events) - SUMMARY_IDS} zafiyet daha")
    lines += _legend(events[:SUMMARY_IDS])
    if base:
        lines += ["", f'🔗 <a href="{_esc(base)}/?preset=trending">Gündemi Heimdal\'da gör</a>']
    return ["\n".join(lines)]


def conflict_messages(events: list, base: str | None = None) -> list[str]:
    """⚖ Çelişki: aktif sömürü kanıtı olan CVE'yi resmî kaynak sonradan reddetti veya düzeltti."""
    out = []
    for e in events[:MAX_SINGLE]:
        d = e.get("denial") or {}
        verb = "sömürü raporlarını düzeltti" if d.get("kind") == "correction" else "sömürüden haberdar olmadığını bildiriyor"
        lines = [f"⚖ <b>ÇELİŞKİLİ KANIT</b> · E{e['new_level']}",
                 *([_product_line(e)] if _product_line(e) else []), _cve_head(e["cve_id"], base)]
        if _title(e):
            lines.append(f"<i>{_esc(_title(e))}</i>")
        lines += _warning_lines(e)
        lines += ["", f"<b>{_esc(d.get('label') or '?')}</b> {verb}:"]
        if d.get("value"):
            lines.append(f"<blockquote>{_esc(_short(d['value'], 220))}</blockquote>")
        if e.get("why"):
            lines += ["Öte yandan aktif sömürü kanıtı:", f"<blockquote>{_esc(e['why'])}</blockquote>"]
        link = _open_link(e["cve_id"], base)
        if link:
            lines += ["", link]
        out.append("\n".join(lines))
    if len(events) > MAX_SINGLE:
        rest = ", ".join(_cve_link(e["cve_id"], base) for e in events[MAX_SINGLE:SUMMARY_IDS])
        out.append(f"⚖ <b>{len(events) - MAX_SINGLE} çelişkili kanıt daha</b>\n{rest}"
                   + (f'\n\n🔗 <a href="{_esc(base)}/?conflict=1">Heimdal\'da gör</a>' if base else ""))
    return out


def _short(s: str, limit: int) -> str:
    s = " ".join(str(s).split())
    return s if len(s) <= limit else s[:limit - 1].rsplit(" ", 1)[0] + "…"


class SendResult(NamedTuple):
    ok: bool
    reason: str               # hata açıklaması (token içermez)
    status: int | None        # HTTP durumu; None: Telegram'a ulaşılamadı
    retry_after: int | None   # 429'da Telegram'ın istediği bekleme (sn)


def send_text(text: str, token: str | None = None, chat_id: str | None = None, silent: bool = False,
              reply_to: int | None = None, parse_mode: str | None = "HTML") -> SendResult:
    """Yalnızca gönderir; hatayı çağıran günlüğe yazar (last_error'ı yalnızca flush değiştirir).

    silent: bildirim sesi/titreşim olmadan (durum mesajları için). reply_to: yanıtlanan mesaj (bot komutları).
    parse_mode=None: metin biçimlendirilmeden, olduğu gibi gider."""
    token = token or settings.get("TELEGRAM_BOT_TOKEN")
    chat_id = chat_id or settings.get("TELEGRAM_CHAT_ID")
    payload = {"chat_id": chat_id, "text": text, "disable_web_page_preview": True, "disable_notification": silent}
    if parse_mode:
        payload["parse_mode"] = parse_mode
    if reply_to:
        payload["reply_parameters"] = {"message_id": reply_to, "allow_sending_without_reply": True}
    try:
        r = requests.post(f"{API}/bot{token}/sendMessage", timeout=TIMEOUT, json=payload)
        body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
    except requests.RequestException as e:
        return SendResult(False, type(e).__name__, None, None)      # hata metni token'lı adresi içerir, yazılmaz
    if r.ok and body.get("ok"):
        return SendResult(True, "gönderildi", r.status_code, None)
    params = body.get("parameters") or {}
    if params.get("migrate_to_chat_id"):
        why = f"{MIGRATED}: {params['migrate_to_chat_id']}"
    else:
        why = chat_hint(body.get("description") or f"HTTP {r.status_code}", chat_id)
    return SendResult(False, why, r.status_code, params.get("retry_after") if r.status_code == 429 else None)


def queue_events(events: list, conn) -> int:
    """Taze seviye, gündem ve çelişki olaylarının mesajlarını kuyruğa yazar; yazılan mesaj sayısı. Commit etmez:
    çağıran, olayların "bildirildi" işaretiyle aynı işlemde yazar. Telegram ayarlı değilse kuyruğa bir şey girmez.

    Gündem: yalnızca en az PoC'u olan (E1+) veya internetten sömürülebilir (🌐) zafiyetler (E0 gürültüsü gitmez).
    Aynı turda hem seviyesi yükselen hem gündeme giren CVE tek mesaj alır (yükselme mesajında 🔥 satırı).
    """
    if not configured():
        return 0
    lvl, trends = min_level(), trending_enabled()
    seen, seen_t, mine, trending = set(), set(), [], []
    for e in events:
        if e["kind"] == "level" and e["new_level"] >= lvl and e["cve_id"] not in seen:
            seen.add(e["cve_id"])
            mine.append(e)
    by_cve = {e["cve_id"]: e for e in mine}
    for e in events:
        if e["kind"] != "trend" or not trends or e["cve_id"] in seen_t:
            continue
        seen_t.add(e["cve_id"])
        if e["cve_id"] in by_cve:
            by_cve[e["cve_id"]]["trend_merged"] = True       # yükselme mesajına 🔥 satırı
            by_cve[e["cve_id"]]["seen_24h"] = e.get("seen_24h") or by_cve[e["cve_id"]].get("seen_24h")
        elif e["new_level"] >= 1 or e.get("exposure"):
            trending.append(e)
    conflicts, seen_c = [], set()
    for e in events:
        if e["kind"] == "conflict" and e["cve_id"] not in seen_c:
            seen_c.add(e["cve_id"])
            conflicts.append(e)
    base = site_url()
    texts = []
    for build, group in ((messages, mine), (trend_messages, trending), (conflict_messages, conflicts)):
        texts += build_safely(lambda es: build(es, base), lambda es: _minimal(es, base), group)
    for text in texts:      # kuyruğa yazma hatası yakalanmaz: olaylar da "bildirildi" sayılmamalı
        enqueue(conn, text)
    return len(texts)


def build_safely(build, minimal, events: list) -> list:
    """build(olaylar) bildirimlerini döner. Verisi bozuk bir olay hata verirse yalnızca o olay minimal(olaylar) ile
    kısa bildirilir; diğerleri etkilenmez. (Push bildirimleri de bunu kullanır.)"""
    try:
        return build(events)
    except Exception:
        good, bad = [], []
    for e in events:
        try:
            build([e])
            good.append(e)
        except Exception as x:
            log.warning("%s bildiriminin metni hazırlanamadı (%s), kısa hali gönderilecek", e["cve_id"], type(x).__name__)
            bad.append(e)
    try:
        out = build(good)
    except Exception as x:      # olaylar tek tek sağlam ama özetleri değil
        log.warning("%d olayın özeti hazırlanamadı (%s), kısa hali gönderilecek", len(good), type(x).__name__)
        out, bad = [], events
    return out + (minimal(bad) if bad else [])


MINIMAL_TEXT = {"level": "seviye yükseldi", "trend": "gündemde", "conflict": "çelişkili kanıt"}


def _minimal(events: list, base: str | None) -> list[str]:
    """Metni hazırlanamayan olaylar tek mesajda: yalnızca seviye, CVE ve bağlantı."""
    lines = ["⚠️ <b>Ayrıntısı hazırlanamayan bildirim</b>"]
    lines += [f"• {LEVEL_ICON.get(e['new_level'], '')} E{_esc(e['new_level'])} · {_cve_link(e['cve_id'], base)}"
              f" · {MINIMAL_TEXT.get(e['kind'], '')}" for e in events[:SUMMARY_IDS]]
    if len(events) > SUMMARY_IDS:
        lines.append(f"… ve {len(events) - SUMMARY_IDS} zafiyet daha")
    return ["\n".join(lines)]


def _iso(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def _longest_pause(now: datetime) -> str:
    """Bir beklemenin en geç bitebileceği an. Daha uzak bir next_at bekleme değildir (sunucu saati ileri gidip
    düzelmiştir); yok sayılır, yoksa kuyruk hiç gönderilmezdi."""
    return _iso(now + timedelta(hours=OUTBOX_MAX_HOURS))


def enqueue(conn, text: str, silent: bool = False) -> None:
    """Mesajı kuyruğa yazar; commit çağıranındır. Kuyruk bekliyorsa yeni mesaj da aynı ana kadar bekler (bekleme
    uzamaz): bekleyen eski mesajlar bayatlayıp silinse bile Telegram'ın istediği süre korunur."""
    now = datetime.now(timezone.utc)
    conn.execute("INSERT INTO telegram_outbox(text, silent, created, next_at) VALUES (?,?,?,MAX(?, COALESCE("
                 "(SELECT MAX(next_at) FROM telegram_outbox WHERE next_at <= ?), '')))",
                 (text, int(silent), _iso(now), _iso(now), _longest_pause(now)))


def settings_changed() -> None:
    """Bot token'ı veya grup kimliği değişti: eski ayarın hatası ve beklemesi geçersizdir. Veritabanına burada
    yazılmaz (tarama kilidi ayar kaydını bekletmesin); beklemeyi sonraki flush kaldırır."""
    global last_error
    last_error = None
    _setting_changed.set()


def _plain(text: str) -> str:
    """HTML mesajın etiketsiz hali (Telegram biçimlendirmeyi reddederse)."""
    return html.unescape(re.sub(r"<[^>]*>", "", text))


def _fault(r: SendResult) -> str | None:
    """400'ün sorumlusu: "message" (mesaj silinir), "chat" (hiçbir mesaj silinmez, kuyruk bekler) veya "unknown".
    Diğer hatalarda None."""
    if r.status != 400:
        return None
    why = r.reason.lower()
    return ("message" if any(x in why for x in MESSAGE_ERRORS) else
            "chat" if any(x in why for x in CHAT_ERRORS) else "unknown")


def _describe(id_: int, text: str) -> str:
    """Günlükte kaybolan mesajı tanıtan özet: kuyruk numarası, ilk satır ve CVE'ler."""
    plain = _plain(text)
    cves = list(dict.fromkeys(re.findall(r"CVE-\d{4}-\d+", plain)))
    return f"#{id_} {plain.split(chr(10), 1)[0][:100]} [{', '.join(cves[:SUMMARY_IDS])}]"


def _next(conn, now: datetime):
    """Gönderilecek (mesaj, karşılaştırma mı) ya da None. Bekleme bütün kuyruğa yazıldığından en eski mesaja bakılır.
    Kuyruğu tanınmayan bir 400 bekletiyorsa, daha önce kullanılmamış ilk mesaj karşılaştırma için sıradan önce denenir."""
    sql = "SELECT id, text, silent, attempts, created, next_at FROM telegram_outbox WHERE id > ? ORDER BY id LIMIT 1"
    head = conn.execute(sql, (0,)).fetchall()
    if not head:
        return None
    if not _iso(now) < head[0][5] <= _longest_pause(now):
        return head[0], False
    if _suspect and (_suspect.id, _suspect.created) == (head[0][0], head[0][4]):
        new = conn.execute(sql, (_suspect.probed,)).fetchall()
        if new:
            return new[0], True
    return None


def flush(conn, now: datetime | None = None) -> int:
    """Kuyruktaki mesajları sırayla gönderir; gönderilen mesaj sayısı. Çağıranın açık işlemini commit eder.

    Gönderim sırasında açık işlem yoktur ve her mesajın sonucu hemen commit edilir: süreç ölürse gönderilmiş mesajlar
    yinelenmez, kalanlar kaybolmaz (yalnızca gönderim ile commit arasında ölürse o tek mesaj ikinci kez gidebilir).
    Geçici hatada bütün kuyruk bekler (429'da Telegram'ın istediği kadar, diğerlerinde 1, 2, 4… dk); 6 saatten eskisi
    atılır. Telegram'ın biçimi yüzünden reddettiği mesaj silinir. Tanınmayan bir 400'de sıradaki mesaj denenir: o giderse
    suçlu ilk mesajdır ve silinir, gitmezse sohbettir ve kuyruk bekler. Başka bir iş parçacığı gönderiyorsa 0 döner."""
    sent = 0
    while configured() and _flush_lock.acquire(blocking=False):
        try:
            sent += _send_queue(conn, now)
        except BaseException:
            conn.rollback()
            raise
        finally:
            _flush_lock.release()
        # Kuyruk boş görüldükten sonra, kilit bırakılmadan önce yazılan mesajın sahibi kilidi alamamıştır
        if not _setting_changed.is_set() and not _next(conn, now or datetime.now(timezone.utc)):
            break
    return sent


def _send_queue(conn, fixed_now: datetime | None) -> int:
    global last_error, _suspect
    clock = lambda: fixed_now or datetime.now(timezone.utc)
    stale = _iso(clock() - timedelta(hours=OUTBOX_MAX_HOURS))
    expired = conn.execute("SELECT id, created, text FROM telegram_outbox WHERE created < ?", (stale,)).fetchall()
    conn.executemany("DELETE FROM telegram_outbox WHERE id = ?", [(r[0],) for r in expired])
    changed = _setting_changed.is_set()
    if changed:
        _setting_changed.clear()        # yazmadan önce: bundan sonra kaydedilen ayar yeniden işaretler
    try:
        if changed:
            conn.execute("UPDATE telegram_outbox SET attempts = 0, next_at = ?", (_iso(clock()),))
            _suspect = None
        conn.commit()
    except BaseException:
        if changed:
            _setting_changed.set()      # bekleme kalkmadı, sonraki flush yeniden denesin
        raise
    for id_, created, text in expired:
        if (id_, created) in _sent_undeleted:
            _sent_undeleted.discard((id_, created))
        else:
            log.warning("telegram: mesaj %d saattir gönderilemedi, atıldı: %s", OUTBOX_MAX_HOURS, _describe(id_, text))
    def drop(row, why: str) -> None:
        global last_error
        conn.execute("DELETE FROM telegram_outbox WHERE id = ?", (row[0],))
        last_error = why
        log.warning("telegram: mesaj kalıcı olarak reddedildi (%s), silindi: %s", why, _describe(row[0], row[1]))

    sent, failed, retry_id = 0, None, None      # failed: bu turda tanınmayan 400 alan (mesaj, açıklama)
    while found := _next(conn, clock()):
        row, probing = found
        id_, text, silent, attempts, created, _ = row
        key = (id_, created)
        if key in _sent_undeleted:
            conn.execute("DELETE FROM telegram_outbox WHERE id = ?", (id_,))
            conn.commit()
            _sent_undeleted.discard(key)
            continue
        newest = conn.execute("SELECT MAX(id) FROM telegram_outbox").fetchall()[0][0]
        res = send_text(text, silent=bool(silent))
        if _fault(res) in ("message", "unknown"):
            res = send_text(_plain(text), silent=bool(silent), parse_mode=None)
        fault = _fault(res)
        if res.ok:
            last_error = None
            _sent_undeleted.add(key)
            sent += 1
            conn.execute("DELETE FROM telegram_outbox WHERE id = ?", (id_,))
            if probing:
                if failed and not _setting_changed.is_set():
                    drop(*failed)
                else:       # ret ile bu gönderim arasında sohbet düzelmiş ya da ayar değişmiş olabilir: bir kez daha dene
                    retry_id = _suspect.id
                conn.execute("UPDATE telegram_outbox SET next_at = ?", (_iso(clock()),))
                _suspect = failed = None
            conn.commit()
            _sent_undeleted.discard(key)
        elif fault == "message" or (fault == "unknown" and id_ == retry_id
                                      and not _setting_changed.is_set()):
            drop(row, res.reason)
            conn.commit()
        else:
            if res.status is None:
                log.warning("telegram: gönderilemedi, yeniden denenecek: %s", res.reason)
            else:
                if res.reason != last_error:        # aynı hata her denemede yinelenmez
                    log.warning("telegram: mesaj gönderilemedi: %s", res.reason)
                last_error = res.reason
            if probing and fault:                   # suçlu sohbet; başlamış bekleme sürer, uzamaz
                _suspect = _suspect._replace(probed=newest) if fault == "unknown" else None
                return sent
            wait = timedelta(seconds=res.retry_after) if res.retry_after else timedelta(minutes=min(2 ** attempts, 60))
            wait = min(wait, timedelta(hours=OUTBOX_MAX_HOURS, seconds=-1))     # _longest_pause'u aşmasın
            until = _iso(clock() + wait + timedelta(microseconds=999_999))     # saniyeye yukarı yuvarla
            conn.execute("UPDATE telegram_outbox SET attempts = attempts + (id = ?), next_at = ?", (id_, until))
            conn.commit()
            if fault != "unknown":
                _suspect = None
                return sent
            _suspect, failed = Suspect(id_, created, probed=id_), (row, res.reason)     # sıradaki mesajla karşılaştır
    return sent
