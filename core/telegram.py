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
from datetime import datetime, timedelta, timezone

import requests

from core import db, exposure, settings
from core.exploitability import LEVEL_LABEL

log = logging.getLogger("heimdal")
API = "https://api.telegram.org"
MAX_SINGLE = 5    # bundan fazla olayda tek özet mesaj (grup limiti: dakikada 20 mesaj)
SUMMARY_IDS = 20
TIMEOUT = 15


last_error: str | None = None   # son gönderim hatası (Telegram'ın açıklaması); /api/health uyarısında görünür
last_retry_after: int | None = None   # son 429 cevabında Telegram'ın istediği bekleme (sn)
OUTBOX_MAX_HOURS = 6             # bundan uzun süre gönderilemeyen mesaj bayattır, atılır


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
                 exposure.ACCOUNT: "🌐🔑 <b>İnternetten, hesapla sömürülebilir</b>"}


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
    if e.get("trend_merged"):
        out.append(f"🔥 <b>Gündemde</b> · son 24 saatte {_esc(e.get('seen_24h') or '?')} kişi bahsetti")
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
        parts.append("🌐 internetten, girişsiz")
    if exposure.ACCOUNT in tags:
        parts.append("🌐🔑 internetten, hesapla")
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
            lines = [f"🔥 <b>GÜNDEMDE</b> · son 24 saatte {_esc(e.get('seen_24h') or '?')} kişi bahsetti",
                     *([_product_line(e)] if _product_line(e) else []), *_exposure_lines(e), _cve_head(e['cve_id'], base)]
            if _title(e):
                lines.append(f"<i>{_esc(_title(e))}</i>")
            tail = [x for x in (_risk_line(e, with_level=True), _open_link(e["cve_id"], base)) if x]
            out.append("\n".join(lines + [""] + tail))
        return out
    lines = [f"🔥 <b>{len(events)} zafiyet gündemde</b>", ""]
    for e in events[:SUMMARY_IDS]:
        lines.append(f"• {_lead(e)}{_cve_link(e['cve_id'], base)}"
                     + (f" {exposure.SHORT[e['exposure']]}" if e.get("exposure") else "")
                     + (f" {LEVEL_ICON[e['new_level']]} E{e['new_level']}" if e["new_level"] else "")
                     + f" · {_esc(e.get('seen_24h') or '?')} kişi")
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


def send_text(text: str, token: str | None = None, chat_id: str | None = None,
              silent: bool = False, reply_to: int | None = None) -> tuple[bool, str]:
    """silent: bildirim sesi/titreşim olmadan (durum mesajları için). reply_to: yanıtlanan mesaj (bot komutları)."""
    token = token or settings.get("TELEGRAM_BOT_TOKEN")
    chat_id = chat_id or settings.get("TELEGRAM_CHAT_ID")
    try:
        payload = {"chat_id": chat_id, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True,
                   "disable_notification": silent}
        if reply_to:
            payload["reply_parameters"] = {"message_id": reply_to, "allow_sending_without_reply": True}
        r = requests.post(f"{API}/bot{token}/sendMessage", timeout=TIMEOUT, json=payload)
        body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        global last_error, last_retry_after
        last_retry_after = (body.get("parameters") or {}).get("retry_after") if r.status_code == 429 else None
        if r.ok and body.get("ok"):
            last_error = None
            return True, "gönderildi"
        why = chat_hint(body.get("description") or f"HTTP {r.status_code}", chat_id)
        if why != last_error:        # herkese açık /api/health metni gizler; aynı hata her mesajda yinelenmez
            log.warning("telegram: mesaj gönderilemedi: %s", why)
        last_error = why
        return False, last_error
    except requests.RequestException as e:
        return False, type(e).__name__


def notify(events: list, conn) -> int:
    """Taze seviye ve gündem olaylarından mesajları kuyruğa yazar ve kuyruğu gönderir; gönderilen mesaj sayısı.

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
    for text in messages(mine, base) + trend_messages(trending, base) + conflict_messages(conflicts, base):
        enqueue(conn, text)
    return flush(conn)


def enqueue(conn, text: str, silent: bool = False) -> None:
    ts = db.now()
    conn.execute("INSERT INTO telegram_outbox(text, silent, created, next_at) VALUES (?,?,?,?)",
                 (text, int(silent), ts, ts))
    conn.commit()


def flush(conn, now: datetime | None = None) -> int:
    """Kuyruktaki zamanı gelmiş mesajları sırayla gönderir. Hata olursa sıra bozulmasın diye durur ve sonra
    yeniden dener (429'da Telegram'ın istediği kadar, diğer hatalarda 1, 2, 4… dk); 6 saatten eskisi atılır."""
    if not configured():
        return 0
    now = now or datetime.now(timezone.utc)
    iso = lambda d: d.strftime("%Y-%m-%dT%H:%M:%SZ")
    stale = iso(now - timedelta(hours=OUTBOX_MAX_HOURS))
    dropped = conn.execute("DELETE FROM telegram_outbox WHERE created < ?", (stale,)).rowcount
    if dropped:
        log.warning("telegram: %d mesaj %d saattir gönderilemedi, atıldı", dropped, OUTBOX_MAX_HOURS)
    sent = 0
    for row in conn.execute("SELECT id, text, silent, attempts FROM telegram_outbox WHERE next_at <= ?"
                            " ORDER BY id", (iso(now),)).fetchall():
        ok, why = send_text(row[1], silent=bool(row[2]))
        if ok:
            conn.execute("DELETE FROM telegram_outbox WHERE id = ?", (row[0],))
            sent += 1
            continue
        # Token'ı içeren URL günlüğe yazılmaz; yalnızca Telegram'ın açıklaması
        log.warning("telegram gönderimi başarısız (sonra yeniden denenecek): %s", why)
        wait = timedelta(seconds=last_retry_after) if last_retry_after else timedelta(minutes=min(2 ** row[3], 60))
        conn.execute("UPDATE telegram_outbox SET attempts = attempts + 1, next_at = ? WHERE id = ?",
                     (iso(now + wait), row[0]))
        break
    conn.commit()
    return sent
