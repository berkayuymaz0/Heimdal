"""Telegram grubunda bot komutları ve günlük özet.

Komutlar (yalnızca TELEGRAM_CHAT_ID grubundan; bot herkese açık olsa da başka sohbetlere cevap verilmez):
  /cve CVE-2024-3400  kaydın seviyesi, nedeni, erişim etiketi ve risk satırı
  /durum              sistem durumu (heartbeat ile aynı) + son 24 saatteki yükselmeler
  /ozet               günlük özetin şu anki hâli
  /help               komut listesi (/yardim da çalışır)
Komutlar getUpdates uzun yoklamasıyla alınır (webhook/ek ayar gerekmez); TELEGRAM_COMMANDS=0 kapatır.

Günlük özet: her gün TELEGRAM_DIGEST_HOUR (Türkiye saati, varsayılan 9) ile iki saat sonrası arasında bir kez
gönderilir; gün işareti veritabanında tutulur, yeniden başlatma ikinci özet üretmez. "off" kapatır.
"""
import html
import logging
import re
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import requests

from core import db, exposure, heartbeat, notifier, settings, telegram

log = logging.getLogger("heimdal")
TR = heartbeat.TR
POLL_TIMEOUT = 50          # getUpdates uzun yoklama (sn)
DIGEST_WINDOW_HOURS = 2    # saatinde açık değilse bu kadar geç gönderilebilir; sonrası o gün atlanır
CVE_RE = re.compile(r"CVE-(?:1999|20\d\d)-\d{4,}", re.I)
COMMANDS = [("cve", "CVE sorgula: /cve CVE-2024-3400"), ("vendor", "Üretici/ürün: /vendor fortinet"),
            ("durum", "Sistem durumu ve son 24 saat"),
            ("ozet", "Günlük özetin şu anki hâli"), ("help", "Komut listesi")]
HELP = ("🤖 <b>Heimdal komutları</b>\n"
        "/cve CVE-2024-3400 — seviye, neden ve erişim bilgisi\n"
        "/vendor fortinet — üretici veya ürünün son 30 gündeki E2+ zafiyetleri\n"
        "/durum — sistem durumu ve son 24 saatteki yükselmeler\n"
        "/ozet — günlük özetin şu anki hâli\n"
        "/help — bu liste")
_esc = telegram._esc


def commands_enabled() -> bool:
    return (settings.get("TELEGRAM_COMMANDS") or "1").strip() != "0"


def digest_hour() -> int | None:
    """Türkiye saatiyle özet saati; kapalıysa None."""
    raw = settings.get("TELEGRAM_DIGEST_HOUR")
    v = "9" if raw is None else raw.strip().lower()
    if v in ("", "off", "-1", "kapalı"):
        return None
    try:
        h = int(v)
    except ValueError:
        return 9
    return h if 0 <= h <= 23 else None


# ---------------- Küçük durum deposu (feed_items) ----------------

def _state(conn, prefix: str) -> str | None:
    r = conn.execute("SELECT item_key FROM feed_items WHERE source = 'telegram' AND item_key LIKE ?",
                     (f"{prefix}:%",)).fetchone()
    return r[0].split(":", 1)[1] if r else None


def _set_state(conn, prefix: str, value: str) -> None:
    conn.execute("DELETE FROM feed_items WHERE source = 'telegram' AND item_key LIKE ?", (f"{prefix}:%",))
    conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('telegram', ?, ?)",
                 (f"{prefix}:{value}", db.now()))
    conn.commit()


# ---------------- Komutlar ----------------

def parse_command(text: str | None) -> tuple[str, str] | None:
    """"/cve@HeimdalBot cve-2024-3400" -> ("cve", "cve-2024-3400"). Komut değilse None."""
    m = re.match(r"^/([a-zA-Z_]+)(?:@\w+)?(?:\s+(.*))?$", (text or "").strip(), re.S)
    return (m.group(1).lower(), (m.group(2) or "").strip()) if m else None


def cve_reply(conn, arg: str, base: str | None) -> str:
    m = CVE_RE.search(arg or "")
    if not m:
        return "Kullanım: <code>/cve CVE-2024-3400</code>"
    cve = m.group(0).upper()
    v = conn.execute(
        "SELECT v.*, EXISTS (SELECT 1 FROM evidence hx WHERE hx.cve_id = v.cve_id AND hx.source = 'shadowserver')"
        " AS honeypot, (SELECT COUNT(*) FROM affected a WHERE a.cve_id = v.cve_id) AS affected_n"
        " FROM vulns v WHERE cve_id = ?", (cve,)).fetchone()
    if not v:
        return f"🔎 <b>{cve}</b>\nHeimdal'da kayıt yok (izlenen kaynaklarda henüz hiçbir sinyal görülmedi)."
    e = dict(v)
    e["new_level"], e["kind"] = e["e_level"], "level"
    e["exposure"], e["exposure_reason"] = exposure.classify(e["cvss_vector"], e["ssvc_automatable"],
                                                            bool(e["honeypot"]))
    if e["e_level"] > 0:
        e["why_parts"] = notifier.reason_parts(conn, cve, e["e_level"])
        e["why_head"] = "Neden bu seviyede?"
    if e.get("seen_24h"):
        e["trend_merged"] = True     # 🔥 satırı: son 24 saatte bahsetme var
    text = telegram._single_level(e, base)
    if e.get("record_status") == "rejected":
        e["title"] = None
        text = telegram._single_level(e, base)
        text = "⛔ <b>Geri çekilmiş CVE (REJECTED)</b> · listede ve bildirimlerde gösterilmez\n" + text
    elif e.get("record_status") == "missing":
        text = "👻 <b>CVE Program'da kaydı yok</b> (RESERVED veya hatalı ID olabilir)\n" + text
    return text


VENDOR_DAYS, VENDOR_MAX = 30, 12
PLACEHOLDER_VENDORS = {"n/a", "na", "unknown", "-"}


def vendor_reply(conn, arg: str, base: str | None, now: datetime | None = None) -> str:
    """Üretici/ürün adıyla (vendor veya product içinde geçen): son 30 günde E2+'ya yükselenler ve toplamlar."""
    q = " ".join((arg or "").split())
    if len(q) < 2 or q.lower() in PLACEHOLDER_VENDORS:
        return "Kullanım: <code>/vendor fortinet</code> (üretici veya ürün adı, en az 2 harf)"
    now = now or datetime.now(timezone.utc)
    since = (now - timedelta(days=VENDOR_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    like = f"%{q}%"
    match = ("(v.vendor LIKE ? OR v.product LIKE ?) AND lower(COALESCE(v.vendor, '')) NOT IN ('n/a', 'na', 'unknown', '-')"
             f" AND {db.NOT_REJECTED.replace('record_status', 'v.record_status')}")
    cols = ("v.cve_id, v.e_level lvl, v.vendor, v.product, v.epss, v.cvss_vector, v.ssvc_automatable,"
            " EXISTS (SELECT 1 FROM evidence hx WHERE hx.cve_id = v.cve_id AND hx.source = 'shadowserver') honeypot")
    totals = conn.execute(f"SELECT COUNT(*), SUM(v.e_level = 3), SUM(v.e_level = 2) FROM vulns v WHERE {match}",
                          (like, like)).fetchone()
    if not totals[0]:
        return f"🏢 <b>{_esc(q)}</b>\nBu adla eşleşen üretici veya ürün kaydı yok."
    names = [r[0] for r in conn.execute(
        f"SELECT v.vendor FROM vulns v WHERE {match} GROUP BY lower(v.vendor) ORDER BY COUNT(*) DESC LIMIT 3", (like, like))]
    rows = [dict(r) for r in conn.execute(
        f"SELECT {cols}, MAX(ev.at) at FROM events ev JOIN vulns v USING (cve_id)"
        f" WHERE ev.kind = 'level' AND ev.notified != 2 AND ev.new_level >= 2 AND ev.at >= ? AND {match} GROUP BY v.cve_id",
        (since, like, like))]
    expo = 0
    for r in conn.execute(f"SELECT v.cvss_vector, v.ssvc_automatable, EXISTS (SELECT 1 FROM evidence hx WHERE"
                          f" hx.cve_id = v.cve_id AND hx.source = 'shadowserver') FROM vulns v WHERE v.e_level >= 2 AND {match}",
                          (like, like)):
        expo += exposure.classify(r[0], r[1], bool(r[2]))[0] is not None
    for r in rows:
        r["exposure"], _ = exposure.classify(r["cvss_vector"], r["ssvc_automatable"], bool(r["honeypot"]))
    rows.sort(key=lambda r: (r["exposure"] is None, -r["lvl"], -(r["epss"] or 0)))
    head = " / ".join(names) if names else q
    out = [f"🏢 <b>{_esc(head)}</b> — son {VENDOR_DAYS} gün"]

    def line(r, with_date=True):
        tag = f" {exposure.SHORT[r['exposure']]}" if r["exposure"] else ""
        prod = r["product"] if r["product"] and r["product"].lower() != "n/a" else None
        when = f" · {datetime.strptime(r['at'][:10], '%Y-%m-%d').strftime('%d.%m')}" if with_date and r.get("at") else ""
        return (f"• {('<b>' + _esc(prod[:40]) + '</b> — ') if prod else ''}{telegram._cve_link(r['cve_id'], base)}"
                f" {telegram.LEVEL_ICON[r['lvl']]}{tag}{when}")

    if rows:
        c3, c2 = sum(r["lvl"] == 3 for r in rows), sum(r["lvl"] == 2 for r in rows)
        out.append(" · ".join(x for x in (f"🔴 {c3} aktif sömürü" if c3 else "", f"🟠 {c2} silahlanmış" if c2 else "")
                              if x) + " seviyesine yükseldi")
        out += [line(r) for r in rows[:VENDOR_MAX]]
        if len(rows) > VENDOR_MAX:
            out.append(f"<i>+{len(rows) - VENDOR_MAX} daha</i>")
    else:
        out.append("Son 30 günde E2+ yükselme yok.")
        recent = [dict(r) for r in conn.execute(
            f"SELECT {cols} FROM vulns v WHERE v.e_level = 3 AND {match}"
            " ORDER BY COALESCE(v.first_active_at, v.e_changed_at) DESC LIMIT 5", (like, like))]
        if recent:
            for r in recent:
                r["exposure"], _ = exposure.classify(r["cvss_vector"], r["ssvc_automatable"], bool(r["honeypot"]))
            out += ["", "<b>En son aktif sömürülenler</b>"] + [line(r, with_date=False) for r in recent]
    out += ["", f"📊 Toplam: 🔴 E3 {_fmt(totals[1] or 0)} · 🟠 E2 {_fmt(totals[2] or 0)} · 🌐 E2+ {_fmt(expo)}"]
    if base:
        out.append(f'🔗 <a href="{html.escape(base)}/?q={quote(q)}">Heimdal\'da aç</a>')
    return "\n".join(out)


def _level_counts_24h(conn, now: datetime) -> dict[int, int]:
    since = (now - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = conn.execute(
        "SELECT lvl, COUNT(*) FROM (SELECT ev.cve_id, MAX(ev.new_level) lvl FROM events ev JOIN vulns v USING (cve_id)"
        f" WHERE ev.kind = 'level' AND ev.notified != 2 AND ev.at >= ? AND {db.NOT_REJECTED.replace('record_status', 'v.record_status')}"
        " GROUP BY ev.cve_id) GROUP BY lvl", (since,)).fetchall()
    return {r[0]: r[1] for r in rows}


def _counts_line(counts: dict[int, int]) -> str:
    parts = [f"{telegram.LEVEL_ICON[l]} {counts[l]} {name}" for l, name in
             ((3, "aktif sömürü"), (2, "silahlanmış"), (1, "PoC")) if counts.get(l)]
    return " · ".join(parts) if parts else "yeni yükselme yok"


def status_reply(conn, health_fn, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    text, _, _ = heartbeat.compose(health_fn(), heartbeat.source_counts(), None)
    return f"{text}\n📈 Son 24 saat: {_counts_line(_level_counts_24h(conn, now))}"


# ---------------- Günlük özet ----------------

def _fmt(n: int) -> str:
    return f"{n:,}".replace(",", ".")


def compose_digest(conn, now: datetime | None = None, base: str | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    since = (now - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    nr = db.NOT_REJECTED.replace("record_status", "v.record_status")
    rows = [dict(r) for r in conn.execute(
        "SELECT v.cve_id, MAX(ev.new_level) lvl, v.vendor, v.product, v.epss, v.cvss_vector, v.ssvc_automatable,"
        " EXISTS (SELECT 1 FROM evidence hx WHERE hx.cve_id = v.cve_id AND hx.source = 'shadowserver') honeypot"
        f" FROM events ev JOIN vulns v USING (cve_id) WHERE ev.kind = 'level' AND ev.notified != 2 AND ev.at >= ? AND {nr}"
        " GROUP BY v.cve_id", (since,))]
    counts: dict[int, int] = {}
    for r in rows:
        counts[r["lvl"]] = counts.get(r["lvl"], 0) + 1
        r["exposure"], _ = exposure.classify(r["cvss_vector"], r["ssvc_automatable"], bool(r["honeypot"]))
    top = sorted((r for r in rows if r["lvl"] >= 2), key=lambda r: (-r["lvl"], -(r["epss"] or 0)))
    internet = [r for r in top if r["exposure"]]
    other = [r for r in top if not r["exposure"]]

    def line(r):
        tag = f" {exposure.SHORT[r['exposure']]}" if r["exposure"] else ""
        return f"• {telegram._lead(r, 40)}{telegram._cve_link(r['cve_id'], base)} {telegram.LEVEL_ICON[r['lvl']]}{tag}"

    out = [f"📋 <b>Günlük özet</b> · {now.astimezone(TR).strftime('%d.%m.%Y')}",
           f"Son 24 saat: {_counts_line(counts)}"]
    for head, items, cap in (("🌐 <b>İnternetten sömürülebilir</b> (E2+)", internet, 8), ("<b>Diğer E2+</b>", other, 5)):
        if items:
            out += ["", head, *(line(r) for r in items[:cap])]
            if len(items) > cap:
                out.append(f"<i>+{len(items) - cap} daha</i>")
    trend = [dict(r) for r in conn.execute(
        "SELECT v.cve_id, v.e_level lvl, v.seen_24h, v.vendor, v.product, v.cvss_vector, v.ssvc_automatable,"
        " EXISTS (SELECT 1 FROM evidence hx WHERE hx.cve_id = v.cve_id AND hx.source = 'shadowserver') honeypot"
        f" FROM vulns v WHERE v.trending_at >= ? AND {nr} ORDER BY v.seen_24h DESC LIMIT 30", (since,))]
    for r in trend:
        r["exposure"], _ = exposure.classify(r["cvss_vector"], r["ssvc_automatable"], bool(r["honeypot"]))
    trend = [r for r in trend if r["lvl"] >= 1 or r["exposure"]][:5]
    if trend:
        out += ["", "🔥 <b>Gündem</b>"] + [
            f"• {telegram._lead(r, 40)}{telegram._cve_link(r['cve_id'], base)} {telegram.LEVEL_ICON[r['lvl']]}"
            + (f" {exposure.SHORT[r['exposure']]}" if r["exposure"] else "") + f" · {r['seen_24h'] or 0} kişi"
            for r in trend]
    total = {r[0]: r[1] for r in conn.execute(
        f"SELECT e_level, COUNT(*) FROM vulns WHERE e_level >= 2 AND {db.NOT_REJECTED} GROUP BY e_level")}
    out += ["", f"📊 Toplam: 🔴 E3 {_fmt(total.get(3, 0))} · 🟠 E2 {_fmt(total.get(2, 0))}"]
    if base:
        out.append(f'🔗 <a href="{html.escape(base)}">Heimdal\'da aç</a>')
    return "\n".join(out)


def digest_due(conn, now: datetime) -> str | None:
    """Özet gönderilecekse günün tarihi (TR), değilse None."""
    h = digest_hour()
    if h is None:
        return None
    local = now.astimezone(TR)
    if not (h <= local.hour < h + DIGEST_WINDOW_HOURS):
        return None
    day = local.strftime("%Y-%m-%d")
    return None if _state(conn, "digest") == day else day


def maybe_send_digest(conn, now: datetime | None = None) -> bool:
    """Gün işareti ve özet mesajı tek işlemde yazılır: tarama uzun bir yazmadayken kilit olursa ikisi de yazılmaz
    ve bir sonraki turda (pencere içinde) yeniden denenir; ya ikisi birden kalıcıdır ya hiçbiri."""
    now = now or datetime.now(timezone.utc)
    day = digest_due(conn, now)
    if not day:
        return False
    text, ts = compose_digest(conn, now, telegram.site_url()), db.now()
    try:
        conn.execute("DELETE FROM feed_items WHERE source = 'telegram' AND item_key LIKE 'digest:%'")
        conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('telegram', ?, ?)", (f"digest:{day}", ts))
        conn.execute("INSERT INTO telegram_outbox(text, silent, created, next_at) VALUES (?, 0, ?, ?)", (text, ts, ts))
        conn.commit()
    except sqlite3.OperationalError as e:
        conn.rollback()
        log.warning("günlük özet şimdi yazılamadı (%s), sonraki turda yeniden denenecek", e)
        return False
    try:
        telegram.flush(conn)
    except sqlite3.OperationalError as e:
        conn.rollback()     # mesaj kuyrukta; bildirim turunda gönderilir
        log.warning("günlük özet kuyrukta bekliyor (%s)", e)
    return True


# ---------------- Yoklama ----------------

def handle(conn, update: dict, health_fn) -> bool:
    """Tek güncellemeyi işler; cevap verildiyse True."""
    msg = update.get("message") or update.get("edited_message") or {}
    chat = str((msg.get("chat") or {}).get("id", ""))
    if not chat or chat != (settings.get("TELEGRAM_CHAT_ID") or ""):
        return False                     # başka sohbet: yok sayılır
    cmd = parse_command(msg.get("text"))
    if not cmd:
        return False
    name, arg = cmd
    base = telegram.site_url()
    if name == "cve":
        text = cve_reply(conn, arg, base)
    elif name in ("vendor", "urun"):
        text = vendor_reply(conn, arg, base)
    elif name == "durum":
        text = status_reply(conn, health_fn)
    elif name == "ozet":
        text = compose_digest(conn, base=base)
    elif name in ("help", "yardim", "start"):     # /yardim eski ad, çalışmaya devam eder
        text = HELP
    else:
        return False                     # bilinmeyen komut: grup sohbetini kirletmemek için sessiz
    ok, why = telegram.send_text(text, reply_to=msg.get("message_id"))
    if not ok:
        log.warning("telegram komut cevabı gönderilemedi: %s", why)
    return ok


def _api(method: str, http_timeout: float, /, **params) -> dict:
    """params Telegram'a gider (getUpdates'in kendi 'timeout' parametresi dahil); http_timeout istek süresidir."""
    token = settings.get("TELEGRAM_BOT_TOKEN")
    r = requests.post(f"{telegram.API}/bot{token}/{method}", json=params, timeout=http_timeout)
    body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
    if not body.get("ok"):
        raise TelegramError(r.status_code, body.get("description") or f"HTTP {r.status_code}")
    return body


class TelegramError(Exception):
    def __init__(self, status: int, description: str):
        super().__init__(description)
        self.status = status


def poll_once(conn, health_fn, cur: dict, timeout: int = POLL_TIMEOUT) -> int:
    """Bir getUpdates turu; işlenen güncelleme sayısı.

    offset bellekte (cur["offset"]) tutulur: her mesajda veritabanına yazmak, tarama uzun bir yazma işlemindeyken
    kilide takılıyordu. Yeniden başlatmada sorun olmaz: Telegram, daha yüksek offset'le onaylanmış güncellemeleri
    bir daha göndermez. Veritabanında yalnızca "ilk açılış yapıldı" işareti tutulur."""
    if cur.get("offset") is None:
        if _state(conn, "init") is None:
            # Hiç çalışmamış: bot eklenmeden önceki/bekleyen eski mesajlara cevap verilmez
            res = _api("getUpdates", 30, offset=-1, timeout=0).get("result") or []
            cur["offset"] = res[-1]["update_id"] + 1 if res else 0
            try:
                _set_state(conn, "init", "1")
            except sqlite3.OperationalError:
                conn.rollback()     # işaret sonraki açılışta yazılır; şimdilik bellekteki offset yeter
            return 0
        cur["offset"] = 0           # yeniden başlatma: Telegram yalnızca onaylanmamışları döndürür
    res = _api("getUpdates", timeout + 10, offset=cur["offset"], timeout=timeout,
               allowed_updates=["message"]).get("result") or []
    for u in res:
        cur["offset"] = u["update_id"] + 1    # önce ilerlet: hatalı mesaj döngüye sokmasın
        try:
            handle(conn, u, health_fn)
        except Exception:
            log.exception("telegram komutu işlenemedi")
    return len(res)


def start(health_fn, stop: threading.Event) -> threading.Thread:
    t = threading.Thread(target=loop, args=(health_fn, stop), name="heimdal-telegram-bot", daemon=True)
    t.start()
    return t


def loop(health_fn, stop: threading.Event) -> None:
    registered, backoff, warned_conflict, cur = False, 5, False, {}
    while not stop.is_set():
        if not telegram.configured():
            stop.wait(60)
            continue
        conn = db.connect()
        try:
            try:
                maybe_send_digest(conn)
            except Exception:
                log.exception("günlük özet gönderilemedi")
            if not commands_enabled():
                stop.wait(60)
                continue
            if not registered:
                _api("setMyCommands", 15, commands=[{"command": c, "description": d} for c, d in COMMANDS])
                registered = True
            poll_once(conn, health_fn, cur)
            backoff, warned_conflict = 5, False
        except TelegramError as e:
            if e.status == 409:
                # Aynı token'la başka bir yoklayıcı (ör. yerel kopya) veya webhook var
                if not warned_conflict:
                    log.warning("telegram komutları: getUpdates çakışması (%s); 5 dk sonra tekrar", e)
                    warned_conflict = True
                stop.wait(300)
            else:
                log.warning("telegram komutları: %s", e)
                stop.wait(backoff)
                backoff = min(backoff * 2, 300)
        except requests.RequestException as e:
            log.warning("telegram komutları: bağlantı hatası (%s)", type(e).__name__)   # URL token içerir
            stop.wait(backoff)
            backoff = min(backoff * 2, 300)
        except Exception:
            log.exception("telegram komut döngüsü")
            stop.wait(backoff)
            backoff = min(backoff * 2, 300)
        finally:
            conn.close()
