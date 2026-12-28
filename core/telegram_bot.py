"""Telegram grubunda bot komutları ve günlük özet.

Komutlar (yalnızca TELEGRAM_CHAT_ID grubundan; bot herkese açık olsa da başka sohbetlere cevap verilmez):
  /cve CVE-2024-3400  kaydın seviyesi, nedeni, erişim etiketi ve risk satırı
  /vendor fortinet    üreticinin (yoksa ürünün) son 30 günde E2+'ya yükselen kayıtları; /urun da çalışır
  /durum              sistem durumu (heartbeat ile aynı) + son 24 saatteki yükselmeler
  /ozet               günlük özetin şu anki hâli
  /help               komut listesi (/yardim da çalışır)
Komutlar getUpdates uzun yoklamasıyla alınır (webhook/ek ayar gerekmez); TELEGRAM_COMMANDS=0 kapatır.
Cevapsız kalanlar: 10 dakikadan eski komut, başka bota yazılmış komut (/help@BaskaBot), dakikada altıdan sonrakiler.

Günlük özet: her gün TELEGRAM_DIGEST_HOUR (Türkiye saati, varsayılan 9) ile iki saat sonrası arasında bir kez
gönderilir (23'te pencere gece yarısını aşar, özet başladığı günündür); gün işareti veritabanında tutulur, yeniden başlatma ikinci özet üretmez. "off" kapatır.
"""
import contextlib
import html
import json
import logging
import re
import sqlite3
import threading
import time
from collections import Counter, deque
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import requests

from core import db, exposure, heartbeat, notifier, settings, telegram, trend
from core.exploitability import raised_since
from core.vendor_search import contains, similar_vendors
from core.vendors import vendor_key

log = logging.getLogger("heimdal")
TR = heartbeat.TR
POLL_TIMEOUT = 50          # getUpdates uzun yoklama (sn)
DIGEST_WINDOW_HOURS = 2    # saatinde açık değilse bu kadar geç gönderilebilir; sonrası o gün atlanır
DIGEST_RETRY = 300         # özet hata verirse yeniden deneme arası (sn): sürekli hata günlüğü doldurmasın
COMMAND_MAX_AGE = 600      # bundan eski komuta cevap verilmez (sn): bot kapalıyken birikenler
COMMANDS_PER_MINUTE = 6    # sohbet başına, kayan 60 saniyede cevaplanan komut
BOT_NAME_RETRY = 60        # getMe başarısızsa yeniden sorma arası (sn)
BOT_NAME_REFRESH = 3600    # başka ada yazılmış komutta (bot yeniden adlandırılmış olabilir) adı yeniden sorma arası (sn)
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
_clock = time.monotonic    # süre ölçümü (sistem saati değişse de geri gitmez)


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

def parse_command(text: str | None) -> tuple[str, str, str | None] | None:
    """"/cve@HeimdalBot cve-2024-3400" -> ("cve", "cve-2024-3400", "HeimdalBot"); bot adı yazılmamışsa üçüncüsü None.
    Komut değilse None."""
    m = re.match(r"^/([a-zA-Z_]+)(?:@(\w+))?(?:\s+(.*))?$", (text or "").strip(), re.S)
    return (m.group(1).lower(), (m.group(3) or "").strip(), m.group(2)) if m else None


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
        fresh = (datetime.now(timezone.utc) - timedelta(hours=trend.TRENDING_HOURS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        # 🔥 yalnızca listedeki "Gündemde" rozetiyle aynı koşulda; tek tük bahsetme 💬 satırıdır
        e["trend_merged" if (e["trending_at"] or "") >= fresh else "mentioned"] = True
    text = telegram._single_level(e, base)
    if e.get("record_status") == "rejected":
        e["title"] = None
        text = telegram._single_level(e, base)
        text = "⛔ <b>Geri çekilmiş CVE (REJECTED)</b> · listede ve bildirimlerde gösterilmez\n" + text
    return text


VENDOR_DAYS, VENDOR_MAX = 30, 12
VENDOR_QUERY_MAX, VENDOR_SHOWN = 200, 60      # aranan metin (panelle aynı sınır) ve mesajda gösterilen kısmı


def _rows(conn, where: str, args) -> list[dict]:
    """Mesaj satırlarının CVE'leri (vulns v): güncel seviye (lvl), son yükselme anı (at: last_change) ve erişim etiketi."""
    rows = [dict(r) for r in conn.execute(
        "SELECT v.cve_id, v.e_level lvl, v.vendor, v.product, v.epss, v.seen_24h, v.cvss_vector, v.ssvc_automatable,"
        " v.last_change at,"
        " EXISTS (SELECT 1 FROM evidence hx WHERE hx.cve_id = v.cve_id AND hx.source = 'shadowserver')"
        f" honeypot FROM vulns v WHERE {where}", args)]
    for r in rows:
        r["exposure"], _ = exposure.classify(r["cvss_vector"], r["ssvc_automatable"], bool(r["honeypot"]))
    return rows


def _starts_word(name: str | None, q: str) -> int:
    """q (fold edilmiş), adın başında ya da harf/rakam olmayan bir karakterden sonra mı geçiyor? ("sap": "SAP SE" evet,
    "WhatsApp" hayır)"""
    return int(re.search(r"(?<![^\W_])" + re.escape(q), db.fold(name or "")) is not None)


def vendor_reply(conn, arg: str, base: str | None, now: datetime | None = None) -> str:
    """Üretici ya da ürün adıyla: son 30 günde E2+'ya yükselenler ve toplamlar. Üretici, panelin vendor filtresi gibi
    vendor_key ile bulunur. Böyle bir üretici yoksa ürün adına bakılır: önce adında q ile başlayan kelime olanlar, hiç yoksa
    adın içinde geçenler (harfler panelin aramasındaki gibi eşleşir). Hiçbiri yoksa panelle aynı benzer adlar önerilir."""
    q = " ".join((arg or "").split())[:VENDOR_QUERY_MAX].rstrip()
    key = vendor_key(q)
    if len(q) < 2 or key is None:
        return "Kullanım: <code>/vendor fortinet</code> (üretici veya ürün adı, en az 2 harf)"
    now = now or datetime.now(timezone.utc)
    since = (now - timedelta(days=VENDOR_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.create_function("starts_word", 2, _starts_word, deterministic=True)
    by_key = f"v.vendor_key = ? AND {db.LISTED}"
    word = db.fold(q)
    like, like_args = contains("v.product", word)
    in_product = (f"{like} AND lower(COALESCE(v.vendor, '')) NOT IN ('n/a', 'na', 'unknown', '-')"
                  f" AND {db.LISTED}")
    by_word = in_product + " AND starts_word(v.product, ?)"
    for match, args in ((by_key, (key,)), (by_word, (*like_args, word)), (in_product, like_args)):
        totals = conn.execute(f"SELECT COUNT(*), SUM(v.e_level = 3), SUM(v.e_level = 2) FROM vulns v WHERE {match}",
                              args).fetchone()
        if totals[0]:
            break
    shown = q if len(q) <= VENDOR_SHOWN else q[:VENDOR_SHOWN].rstrip() + "…"
    # Öneri kopyalanıp yazılır, kısaltılamaz: uzun ad önerilmez
    names_like = [] if match is by_key else [n for n in similar_vendors(conn, q) if len(n) <= VENDOR_SHOWN]
    similar = "Benzer üreticiler: " + ", ".join(f"<code>/vendor {_esc(n)}</code>" for n in names_like) if names_like else None
    if not totals[0]:
        return "\n".join(filter(None, (f"🏢 <b>{_esc(shown)}</b>", "Bu adla eşleşen üretici veya ürün kaydı yok.", similar)))
    names = [r[0][:40] for r in conn.execute(
        f"SELECT v.vendor FROM vulns v WHERE {match} AND v.vendor != '' GROUP BY lower(v.vendor)"
        " ORDER BY COUNT(*) DESC LIMIT ?", (*args, 1 if match is by_key else 3))]      # anahtarda: aynı adın en yaygın yazımı
    raised = {c: lvl for c, lvl in raised_since(conn, since).items() if lvl >= 2}
    exploitable = _rows(conn, f"v.e_level >= 2 AND {match}", args)
    expo = sum(r["exposure"] is not None for r in exploitable)
    rows = [r for r in exploitable if r["cve_id"] in raised]
    rows.sort(key=lambda r: (r["exposure"] is None, -r["lvl"], -(r["epss"] or 0)))
    head = " / ".join(names) if names else shown
    out = [f"🏢 <b>{_esc(head)}</b> — son {VENDOR_DAYS} gün"]
    if match is not by_key:
        where = "bu kelimeyle başlayan ürünler" if match is by_word else "ürün adı da bununla başlamıyor, ad içinde geçenler"
        out.append(f"<i>“{_esc(shown)}” adlı üretici yok; {where}:</i>")

    def line(r, with_date=True):
        tag = f" {exposure.SHORT[r['exposure']]}" if r["exposure"] else ""
        prod = r["product"] if r["product"] and r["product"].lower() != "n/a" else None
        when = f" · {datetime.strptime(r['at'][:10], '%Y-%m-%d').strftime('%d.%m')}" if with_date and r.get("at") else ""
        return (f"• {('<b>' + _esc(prod[:40]) + '</b> — ') if prod else ''}{telegram._cve_link(r['cve_id'], base)}"
                f" {telegram.LEVEL_ICON[r['lvl']]}{tag}{when}")

    if rows:
        got = [raised[r["cve_id"]] for r in rows]
        c3, c2 = got.count(3), got.count(2)
        out.append(" · ".join(x for x in (f"🔴 {c3} aktif sömürü" if c3 else "", f"🟠 {c2} silahlanmış" if c2 else "")
                              if x) + " seviyesine yükseldi")
        out += [line(r) for r in rows[:VENDOR_MAX]]
        if len(rows) > VENDOR_MAX:
            out.append(f"<i>+{len(rows) - VENDOR_MAX} daha</i>")
    else:
        out.append("Son 30 günde E2+ yükselme yok.")
        recent = _rows(conn, f"v.e_level = 3 AND {match}"
                       " ORDER BY COALESCE(v.first_active_at, v.e_changed_at) DESC LIMIT 5", args)
        if recent:
            out += ["", "<b>En son aktif sömürülenler</b>"] + [line(r, with_date=False) for r in recent]
    out += ["", f"📊 Toplam: 🔴 E3 {_fmt(totals[1] or 0)} · 🟠 E2 {_fmt(totals[2] or 0)} · 🌐 E2+ {_fmt(expo)}"]
    if similar:
        out.append(similar)
    if base:
        param = "vendor" if match is by_key else "q"
        out.append(f'🔗 <a href="{html.escape(base)}/?{param}={quote(q)}">Heimdal\'da aç</a>')
    return "\n".join(out)


def _level_counts_24h(conn, now: datetime) -> dict[int, int]:
    since = (now - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return Counter(raised_since(conn, since).values())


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


def compose_digest(conn, now: datetime | None = None, base: str | None = None, day: str | None = None) -> str:
    """day: özetin günü (YYYY-MM-DD, TR); verilmezse şimdiki gün."""
    now = now or datetime.now(timezone.utc)
    day = day or now.astimezone(TR).strftime("%Y-%m-%d")
    since = (now - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    raised = raised_since(conn, since)
    rows = _rows(conn, "v.cve_id IN (SELECT value FROM json_each(?))", (json.dumps(list(raised)),))
    top = sorted((r for r in rows if raised[r["cve_id"]] >= 2), key=lambda r: (-r["lvl"], -(r["epss"] or 0)))
    internet = [r for r in top if r["exposure"]]
    other = [r for r in top if not r["exposure"]]

    def line(r):
        tag = f" {exposure.SHORT[r['exposure']]}" if r["exposure"] else ""
        return f"• {telegram._lead(r, 40)}{telegram._cve_link(r['cve_id'], base)} {telegram.LEVEL_ICON[r['lvl']]}{tag}"

    out = [f"📋 <b>Günlük özet</b> · {datetime.strptime(day, '%Y-%m-%d').strftime('%d.%m.%Y')}",
           f"Son 24 saat: {_counts_line(Counter(raised.values()))}"]
    for head, items, cap in (("🌐 <b>İnternetten sömürülebilir</b> (E2+)", internet, 8), ("<b>Diğer E2+</b>", other, 5)):
        if items:
            out += ["", head, *(line(r) for r in items[:cap])]
            if len(items) > cap:
                out.append(f"<i>+{len(items) - cap} daha</i>")
    trending = _rows(conn, f"v.trending_at >= ? AND {db.LISTED} ORDER BY v.seen_24h DESC LIMIT 30", (since,))
    trending = [r for r in trending if r["lvl"] >= 1 or r["exposure"]][:5]
    if trending:
        out += ["", "🔥 <b>Gündem</b>"] + [
            f"• {telegram._lead(r, 40)}{telegram._cve_link(r['cve_id'], base)} {telegram.LEVEL_ICON[r['lvl']]}"
            + (f" {exposure.SHORT[r['exposure']]}" if r["exposure"] else "") + f" · {r['seen_24h'] or 0} kişi"
            for r in trending]
    total = {r[0]: r[1] for r in conn.execute(
        f"SELECT e_level, COUNT(*) FROM vulns WHERE e_level >= 2 AND {db.LISTED} GROUP BY e_level")}
    out += ["", f"📊 Toplam: 🔴 E3 {_fmt(total.get(3, 0))} · 🟠 E2 {_fmt(total.get(2, 0))}"]
    if base:
        # Liste güncel seviyeye göre süzer (yükselmeden sonra geç kanıtla daha da çıkmış olabilir)
        url, label = ((base + telegram.summary_url(r["lvl"] for r in rows), "Yükselenleri Heimdal'da gör") if rows
                      else (base, "Heimdal'da aç"))
        out.append(f'🔗 <a href="{html.escape(url)}">{label}</a>')
    return "\n".join(out)


def digest_due(conn, now: datetime) -> str | None:
    """Özet gönderilecekse günü (TR), değilse None. Gün, pencerenin başladığı gündür: saat 23 ise 00:30'da dün."""
    h = digest_hour()
    if h is None:
        return None
    local = now.astimezone(TR)
    start = local.replace(hour=h, minute=0, second=0, microsecond=0)
    if start > local:
        start -= timedelta(days=1)
    if local - start >= timedelta(hours=DIGEST_WINDOW_HOURS):
        return None
    day = start.strftime("%Y-%m-%d")
    # Bugünün işareti de yeter: özet saati gece yarısından sonra değiştirildiyse dünün özeti ayrıca gitmez
    return None if _state(conn, "digest") in (day, local.strftime("%Y-%m-%d")) else day


def maybe_send_digest(conn, now: datetime | None = None) -> bool:
    """Gün işareti ve özet mesajı tek işlemde yazılır: tarama uzun bir yazmadayken kilit olursa ikisi de yazılmaz
    ve bir sonraki turda (pencere içinde) yeniden denenir; ya ikisi birden kalıcıdır ya hiçbiri."""
    now = now or datetime.now(timezone.utc)
    day = digest_due(conn, now)
    if not day:
        return False
    text, ts = compose_digest(conn, now, telegram.site_url(), day), db.now()
    try:
        conn.execute("DELETE FROM feed_items WHERE source = 'telegram' AND item_key LIKE 'digest:%'")
        conn.execute("INSERT INTO feed_items(source, item_key, seen_at) VALUES ('telegram', ?, ?)", (f"digest:{day}", ts))
        telegram.enqueue(conn, text)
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

# Cevaplanan komutlar; /urun, /yardim ve /start menüde yoktur ama çalışır
ANSWERS = {
    "cve": lambda conn, arg, health_fn: cve_reply(conn, arg, telegram.site_url()),
    "vendor": lambda conn, arg, health_fn: vendor_reply(conn, arg, telegram.site_url()),
    "durum": lambda conn, arg, health_fn: status_reply(conn, health_fn),
    "ozet": lambda conn, arg, health_fn: compose_digest(conn, base=telegram.site_url()),
    "help": lambda conn, arg, health_fn: HELP,
}
ANSWERS |= {"urun": ANSWERS["vendor"], "yardim": ANSWERS["help"], "start": ANSWERS["help"]}


def _too_old(date, now: datetime) -> bool:
    """Mesaj COMMAND_MAX_AGE'den eski mi? Tarihi olmayan, bozuk veya (saat farkıyla) ileride olan mesaj günceldir."""
    if isinstance(date, bool) or not isinstance(date, (int, float)) or date <= 0:
        return False
    return int(now.timestamp()) - date > COMMAND_MAX_AGE


def _bot_name(cur: dict, refresh: bool = False) -> str | None:
    """Botun kullanıcı adı. Token başına bir kez sorulur; öğrenilemezse None döner ve en erken BOT_NAME_RETRY sonra,
    yine adla yazılmış bir komut gelince yeniden sorulur. refresh: bilinen ad da en erken BOT_NAME_REFRESH sonra sorulur."""
    token, me = settings.get("TELEGRAM_BOT_TOKEN"), cur.get("me")
    me = me if me and me["token"] == token else None
    if me and (_clock() < me["retry_at"] or me["name"] and not refresh):
        return me["name"]
    name = me and me["name"]        # yeniden sorulamazsa bilinen ad geçerli kalır
    try:
        name = (_api("getMe", 5).get("result") or {}).get("username") or name
    except (TelegramError, requests.RequestException) as e:
        log.warning("telegram komutları: bot adı alınamadı (%s)", type(e).__name__)   # hata metni token'lı adresi içerebilir
    cur["me"] = {"token": token, "name": name, "retry_at": _clock() + (BOT_NAME_REFRESH if name else BOT_NAME_RETRY)}
    return name


def _for_us(target: str | None, chat: str, cur: dict) -> bool:
    """Komut bu bota mı yazılmış? Ad henüz bilinmiyorsa grupta (kimliği eksi ile başlar) adla yazılan komut başka botun
    olabilir, cevaplanmaz; birebir sohbette başka bot yoktur, cevaplanır."""
    if not target:
        return True
    name = _bot_name(cur)
    if name and target.lower() != name.lower():
        name = _bot_name(cur, refresh=True)
    return target.lower() == name.lower() if name else not chat.startswith("-")


def _within_limit(chat: str, cur: dict) -> bool:
    """Sohbet son 60 saniyedeki sınırını doldurmadıysa komutu sayar. Cevapsız bırakılanlar sayılmaz."""
    recent, t = cur.setdefault("answered", {}).setdefault(chat, deque()), _clock()
    while recent and t - recent[0] >= 60:
        recent.popleft()
    if len(recent) >= COMMANDS_PER_MINUTE:
        return False
    recent.append(t)
    return True


def handle(conn, update: dict, health_fn, cur: dict | None = None, now: datetime | None = None) -> bool:
    """Tek güncellemeyi işler; cevap verildiyse True. cur: döngünün belleği (bot adı, son cevapların zamanı).

    Bütün denetimler komut çalışmadan önce yapılır: yok sayılan komut hiçbir iş yapmaz, hiçbir cevap almaz."""
    cur = {} if cur is None else cur
    msg = update.get("message") or update.get("edited_message") or {}
    chat = str((msg.get("chat") or {}).get("id", ""))
    if not chat or chat != (settings.get("TELEGRAM_CHAT_ID") or ""):
        return False                     # başka sohbet: yok sayılır
    cmd = parse_command(msg.get("text"))
    if not cmd:
        return False
    name, arg, target = cmd
    if name not in ANSWERS:
        return False                     # bilinmeyen komut: grup sohbetini kirletmemek için sessiz
    if _too_old(msg.get("date"), now or datetime.now(timezone.utc)):
        return False
    if not _for_us(target, chat, cur) or not _within_limit(chat, cur):
        return False
    res = telegram.send_text(ANSWERS[name](conn, arg, health_fn), reply_to=msg.get("message_id"))
    if not res.ok:
        log.warning("telegram komut cevabı gönderilemedi: %s", res.reason)
    return res.ok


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
            handle(conn, u, health_fn, cur)
        except Exception:
            log.exception("telegram komutu işlenemedi")
    return len(res)


def start(health_fn, stop: threading.Event) -> threading.Thread:
    t = threading.Thread(target=loop, args=(health_fn, stop), name="heimdal-telegram-bot", daemon=True)
    t.start()
    return t


def loop(health_fn, stop: threading.Event) -> None:
    """Hiçbir hata (okunamayan veritabanı dahil) döngüyü bitirmez: beklenip yeniden denenir."""
    registered, backoff, warned_conflict, cur, digest_at = False, 5, False, {}, 0.0
    polled_token = None
    while not stop.is_set():
        conn = None
        try:
            if not telegram.configured():
                stop.wait(60)
                continue
            if (token := settings.get("TELEGRAM_BOT_TOKEN")) != polled_token:
                # Yeni bot: güncellemelerini baştan numaralar (eski offset hepsini atlatırdı), komut menüsü de boştur
                polled_token, registered = token, False
                cur.pop("offset", None)
            conn = db.connect()
            if _clock() >= digest_at:
                try:
                    maybe_send_digest(conn)
                except Exception:
                    log.exception("günlük özet gönderilemedi; %d dk sonra yeniden denenecek", DIGEST_RETRY // 60)
                    digest_at = _clock() + DIGEST_RETRY
                    conn.rollback()     # yarım kalan yazma, yoklama boyunca veritabanını kilitli tutmasın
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
            if conn is not None:
                with contextlib.suppress(sqlite3.Error):
                    conn.close()
