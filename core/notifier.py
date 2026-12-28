"""Web Push (VAPID) bildirimleri: sekme kapalıyken de tarayıcıya ulaşır.

VAPID anahtarları ilk kullanımda data/vapid_private.pem olarak üretilir.
"""
import base64
import json
import logging
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.cookiejar import DefaultCookiePolicy
from pathlib import Path
from urllib.parse import urlsplit

import requests
from cryptography.hazmat.primitives import serialization
from py_vapid import Vapid
from pywebpush import WebPushException, webpush
from requests.adapters import HTTPAdapter
from urllib3.util import parse_url

from core import db, exposure, poctrust, settings, telegram
from core.exploitability import LEVEL_LABEL, conflict_statement
from core.telegram import summary_url  # noqa: F401  (özet bağlantısı buradan da kullanılır)

log = logging.getLogger("heimdal")
KEY_PATH = db.DATA_DIR / "vapid_private.pem"
_key_lock = threading.Lock()

MAX_SINGLE = 3  # bundan fazla olayda tek özet bildirim
SEND_WORKERS = 16
SEND_TIMEOUT = 10
MAX_FAILS = 5   # art arda bu kadar başarısız turda abonelik silinir
HOLD_MINUTES = 30   # analiz bekleyen PoC olayı tur ortasındaki gönderimlerde en çok bu kadar bekletilir
STALE_HOURS = 24  # bundan eski olaylar bildirilmez (ör. uzun kesinti veya yedekten geri yükleme sonrası)
# Tarayıcıların push servisleri. Başka adrese abonelik kabul edilmez: yoksa /api/push/test ve dispatch sunucuyu
# keyfi hostlara istek atan bir araca (SSRF) çevirir ve abonelik kotası sahte kayıtlarla doldurulabilir.
PUSH_HOSTS = ("fcm.googleapis.com", "android.googleapis.com", "web.push.apple.com")
PUSH_HOST_SUFFIXES = (".push.services.mozilla.com", ".notify.windows.com", ".push.apple.com")
MAX_ENDPOINT = 2048
# Ters bölü, boşluk, denetim karakteri ve ASCII dışı yok (tarayıcılar adresi zaten yüzde kodlamasıyla verir)
_ENDPOINT_CHARS = re.compile(r"[!-\[\]-~]+")
_HOST = re.compile(r"[a-z0-9.-]+")
_B64URL = re.compile(r"[A-Za-z0-9_-]+={0,2}")


class _NoRedirectSession(requests.Session):
    """Yönlendirme izlemez: izin verilen bir push adresi isteği başka (ör. iç ağdaki) bir hosta taşıyamaz."""

    def request(self, method, url, **kw):
        kw["allow_redirects"] = False
        return super().request(method, url, **kw)


_PUSH_SESSION = _NoRedirectSession()
_PUSH_SESSION.mount("https://", HTTPAdapter(pool_maxsize=SEND_WORKERS))
_PUSH_SESSION.cookies.set_policy(DefaultCookiePolicy(allowed_domains=[]))   # gönderimler arasında çerez saklanmaz


def allowed_endpoint(endpoint) -> bool:
    if not isinstance(endpoint, str) or not _ENDPOINT_CHARS.fullmatch(endpoint):
        return False
    try:
        u = urlsplit(endpoint)
        port = u.port
        # İsteği urllib3 atar; iki ayrıştırıcı aynı sunucu adını görmüyorsa denetim aşılabilir
        sent_to = parse_url(endpoint).host
    except ValueError:
        return False
    if u.scheme != "https" or port is not None or "@" in u.netloc:
        return False
    host = (u.hostname or "").lower()
    if not _HOST.fullmatch(host) or not all(host.split(".")) or sent_to != host:
        return False
    return host in PUSH_HOSTS or host.endswith(PUSH_HOST_SUFFIXES)


def _push_key(value, size: int) -> tuple[str, bytes]:
    """base64url anahtar -> (dolgusuz metin, çözülmüş baytlar). Dolgu ('=') olabilir de olmayabilir de."""
    if not isinstance(value, str) or not _B64URL.fullmatch(value):
        raise ValueError("geçersiz abonelik")
    text = value.rstrip("=")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        raw = b""
    if len(raw) != size:
        raise ValueError("geçersiz abonelik")
    return text, raw


def valid_endpoint(endpoint) -> str:
    """Abonelik adresinin kendisi; biçim bozuksa ya da bilinen bir push servisi değilse ValueError."""
    if not isinstance(endpoint, str) or len(endpoint) > MAX_ENDPOINT:
        raise ValueError("geçersiz abonelik")
    if not allowed_endpoint(endpoint):
        raise ValueError("desteklenmeyen push servisi")
    return endpoint


def valid_subscription(sub) -> tuple[str, str, str]:
    """Tarayıcının verdiği abonelikten (adres, p256dh, auth); biçim bozuksa ValueError."""
    keys = sub.get("keys") if isinstance(sub, dict) else None
    if not isinstance(keys, dict):
        raise ValueError("geçersiz abonelik")
    endpoint = valid_endpoint(sub.get("endpoint"))
    p256dh, point = _push_key(keys.get("p256dh"), 65)   # sıkıştırılmamış P-256 noktası
    if point[0] != 4:
        raise ValueError("geçersiz abonelik")
    return endpoint, p256dh, _push_key(keys.get("auth"), 16)[0]


def _epoch_ms(at: str) -> int | None:
    """'2026-12-17T21:32:07Z' -> Unix ms (bildirimin gösterdiği zaman olayın zamanı olsun, varış zamanı değil)."""
    try:
        return int(datetime.strptime(at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp() * 1000)
    except (TypeError, ValueError):
        return None


def _vapid() -> Vapid:
    with _key_lock:      # aynı anda gelen iki istek iki ayrı anahtar üretmesin
        if not KEY_PATH.exists():
            KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
            v = Vapid()
            v.generate_keys()
            db.write_private(KEY_PATH, v.private_pem())
    return Vapid.from_file(str(KEY_PATH))


def public_key() -> str:
    raw = _vapid().public_key.public_bytes(serialization.Encoding.X962,
                                          serialization.PublicFormat.UncompressedPoint)
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def subscribe(conn, sub: dict, min_level: int, notify_trending: bool = False) -> None:
    endpoint, p256dh, auth = valid_subscription(sub)
    conn.execute(
        "INSERT INTO push_subscriptions(endpoint, p256dh, auth, min_level, notify_trending, created)"
        " VALUES (?,?,?,?,?,?)"
        " ON CONFLICT(endpoint) DO UPDATE SET p256dh=excluded.p256dh, auth=excluded.auth,"
        " min_level=excluded.min_level, notify_trending=excluded.notify_trending, fail_count=0",
        (endpoint, p256dh, auth, min_level, int(bool(notify_trending)), db.now()),
    )
    conn.commit()


def renew(conn, old_endpoint: str, endpoint: str, p256dh: str, auth: str) -> bool:
    """Tarayıcının yenilediği aboneliği eskisinin yerine koyar; tercihler (eşik, gündem) eski kayıttan gelir. Eski
    kayıt yoksa False. Tek işlemdir ve kayıt sayısını artırmaz; yeni adres zaten kayıtlıysa iki kayıt birleşir.
    Değerler doğrulanmış olmalı (valid_endpoint, valid_subscription)."""
    lookup = "SELECT 1 FROM push_subscriptions WHERE endpoint = ?"
    if not conn.execute(lookup, (old_endpoint,)).fetchone():
        return False   # bilinmeyen adres yazma kilidi almasın
    try:
        conn.execute("BEGIN IMMEDIATE")
        found = conn.execute(lookup, (old_endpoint,)).fetchone()   # bu arada silinmiş ya da taşınmış olabilir
        if found:
            if endpoint != old_endpoint:
                conn.execute("DELETE FROM push_subscriptions WHERE endpoint = ?", (endpoint,))
            conn.execute("UPDATE push_subscriptions SET endpoint = ?, p256dh = ?, auth = ?, fail_count = 0"
                         " WHERE endpoint = ?", (endpoint, p256dh, auth, old_endpoint))
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    return bool(found)


def unsubscribe(conn, endpoint: str) -> None:
    conn.execute("DELETE FROM push_subscriptions WHERE endpoint = ?", (endpoint,))
    conn.commit()


def _push(sub_row, payload: dict) -> tuple[bool, int | None]:
    """Yalnızca ağ isteği; veritabanına dokunmaz (paralel çalıştırılabilsin diye). (başarılı mı, HTTP durumu)"""
    if not allowed_endpoint(sub_row["endpoint"]):
        return False, 410   # eski sürümden kalan geçersiz kayıt: istek atmadan silinsin
    info = {"endpoint": sub_row["endpoint"], "keys": {"p256dh": sub_row["p256dh"], "auth": sub_row["auth"]}}
    try:
        valid_subscription(info)   # eski sürümden kalan bozuk anahtar: istek atılmaz, başarısız gönderim sayılır
        webpush(info, json.dumps(payload), vapid_private_key=str(KEY_PATH),
                # Push servisleri (özellikle Apple) geçerli görünen bir iletişim adresi ister
                vapid_claims={"sub": settings.get("HEIMDAL_VAPID_SUB")}, ttl=24 * 3600, timeout=SEND_TIMEOUT,
                requests_session=_PUSH_SESSION)
        return True, None
    except WebPushException as e:
        status = getattr(e.response, "status_code", None)
        # Ayrıntı yazılmaz: servisin yanıtı da ağ hatasının metni de abonelik adresini (gizli) içerebilir
        log.warning("push başarısız (%s): %s", status, type(e).__name__)
        return False, status
    except Exception as e:  # ağ hatası, zaman aşımı
        log.warning("push başarısız: %s", type(e).__name__)
        return False, None


class _Round:
    """Bir tarama turu: dispatch tur içinde birden çok kez çağrılır ama başarısızlık abone başına turda bir kez sayılır."""

    def __init__(self):
        self.delivered: set[str] = set()
        self.failed: set[str] = set()
        self.last = False       # bu turun son gönderimi mi (bkz. _awaits_repo_check)


_round: _Round | None = None    # süren tarama turu; aynı anda tek tarama çalışır


def start_round() -> None:
    global _round
    _round = _Round()


def last_dispatch() -> None:
    """Turun kaynakları bitti: bundan sonraki dispatch hiçbir olayı bekletmez."""
    if _round:
        _round.last = True


def finish_round(conn) -> None:
    """Turun başarısız gönderimlerini sayaca işler (bir bildirimi bile ulaşan abonenin sayacı zaten sıfırlanmıştır)."""
    global _round
    ended, _round = _round, None
    for endpoint in sorted(ended.failed - ended.delivered) if ended else ():
        _record(conn, endpoint, [(False, None)])
    conn.commit()


def _record(conn, endpoint: str, results: list[tuple[bool, int | None]]) -> None:
    """Bir abonenin tek turdaki tüm gönderim sonuçlarını (_push) bir kez işler: tur ne kadar çok bildirim taşırsa
    taşısın en fazla bir başarısızlık sayılır, bir bildirim bile ulaştıysa sayaç sıfırlanır."""
    if any(status in (404, 410) for _, status in results):  # abonelik iptal edilmiş
        conn.execute("DELETE FROM push_subscriptions WHERE endpoint=?", (endpoint,))
    elif any(ok for ok, _ in results):
        conn.execute("UPDATE push_subscriptions SET last_ok=?, fail_count=0 WHERE endpoint=?", (db.now(), endpoint))
    else:
        conn.execute("UPDATE push_subscriptions SET fail_count=fail_count+1 WHERE endpoint=?", (endpoint,))
        conn.execute("DELETE FROM push_subscriptions WHERE endpoint=? AND fail_count>=?", (endpoint, MAX_FAILS))


def send(conn, sub_row, payload: dict) -> bool:
    """Tek bildirim (test düğmesi). Tarama turu olmadığı için başarısızlığı tur sayacına yazılmaz."""
    ok, status = _push(sub_row, payload)
    if ok or status in (404, 410):
        _record(conn, sub_row["endpoint"], [(ok, status)])
    return ok


def _tag(e) -> str:
    """Push başlığı öneki: internetten giriş gerektirmeden 🌐, hesap gerekirse 🌐🔑."""
    t = e.get("exposure") if isinstance(e, dict) else None
    return exposure.SHORT[t] + " " if t else ""


def _prod(e) -> str:
    """"Vendor · Ürün"; uzun adlar altındaki uyarı satırlarını bildirimin dışına itmesin diye kısaltılır."""
    return telegram._short(" · ".join(x for x in (e["vendor"], e["product"]) if x and x.lower() != "n/a"), 80)


def _payloads(events: list) -> list[dict]:
    """urgent: aktif sömürü içerir; bildirim kendiliğinden kapanmaz (web/sw.js)."""
    if len(events) <= MAX_SINGLE:
        out = []
        for e in events:
            out.append({
                "title": _tag(e) + f"E{e['new_level']} {LEVEL_LABEL[e['new_level']]}: {e['cve_id']}",
                "body": "\n".join(x for x in (_prod(e), *telegram.warnings(e), ("Neden: " + e["why"]) if e.get("why") else "",
                                              e["title"] or "") if x)[:240],
                "tag": e["cve_id"], "url": f"/?cve={e['cve_id']}", "timestamp": _epoch_ms(e["at"]),
                "urgent": e["new_level"] == 3,
            })
        return out
    top = max(e["new_level"] for e in events)
    ids = ", ".join(e["cve_id"] for e in events[:5])
    return [{
        "title": f"{len(events)} zafiyetin exploitability seviyesi yükseldi (en yüksek E{top})",
        "body": ids + (" …" if len(events) > 5 else ""),
        # Aynı etiketli bildirim öncekinin yerine geçer: ekranda kalan E3 özetini sonraki E1/E2 özeti kapatmasın
        "tag": "heimdal-summary-e3" if top == 3 else "heimdal-summary", "url": telegram.events_url(events),
        "timestamp": max(_epoch_ms(e["at"]) or 0 for e in events) or None, "urgent": top == 3,
    }]


def _trend_payloads(events: list) -> list[dict]:
    if len(events) <= MAX_SINGLE:
        return [{
            "title": _tag(e) + f"🔥 Gündemde: {e['cve_id']} (24 saatte {e['seen_24h'] or '?'} kişi bahsetti)",
            "body": "\n".join(x for x in (
                " · ".join(x for x in (f"E{e['new_level']} {LEVEL_LABEL[e['new_level']]}", _prod(e)) if x),
                *telegram.warnings(e), e["title"] or "") if x)[:240],
            "tag": f"trend-{e['cve_id']}", "url": f"/?cve={e['cve_id']}", "timestamp": _epoch_ms(e["at"]),
            "urgent": False,
        } for e in events]
    return [{
        "title": f"🔥 {len(events)} zafiyet gündemde",
        "body": ", ".join(e["cve_id"] for e in events[:5]) + (" …" if len(events) > 5 else ""),
        "tag": "heimdal-trend-summary", "url": "/?preset=trending",
        "timestamp": max(_epoch_ms(e["at"]) or 0 for e in events) or None, "urgent": False,
    }]


def _minimal_payload(events: list) -> list[dict]:
    """Metni hazırlanamayan olaylar için tek bildirim: yalnızca seviye ve CVE."""
    e = events[0]
    more = f" (+{len(events) - 1} zafiyet)" if len(events) > 1 else ""
    return [{"title": f"E{e['new_level']}: {e['cve_id']}{more}", "body": ", ".join(x["cve_id"] for x in events[1:6]),
             "tag": e["cve_id"], "url": f"/?cve={e['cve_id']}", "timestamp": _epoch_ms(e["at"]),
             "urgent": any(x["kind"] == "level" and x["new_level"] == 3 for x in events)}]


EXTRA_LABELS = {"cisa_ssvc": "CISA SSVC (CVE kaydı)", "cna_exploits": "CNA exploit beyanı (CVE kaydı)",
                "shadowserver": "Shadowserver honeypot"}


def source_label(source: str | None) -> str:
    from collectors import ALL   # geç içe aktarma: collectors core'u kullanır
    labels = {c.name: c.label for c in ALL}
    return labels.get(source or "") or EXTRA_LABELS.get(source or "") or (source or "?")


def reason(conn, cve: str, level: int, trigger: str | None = None, at: str | None = None) -> str | None:
    """Yükselmenin kısa nedeni tek satır: ör. "CISA KEV: KEV'e eklendi 2026-12-17 (+2 kaynak daha)"."""
    p = reason_parts(conn, cve, level, trigger, at)
    if not p:
        return None
    detail, label = p["detail"], p["label"]
    # Açıklama zaten kaynak adıyla başlıyorsa tekrar etme ("VulnCheck KEV: VulnCheck KEV (…)")
    text = detail if detail.lower().startswith(label.lower()) else label + (f": {detail}" if detail else "")
    return text + (f" (+{p['more']} kaynak daha)" if p["more"] > 0 else "")


def reason_parts(conn, cve: str, level: int, trigger: str | None = None, at: str | None = None) -> dict | None:
    """Bu seviyeyi sağlayan yüksek güvenli kanıtlardan en yenisi (olayı tetikleyen kaynağınki öncelikli):
    {"label": kaynak adı, "detail": kanıt açıklaması, "more": aynı seviyeyi destekleyen diğer kaynak sayısı}."""
    from core.exploitability import KIND_LEVEL
    from core.provenance import source_count
    kinds = [k for k, lvl in KIND_LEVEL.items() if lvl == level]
    if not kinds:
        return None
    rows = conn.execute(
        f"SELECT source, detail, first_seen FROM evidence WHERE cve_id = ? AND confidence = 'high'"
        f" AND kind IN ({','.join('?' * len(kinds))}) AND (? IS NULL OR first_seen <= ?)"
        f" ORDER BY (source = ?) DESC, first_seen DESC", (cve, *kinds, at, at, trigger or "")).fetchall()
    if not rows:
        return None
    top = rows[0]
    detail = " ".join((top["detail"] or "").split())
    if len(detail) > 160:
        detail = detail[:157] + "…"
    return {"label": source_label(top["source"]), "detail": detail,
            "more": source_count([(r["source"], r["detail"]) for r in rows]) - 1}


def _awaits_repo_check(conn, e, now: datetime | None) -> bool:
    """E1 yükselmesi yalnızca güven analizi yapılmamış (ya da şüpheli bulunmuş) GitHub depolarına mı dayanıyor? Tur
    ortasında gönderilmez: aynı turda çalışan analiz depoyu şüpheli bulursa bildirim iptal olur. Turun son gönderimi
    bekletmez; tur yarıda kesildiyse olay HOLD_MINUTES sonra ilk gönderimde gider."""
    since = ((now or datetime.now(timezone.utc)) - timedelta(minutes=HOLD_MINUTES)).strftime("%Y-%m-%dT%H:%M:%SZ")
    if e["kind"] != "level" or e["new_level"] != 1 or e["at"] < since:
        return False
    proofs = conn.execute("SELECT source, url FROM evidence WHERE cve_id = ? AND confidence = 'high'", (e["cve_id"],)).fetchall()
    for p in proofs:
        if p["source"] not in poctrust.POC_SOURCES or not poctrust.is_poc_repo_url(
                p["url"], from_poc_list=p["source"] in ("poc_github", "trickest")):
            return False
        repo = conn.execute("SELECT verdict FROM poc_repos WHERE url = ?", (poctrust.repo_root(p["url"]),)).fetchone()
        if repo and repo["verdict"] in (poctrust.GUVENILIR, poctrust.BELIRSIZ):
            return False
    return bool(proofs)


def _take_events(conn, now: datetime | None) -> tuple[list[dict], int]:
    """Bekleyen olayları bildirildi olarak işaretler ve Telegram mesajlarını kuyruğa yazar; commit etmez.
    (taze olaylar, bildirilmeyecek kadar eski olay sayısı)"""
    events = conn.execute(
        "SELECT ev.id, ev.cve_id, ev.old_level, ev.new_level, ev.kind, ev.at, ev.source, v.title, v.vendor, v.product,"
        " v.seen_24h, v.cvss, v.epss, v.kev_date, v.cvss_vector, v.ssvc_automatable, v.record_status, v.e3_basis,"
        " EXISTS (SELECT 1 FROM evidence hx WHERE hx.cve_id = ev.cve_id AND hx.source = 'shadowserver') AS honeypot,"
        " (SELECT COUNT(*) FROM affected a WHERE a.cve_id = ev.cve_id) AS affected_n"
        " FROM events ev"
        " JOIN vulns v USING (cve_id) WHERE ev.notified = 0 ORDER BY ev.new_level DESC, ev.id").fetchall()
    if _round and not _round.last:
        events = [e for e in events if not _awaits_repo_check(conn, e, now)]
    cutoff = ((now or datetime.now(timezone.utc)) - timedelta(hours=STALE_HOURS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    stale = [e for e in events if e["at"] < cutoff]
    # Geri çekilmiş CVE'ler bildirilmez (olayları yine "bildirildi" işaretlenir, kuyrukta kalmaz)
    fresh = [dict(e) for e in events if e["at"] >= cutoff and e["record_status"] != "rejected"]
    for e in fresh:
        try:
            e["exposure"], e["exposure_reason"] = exposure.classify(e["cvss_vector"], e["ssvc_automatable"],
                                                                    bool(e["honeypot"]))
        except Exception as x:      # bozuk veri yalnızca etiketi düşürür
            log.warning("%s erişim etiketi hesaplanamadı (%s)", e["cve_id"], type(x).__name__)
            e["exposure"] = e["exposure_reason"] = None
        if e["kind"] == "level":
            try:
                e["why"] = reason(conn, e["cve_id"], e["new_level"], e["source"], e["at"])
                e["why_parts"] = reason_parts(conn, e["cve_id"], e["new_level"], e["source"], e["at"])
            except Exception:
                e["why"] = e["why_parts"] = None
        elif e["kind"] == "conflict":
            # Yalnız Telegram'a gider; push aboneleri seviye/gündem olayı alır
            row = conflict_statement(conn, e["cve_id"], e["source"])
            e["denial"] = dict(row) | {"label": source_label(row["source"])} if row else None
            try:
                e["why"] = reason(conn, e["cve_id"], 3)
            except Exception:
                e["why"] = None
    if events:
        conn.execute(f"UPDATE events SET notified = 1 WHERE id IN ({','.join('?' * len(events))})",
                     [e["id"] for e in events])
        telegram.queue_events(fresh, conn)
    return fresh, len(stale)


def dispatch(conn, now: datetime | None = None) -> dict:
    """Bekleyen olayları (notified=0) Telegram'a ve push abonelerine gönderir. Bir tur içinde birden çok kez çağrılabilir.

    kind='level': seviye yükselmesi, abonenin eşiğine göre.
    kind='trend': sosyal medyada ani artış, yalnızca notify_trending=1 abonelere.

    "Bildirildi" işareti ve Telegram kuyruğu tek işlemde yazılır, gönderim commit'ten sonradır: süreç arada ölürse
    Telegram mesajı kuyrukta kalır. Push'un kuyruğu yoktur: en fazla bir kez gider, o anda ölünürse kaybolur.
    """
    conn.commit()
    try:
        conn.execute("BEGIN IMMEDIATE")     # okuma ile işaretleme arasında başka bir yazar olayı iptal edemesin
        fresh, stale = _take_events(conn, now)
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    tg = 0
    try:
        # Yeni olay yoksa da kuyrukta bekleyenler yeniden denenir
        tg = telegram.flush(conn)
    except Exception as e:
        log.warning("telegram: %s", type(e).__name__)
    out = {"status": "ok", "events": len(fresh), "stale": stale, "subscribers": 0, "sent": 0, "telegram": tg}
    try:
        out["subscribers"], out["sent"] = _push_events(conn, fresh)
    except Exception as e:      # Telegram mesajları kuyrukta ya da gitti; push hatası onları etkilemez
        conn.rollback()
        log.exception("push gönderimi başarısız")
        out.update(status="error", error=type(e).__name__)
    if stale:
        log.info("push: %d eski olay (%d saatten eski) bildirilmedi", stale, STALE_HOURS)
    return out


def _push_events(conn, fresh: list[dict]) -> tuple[int, int]:
    """Taze olayları push abonelerine gönderir: (abone sayısı, gönderilen bildirim sayısı)."""
    subs = conn.execute("SELECT * FROM push_subscriptions").fetchall()
    jobs, built = [], {}

    def payloads(build, events: list) -> list[dict]:
        """Aynı olayları alan abonelerin bildirimi bir kez hazırlanır (bozuk olay da günlüğe bir kez yazılır)."""
        key = (build, *(e["id"] for e in events))
        if key not in built:
            built[key] = telegram.build_safely(build, _minimal_payload, events)
        return built[key]
    if fresh and subs:
        _vapid()
        for s in subs:
            # Aynı CVE için yalnızca en yüksek seviye
            mine, trending, seen, seen_t = [], [], set(), set()
            for e in fresh:
                if e["kind"] == "trend":
                    if s["notify_trending"] and e["cve_id"] not in seen_t:
                        seen_t.add(e["cve_id"])
                        trending.append(e)
                elif e["kind"] == "level" and e["new_level"] >= s["min_level"] and e["cve_id"] not in seen:
                    seen.add(e["cve_id"])
                    mine.append(e)
            jobs += [(s, p) for p in payloads(_payloads, mine) + payloads(_trend_payloads, trending)]
    sent = 0
    if jobs:
        # Paralel gönderim: yavaş bir push servisi tarama döngüsünü kilitlemesin
        with ThreadPoolExecutor(max_workers=SEND_WORKERS) as pool:
            results = list(pool.map(lambda j: _push(*j), jobs))
        by_sub: dict[str, list] = {}
        for (s, _), result in zip(jobs, results):
            by_sub.setdefault(s["endpoint"], []).append(result)
            sent += result[0]
        for endpoint, mine in by_sub.items():
            ok, gone = any(r[0] for r in mine), any(r[1] in (404, 410) for r in mine)
            if _round and ok:
                _round.delivered.add(endpoint)
            if _round and not ok and not gone:
                _round.failed.add(endpoint)      # sayaca tur bitince yazılır: sonraki gönderim ulaşabilir
            else:
                _record(conn, endpoint, mine)
        conn.commit()
    return len(subs), sent
