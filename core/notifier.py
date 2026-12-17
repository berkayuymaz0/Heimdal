"""Web Push (VAPID) bildirimleri: sekme kapalıyken de tarayıcıya ulaşır.

VAPID anahtarları ilk kullanımda data/vapid_private.pem olarak üretilir.
"""
import base64
import json
import logging
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from py_vapid import Vapid
from pywebpush import WebPushException, webpush

from core import db, settings
from core.exploitability import LEVEL_LABEL

log = logging.getLogger("heimdal")
KEY_PATH = db.DATA_DIR / "vapid_private.pem"

MAX_SINGLE = 3  # bundan fazla olayda tek özet bildirim
SEND_WORKERS = 16
SEND_TIMEOUT = 10
MAX_FAILS = 5   # art arda bu kadar başarısız gönderimde abonelik silinir


def _vapid() -> Vapid:
    if not KEY_PATH.exists():
        KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
        v = Vapid()
        v.generate_keys()
        v.save_key(str(KEY_PATH))
        os.chmod(KEY_PATH, 0o600)
    return Vapid.from_file(str(KEY_PATH))


def public_key() -> str:
    raw = _vapid().public_key.public_bytes(serialization.Encoding.X962,
                                          serialization.PublicFormat.UncompressedPoint)
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def subscribe(conn, sub: dict, min_level: int, notify_trending: bool = False) -> None:
    keys = sub.get("keys") or {}
    if not sub.get("endpoint", "").startswith("https://") or not keys.get("p256dh") or not keys.get("auth"):
        raise ValueError("geçersiz abonelik")
    conn.execute(
        "INSERT INTO push_subscriptions(endpoint, p256dh, auth, min_level, notify_trending, created)"
        " VALUES (?,?,?,?,?,?)"
        " ON CONFLICT(endpoint) DO UPDATE SET p256dh=excluded.p256dh, auth=excluded.auth,"
        " min_level=excluded.min_level, notify_trending=excluded.notify_trending, fail_count=0",
        (sub["endpoint"], keys["p256dh"], keys["auth"], min_level, int(bool(notify_trending)), db.now()),
    )
    conn.commit()


def unsubscribe(conn, endpoint: str) -> None:
    conn.execute("DELETE FROM push_subscriptions WHERE endpoint = ?", (endpoint,))
    conn.commit()


def _push(sub_row, payload: dict) -> tuple[bool, int | None]:
    """Yalnızca ağ isteği; veritabanına dokunmaz (paralel çalıştırılabilsin diye). (başarılı mı, HTTP durumu)"""
    info = {"endpoint": sub_row["endpoint"], "keys": {"p256dh": sub_row["p256dh"], "auth": sub_row["auth"]}}
    try:
        webpush(info, json.dumps(payload), vapid_private_key=str(KEY_PATH),
                # Push servisleri (özellikle Apple) geçerli görünen bir iletişim adresi ister
                vapid_claims={"sub": settings.get("HEIMDAL_VAPID_SUB")}, ttl=24 * 3600, timeout=SEND_TIMEOUT)
        return True, None
    except WebPushException as e:
        status = getattr(e.response, "status_code", None)
        log.warning("push başarısız (%s): %s", status, e)
        return False, status
    except Exception as e:  # ağ hatası, zaman aşımı
        log.warning("push başarısız: %s", e)
        return False, None


def _record(conn, endpoint: str, ok: bool, status: int | None) -> None:
    if ok:
        conn.execute("UPDATE push_subscriptions SET last_ok=?, fail_count=0 WHERE endpoint=?", (db.now(), endpoint))
    elif status in (404, 410):  # abonelik iptal edilmiş
        conn.execute("DELETE FROM push_subscriptions WHERE endpoint=?", (endpoint,))
    else:
        conn.execute("UPDATE push_subscriptions SET fail_count=fail_count+1 WHERE endpoint=?", (endpoint,))
        conn.execute("DELETE FROM push_subscriptions WHERE endpoint=? AND fail_count>=?", (endpoint, MAX_FAILS))


def send(conn, sub_row, payload: dict) -> bool:
    ok, status = _push(sub_row, payload)
    _record(conn, sub_row["endpoint"], ok, status)
    return ok


def _payloads(events: list) -> list[dict]:
    if len(events) <= MAX_SINGLE:
        out = []
        for e in events:
            prod = " · ".join(x for x in (e["vendor"], e["product"]) if x)
            out.append({
                "title": f"E{e['new_level']} {LEVEL_LABEL[e['new_level']]}: {e['cve_id']}",
                "body": f"{prod}\n{e['title'] or ''}".strip()[:240],
                "tag": e["cve_id"], "url": f"/?cve={e['cve_id']}",
            })
        return out
    top = max(e["new_level"] for e in events)
    ids = ", ".join(e["cve_id"] for e in events[:5])
    return [{
        "title": f"{len(events)} zafiyetin exploitability seviyesi yükseldi (en yüksek E{top})",
        "body": ids + (" …" if len(events) > 5 else ""),
        "tag": "heimdal-summary", "url": "/?preset=urgent",
    }]


def _trend_payloads(events: list) -> list[dict]:
    if len(events) <= MAX_SINGLE:
        return [{
            "title": f"🔥 Gündemde: {e['cve_id']} (24 saatte {e['seen_24h']} bahsetme)",
            "body": (f"E{e['new_level']} {LEVEL_LABEL[e['new_level']]} · "
                     + " · ".join(x for x in (e["vendor"], e["product"]) if x) + f"\n{e['title'] or ''}").strip()[:240],
            "tag": f"trend-{e['cve_id']}", "url": f"/?cve={e['cve_id']}",
        } for e in events]
    return [{
        "title": f"🔥 {len(events)} zafiyet gündemde",
        "body": ", ".join(e["cve_id"] for e in events[:5]) + (" …" if len(events) > 5 else ""),
        "tag": "heimdal-trend-summary", "url": "/?preset=trending",
    }]


def dispatch(conn) -> dict:
    """Bildirilmemiş olayları abonelere gönderir ve olayları bildirildi olarak işaretler.

    kind='level': seviye yükselmesi, abonenin eşiğine göre.
    kind='trend': sosyal medyada ani artış, yalnızca notify_trending=1 abonelere.
    """
    events = conn.execute(
        "SELECT ev.id, ev.cve_id, ev.new_level, ev.kind, v.title, v.vendor, v.product, v.seen_24h FROM events ev"
        " JOIN vulns v USING (cve_id) WHERE ev.notified = 0 ORDER BY ev.new_level DESC, ev.id").fetchall()
    subs = conn.execute("SELECT * FROM push_subscriptions").fetchall()
    # Önce "bildirildi" işaretlenir: gönderim yarıda kesilirse aynı bildirim ikinci kez gitmez (en fazla bir kez)
    if events:
        conn.execute(f"UPDATE events SET notified = 1 WHERE id IN ({','.join('?' * len(events))})",
                     [e["id"] for e in events])
    conn.commit()
    jobs = []
    if events and subs:
        _vapid()
        for s in subs:
            # Aynı CVE için yalnızca en yüksek seviye
            mine, trending, seen, seen_t = [], [], set(), set()
            for e in events:
                if e["kind"] == "trend":
                    if s["notify_trending"] and e["cve_id"] not in seen_t:
                        seen_t.add(e["cve_id"])
                        trending.append(e)
                elif e["new_level"] >= s["min_level"] and e["cve_id"] not in seen:
                    seen.add(e["cve_id"])
                    mine.append(e)
            jobs += [(s, p) for p in _payloads(mine) + _trend_payloads(trending)]
    sent = 0
    if jobs:
        # Paralel gönderim: yavaş bir push servisi tarama döngüsünü kilitlemesin
        with ThreadPoolExecutor(max_workers=SEND_WORKERS) as pool:
            results = list(pool.map(lambda j: _push(*j), jobs))
        for (s, _), (ok, status) in zip(jobs, results):
            _record(conn, s["endpoint"], ok, status)
            sent += ok
        conn.commit()
    return {"status": "ok", "events": len(events), "subscribers": len(subs), "sent": sent}
