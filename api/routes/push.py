"""Web Push uçları. Herkese açık modda abonelik sayısı sınırlı, test bildirimi abonelik başına dakikada bir.

Abonelik adresi (endpoint) gizli bilgidir: yalnızca POST gövdesinde alınır, URL'ye ve günlüğe yazılmaz.
"""
import json
import os
import time
from typing import Annotated

from fastapi import APIRouter, Body, Depends, HTTPException, Request

from core import db, notifier

router = APIRouter()
_last_test: dict[str, float] = {}
# Kayıtlı aboneliği arayan uçlar: ASCII dışı (ör. yarım Unicode) metin veritabanına hiç gitmeden 422 alır
Endpoint = Annotated[str, Body(embed=True, pattern=r"^[!-~]+$")]


async def _json_body(request: Request) -> dict:
    """JSON nesnesi olan istek gövdesi; değilse Türkçe açıklamalı 400."""
    try:
        body = json.loads(await request.body())
    except (ValueError, RecursionError):
        body = None
    if not isinstance(body, dict):
        raise HTTPException(400, "geçersiz istek")
    return body


JsonBody = Annotated[dict, Depends(_json_body)]


def max_public_subscriptions() -> int:
    return int(os.environ.get("HEIMDAL_MAX_SUBSCRIPTIONS", "2000"))


@router.get("/api/push/key")
def push_key():
    return {"publicKey": notifier.public_key()}


@router.post("/api/push/subscribe")
def push_subscribe(request: Request, subscription: dict = Body(...), min_level: int = Body(3, ge=1, le=3),
                   notify_trending: bool = Body(False)):
    conn = db.connect()
    try:
        endpoint = notifier.valid_subscription(subscription)[0]
        if request.app.state.public:
            conn.execute("BEGIN IMMEDIATE")   # sayım ile kayıt arasında başka bir istek kotayı doldurmasın
            known = conn.execute("SELECT 1 FROM push_subscriptions WHERE endpoint = ?", (endpoint,)).fetchone()
            total = conn.execute("SELECT COUNT(*) FROM push_subscriptions").fetchone()[0]
            if not known and total >= max_public_subscriptions():
                raise HTTPException(503, "Abonelik kapasitesi dolu")
        notifier.subscribe(conn, subscription, min_level, notify_trending)
    except ValueError as e:
        raise HTTPException(400, str(e))
    finally:
        conn.close()
    return {"ok": True}


@router.post("/api/push/renew")
def push_renew(body: JsonBody):
    """Tarayıcı aboneliği yenilediğinde (pushsubscriptionchange) tercihleri yeni adrese taşır. Yeni kayıt açmaz,
    bu yüzden abonelik kotası dolu olsa da çalışır."""
    try:
        old = notifier.valid_endpoint(body.get("old_endpoint"))
        new = notifier.valid_subscription(body.get("subscription"))
    except ValueError as e:
        raise HTTPException(400, str(e))
    conn = db.connect()
    try:
        if not notifier.renew(conn, old, *new):
            raise HTTPException(404, "Abonelik bulunamadı")
    finally:
        conn.close()
    return {"ok": True}


@router.post("/api/push/status")
def push_status(body: JsonBody):
    """Bu abonelik sunucuda kayıtlı mı, hangi tercihlerle?"""
    try:
        endpoint = notifier.valid_endpoint(body.get("endpoint"))
    except ValueError as e:
        raise HTTPException(400, str(e))
    conn = db.connect()
    try:
        row = conn.execute("SELECT min_level, notify_trending FROM push_subscriptions WHERE endpoint = ?",
                           (endpoint,)).fetchone()
    finally:
        conn.close()
    return {"known": row is not None, "min_level": row["min_level"] if row else None,
            "notify_trending": bool(row and row["notify_trending"])}


@router.post("/api/push/unsubscribe")
def push_unsubscribe(endpoint: Endpoint):
    conn = db.connect()
    notifier.unsubscribe(conn, endpoint)
    conn.close()
    return {"ok": True}


@router.post("/api/push/test")
def push_test(request: Request, endpoint: Endpoint):
    if request.app.state.public:
        now = time.monotonic()
        if now - _last_test.get(endpoint, -1e9) < 60:
            raise HTTPException(429, "Test bildirimi en fazla dakikada bir gönderilebilir")
        if len(_last_test) > 10000:
            _last_test.clear()
        _last_test[endpoint] = now
    conn = db.connect()
    row = conn.execute("SELECT * FROM push_subscriptions WHERE endpoint = ?", (endpoint,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(404, "Abonelik bulunamadı")
    ok = notifier.send(conn, row, {"title": "Heimdal test bildirimi",
                                   "body": "Bildirimler çalışıyor. Sekme kapalıyken de gelecek.",
                                   "tag": "heimdal-test", "url": "/"})
    conn.commit()
    conn.close()
    if not ok:
        raise HTTPException(502, "Push servisi bildirimi reddetti; sunucu logunu kontrol edin")
    return {"ok": True}
