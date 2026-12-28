// Heimdal service worker: sekme kapalıyken gelen Web Push bildirimlerini gösterir.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));

self.addEventListener("push", event => {
  let d = {};
  try { d = event.data ? event.data.json() : {}; } catch { d = { title: "Heimdal", body: event.data && event.data.text() }; }
  const title = d.title || "Heimdal";
  event.waitUntil(self.registration.showNotification(title, {
    body: d.body || "",
    tag: d.tag || undefined,
    renotify: Boolean(d.tag),
    requireInteraction: d.urgent === true,   // aktif sömürü (sunucu belirler) kendiliğinden kapanmasın
    // Olayın gerçekleştiği an (gecikmeli teslimde varış anı değil)
    timestamp: Number.isFinite(d.timestamp) ? d.timestamp : undefined,
    data: { url: d.url || "/" },
  }));
});

self.addEventListener("notificationclick", event => {
  event.notification.close();
  const url = new URL(event.notification.data?.url || "/", self.location.origin).href;
  event.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const w of wins) {
      if (new URL(w.url).origin === self.location.origin) {
        await w.focus();
        return w.navigate(url);
      }
    }
    return self.clients.openWindow(url);
  })());
});

// Tarayıcı aboneliği yenilediğinde sunucudaki kayıt tercihleriyle yeni adrese taşınır. Tarayıcıya göre olayda eski ya da
// yeni abonelik bulunmayabilir: eski adres için sayfanın sakladığı kayda, yenisi için tarayıcıya bakılır.
// Eski adres bilinmiyorsa abonelik oluşturulmaz: sunucuya bildirilemezdi.
// Taşınamazsa sonraki sayfa açılışı durumu sorup yeniden kaydeder.
// PUSH_OFF: kullanıcı bildirimleri kapattı. Bazı tarayıcılar bu olayı aboneliği sayfa bıraktığında da gönderir; yenilenmez.
// Kapatma yenileme sürerken geldiyse yeni abonelik en sonda geri alınır. Worker o arada durdurulursa sonraki sayfa açılışı alır.
const PUSH_CACHE = "heimdal-push", PUSH_SAVED = "/push-abonelik", PUSH_OFF = "/push-kapali";   // index.js ile aynı
const post = (url, body) => self.fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

async function newSubscription() {
  const { publicKey } = await (await self.fetch("/api/push/key")).json();
  const raw = atob(publicKey.replace(/-/g, "+").replace(/_/g, "/"));
  return self.registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: Uint8Array.from(raw, c => c.charCodeAt(0)) });
}

// İşarete bakmak ile aboneliği geri almak arasında sayfada yeniden açılırsa yeni abonelik silinirdi: sayfayla aynı kilit
// (index.js, pushExclusive) alınır. Kilit yoksa ya da 15 sn içinde alınamazsa kilitsiz yapılır.
async function exclusive(work) {
  let started = false;
  const run = () => { started = true; return work(); };
  try {
    if (self.navigator?.locks) return await self.navigator.locks.request("heimdal-push", { signal: AbortSignal.timeout(15000) }, run);
  } catch (e) { if (started) throw e; }
  return run();
}

async function renewSubscription(event) {
  const cache = await self.caches.open(PUSH_CACHE);
  if (await cache.match(PUSH_OFF)) return;
  const saved = await (await cache.match(PUSH_SAVED))?.json();
  const old = event.oldSubscription?.endpoint || saved?.endpoint;
  if (!old) return;
  const sub = event.newSubscription || await self.registration.pushManager.getSubscription() || await newSubscription();
  try { await moveSubscription(cache, saved, old, sub); } finally {
    await exclusive(async () => {
      if (!await cache.match(PUSH_OFF)) return;
      await cache.delete(PUSH_SAVED);
      await Promise.allSettled([sub.unsubscribe(), post("/api/push/unsubscribe", { endpoint: sub.endpoint })]);
    });
  }
}

async function moveSubscription(cache, saved, old, sub) {
  const subscription = sub.toJSON();
  let r = await post("/api/push/renew", { old_endpoint: old, subscription });
  if (saved && r.status === 404) {
    r = await post("/api/push/subscribe", { subscription, min_level: saved.min_level, notify_trending: saved.notify_trending });
  }
  if (r.ok && saved) await cache.put(PUSH_SAVED, new Response(JSON.stringify({ ...saved, endpoint: sub.endpoint })));
}

self.addEventListener("pushsubscriptionchange", event => {
  event.waitUntil(renewSubscription(event).catch(e => console.warn("push aboneliği yenilenemedi", e)));
});
