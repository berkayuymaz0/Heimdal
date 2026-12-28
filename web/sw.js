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
