// web/sw.js: push olayının gösterdiği bildirim ve tıklayınca açılan adres (sahte self ile)
const fs = require("fs");
const assert = require("assert");
const src = fs.readFileSync(__dirname + "/../../web/sw.js", "utf8");

console.warn = () => {};   // yenileme hatası senaryosunun günlüğü çıktıyı kirletmesin
const on = {}, shown = [], opened = [];
// Abonelik yenileme için sahte tarayıcı ve sunucu; her senaryo ayarlar
const cache = {}, push_ = { current: null, granted: true, made: 0 }, server = { renew: 200, sent: [] };
const navigator_ = {};
new Function("self", src)({
  navigator: navigator_,
  addEventListener: (name, fn) => { on[name] = fn; },
  skipWaiting() {},
  location: { origin: "https://h" },
  registration: { showNotification: async (title, opts) => { shown.push({ title, ...opts }); }, pushManager: {
    getSubscription: async () => push_.current,
    subscribe: async o => {
      push_.made++;
      if (!push_.granted) throw new Error("NotAllowedError");
      assert.deepStrictEqual([...o.applicationServerKey], [1, 2, 3]);
      return sub("abone");
    } } },
  caches: { open: async () => ({ match: async k => cache[k] && { json: async () => cache[k] }, put: async (k, r) => { cache[k] = await r.json(); }, delete: async k => delete cache[k] }) },
  fetch: async (url, opt) => {
    if (url === server.offAt) cache["/push-kapali"] = 1;   // kullanıcı bu istek sürerken kapattı
    if (url === "/api/push/key") return { ok: true, status: 200, json: async () => ({ publicKey: "AQID" }) };
    server.sent.push([url, JSON.parse(opt.body)]);
    const status = url === "/api/push/renew" ? server.renew : 200;
    return { ok: status === 200, status, json: async () => ({}) };
  },
  clients: { claim() {}, matchAll: async () => [], openWindow: async url => { opened.push(url); } },
});
const dropped = [];
const sub = endpoint => ({ endpoint, toJSON: () => ({ endpoint }), unsubscribe: async () => { dropped.push(endpoint); return true; } });
async function change(event, { saved, off = false, current = null, renew = 200, granted = true } = {}) {
  delete cache["/push-abonelik"];
  delete cache["/push-kapali"];
  if (off) cache["/push-kapali"] = 1;
  if (saved) cache["/push-abonelik"] = saved;
  Object.assign(push_, { current, granted }); Object.assign(server, { renew, sent: [] });
  let done;
  on.pushsubscriptionchange({ ...event, waitUntil: p => { done = p; } });
  await done;
  return server.sent;
}
async function push(payload) {
  let done;
  on.push({ data: { json: () => JSON.parse(payload), text: () => payload }, waitUntil: p => { done = p; } });
  await done;
  return shown.at(-1);
}

(async () => {
  // Ekranda kalma kararını sunucu verir; başlığın biçimi önemsizdir
  let n = await push(JSON.stringify({ title: "🌐 E3 Aktif sömürü: CVE-2026-1", urgent: true, tag: "t", url: "/?cve=CVE-2026-1" }));
  assert.strictEqual(n.requireInteraction, true);
  n = await push(JSON.stringify({ title: "E3 ile başlayan başlık", urgent: false }));
  assert.strictEqual(n.requireInteraction, false);
  // Eski sunucunun kuyrukta kalmış bildirimi (urgent yok) ve JSON olmayan içerik yine gösterilir
  n = await push(JSON.stringify({ title: "E3 Aktif sömürü: CVE-2026-2", body: "b", url: "/?preset=urgent" }));
  assert.strictEqual(n.requireInteraction, false);
  assert.strictEqual(n.body, "b"); assert.strictEqual(n.data.url, "/?preset=urgent");
  n = await push("düz metin");
  assert.strictEqual(n.title, "Heimdal"); assert.strictEqual(n.body, "düz metin");
  // Özet bağlantısı parametreleriyle açılır
  const url = "/?levels=2,1&date_field=change&days=1&sort=changed";
  let done;
  on.notificationclick({ notification: { close() {}, data: { url } }, waitUntil: p => { done = p; } });
  await done;
  assert.deepStrictEqual(opened, ["https://h" + url]);
  // Abonelik yenilenmesi: tarayıcı iki aboneliği de verdi
  const R = "/api/push/renew", S = "/api/push/subscribe";
  const renewed = (old_endpoint, endpoint) => [R, { old_endpoint, subscription: { endpoint } }];
  const prefs = { endpoint: "kayitli", min_level: 2, notify_trending: true };
  assert.deepStrictEqual(await change({ oldSubscription: sub("eski"), newSubscription: sub("yeni") }, { saved: prefs }), [renewed("eski", "yeni")]);
  assert.deepStrictEqual(cache["/push-abonelik"], { ...prefs, endpoint: "yeni" });
  // Yeni abonelik verilmedi: varsa tarayıcıdaki kullanılır, yoksa sunucunun anahtarıyla abone olunur
  assert.deepStrictEqual(await change({ oldSubscription: sub("eski") }, { current: sub("var") }), [renewed("eski", "var")]);
  assert.deepStrictEqual(await change({ oldSubscription: sub("eski"), newSubscription: null }), [renewed("eski", "abone")]);
  // Eski abonelik verilmedi: sayfanın sakladığı adres kullanılır
  assert.deepStrictEqual(await change({ newSubscription: sub("yeni") }, { saved: prefs }), [renewed("kayitli", "yeni")]);
  assert.deepStrictEqual(await change({}, { saved: prefs }), [renewed("kayitli", "abone")]);
  // Sunucu eskisini tanımıyorsa saklanan tercihle kaydedilir
  assert.deepStrictEqual(await change({ oldSubscription: sub("eski"), newSubscription: sub("yeni") }, { saved: prefs, renew: 404 }),
    [renewed("eski", "yeni"), [S, { subscription: { endpoint: "yeni" }, min_level: 2, notify_trending: true }]]);
  // Tercih bilinmiyorsa uydurulmaz: sonraki sayfa açılışı kaydeder
  assert.deepStrictEqual(await change({ newSubscription: sub("yeni") }), []);
  // Eski adres hiç bilinmiyorsa abonelik de oluşturulmaz (sunucuya bildirilemeyecek sahipsiz abonelik kalırdı)
  push_.made = 0;
  assert.deepStrictEqual([await change({}), push_.made], [[], 0]);
  assert.deepStrictEqual(await change({ oldSubscription: sub("eski"), newSubscription: sub("yeni") }, { renew: 404 }), [renewed("eski", "yeni")]);
  // Sunucu hatasında ya da izin geri alınmışsa saklanan bilgi değişmez, hata dışarı sızmaz
  assert.deepStrictEqual(await change({ oldSubscription: sub("eski"), newSubscription: sub("yeni") }, { saved: prefs, renew: 500 }), [renewed("eski", "yeni")]);
  assert.deepStrictEqual(cache["/push-abonelik"], prefs);
  assert.deepStrictEqual(await change({ oldSubscription: sub("eski") }, { granted: false }), []);
  // Kullanıcı bildirimleri kapattıysa aboneliğin bırakılması yenileme sayılmaz
  push_.made = 0;
  assert.deepStrictEqual([await change({ oldSubscription: sub("eski") }, { saved: prefs, off: true }), push_.made], [[], 0]);
  // Worker işareti yazılmadan önce okuduysa: kapatma hangi adımda gelirse gelsin yeni abonelik geri alınır
  const U = "/api/push/unsubscribe";
  for (const [offAt, renew] of [["/api/push/key", 200], [R, 200], [R, 500], [S, 404]]) {
    Object.assign(server, { offAt }); dropped.length = 0;
    const sent = await change({ oldSubscription: sub("eski") }, { saved: prefs, renew });
    assert.deepStrictEqual([sent.at(-1), dropped, cache["/push-abonelik"]], [[U, { endpoint: "abone" }], ["abone"], undefined], offAt + renew);
  }
  // Geri alma sayfanın kilidini bekler: kullanıcı o arada yeniden açtıysa yeni abonelik silinmez
  Object.assign(server, { offAt: R }); dropped.length = 0;
  const asked = [];
  navigator_.locks = { request: async (name, o, fn) => { asked.push(name); delete cache["/push-kapali"]; return fn(); } };
  assert.deepStrictEqual(await change({ oldSubscription: sub("eski") }, { saved: prefs }), [renewed("eski", "abone")]);
  assert.deepStrictEqual([asked, dropped], [["heimdal-push"], []]);
  // Kilit alınamazsa kapatma yine üstündür
  navigator_.locks = { request: async () => { throw new Error("AbortError"); } };
  await change({ oldSubscription: sub("eski") }, { saved: prefs });
  assert.deepStrictEqual(dropped, ["abone"]);
  delete navigator_.locks;
  server.offAt = null; dropped.length = 0;
  await change({ oldSubscription: sub("eski") }, { saved: prefs });
  assert.deepStrictEqual(dropped, []);
  console.log("JS service worker testleri geçti");
})().catch(e => { console.error(e); process.exit(1); });
