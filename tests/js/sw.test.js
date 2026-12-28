// web/sw.js: push olayının gösterdiği bildirim ve tıklayınca açılan adres (sahte self ile)
const fs = require("fs");
const assert = require("assert");
const src = fs.readFileSync(__dirname + "/../../web/sw.js", "utf8");

const on = {}, shown = [], opened = [];
new Function("self", src)({
  addEventListener: (name, fn) => { on[name] = fn; },
  skipWaiting() {},
  location: { origin: "https://h" },
  registration: { showNotification: async (title, opts) => { shown.push({ title, ...opts }); } },
  clients: { claim() {}, matchAll: async () => [], openWindow: async url => { opened.push(url); } },
});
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
  console.log("JS service worker testleri geçti");
})().catch(e => { console.error(e); process.exit(1); });
