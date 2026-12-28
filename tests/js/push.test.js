// Push aboneliğinin arayüzü: index.js'in Web Push bölümü sahte tarayıcı ve sunucuyla çalıştırılır.
const fs = require("fs");
const assert = require("assert");
const src = fs.readFileSync(__dirname + "/../../web/index.js", "utf8");
const from = src.indexOf("// ---- Web Push ----"), to = src.indexOf("// ---- URL parametreleri");
assert.ok(from >= 0 && to > from, "Web Push bölümü bulunamadı");
const code = src.slice(from, to);
const settle = async () => { for (let i = 0; i < 10; i++) await new Promise(r => setTimeout(r, 0)); };
const reply = (status, body) => ({ ok: status < 400, status, json: async () => {
  if (body === undefined) throw new SyntaxError("JSON değil");
  return body;
} });
const KEY = "AQID", bytes = (...b) => Uint8Array.from(b).buffer;   // "AQID" = 1, 2, 3

// server: { "/api/push/status": gövde => yanıt, ... }; verilmeyen uç 200 {ok: true} döner
async function open({ sub = null, permission = "granted", server = {}, stored = {}, register = "ok", subscribe } = {}) {
  const els = {}, calls = [], toasts = [], saved = { ...stored }, cached = {}, asked = [];
  const el = id => els[id] ??= { id, textContent: "", innerHTML: "", disabled: false, value: "3", checked: false, open: false,
    attrs: {}, on: null, setAttribute(k, v) { this.attrs[k] = v; }, classList: { toggle: (c, v) => { el(id).on = v; } } };
  let current = null, n = 0;
  const make = (endpoint, key) => ({ endpoint, options: { applicationServerKey: key }, toJSON: () => ({ endpoint }),
    unsubscribe: async () => { calls.push(["tarayıcı:iptal", endpoint]); current = null; return true; } });
  if (sub) current = make(sub.endpoint, "key" in sub ? sub.key : bytes(1, 2, 3));
  const reg = { pushManager: {
    getSubscription: async () => current,
    subscribe: async o => {
      if (subscribe) return subscribe();
      calls.push(["tarayıcı:abone", [...o.applicationServerKey].join()]);
      return current = make(`yeni-${++n}`, o.applicationServerKey.buffer);
    } } };
  const env = {
    navigator: { serviceWorker: { ready: Promise.resolve(reg), register: async () => {
      if (register !== "ok") throw new Error("SecurityError");
      return reg;
    } } },
    window: { PushManager: {}, Notification: {}, isSecureContext: true },
    Notification: { permission, requestPermission: async () => { asked.push(1); return permission; } },
    document: { getElementById: el },
    localStorage: { getItem: k => saved[k] ?? null, setItem: (k, v) => { saved[k] = v; } },
    caches: { open: async () => ({ put: async (k, r) => { cached[k] = await r.json(); }, delete: async k => delete cached[k] }) },
    fetch: async (url, opt = {}) => {
      const body = opt.body ? JSON.parse(opt.body) : undefined;
      calls.push([url, body]);
      if (url === "/api/push/key") return (server[url] || (() => reply(200, { publicKey: KEY })))();
      return (server[url] || (() => reply(200, { ok: true })))(body);
    },
    toast: m => toasts.push(m), console: { warn() {} },
  };
  new Function(...Object.keys(env), code)(...Object.values(env));
  await settle();
  const click = async id => { await el(id).onclick(); await settle(); };
  const to = url => calls.filter(c => c[0] === url).map(c => c[1]);
  return { el, calls, toasts, saved, cached, asked, click, to };
}
const status = (known, min_level = null, notify_trending = false) => () => reply(200, { known, min_level, notify_trending });

(async () => {
  // 1) Sunucu aboneliği bilmiyorsa kayıtlı tercihle bir kez, izin sormadan yeniden kaydedilir
  let p = await open({ sub: { endpoint: "a" }, server: { "/api/push/status": status(false) },
    stored: { pushLevel: "2", pushTrend: "1" } });
  assert.deepStrictEqual(p.to("/api/push/subscribe"), [{ subscription: { endpoint: "a" }, min_level: 2, notify_trending: true }]);
  assert.strictEqual(p.el("pushState").textContent, "açık (E2 ve üstü + gündem)");
  assert.deepStrictEqual([p.asked, p.toasts], [[], []]);
  assert.deepStrictEqual(Object.values(p.cached), [{ endpoint: "a", min_level: 2, notify_trending: true }]);

  // 2) Yeniden kayıt reddedilirse "açık" denmez, tekrar denenmez; elle açılabilir
  p = await open({ sub: { endpoint: "a" }, server: { "/api/push/status": status(false),
    "/api/push/subscribe": () => reply(503, { detail: "Abonelik kapasitesi dolu" }) } });
  assert.strictEqual(p.to("/api/push/subscribe").length, 1);
  assert.ok(p.el("pushState").textContent.startsWith("sunucuda kayıtlı değil"));
  assert.strictEqual(p.el("pushEnable").textContent, "Bildirimleri aç");
  assert.deepStrictEqual([p.el("pushEnable").disabled, p.el("pushTest").disabled], [false, true]);
  await p.click("pushEnable");
  assert.deepStrictEqual(p.toasts, ["Bildirim açılamadı: Abonelik kapasitesi dolu"]);

  // 3) Kayıtlıysa sunucudaki tercih gösterilir (yerelde kalan eski değer değil) ve yeniden kayıt yapılmaz
  p = await open({ sub: { endpoint: "a" }, server: { "/api/push/status": status(true, 1, true) }, stored: { pushLevel: "3" } });
  assert.strictEqual(p.el("pushState").textContent, "açık (E1 ve üstü + gündem)");
  assert.deepStrictEqual([p.el("pushLevel").value, p.el("pushTrend").checked, p.saved.pushLevel], ["1", true, "1"]);
  assert.strictEqual(p.to("/api/push/subscribe").length, 0);
  // Eşik değişince ne yapıldığı söylenir
  p.el("pushLevel").value = "2"; p.el("pushTrend").checked = false;
  await p.click("pushEnable");
  assert.deepStrictEqual(p.toasts, ["Eşik kaydedildi"]);
  assert.strictEqual(p.el("pushState").textContent, "açık (E2 ve üstü)");

  // 4) Service worker kaydı reddedilirse
  p = await open({ register: "hata" });
  assert.strictEqual(p.el("pushEnable").disabled, true);
  assert.strictEqual(p.el("pushState").textContent, "Bu tarayıcıda bildirim kullanılamıyor");

  // 5) Sunucunun anahtarı değiştiyse abonelik yenilenir; tercihler sunucuda taşınır
  p = await open({ sub: { endpoint: "a", key: bytes(9, 9) }, server: { "/api/push/status": status(true, 2) } });
  assert.deepStrictEqual(p.calls.map(c => c[0]), ["/api/push/key", "tarayıcı:iptal", "tarayıcı:abone", "/api/push/renew", "/api/push/status"]);
  assert.deepStrictEqual(p.to("/api/push/renew"), [{ old_endpoint: "a", subscription: { endpoint: "yeni-1" } }]);
  assert.deepStrictEqual(p.to("tarayıcı:abone"), ["1,2,3"]);
  assert.strictEqual(p.el("pushState").textContent, "açık (E2 ve üstü)");
  // Eski kayıt sunucuda yoksa kayıtlı tercihle yeniden kaydedilir
  p = await open({ sub: { endpoint: "a", key: bytes(9) }, stored: { pushLevel: "1" }, server: {
    "/api/push/status": status(false), "/api/push/renew": () => reply(404, { detail: "Abonelik bulunamadı" }) } });
  assert.deepStrictEqual(p.to("/api/push/subscribe"), [{ subscription: { endpoint: "yeni-1" }, min_level: 1, notify_trending: false }]);
  // Yeni abonelik alınamazsa kullanıcı öğrenir, panel "açık" kalmaz
  p = await open({ sub: { endpoint: "a", key: bytes(9) }, subscribe: async () => { throw new Error("AbortError"); } });
  assert.strictEqual(p.el("pushState").textContent, "kapalı");
  assert.deepStrictEqual(p.toasts, ["Bildirim aboneliği yenilenemedi; bildirimleri yeniden açın"]);
  // Anahtarını bildirmeyen tarayıcıda abonelik yerinde kalır
  p = await open({ sub: { endpoint: "a", key: null }, server: { "/api/push/status": status(true, 3) } });
  assert.strictEqual(p.to("tarayıcı:iptal").length, 0);

  // 6) İzin verilmemişse sessiz kayıt/yenileme yok, izin de sorulmaz
  for (const permission of ["default", "denied"]) {
    p = await open({ sub: { endpoint: "a", key: bytes(9) }, permission, server: { "/api/push/status": status(false) } });
    assert.deepStrictEqual(p.calls.map(c => c[0]), ["/api/push/status"]);
    assert.deepStrictEqual(p.asked, []);
    assert.ok(!p.el("pushState").textContent.startsWith("açık"));
  }

  // 7) Durum alınamazsa "açık" da "kapalı" da denmez, yeniden kayıt yapılmaz
  p = await open({ sub: { endpoint: "a" }, server: { "/api/push/status": () => { throw new TypeError("ağ yok"); } } });
  assert.strictEqual(p.el("pushState").textContent, "durum sunucudan alınamadı");
  assert.strictEqual(p.to("/api/push/subscribe").length, 0);
  assert.strictEqual(p.el("pushEnable").disabled, false);

  // 8) Abonelik yoksa sunucuya hiç sorulmaz
  p = await open();
  assert.deepStrictEqual([p.calls, p.el("pushState").textContent], [[], "kapalı"]);
  await p.click("pushEnable");
  assert.deepStrictEqual(p.toasts, ["Bildirimler açıldı"]);
  assert.strictEqual(p.el("pushState").textContent, "açık (E3 ve üstü)");

  // 9) Test hatası: JSON yerine açıklama; JSON olmayan yanıtta durum kodu
  p = await open({ sub: { endpoint: "a" }, server: { "/api/push/status": status(true, 3),
    "/api/push/test": () => reply(502, { detail: "Push servisi reddetti" }) } });
  p.el("pushLevel").value = "1";
  await p.click("pushTest");
  assert.deepStrictEqual(p.toasts, ["Test başarısız: Push servisi reddetti"]);
  assert.strictEqual(p.el("pushLevel").value, "1", "kaydedilmemiş seçim korunur");
  p = await open({ sub: { endpoint: "a" }, server: { "/api/push/status": status(true, 3), "/api/push/test": () => reply(500) } });
  await p.click("pushTest");
  assert.deepStrictEqual(p.toasts, ["Test başarısız: sunucu 500"]);
  // Abonelik bu arada silindiyse panel "açık" kalmaz
  p = await open({ sub: { endpoint: "a" }, server: { "/api/push/status": status(true, 3),
    "/api/push/test": () => reply(404, { detail: "Abonelik bulunamadı" }) } });
  await p.click("pushTest");
  assert.ok(p.el("pushState").textContent.startsWith("sunucuda kayıtlı değil"));

  // 10) Kapatma: önce tarayıcı aboneliği biter; sunucuya ulaşılamasa da sonraki açılışta geri gelmez
  p = await open({ sub: { endpoint: "a" }, server: { "/api/push/status": status(true, 3),
    "/api/push/unsubscribe": () => { throw new TypeError("ağ yok"); } } });
  await p.click("pushDisable");
  assert.deepStrictEqual(p.calls.slice(-2).map(c => c[0]), ["tarayıcı:iptal", "/api/push/unsubscribe"]);
  assert.deepStrictEqual([p.el("pushState").textContent, p.toasts, p.cached], ["kapalı", ["Bildirimler kapatıldı"], {}]);
  console.log("JS push testleri geçti");
})().catch(e => { console.error(e); process.exit(1); });
