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
// browser: sayfa açılışları arasında kalan tarayıcı durumu (abonelik, localStorage, Cache Storage); iki açılışta aynısı verilir
async function open({ sub = null, permission = "granted", server = {}, stored = {}, register = "ok", subscribe, unsubscribe,
  storage = "ok", locks, setTimeout: timer = setTimeout, onUnsubscribe, browser = { current: null, n: 0, saved: { ...stored }, cached: {} } } = {}) {
  const els = {}, calls = [], toasts = [], asked = [], { saved, cached } = browser;
  const el = id => els[id] ??= { id, textContent: "", innerHTML: "", disabled: false, value: "3", checked: false, open: false,
    attrs: {}, on: null, setAttribute(k, v) { this.attrs[k] = v; }, classList: { toggle: (c, v) => { el(id).on = v; } } };
  const make = (endpoint, key) => ({ endpoint, options: { applicationServerKey: key }, toJSON: () => ({ endpoint }),
    unsubscribe: async () => {
      if (unsubscribe) return unsubscribe();
      calls.push(["tarayıcı:iptal", endpoint]); browser.current = null; onUnsubscribe?.({ ...cached }); return true;
    } });
  if (sub) browser.current = { endpoint: sub.endpoint, key: "key" in sub ? sub.key : bytes(1, 2, 3) };
  const reg = { pushManager: {
    getSubscription: async () => browser.current && make(browser.current.endpoint, browser.current.key),
    subscribe: async o => {
      if (subscribe) return subscribe();
      calls.push(["tarayıcı:abone", [...o.applicationServerKey].join()]);
      browser.current = { endpoint: `yeni-${++browser.n}`, key: o.applicationServerKey.buffer };
      return make(browser.current.endpoint, browser.current.key);
    } } };
  const env = {
    setTimeout: timer,
    navigator: { ...(locks && { locks }), serviceWorker: { ready: Promise.resolve(reg), register: async () => {
      if (register !== "ok") throw new Error("SecurityError");
      return reg;
    } } },
    window: { PushManager: {}, Notification: {}, isSecureContext: true },
    Notification: { permission, requestPermission: async () => { asked.push(1); return permission; } },
    document: { getElementById: el },
    // "dolu": okunur, yazılamaz (kota)
    localStorage: storage === "dolu" ? { getItem: k => saved[k] ?? null, removeItem: k => { delete saved[k]; },
        setItem() { throw new Error("QuotaExceededError"); } }
      : storage !== "ok" ? new Proxy({}, { get() { throw new Error("SecurityError"); } })
      : { getItem: k => saved[k] ?? null, setItem: (k, v) => { saved[k] = String(v); }, removeItem: k => { delete saved[k]; } },
    caches: storage === "yok" ? undefined : { open: async () => ({ match: async k => k in cached ? {} : undefined, put: async (k, r) => { cached[k] = await r.json(); }, delete: async k => {
      if (k === "/push-kapali" && browser.failDelete-- > 0) throw new Error("UnknownError");
      return delete cached[k];
    } }) },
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
  return { el, calls, toasts, saved, cached, asked, click, to, state: () => el("pushState").textContent };
}
// Sekmelerin ortak kilidi: istekler sırayla çalışır; sinyal beklerken iptal edilebilir, alınan kilit edilemez
function lockManager() {
  let tail = Promise.resolve();
  return { names: [], request(name, { signal }, fn) {
    this.names.push(name);
    const turn = tail, cancelled = new Promise((_, no) => signal.addEventListener("abort", () => no(new Error("AbortError"))));
    const run = Promise.race([turn, cancelled]).then(() => fn());
    tail = turn.then(() => run).catch(() => {});
    return run;
  } };
}
// Kayıtları tutan sunucu: rows adres -> eşik; cap kota; fail[uç] = kaç istek 500 alacak
function backend(rows, { cap = 99 } = {}) {
  const fail = {}, bodies = [], on = (name, fn) => ["/api/push/" + name, b => {
    bodies.push(name);
    if (fail[name] > 0) { fail[name]--; return reply(500); }
    return fn(b);
  }];
  const server = Object.fromEntries([
    on("status", b => reply(200, { known: b.endpoint in rows, min_level: rows[b.endpoint] ?? null, notify_trending: false })),
    on("renew", b => {
      if (!(b.old_endpoint in rows)) return reply(404, { detail: "Abonelik bulunamadı" });
      const level = rows[b.old_endpoint];
      delete rows[b.old_endpoint]; rows[b.subscription.endpoint] = level;
      return reply(200, { ok: true });
    }),
    on("subscribe", b => {
      if (!(b.subscription.endpoint in rows) && Object.keys(rows).length >= cap) return reply(503, { detail: "Abonelik kapasitesi dolu" });
      rows[b.subscription.endpoint] = b.min_level;
      return reply(200, { ok: true });
    }),
    on("unsubscribe", b => { delete rows[b.endpoint]; return reply(200, { ok: true }); }),
  ]);
  return { rows, server, fail };
}
const GONE = () => reply(404, { detail: "Abonelik bulunamadı" });
const status = (known, min_level = null, notify_trending = false) => () => reply(200, { known, min_level, notify_trending });

(async () => {
  // 1) Sunucu aboneliği bilmiyorsa kayıtlı tercihle bir kez, izin sormadan yeniden kaydedilir
  let p = await open({ sub: { endpoint: "a" }, server: { "/api/push/status": status(false), "/api/push/renew": GONE },
    stored: { pushLevel: "2", pushTrend: "1" } });
  assert.deepStrictEqual(p.to("/api/push/subscribe"), [{ subscription: { endpoint: "yeni-1" }, min_level: 2, notify_trending: true }],
    "ölü olabilecek adres yeniden kaydedilmez, yenisi alınır");
  assert.strictEqual(p.el("pushState").textContent, "açık (E2 ve üstü + gündem)");
  assert.deepStrictEqual([p.asked, p.toasts], [[], []]);
  assert.deepStrictEqual(Object.values(p.cached), [{ endpoint: "yeni-1", min_level: 2, notify_trending: true }]);

  // 2) Yeniden kayıt reddedilirse "açık" denmez, tekrar denenmez; elle açılabilir
  p = await open({ sub: { endpoint: "a" }, server: { "/api/push/status": status(false), "/api/push/renew": GONE,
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
  assert.strictEqual(p.state(), "yenileme yarım kaldı, bildirim gelmez (sayfa yeniden açılınca denenir)");
  assert.deepStrictEqual(p.toasts, ["Bildirim aboneliği yenilenemedi; sayfa yeniden açılınca denenecek"]);
  assert.deepStrictEqual([p.el("pushEnable").disabled, p.el("pushDisable").disabled, p.el("pushTest").disabled], [false, false, true]);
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
  // Hata aboneliğin silinmesiyse (kayıt yok ya da push servisi 410 dedi) panel "açık" kalmaz; yeniden kayıt yapılmaz
  for (const code of [404, 502]) {
    const b = backend({ a: 3 });
    p = await open({ sub: { endpoint: "a" }, server: { ...b.server, "/api/push/test": () => { delete b.rows.a; return reply(code, { detail: "yok" }); } } });
    p.el("pushLevel").value = "1";
    await p.click("pushTest");
    assert.ok(p.state().startsWith("sunucuda kayıtlı değil"), p.state());
    assert.deepStrictEqual([p.to("/api/push/subscribe"), b.rows, p.el("pushLevel").value], [[], {}, "1"]);
    // Elle açılınca ölü adres değil yenisi kaydedilir
    await p.click("pushEnable");
    assert.deepStrictEqual([b.rows, p.state()], [{ "yeni-1": 1 }, "açık (E1 ve üstü)"]);
  }
  // Test hatasından sonra durum da alınamazsa "açık" denmez
  {
    const b = backend({ a: 3 });
    p = await open({ sub: { endpoint: "a" }, server: { ...b.server, "/api/push/test": () => { b.fail.status = 1; return reply(502, { detail: "x" }); } } });
    await p.click("pushTest");
    assert.strictEqual(p.state(), "durum sunucudan alınamadı");
  }

  // 10) Kapatma: önce tarayıcı aboneliği biter; sunucuya ulaşılamasa da sonraki açılışta geri gelmez
  p = await open({ sub: { endpoint: "a" }, server: { "/api/push/status": status(true, 3),
    "/api/push/unsubscribe": () => { throw new TypeError("ağ yok"); } } });
  await p.click("pushDisable");
  assert.deepStrictEqual(p.calls.slice(-2).map(c => c[0]), ["tarayıcı:iptal", "/api/push/unsubscribe"]);
  assert.deepStrictEqual([p.el("pushState").textContent, p.toasts, p.cached], ["kapalı", ["Bildirimler kapatıldı"], { "/push-kapali": 1 }]);

  // 11) Yarım kalan yenileme sonraki açılışta tamamlanır; tercih sunucudaki kayıttan gelir (yereldeki eski değerden değil)
  const oldKey = { endpoint: "a", key: bytes(9) }, dead = async () => { throw new Error("AbortError"); };
  const fresh = () => ({ current: null, n: 0, saved: { pushLevel: "3" }, cached: {} });
  const never = () => new Promise(() => {});   // sekme bu adımda kapandı
  const cuts = {
    "iptalden önce kapandı": { opts: { unsubscribe: never } },
    "iptal başarısız": { opts: { unsubscribe: dead } },
    "abone olunamadı": { opts: { subscribe: dead } },
    "abone olurken kapandı": { opts: { subscribe: never } },
    "renew 500": { fail: { renew: 1 } },
    "renew sırasında kapandı": { renew: never },
    "renew işlendi, yanıtı kayboldu": { renew: (b, real) => { real(b); return never(); } },
  };
  for (const [name, cut] of Object.entries(cuts)) {
    const browser = fresh(), b = backend({ a: 2 }, { cap: 1 });
    Object.assign(b.fail, cut.fail);
    const real = b.server["/api/push/renew"];
    await open({ browser, sub: oldKey, ...cut.opts, server: { ...b.server, ...(cut.renew && { "/api/push/renew": x => cut.renew(x, real) }) } });
    p = await open({ browser, server: b.server });
    assert.deepStrictEqual(b.rows, { [browser.current.endpoint]: 2 }, name);
    assert.ok(p.state().startsWith("açık"), name);
    assert.deepStrictEqual([p.asked, p.toasts], [[], []], name);
    p = await open({ browser, server: b.server });
    assert.deepStrictEqual(p.calls.map(c => c[0]), ["/api/push/key", "/api/push/status"], name + ": iş bitti, işaret kalmadı");
  }
  // Sunucunun tanımadığı adres yenilenirken kesilirse de sürer; bu yolda kayıt /subscribe ile yapılır
  for (const [name, opts, fail] of [["iptalden önce", { unsubscribe: never }], ["abonelik", { subscribe: dead }], ["renew", {}, { renew: 1 }],
    ["subscribe", {}, { subscribe: 1 }]]) {
    const browser = fresh(), b = backend({});
    browser.saved.pushLevel = "2";
    Object.assign(b.fail, fail);
    p = await open({ browser, sub: { endpoint: "a" }, ...opts, server: b.server });
    assert.deepStrictEqual(b.rows, {}, name);
    p = await open({ browser, server: b.server });
    assert.deepStrictEqual(b.rows, { [browser.current.endpoint]: 2 }, name);
    assert.ok(browser.current.endpoint !== "a" && p.state() === "açık (E2 ve üstü)", name);
  }
  // Ölü adres her açılışta en çok bir kez yenilenir
  p = await open({ sub: { endpoint: "a" }, server: { "/api/push/status": status(false), "/api/push/renew": GONE,
    "/api/push/subscribe": () => reply(503, { detail: "dolu" }) } });
  assert.strictEqual(p.to("tarayıcı:abone").length, 1);

  // 12) Arada kapatan kullanıcının aboneliği geri gelmez, sunucudaki eski kayıt da silinir
  {
    const browser = fresh(), b = backend({ a: 2 });
    p = await open({ browser, sub: oldKey, subscribe: dead, server: b.server });
    await p.click("pushDisable");
    assert.deepStrictEqual([p.state(), b.rows], ["kapalı", {}]);
    p = await open({ browser, server: b.server });
    assert.deepStrictEqual([p.calls, p.asked, p.state()], [[], [], "kapalı"]);
  }
  // 13) Arada izin geri alındıysa abone olunmaz, izin sorulmaz; izin sonradan verilse de kendiliğinden açılmaz
  for (const permission of ["denied", "default"]) {
    const browser = fresh(), b = backend({ a: 2 });
    await open({ browser, sub: oldKey, subscribe: dead, server: b.server });
    p = await open({ browser, permission, server: b.server });
    assert.deepStrictEqual([p.calls, p.asked, browser.current], [[], [], null]);
    p = await open({ browser, server: b.server });
    assert.deepStrictEqual([p.calls, browser.current, p.state()], [[], null, "kapalı"]);
  }
  // Kayıtlı tercih tek başına abonelik başlatmaz
  p = await open({ browser: { ...fresh(), cached: { "/push-abonelik": { endpoint: "a", min_level: 2, notify_trending: false } } } });
  assert.deepStrictEqual(p.calls, []);

  // 14) localStorage kullanılamıyorsa da bildirimler çalışır
  {
    const b = backend({ a: 2 });
    p = await open({ storage: "yok", sub: oldKey, server: b.server });
    assert.deepStrictEqual([b.rows, p.state()], [{ "yeni-1": 2 }, "açık (E2 ve üstü)"]);
    p = await open({ storage: "yok", server: backend({}).server });
    assert.strictEqual(p.state(), "kapalı");
    await p.click("pushEnable");
    assert.strictEqual(p.state(), "açık (E3 ve üstü)");
    await p.click("pushDisable");
    assert.strictEqual(p.state(), "kapalı");
  }

  // 15) localStorage okunuyor ama yazılamıyor: yenileme yine de tamamlanır, sonraki açılışlarda yinelenmez
  for (const [name, sub, rows] of [["anahtar", oldKey, { a: 2 }], ["ölü adres", { endpoint: "a" }, {}]]) {
    const browser = { ...fresh(), saved: { pushLevel: "2" } }, b = backend(rows);
    p = await open({ browser, storage: "dolu", sub, server: b.server });
    assert.deepStrictEqual([b.rows, p.state()], [{ "yeni-1": 2 }, "açık (E2 ve üstü)"], name);
    p = await open({ browser, storage: "dolu", server: b.server });
    assert.deepStrictEqual([browser.n, b.rows], [1, { "yeni-1": 2 }], name + ": yinelenmedi");
    // Yazılamayan tercih, depodaki eskisinin önüne geçer
    p.el("pushLevel").value = "1";
    await p.click("pushEnable");
    await p.click("pushDisable");
    assert.deepStrictEqual([p.state(), p.el("pushLevel").value], ["kapalı", "1"], name);
  }

  // 16) "Kapat": service worker'ın göreceği işaret tarayıcı aboneliği bırakılmadan önce yazılır, açılınca silinir
  {
    const b = backend({ a: 2 }), seen = [], browser = fresh();
    p = await open({ browser, sub: { endpoint: "a" }, server: b.server, onUnsubscribe: cached => seen.push("/push-kapali" in cached) });
    await p.click("pushDisable");
    assert.deepStrictEqual(seen, [true]);
    await p.click("pushEnable");
    assert.ok(!("/push-kapali" in p.cached) && p.cached["/push-abonelik"]);
    // Tarayıcı aboneliği bırakmazsa bildirimler açık kalır: worker sonraki yenilemeyi yapabilmeli
    p = await open({ browser, server: b.server, unsubscribe: dead });
    await p.click("pushDisable");
    assert.ok(!("/push-kapali" in p.cached) && p.state().startsWith("açık"));
    assert.deepStrictEqual(p.toasts, ["Bildirimler kapatılamadı: AbortError"]);
    // Sekme işaretten hemen sonra kapandıysa sonraki açılış kapatmayı tamamlar
    p = await open({ browser, server: b.server, unsubscribe: never });
    await p.click("pushEnable");
    p.el("pushDisable").onclick();
    await settle();
    assert.ok("/push-kapali" in p.cached);
    p = await open({ browser, server: b.server });
    assert.deepStrictEqual([browser.current, b.rows, p.state(), "/push-kapali" in p.cached, p.toasts], [null, {}, "kapalı", true, []]);
    p = await open({ browser, server: b.server });
    assert.deepStrictEqual([p.calls, p.state()], [[], "kapalı"]);
    // Kapatma orada tamamlanamazsa işaret kalır, bildirimler kendiliğinden açılmaz
    browser.current = { endpoint: "w", key: bytes(1, 2, 3) }; b.rows.w = 2;
    p = await open({ browser, server: b.server, unsubscribe: dead });
    assert.ok("/push-kapali" in p.cached && !p.state().startsWith("açık"));
    await p.click("pushEnable");
    assert.ok(!("/push-kapali" in p.cached) && p.state().startsWith("açık"));
  }
  // Açarken işaret silinemezse: geçici hatada yeniden denenir, kalıcı hatada açma görünür biçimde başarısız olur (yoksa
  // "açıldı" denir ve sonraki sayfa açılışı bildirimleri sessizce kapatırdı)
  for (const [failures, shown] of [[1, "Bildirimler açıldı"], [99, "Bildirim açılamadı: önceki kapatma bilgisi silinemedi; sayfayı yenileyip yeniden deneyin"]]) {
    const browser = fresh(), b = backend({ a: 2 });
    p = await open({ browser, sub: { endpoint: "a" }, server: b.server });
    await p.click("pushDisable");
    browser.failDelete = failures;
    await p.click("pushEnable");
    assert.strictEqual(p.toasts.at(-1), shown);
    const on = shown === "Bildirimler açıldı";
    assert.deepStrictEqual([!!browser.current, p.state().startsWith("açık")], [on, on]);
    browser.failDelete = 0;
    p = await open({ browser, server: b.server });
    assert.strictEqual(p.state().startsWith("açık"), on);
  }
  // Tarayıcıda abonelik yokken (yarım kalmış yenileme) kapatılınca da işaret yazılır, yenileme işareti silinir
  {
    const browser = fresh(), b = backend({ a: 2 });
    p = await open({ browser, sub: oldKey, subscribe: dead, server: b.server });
    await p.click("pushDisable");
    assert.deepStrictEqual([p.state(), "/push-kapali" in p.cached, browser.saved.pushRenewing, b.rows], ["kapalı", true, undefined, {}]);
  }
  // Kilitsiz tarayıcıda başka sekme bu sekmenin yenilemesi sürerken kapattıysa yenileme geri alınır
  {
    const browser = fresh(), b = backend({ a: 2 }), real = b.server["/api/push/renew"];
    p = await open({ browser, sub: oldKey, server: { ...b.server, "/api/push/renew": x => { browser.cached["/push-kapali"] = 1; return real(x); } } });
    assert.deepStrictEqual([browser.current, b.rows, p.state(), browser.saved.pushRenewing], [null, {}, "kapalı", undefined]);
  }

  // 17) İki sekme: yenileme, açma ve kapatma ortak kilitle sırayla yapılır
  {
    const browser = fresh(), b = backend({}), locks = lockManager();
    browser.current = { endpoint: "a", key: bytes(1, 2, 3) };
    const [first, second] = await Promise.all([1, 2].map(() => open({ browser, server: b.server, locks })));
    assert.deepStrictEqual([browser.n, b.rows, first.state(), second.state()], [1, { "yeni-1": 3 }, "açık (E3 ve üstü)", "açık (E3 ve üstü)"]);
    await first.click("pushDisable");
    await first.click("pushEnable");
    assert.deepStrictEqual(locks.names, Array(4).fill("heimdal-push"));
  }
  // Kilit alınamazsa (öteki sekme dondu ya da tarayıcı izin vermiyor) iş kilitsiz ve bir kez yapılır; işin hatası gizlenmez
  for (const locks of [{ request: (_, { signal }) => new Promise((ok, no) => signal.addEventListener("abort", () => no(new Error("AbortError")))) },
    { request: async () => { throw new Error("SecurityError"); } }, {}]) {
    const b = backend({});
    p = await open({ locks, server: b.server, setTimeout: fn => setTimeout(fn, 0) });
    await p.click("pushEnable");
    assert.deepStrictEqual([b.rows, p.to("/api/push/subscribe").length], [{ "yeni-1": 3 }, 1]);
  }
  p = await open({ locks: lockManager(), server: { "/api/push/subscribe": () => reply(503, { detail: "dolu" }) } });
  await p.click("pushEnable");
  assert.deepStrictEqual([p.toasts, p.to("/api/push/subscribe").length], [["Bildirim açılamadı: dolu"], 1]);

  // 18) İlk açma abonelikle kayıt arasında kesilirse seçilen eşik ve gündem tercihi korunur
  {
    const browser = { ...fresh(), saved: {} }, b = backend({});
    p = await open({ browser, server: { ...b.server, "/api/push/subscribe": never } });
    p.el("pushLevel").value = "1"; p.el("pushTrend").checked = true;
    p.el("pushEnable").onclick();
    await settle();
    assert.strictEqual(browser.current.endpoint, "yeni-1");
    p = await open({ browser, server: b.server });
    assert.deepStrictEqual([b.rows, p.to("/api/push/subscribe")[0].notify_trending], [{ [browser.current.endpoint]: 1 }, true]);
  }
  console.log("JS push testleri geçti");
})().catch(e => { console.error(e); process.exit(1); });
