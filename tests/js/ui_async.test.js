// Geç gelen yanıtlar ve başarısız detay istekleri: index.js'in ilgili bölümleri sahte DOM ile çalıştırılır.
const fs = require("fs");
const assert = require("assert");
const src = fs.readFileSync(__dirname + "/../../web/index.js", "utf8");
const cut = (from, to) => {
  const a = src.indexOf(from), b = src.indexOf(to, a);
  assert.ok(a >= 0 && b > a, `bölüm bulunamadı: ${from}`);
  return src.slice(a, b);
};
const els = {};
const el = id => els[id] ??= {
  id, innerHTML: "", textContent: "", inert: false, isConnected: true, attrs: {}, cls: new Set(),
  classList: { toggle: (c, on) => el(id).cls[on ? "add" : "delete"](c), add: c => el(id).cls.add(c), remove: c => el(id).cls.delete(c), contains: c => el(id).cls.has(c) },
  setAttribute(k, v) { this.attrs[k] = v; }, contains: () => false, focus() {}, scrollIntoView() {},
};
const document = { getElementById: el, body: { children: [] }, hidden: false, addEventListener() {}, activeElement: null, querySelectorAll: () => [], querySelector: () => null };
document.activeElement = document.body;
const pending = {};
const getJSON = url => new Promise((resolve, reject) => { pending[url] = { resolve, reject }; });
const fail = (status, extra) => Object.assign(new Error(status + " url"), { status, detail: "", retryAfter: null }, extra);
const tick = () => new Promise(r => setTimeout(r, 0));

// Sayfanın tamamı sahte tarayıcıda: fetch yanıtlarını test verir
async function openPage({ search = "", stored = {}, respond = () => ({}) } = {}) {
  const nodes = {}, urls = [], history = [], location = { href: "http://x/" + search, get search() { return new URL(this.href).search; }, pathname: "/" };
  const node = id => nodes[id] ??= { id, value: "", innerHTML: "", textContent: "", style: {}, dataset: {}, on: {}, options: [], children: [], selectedOptions: [], isConnected: true,
    classList: { toggle() {}, add() {}, remove() {}, contains: () => false }, setAttribute() {}, focus() {}, scrollIntoView() {}, contains: () => false, add(o) { this.options.push(o); },
    addEventListener(t, fn) { this.on[t] = fn; } };
  const env = {
    document: { getElementById: node, querySelectorAll: () => [], querySelector: () => null, addEventListener() {}, body: { children: [] }, hidden: false, documentElement: { style: { setProperty() {} } } },
    window: { isSecureContext: false, scrollTo() {} }, navigator: {}, location, CSS: { escape: String }, addEventListener() {}, Option: function (text, value) { Object.assign(this, { text, value, dataset: {}, remove() {} }); },
    history: { state: null, replaceState(s, _, u) { history.push(u); location.href = new URL(u, location.href).href; }, pushState() {} },
    localStorage: { getItem: k => stored[k] ?? null, setItem: (k, v) => { stored[k] = v; } },
    setTimeout: (fn, ms) => ms < 1000 ? setTimeout(fn, 0) : 0, clearTimeout,
    fetch: async u => { urls.push(u); const r = /^\/api\/(vulns\?|facets)/.test(u) ? respond(u) : { status: 404 };   // sayaçlar, kaynaklar ve tarama durumu burada yok
      return { ok: !r.status, status: r.status ?? 200, headers: new Headers(), json: async () => r.body ?? r }; },
  };
  new Function(...Object.keys(env), src)(...Object.values(env));
  const settle = async () => { for (let i = 0; i < 20; i++) await tick(); };
  await settle();
  const lists = () => urls.filter(u => u.startsWith("/api/vulns?") && !u.includes("limit=1&") && !u.endsWith("limit=1"));
  return { node, stored, location, lists, settle, async fire(id, type, props = {}) {
    if ("value" in props) node(id).value = props.value;
    node(id).on[type]({ target: node(id), ...props }); await settle(); },
    async click(id, attr, value = "1") {
      const button = { dataset: { [attr]: value } };
      node(id).on.click({ target: { closest: s => s.includes(`[data-${attr}]`) ? button : null } }); await settle(); } };
}
const listOf = (total = 1, more = {}) => ({ total, items: [], applied: [], levels: [3, 2, 1], facets: { levels: {} }, note: null, suggestions: [], ...more });

async function vendorTests() {
  const known = ["Fortinet", "Microsoft"];
  const respond = u => {
    const p = new URL(u, "http://x");
    if (p.pathname === "/api/facets/vendors") return { body: known.filter(v => v.toLowerCase().includes(p.searchParams.get("q").toLowerCase())).map(vendor => ({ vendor, count: 1 })) };
    const v = p.searchParams.get("vendor");
    const ok = !v || known.some(k => k.toLowerCase() === v.toLowerCase().replace(" corporation", ""));
    return listOf(ok ? 1 : 0, { suggestions: ok ? [] : known.filter(k => k.toLowerCase().includes(v.toLowerCase())) });
  };
  let p = await openPage({ respond });
  const vendorOf = () => new URL(p.lists().at(-1), "http://x").searchParams.get("vendor");
  // Eşleşmeyen metin uygulanmaz; öneri düğmesi uygular
  await p.fire("vendor", "input", { value: "forti" });
  await p.fire("vendor", "change");
  assert.strictEqual(p.lists().length, 1, "liste yeniden istenmedi");
  assert.ok(!p.node("vendorHint").hidden && p.node("vendorHint").innerHTML.includes('Şunu mu demek istediniz: <button class="linkbtn" data-vendor="Fortinet">Fortinet</button>'));
  // Başka filtre değişince yazılan metin ve öneri kalır
  await p.fire("kev", "change", { value: "yes" });
  assert.deepStrictEqual([p.node("vendor").value, p.node("vendorHint").hidden, vendorOf()], ["forti", false, null]);
  await p.click("vendorHint", "vendor", "Fortinet");
  assert.deepStrictEqual([vendorOf(), p.node("vendor").value, p.node("vendorHint").hidden], ["Fortinet", "Fortinet", true]);
  // Önerisi olmayan ad
  await p.fire("vendor", "input", { value: "yokboyle" });
  await p.fire("vendor", "change");
  assert.ok(p.node("vendorHint").innerHTML.includes("bulunamadı") && !p.node("vendorHint").innerHTML.includes("<button"));
  assert.strictEqual(vendorOf(), "Fortinet");
  // Sunucunun tanıdığı başka yazım uygulanır (öneri listesinde birebir geçmese de)
  await p.fire("vendor", "input", { value: "Microsoft Corporation" });
  await p.fire("vendor", "change");
  assert.deepStrictEqual([vendorOf(), p.node("vendorHint").hidden], ["Microsoft Corporation", true]);
  // Yazarken tam eşleşme uygulanır, sondaki boşluk kalır; alan boşalınca filtre kalkar
  await p.fire("vendor", "input", { value: "fortinet " });
  assert.deepStrictEqual([vendorOf(), p.node("vendor").value], ["fortinet", "fortinet "]);
  await p.fire("vendor", "input", { value: "" });
  assert.strictEqual(vendorOf(), null);
  // Temizle, bekleyen üretici denetimini de bırakır
  p.node("vendor").value = "microsoft";
  p.node("vendor").on.input({ target: p.node("vendor") });
  p.node("vendor").on.change({ target: p.node("vendor") });
  await p.click("activebar", "reset");
  assert.deepStrictEqual([vendorOf(), p.node("vendor").value], [null, ""]);
  // Hazır görünüm, uygulanmayı bekleyen aramayı yutmaz
  p.node("q").value = "exchange";
  p.node("q").on.input({ target: p.node("q") });
  p.node("presets").on.click({ target: { closest: () => ({ dataset: { preset: "urgent" } }) } });
  await p.settle();
  const last = new URL(p.lists().at(-1), "http://x").searchParams;
  assert.deepStrictEqual([last.get("q"), last.get("sort"), p.node("q").value], ["exchange", "urgent", "exchange"]);
  // Filtreler gizliyorsa yalnızca filtreler temizlenir, aranan CVE kalır
  await p.click("rows", "clearfilters");
  assert.deepStrictEqual(p.location.search, "?q=exchange");
}

async function startTests() {
  const lists = p => p.lists().map(u => u.replace("/api/vulns?", "").replace(/&?limit=50&offset=0/, ""));
  const saved = filters => ({ heimdalFilters: JSON.stringify(filters) });
  const ok = () => listOf();
  // Eski sürümün kaldırılmış kaynağı ve bilinmeyen değerleri açılışta düşer
  let p = await openPage({ stored: saved({ levels: [3], sources: ["kaldirildi"], kev: "evet", days: "x" }), respond: ok });
  assert.deepStrictEqual([lists(p), p.location.search, JSON.parse(p.stored.heimdalFilters).sources], [["levels=3"], "?levels=3", []]);
  // ?cve= ile açılan sayfanın adresine kayıtlı filtreler eklenmez, liste yine onlarla gelir
  p = await openPage({ search: "?cve=CVE-2026-1", stored: saved({ levels: [3] }), respond: ok });
  assert.deepStrictEqual([lists(p), p.location.search], [["levels=3"], "?cve=CVE-2026-1"]);
  // Adresteki filtre kayıtlıdan önce gelir; tanınmayan parametre filtre sayılmaz
  p = await openPage({ search: "?vendor=Cisco&cve=CVE-2026-1", stored: saved({ levels: [3] }), respond: ok });
  assert.deepStrictEqual([lists(p), p.location.search], [["vendor=Cisco"], "?vendor=Cisco&cve=CVE-2026-1"]);
  p = await openPage({ search: "?utm_source=x", stored: saved({ levels: [3] }), respond: ok });
  assert.deepStrictEqual(lists(p), ["levels=3"]);
  // Sunucunun reddettiği filtre saklanmaz: sonraki açılış eski, çalışan listeyle gelir; sıfırlama düğmesi kurtarır
  const stored = saved({ levels: [3] });
  p = await openPage({ search: "?vendor=x", stored, respond: u => u.includes("vendor=x") ? { status: 422, body: { detail: "vendor <b> olamaz" } } : ok() });
  assert.strictEqual(JSON.parse(stored.heimdalFilters).vendor, undefined);
  assert.ok(p.node("rows").innerHTML.includes("vendor &lt;b&gt; olamaz") && p.node("rows").innerHTML.includes("data-reset"));
  await p.click("rows", "reset");
  assert.deepStrictEqual([p.location.search, JSON.parse(stored.heimdalFilters).vendor], ["", ""]);
}

(async () => {
  // 1) Eski aramanın geç gelen yanıtı ya da hatası yeni sonucu ezmez
  const saved = [], timers = [], marks = [];
  const newList = () => new Function("document", "getJSON", "saveFilters", "setTimeout", "clearTimeout", "marks", `
    let state = { q: "" }, offset = 0, unsaved = false; const PAGE = 50, fmt = String, esc = String;
    const stateToParams = s => new URLSearchParams(s), renderActive = () => {}, rowHtml = v => v, setDateHead = () => {};
    const detailCve = "CVE-ACIK", updateNav = () => {}, cveOf = node => node?.cve, markRow = c => marks.push(c), focusRow = c => marks.push(c);
    ${cut("// ---- Sunucu hataları ----", "const sev =").replace(/async function getJSON[\s\S]*?\n}\n/, "")}
    ${cut("const emptyRow", "// Çekmece açıkken arka plan")}
    const L = (q, at = 0) => { state = { q }; offset = at; unsaved = true; return loadList(); };
    return Object.assign(L, { refresh: () => loadList(), offset: () => offset, due: at => listDue(at) });`)(
    document, getJSON, () => saved.push(1), (fn, ms) => timers.push({ fn, ms }), () => { timers.length = 0; }, marks);
  const L = newList();
  const url = q => `/api/vulns?q=${q}&limit=50&offset=0`;
  L("eski"); L("yeni"); L("hatali-eski"); L("son");
  pending[url("son")].resolve({ items: ["SON"], total: 1 });
  await tick();
  pending[url("eski")].resolve({ items: ["ESKI"], total: 1 });
  pending[url("hatali-eski")].reject(new Error("500"));
  await tick();
  assert.strictEqual(el("rows").innerHTML, "SON");
  assert.strictEqual(saved.length, 1, "yalnızca çizilen yanıtın filtresi saklanır");
  assert.strictEqual(el("vulnTable").attrs["aria-busy"], "false");

  // Yenileme hatası satırları silmez: uyarı satırı çıkar, sonraki başarıda kalkar; liste yenilenirken soluklaşmaz
  L.refresh();
  assert.strictEqual(el("vulnTable").attrs["aria-busy"], "false");
  pending[url("son")].reject(new TypeError("Failed to fetch"));
  await tick();
  assert.strictEqual(el("rows").innerHTML, "SON");
  assert.deepStrictEqual([el("listWarn").hidden, el("vulnTable").cls.has("stale")], [false, false]);
  assert.ok(el("listWarn").innerHTML.includes("sunucuya ulaşılamıyor") && !el("listWarn").innerHTML.includes("Failed"));
  assert.ok(el("listWarn").innerHTML.includes("data-retry"));
  L.refresh();
  pending[url("son")].resolve({ items: ["SON2"], total: 120 });
  await tick();
  assert.deepStrictEqual([el("rows").innerHTML, el("listWarn").hidden], ["SON2", true]);
  // Yenilemeden sonra açık kaydın vurgusu ve klavye odağı aynı CVE'nin yeni satırına geçer
  document.activeElement = { cve: "CVE-ODAK" }; marks.length = 0;
  L.refresh();
  pending[url("son")].resolve({ items: ["SON2"], total: 120 });
  await tick();
  document.activeElement = document.body;
  assert.deepStrictEqual(marks, ["CVE-ACIK", "CVE-ODAK"]);

  // Filtre değişince tablo meşgul; istek başarısızsa kayıtların önceki seçime ait olduğu söylenir, sayfa düğmeleri kapanır, filtre saklanmaz
  saved.length = 0;
  L("baska");
  assert.strictEqual(el("vulnTable").attrs["aria-busy"], "true");
  pending[url("baska")].reject(fail(500));
  await tick();
  assert.deepStrictEqual([el("rows").innerHTML, el("vulnTable").attrs["aria-busy"], el("vulnTable").cls.has("stale"), el("next").disabled, saved.length],
    ["SON2", "false", true, true, 0]);
  assert.ok(el("listWarn").innerHTML.includes("önceki seçime ait") && el("listWarn").innerHTML.includes("sunucu 500"));

  // Yalnızca liste isteği başarısızsa ilk başarılı yoklama yeniler; sürerse aralık uzar, istek yoldayken yinelenmez
  const now = Date.now();
  assert.ok(L.due(now + 50));
  L.refresh();
  assert.ok(!L.due(now + 9e9), "istek yolda");
  pending[url("baska")].reject(fail(500));
  await tick();
  assert.deepStrictEqual([L.due(now + 5000), L.due(now + 130000)], [false, true]);
  // Gösterilen seçime dönülünce o da başarısızsa sayfa düğmeleri o listeninkidir
  L("son");
  pending[url("son")].reject(fail(500));
  await tick();
  assert.deepStrictEqual([el("prev").disabled, el("next").disabled, el("vulnTable").cls.has("stale")], [true, false, false]);
  for (const status of [422, 403]) {
    const N = newList();
    N("x"); pending[url("x")].reject(fail(status));
    await tick();
    assert.ok(!N.due(now + 9e9), "yeniden istemek sonucu değiştirmez: " + status);
  }
  L.refresh();
  pending[url("son")].resolve({ items: ["SON2"], total: 120 });
  await tick();
  assert.ok(!L.due(now + 9e9));
  saved.length = 0;

  // 429: Retry-After kadar sonra kendiliğinden yeniden istenir
  L("sik");
  pending[url("sik")].reject(fail(429, { retryAfter: 7, detail: "Çok sık istek" }));
  await tick();
  assert.deepStrictEqual(timers.map(t => t.ms), [7000]);
  assert.ok(el("listWarn").innerHTML.includes("7 sn"));
  timers[0].fn();
  pending[url("sik")].resolve({ items: ["SIK"], total: 1 });
  await tick();
  assert.deepStrictEqual([el("rows").innerHTML, el("listWarn").hidden, el("vulnTable").cls.has("stale"), saved.length, timers.length], ["SIK", true, false, 1, 0]);

  // 422: sunucunun açıklaması ve sıfırlama düğmesi; reddedilen filtre saklanmaz
  L("red");
  pending[url("red")].reject(fail(422, { detail: "Bilinmeyen kaynak: x" }));
  await tick();
  assert.ok(el("rows").innerHTML.includes("Bilinmeyen kaynak: x") && el("rows").innerHTML.includes("data-reset") && !el("rows").innerHTML.includes("422"));
  assert.deepStrictEqual([saved.length, el("listWarn").hidden, el("next").disabled, el("count").textContent], [1, true, true, ""]);

  // Offset toplamı aşarsa son sayfa yüklenir; kayıt kalmadıysa ilk sayfa
  const at = (q, n) => `/api/vulns?q=${q}&limit=50&offset=${n}`;
  L("sayfa", 500);
  pending[at("sayfa", 500)].resolve({ items: [], total: 120 });
  await tick();
  pending[at("sayfa", 100)].resolve({ items: ["SONSAYFA"], total: 120 });
  await tick();
  assert.deepStrictEqual([el("rows").innerHTML, L.offset(), el("next").disabled], ["SONSAYFA", 100, true]);
  L("bos", 50);
  pending[at("bos", 50)].resolve({ items: [], total: 0 });
  await tick();
  pending[at("bos", 0)].resolve({ items: [], total: 0 });
  await tick();
  assert.ok(el("rows").innerHTML.includes("eşleşen kayıt yok") && L.offset() === 0);

  // İlk istek başarısızsa gösterilecek liste yoktur: açıklama tabloda
  const first = newList();
  first("ilk");
  pending[url("ilk")].reject(fail(503));
  await tick();
  assert.ok(el("rows").innerHTML.includes("Liste alınamadı: sunucu 503") && el("rows").innerHTML.includes("data-retry"));

  // Kayıt var ama filtreler gizliyor / üretici adı tanınmadı
  L("CVE-1");
  pending[url("CVE-1")].resolve({ items: [], total: 0, note: "filtered" });
  await tick();
  assert.ok(el("rows").innerHTML.includes("filtreler gizliyor") && el("rows").innerHTML.includes("data-clearfilters"));
  L("oneri");
  pending[url("oneri")].resolve({ items: [], total: 0, note: null, suggestions: ["Fortinet"] });
  await tick();
  assert.ok(el("rows").innerHTML.includes("Şunu mu demek istediniz") && el("rows").innerHTML.includes('data-vendor="Fortinet"'));

  // 1b) Geri çekilmiş tam CVE aramasında "filtreleri temizle" önerilmez
  L("geri");
  pending[url("geri")].resolve({ items: [], total: 0, note: "rejected" });
  await tick();
  assert.ok(el("rows").innerHTML.includes("geri çekilmiş") && !el("rows").innerHTML.includes("data-reset"));

  // 1c) Tam CVE aramasında sunucu bütün seviyeleri uygular (levels): özet onu yazar, "seviye filtresi gizliyor" denmez
  el("sort").selectedOptions = [];
  const A = new Function("document", `
    const fmt = String, esc = String, state = { levels: [3] }, DEFAULT_STATE = {}, norm = x => x, sameState = () => false;
    ${cut("function renderActive(d)", "\n}\n")} }
    return renderActive;`)(document);
  const active = levels => {
    A({ total: 1, levels, applied: [{ key: "q", label: "Arama" }], facets: { levels: { 0: 1, 1: 0, 2: 0, 3: 0 } } });
    return el("activebar").innerHTML;
  };
  assert.ok(active([3, 2, 1, 0]).includes("E3, E2, E1, E0") && !active([3, 2, 1, 0]).includes("gizli"));
  assert.ok(active([3]).includes("1 × E0 seviye filtresi nedeniyle gizli"));

  // 2) Bulunamayan CVE: çekmecede açıklama ve kapatma düğmesi var, tekrar deneme yok
  const D = new Function("document", "getJSON", "location", "history", `
    const errorText = e => e.message, pageUrl = () => "?" + new URLSearchParams({ levels: "3" });
    const esc = String, markRow = () => {}, renderDetail = (dr, v) => { dr.innerHTML = "DETAY " + v.cve_id; };
    const cveOf = node => node?.cve, focusRow = c => { document.refocused = c; };
    ${cut("let detailOpener", "function renderDetail(")}
    ${cut("function hideDetail()", 'document.getElementById("q").addEventListener')}
    return { openDetail, closeDetail };`);
  const location = { href: "http://x/?levels=3&cve=CVE-1" };
  const history = { state: null, replaceState(s, _, u) { this.state = s; location.href = new URL(u, location.href).href; }, back() { this.backed = true; } };
  const { openDetail, closeDetail } = D(document, getJSON, location, history);
  const dr = el("drawer");
  openDetail("CVE-1");
  assert.ok(dr.innerHTML.includes('id="close"'), "yüklenirken kapatılabilir");
  pending["/api/vulns/CVE-1"].reject(new Error("404 /api/vulns/CVE-1"));
  await tick();
  assert.ok(dr.innerHTML.includes("bulunamadı") && dr.innerHTML.includes('id="close"'));
  assert.ok(!dr.innerHTML.includes('id="retry"'));
  // 3) Kapatınca adreste yalnızca geçerli filtreler kalır
  closeDetail();
  assert.strictEqual(location.href, "http://x/?levels=3");
  assert.ok(!dr.cls.has("open") && !history.backed);
  // 4) Sunucu hatasında tekrar denenebilir
  openDetail("CVE-2");
  pending["/api/vulns/CVE-2"].reject(new Error("500 /api/vulns/CVE-2"));
  await tick();
  assert.ok(dr.innerHTML.includes('id="retry"'));
  // 5) Kapatıldıktan sonra gelen yanıt çekmeceyi doldurmaz; hızlı geçişte son CVE kalır
  openDetail("CVE-3"); openDetail("CVE-4");
  pending["/api/vulns/CVE-4"].resolve({ cve_id: "CVE-4" });
  await tick();
  pending["/api/vulns/CVE-3"].resolve({ cve_id: "CVE-3" });
  await tick();
  assert.strictEqual(dr.innerHTML, "DETAY CVE-4");
  // 6) Listeden açılan (geçmişe eklenen) kayıt kapatılınca geri gidilir
  history.state = { drawer: true };
  closeDetail();
  assert.ok(history.backed);
  // Doğrudan ?cve= ile açılmışsa listenin (kayıtlı) filtreleri adrese kapanınca yazılır: sonraki "geri" listeyi sıfırlamasın
  history.state = null; location.href = "http://x/?cve=CVE-5";
  openDetail("CVE-5");
  closeDetail();
  assert.strictEqual(location.href, "http://x/?levels=3");
  // Çekmece açıkken liste yenilendiyse odak aynı CVE'nin yeni satırına döner
  document.activeElement = { cve: "CVE-6", isConnected: false };
  openDetail("CVE-6");
  closeDetail();
  document.activeElement = document.body;
  assert.strictEqual(document.refocused, "CVE-6");

  // 7) Sağlık uyarıları her durumda tarama etiketinin ipucunda görünür
  const P = new Function("document", "getJSON", "fetch", "setTimeout", "loads", "listDue", "console", `
    const esc = String, day = String, time = String, clearTimeout = () => {}, toast = () => {};
    const loadStats = () => loads.push("stats"), loadList = () => loads.push("list"), loadSources = () => {};
    ${cut("// ---- Sunucu hataları ----", "const sev =").replace(/async function getJSON[\s\S]*?\n}\n/, "")}
    ${cut("let lastFinished", 'document.getElementById("scanBtn").onclick')}
    return pollScan;`);
  const poll = async (scan, health) => {
    await P(document, async () => scan, async () => ({ json: async () => health }), () => 0, [], () => false, { error() {} })();
    return el("scanStatus").title;
  };
  const idle = { running: false, interval_seconds: 300 }, warnings = ["Yedek eski", "Diskte az yer"];
  assert.ok((await poll(idle, { ok: true, problems: [], warnings })).endsWith("\nUyarılar: Yedek eski; Diskte az yer"));
  assert.strictEqual(await poll({ ...idle, running: true, trigger: "elle", current: "nvd" }, { ok: true, problems: [], warnings }),
    "Taranıyor (elle): nvd\nUyarılar: Yedek eski; Diskte az yer");
  assert.ok((await poll(idle, { ok: false, problems: ["x"], warnings })).includes("Diskte az yer"));
  assert.ok(!(await poll(idle, { ok: true, problems: [], warnings: [] })).includes("Uyarılar"));
  assert.ok(!(await poll(idle, null)).includes("Uyarılar"));

  // 8) Bağlantı bandı yalnızca ağ hatası ve 5xx'te; 429'da Retry-After kadar beklenir; gizli sekmede dakikada bir yoklanır
  const waits = [], loads = [], replies = [];
  const pollScan = P(document, async () => { const r = replies.shift(); if (r instanceof Error) throw r; return r; },
    async () => ({ json: async () => ({ ok: true, problems: [] }) }), (fn, ms) => { waits.push(ms); }, loads, () => broken, { error() {} });
  let broken = false;
  const next = async r => { replies.push(r); await pollScan(); return [el("netbar").hidden, waits.at(-1)]; };
  el("netbar").hidden = true;
  assert.deepStrictEqual(await next(idle), [true, 10000]);
  assert.deepStrictEqual(await next(fail(429, { retryAfter: 42 })), [true, 42000]);
  assert.deepStrictEqual(await next(fail(429)), [true, 10000]);
  assert.deepStrictEqual(await next(fail(404)), [true, 10000]);
  assert.deepStrictEqual(await next(idle), [true, 10000]);
  assert.deepStrictEqual(loads, [], "429 kopukluk sayılmaz");
  assert.deepStrictEqual(await next(new TypeError("ağ")), [false, 10000]);
  assert.deepStrictEqual(await next(fail(502)), [false, 20000]);
  // Yanıt veren sunucu (429) bandı kapatır; liste ilk başarılı yoklamada yenilenir
  assert.deepStrictEqual(await next(fail(429, { retryAfter: 30 })), [true, 30000]);
  assert.deepStrictEqual([await next(idle), loads], [[true, 10000], ["stats", "list"]]);
  document.hidden = true;
  assert.deepStrictEqual(await next(idle), [true, 60000]);
  assert.deepStrictEqual(await next(fail(429, { retryAfter: 90 })), [true, 90000]);
  document.hidden = false;
  // Aynı anda iki yoklama tek zamanlayıcı bırakır
  waits.length = 0; replies.push(idle, idle);
  await Promise.all([pollScan(), pollScan()]);
  assert.strictEqual(waits.length, 1);
  loads.length = 0; broken = true;
  await next(idle);
  assert.deepStrictEqual(loads, ["list"]);
  await next(fail(429));
  assert.deepStrictEqual(loads, ["list"], "yalnızca başarılı yoklamada");
  broken = false;
  // Yanıt ne olursa olsun yoklama sürer
  for (const health of [{}, { ok: false }, { ok: false, problems: null }, { ok: false, problems: "metin" }, { ok: true, warnings: "metin" }, 5, null])
    for (const scan of [idle, null, 5, "x", {}, { ...idle, last_finished: "2026-12-28T10:00:00Z", results: 5 }]) {
      const n = [];
      await P(document, async () => scan, async () => ({ json: async () => health }), (fn, ms) => n.push(ms), [], () => false, { error() {} })();
      assert.strictEqual(n.length, 1, JSON.stringify([health, scan]));
    }
  assert.ok((await poll(idle, { ok: false })) && el("scanStatus").innerHTML.includes("ayrıntı yok"));

  // 9) getJSON: HttpError; ileti "<durum> <adres>" biçimindedir, sunucunun açıklaması ayrıdır
  const toasts = [];
  const { getJSON: realGet, HttpError } = new Function("fetch", "toast", `${cut("// ---- Sunucu hataları ----", "const sev =")}
    return { getJSON, HttpError };`)(async u => ({ "/ok": { ok: true, json: async () => 5 },
      "/422": { status: 422, headers: new Headers(), json: async () => ({ detail: "days 1-3650 arası" }) },
      "/liste": { status: 422, headers: new Headers(), json: async () => ({ detail: [{ msg: "x" }] }) },
      "/429": { status: 429, headers: new Headers({ "Retry-After": "12" }), json: async () => ({ detail: "sık" }) },
      "/502": { status: 502, headers: new Headers({ "Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT" }), json: async () => { throw new SyntaxError("html"); } },
    })[u], m => toasts.push(m));
  assert.strictEqual(await realGet("/ok"), 5);
  const got = async u => { const e = await realGet(u).then(() => null, x => x); assert.ok(e instanceof HttpError && e instanceof Error); return [e.message, e.status, e.retryAfter, e.detail]; };
  assert.deepStrictEqual(await got("/422"), ["422 /422", 422, null, "days 1-3650 arası"]);
  assert.deepStrictEqual(await got("/liste"), ["422 /liste", 422, null, ""]);
  assert.deepStrictEqual(await got("/429"), ["429 /429", 429, 12, "sık"]);
  assert.deepStrictEqual(await got("/502"), ["502 /502", 502, null, ""]);
  assert.strictEqual(toasts.length, 1);

  // 10) applyState ve saklama: depo engelli/dolu olsa da sayfa çalışır; açık kayıt adreste kalır
  for (const localStorage of [{ setItem() { throw new Error("dolu"); }, getItem: () => "{bozuk" }, new Proxy({}, { get() { throw new Error("SecurityError"); } })]) {
    const S = new Function("localStorage", `const cleanState = x => x; ${cut("function savedFilters()", "function pageUrl(")} return { savedFilters, saveFilters };`)(localStorage);
    assert.strictEqual(S.savedFilters(), null);
    S.saveFilters();
  }
  await vendorTests();
  await startTests();
  console.log("JS eşzamanlılık testleri geçti");
})().catch(e => { console.error(e); process.exit(1); });
