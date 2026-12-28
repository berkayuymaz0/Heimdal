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
  classList: { add: c => el(id).cls.add(c), remove: c => el(id).cls.delete(c), contains: c => el(id).cls.has(c) },
  setAttribute(k, v) { this.attrs[k] = v; }, contains: () => false, focus() {}, scrollIntoView() {},
};
const document = { getElementById: el, body: { children: [] }, activeElement: null, querySelectorAll: () => [], querySelector: () => null };
document.activeElement = document.body;
const pending = {};
const getJSON = url => new Promise((resolve, reject) => { pending[url] = { resolve, reject }; });
const tick = () => new Promise(r => setTimeout(r, 0));

(async () => {
  // 1) Eski aramanın geç gelen yanıtı ya da hatası yeni sonucu ezmez
  const L = new Function("document", "getJSON", `
    let state = { q: "" }, offset = 0; const PAGE = 50, fmt = String, esc = String;
    const stateToParams = s => new URLSearchParams(s), renderActive = () => {}, rowHtml = v => v;
    ${cut("let listSeq", "// Çekmece açıkken arka plan")}
    return q => { state = { q }; return loadList(); };`)(document, getJSON);
  const url = q => `/api/vulns?q=${q}&limit=50&offset=0`;
  L("eski"); L("yeni"); L("hatali-eski"); L("son");
  pending[url("son")].resolve({ items: ["SON"], total: 1 });
  await tick();
  pending[url("eski")].resolve({ items: ["ESKI"], total: 1 });
  pending[url("hatali-eski")].reject(new Error("500"));
  await tick();
  assert.strictEqual(el("rows").innerHTML, "SON");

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
    const esc = String, markRow = () => {}, renderDetail = (dr, v) => { dr.innerHTML = "DETAY " + v.cve_id; };
    ${cut("let detailOpener", "function renderDetail(")}
    ${cut("function hideDetail()", "let timer;")}
    return { openDetail, closeDetail };`);
  const location = { href: "http://x/?levels=3&cve=CVE-1" };
  const history = { state: null, replaceState(s, _, u) { this.state = s; location.href = String(u); }, back() { this.backed = true; } };
  const { openDetail, closeDetail } = D(document, getJSON, location, history);
  const dr = el("drawer");
  openDetail("CVE-1");
  assert.ok(dr.innerHTML.includes('id="close"'), "yüklenirken kapatılabilir");
  pending["/api/vulns/CVE-1"].reject(new Error("404 /api/vulns/CVE-1"));
  await tick();
  assert.ok(dr.innerHTML.includes("bulunamadı") && dr.innerHTML.includes('id="close"'));
  assert.ok(!dr.innerHTML.includes('id="retry"'));
  // 3) Kapatınca adresten yalnızca cve çıkar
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
  // 7) Sağlık uyarıları her durumda tarama etiketinin ipucunda görünür
  const P = new Function("document", "getJSON", "fetch", `
    const esc = String, day = String, time = String, setTimeout = () => 0, clearTimeout = () => {}, setNet = () => {};
    const nextPollMs = () => 0; let lastFinished = null, pollTimer = null;
    ${cut("async function pollScan()", 'document.getElementById("scanBtn").onclick')}
    return pollScan;`);
  const poll = async (scan, health) => {
    await P(document, async () => scan, async () => ({ json: async () => health }))();
    return el("scanStatus").title;
  };
  const idle = { running: false, interval_seconds: 300 }, warnings = ["Yedek eski", "Diskte az yer"];
  assert.ok((await poll(idle, { ok: true, problems: [], warnings })).endsWith("\nUyarılar: Yedek eski; Diskte az yer"));
  assert.strictEqual(await poll({ ...idle, running: true }, { ok: true, problems: [], warnings }), "Uyarılar: Yedek eski; Diskte az yer");
  assert.ok((await poll(idle, { ok: false, problems: ["x"], warnings })).includes("Diskte az yer"));
  assert.ok(!(await poll(idle, { ok: true, problems: [], warnings: [] })).includes("Uyarılar"));
  assert.ok(!(await poll(idle, null)).includes("Uyarılar"));
  console.log("JS eşzamanlılık testleri geçti");
})().catch(e => { console.error(e); process.exit(1); });
