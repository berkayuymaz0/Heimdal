// Çekmecede önceki/sonraki kayıt: index.js'in ilgili bölümleri sahte DOM ile çalıştırılır.
const fs = require("fs");
const assert = require("assert");
const src = fs.readFileSync(__dirname + "/../../web/index.js", "utf8");
const cut = (from, to) => {
  const a = src.indexOf(from), b = src.indexOf(to, a);
  assert.ok(a >= 0 && b > a, `bölüm bulunamadı: ${from}`);
  return src.slice(a, b);
};
const tick = () => new Promise(r => setTimeout(r, 0));

// pages: sayfa sayfa CVE'ler (sayfa başına 2); loadList o anki offset'in sayfasını gösterir
function open(cve, { pages = [["A", "B"], ["C", "D"], ["E"]], offset = 0, fails = false, total = 5 } = {}) {
  const log = { opened: [], toasts: [], urls: [] }, els = {}, on = {};
  const el = id => els[id] ??= { id, disabled: false, focused: 0, focus() { this.focused++; } };
  const api = { rows: pages[offset / 2], fails, pages, wait: null };
  const tr = c => ({ dataset: { cve: c }, scrollIntoView() {}, querySelector: () => "link:" + c });
  const document = { getElementById: el, querySelectorAll: () => api.rows.map(tr), querySelector: q => tr(/data-cve="(\w+)"/.exec(q)?.[1]),
    addEventListener: (t, fn) => { on[t] = fn; } };
  const location = { href: `http://x/?levels=3&cve=${cve}` };
  const history = { state: { drawer: true }, length: 1, replaceState(s, _, u) { this.state = s; location.href = u; log.urls.push(u); }, pushState() { this.length++; } };
  const nav = new Function("document", "location", "history", "CSS", "api", "log", "start", "at", "total", `
    const PAGE = 2, toast = t => log.toasts.push(t), closeDetail = () => { detailCve = null; };
    let offset = at, shownTotal = total, shownQuery = "q", detailCve = start, detailOpener = null;
    const openDetail = c => { log.opened.push(c); detailCve = c; bindHead(); };
    const loadList = async () => { await api.wait; if (!api.fails) api.rows = api.pages[offset / PAGE]; };
    ${cut("const headButtons", "async function openDetail(")}
    ${cut('document.addEventListener("keydown"', "function toast(")}
    bindHead();
    return { stepDetail, close: closeDetail, get: () => ({ offset, detailCve, detailOpener }) };`)(document, location, history, { escape: String }, api, log, cve, offset, total);
  const press = (key, more = {}) => on.keydown({ key, ...more });
  const state = () => [el("prevCve").disabled, el("nextCve").disabled];
  return { ...nav, log, el, api, press, state, location, history };
}

(async () => {
  // 1) Aynı sayfada: adres değişir, geçmişe adım eklenmez, kapanınca odak son bakılan satırdadır
  let p = open("A");
  assert.deepStrictEqual(p.state(), [true, false], "listenin başında önceki yok");
  p.press("ArrowRight"); await tick();
  assert.deepStrictEqual([p.log.opened, p.location.href, p.history.length, p.history.state], [["B"], "http://x/?levels=3&cve=B", 1, { drawer: true }]);
  assert.strictEqual(p.get().detailOpener, "link:B");
  assert.deepStrictEqual(p.state(), [false, false]);
  // 2) Sayfanın ucunda komşu sayfa yüklenir, iki yönde de
  p.press("ArrowRight"); await tick();
  assert.deepStrictEqual([p.get().detailCve, p.get().offset], ["C", 2]);
  p.press("ArrowLeft"); await tick();
  assert.deepStrictEqual([p.get().detailCve, p.get().offset], ["B", 0]);
  // 3) Listenin sonu
  p = open("E", { offset: 4 });
  assert.deepStrictEqual(p.state(), [false, true]);
  p.press("ArrowRight"); await tick();
  assert.deepStrictEqual(p.log.opened, []);
  // 4) Basılan düğme odağı korur; düğme kapandıysa odak Kapat'a geçer
  p = open("C", { offset: 2, total: 4, pages: [["A", "B"], ["C", "D"]] });
  p.el("nextCve").onclick(); await tick();
  assert.deepStrictEqual([p.get().detailCve, p.el("nextCve").focused, p.el("close").focused], ["D", 0, 2]);
  p.el("prevCve").onclick(); await tick();
  assert.strictEqual(p.el("prevCve").focused, 1);
  // 5) Komşu sayfa alınamadı: kayıt ve sayfa yerinde kalır
  p = open("B", { fails: true });
  p.press("ArrowRight"); await tick();
  assert.deepStrictEqual([p.get().detailCve, p.get().offset, p.log.toasts.length], ["B", 0, 1]);
  // 6) Sayfa yüklenirken kapatıldıysa kayıt açılmaz; ikinci basış sayfa atlatmaz
  let go;
  p = open("B"); p.api.wait = new Promise(r => { go = r; });
  p.press("ArrowRight"); p.press("ArrowRight"); p.close(); go(); await tick();
  assert.deepStrictEqual([p.log.opened, p.get().offset], [[], 2]);
  // 7) Listede olmayan kayıt (doğrudan bağlantı) ve değiştirici tuşlar
  p = open("Z");
  assert.deepStrictEqual(p.state(), [true, true]);
  p = open("A");
  for (const more of [{ altKey: true }, { metaKey: true }, { ctrlKey: true }, { shiftKey: true }, { repeat: true }]) p.press("ArrowRight", more);
  await tick();
  assert.deepStrictEqual(p.log.opened, []);
  console.log("JS çekmecede gezinme testleri geçti");
})().catch(e => { console.error(e); process.exit(1); });
