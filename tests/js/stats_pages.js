// Sayfaların JS'ini sahte DOM ile çalıştıran yardımcılar (istatistik.test.js ve linked_numbers.js kullanır).
const fs = require("fs");
const read = name => fs.readFileSync(`${__dirname}/../../web/${name}`, "utf8");

class Node {
  constructor(tag) { Object.assign(this, { tag, attrs: {}, children: [], style: {}, dataset: {}, on: {}, text: "", html: "" }); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  appendChild(n) { this.children.push(n); return n; }
  addEventListener(type, fn) { this.on[type] = fn; }
  set innerHTML(v) { this.html = v; this.children = []; }
  get innerHTML() { return this.html; }
  set textContent(v) { this.text = String(v); }
  get textContent() { return this.text + this.children.map(c => c.textContent).join(""); }
  all(test) { return this.children.flatMap(c => [...(test(c) ? [c] : []), ...c.all(test)]); }
}

// İstatistik sayfasını verilen API yanıtıyla açar: { $: id -> öge, urls: istenen adresler, tip: ipucu metni }
async function statsPage(series, { search = "", width = 1000 } = {}) {
  const els = {}, urls = [];
  const $ = id => els[id] ??= Object.assign(new Node(id), { clientWidth: width, offsetWidth: 10, offsetHeight: 10 });
  const document = { getElementById: $, createElementNS: (_, tag) => new Node(tag), querySelectorAll: () => [] };
  const fetch = async url => { urls.push(url); return { ok: true, status: 200, json: async () => series }; };
  new Function("document", "location", "history", "fetch", "addEventListener", "innerWidth", read("istatistik.js"))(
    document, { search }, { replaceState() {} }, fetch, () => {}, width);
  await new Promise(r => setTimeout(r, 0));
  if ($("err").style.display === "block") throw new Error($("err").textContent);
  const tip = node => { node.on.mousemove({ clientX: 0, clientY: 0 }); return $("tip").innerHTML.replace(/<br>/g, " · ").replace(/<[^>]+>/g, ""); };
  return { $, urls, tip };
}

// Radarın sayaç kartları: [{ act, shown, url }]
async function radarCards(stats) {
  const src = read("index.js"), stub = { innerHTML: "" };
  const cut = (a, b) => src.slice(src.indexOf(a), src.indexOf(b));
  const links = await new Function("document", "getJSON", `
    ${src.match(/^const esc = .*$/m)[0]} ${src.match(/^const fmt = .*$/m)[0]}
    ${cut("async function loadStats()", "// ---- Filtre durumu ----")}
    ${cut("// ---- Filtre durumu ----", "function syncControls()")}
    const url = a => "/?" + stateToParams(typeof a === "string" ? presetState(a) : { ...structuredClone(DEFAULT_STATE), ...a });
    return loadStats().then(() => Object.fromEntries(Object.entries(CARD_ACTIONS).map(([k, a]) => [k, url(a)])));`)(
    { getElementById: () => stub }, async () => stats);
  return [...stub.innerHTML.matchAll(/data-act="(\w+)"[\s\S]*?<b>([\d.]+)<\/b>/g)]
    .map(([, act, n]) => ({ act, shown: num(n), url: links[act] }));
}
const num = s => Number(s.replace(/\./g, ""));

module.exports = { statsPage, radarCards, num };
