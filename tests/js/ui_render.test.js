// Liste satırı, çekmece ve durum satırlarının gösterimi: index.js'in ilgili bölümleri sahte DOM ile çalıştırılır.
const fs = require("fs");
const assert = require("assert");
const src = fs.readFileSync(__dirname + "/../../web/index.js", "utf8"), page = fs.readFileSync(__dirname + "/../../web/index.html", "utf8");
const css = fs.readFileSync(__dirname + "/../../web/index.css", "utf8");
const cut = (from, to) => {
  const a = src.indexOf(from), b = src.indexOf(to, a);
  assert.ok(a >= 0 && b > a, `bölüm bulunamadı: ${from}`);
  return src.slice(a, b);
};
const els = {};
const el = id => els[id] ??= { id, innerHTML: "", textContent: "", className: "", hidden: true, focused: 0, focus() { this.focused++; } };
const copied = [], toasts = [];
let clipboardOn = true, legacyCopy = true;
const { rowHtml, speedText, renderDetail, shareText, copyText, setDateHead, SRC, SRC_NAME, state } = new Function("document", "navigator", "toast", `
  const location = { origin: "https://ornek.test" }, headButtons = () => "", bindHead = () => {}, state = { sort: "published" };
  ${cut("const SRC =", "// ---- Sunucu hataları ----")}
  ${cut("const sev =", "async function loadStats()")}
  ${cut("const KIND_ORDER", "const emptyRow")}
  ${cut("function renderDetail(", "function hideDetail()")}
  return { rowHtml, speedText, renderDetail, shareText, copyText, setDateHead, SRC, SRC_NAME, state };`)(
  { getElementById: el, querySelector: () => null, createElement: () => ({ select() {}, remove() {} }), execCommand: () => legacyCopy },
  { clipboard: { async writeText(t) { if (!clipboardOn) throw new Error("izin yok"); copied.push(t); } } }, t => toasts.push(t));
const row = { cve_id: "CVE-2026-1", title: "Başlık", vendor: "Cisco", product: "IOS XE", cvss: 9.8, epss: 0.5, published: "2026-12-01T00:00:00Z", e_level: 3,
  level_label: "Aktif sömürü", evidence: {}, evidence_kind: {}, poc_trust: {}, last_change: null, old_level: null, new_level: null };
const detail = v => {
  const dr = {};
  renderDetail(dr, { ...row, evidence: [], affected: [], events: [], context: [], poc_repos: [], sightings: { counts: {}, recent_seen: [] }, ...v });
  return dr.innerHTML;
};
const lastCell = html => html.slice(html.lastIndexOf("<td"));
const text = html => html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();

// --- Exploit hızı: 0-day yalnızca açıklamadan önceki sömürüdür ---
const cve = { published: "2015-05-18T00:00:00Z" };
assert.ok(!speedText({ ...cve, first_poc_at: "2015-04-13" }).includes("0-day"));
assert.ok(speedText({ ...cve, first_poc_at: "2015-04-13" }).includes("CVE kaydından 35 gün önce"));
assert.ok(speedText({ ...cve, first_active_at: "2015-04-13" }).includes("0-day"));
const speed = v => text(speedText(v));
assert.strictEqual(speed({ ...cve, first_active_at: "2015-04-13" }), "ilk sömürü: açıklamadan 35 gün önce (0-day)");
assert.strictEqual(speed({ ...cve, first_weapon_at: "2015-05-17" }), "ilk silahlanmış exploit: CVE kaydından 1 gün önce");
assert.strictEqual(speed({ ...cve, first_active_at: "2015-05-18" }), "ilk sömürü: açıklamayla aynı gün");
assert.strictEqual(speed({ ...cve, first_poc_at: "2015-05-20" }), "ilk public exploit: açıklamadan 2 gün sonra");
// Bülten kayıttan önce: PoC ikisinin arasında; sömürü bültenden önce / sonra
const early = { ...cve, disclosed_at: "2015-05-01" };
assert.strictEqual(speed({ ...early, first_poc_at: "2015-05-08" }), "ilk public exploit: açıklamadan 7 gün sonra, CVE kaydından 10 gün önce");
assert.strictEqual(speed({ ...early, first_poc_at: "2015-04-28" }), "ilk public exploit: CVE kaydından 20 gün önce");
assert.strictEqual(speed({ ...early, first_active_at: "2015-05-08" }), "ilk sömürü: açıklamadan 7 gün sonra");
// Bilinmeyen tarihler
assert.strictEqual(speed({ first_poc_at: "2015-04-13" }), "ilk public exploit: 13.04.2015 (açıklama tarihi bilinmiyor)");
assert.strictEqual(speed({ published: null, disclosed_at: "2015-05-01", first_poc_at: "2015-04-28" }), "ilk public exploit: açıklamadan 3 gün önce");
assert.strictEqual(speed({ ...cve, evidence: [{ kind: "active", confidence: "high" }, { kind: "poc", confidence: "low" }] }), "ilk sömürü: tarihi bilinmiyor");
assert.strictEqual(speedText(cve), "");
// Bozuk yayın tarihi: hesaplanamayan süre yazılmaz
for (const published of ["bozuk", "2015-99-99T00:00:00Z", "zzz"]) {
  assert.strictEqual(speed({ published, disclosed_at: "2015-05-01", first_poc_at: "2015-04-28" }), "ilk public exploit: açıklamadan 3 gün önce", published);
  assert.strictEqual(speed({ published, first_poc_at: "2015-04-28" }), "ilk public exploit: 28.04.2015 (açıklama tarihi bilinmiyor)", published);
}

// --- Satır ---
assert.ok(!rowHtml({ ...row, vendor: "n/a", product: "n/a" }).includes("n/a"));
assert.ok(rowHtml({ ...row, evidence: { vulncheck_kev: 2 }, evidence_kind: { vulncheck_kev: "active" } })
  .includes('title="VulnCheck KEV · aktif sömürü · 2 kanıt"'));
assert.ok(rowHtml({ ...row, evidence: { securityweek: 1 }, evidence_kind: { securityweek: "low" } })
  .includes('title="SecurityWeek · düşük güvenli (haber, topluluk, aktarım, şüpheli PoC) · 1 kanıt"'));
for (const s of Object.keys(SRC)) assert.ok(SRC_NAME[s], "tam adı yok: " + s);

// Son sütun: değer ve başlık etkin sıralamanındır; değer yoksa başka tarih değil "–"
const dated = { ...row, last_change: "2026-12-20T10:00:00Z", old_level: 1, new_level: 3, kev_date: "2026-12-19", kev_due: "2027-01-09", first_active_at: "2026-11-28" };
const expected = { published: ["Yayın", "01.12.2026"], changed: ["Yükselme", "20.12.2026"], urgent: ["Yükselme", "20.12.2026"], level: ["Yükselme", "20.12.2026"],
  kev: ["KEV'e eklenme", "19.12.2026"], kev_due: ["Son tarih", "09.01.2027"], speed: ["İlk sömürü", "28.11.2026"],
  epss: ["Yayın", "01.12.2026"], cvss: ["Yayın", "01.12.2026"], trend: ["Yayın", "01.12.2026"] };
const sorts = [...page.match(/<select id="sort"[\s\S]*?<\/select>/)[0].matchAll(/value="(\w+)"/g)].map(m => m[1]);
assert.deepStrictEqual(Object.keys(expected).sort(), sorts.sort());
const none = { ...row, published: null };
for (const [sort, [head, value]] of Object.entries(expected)) {
  state.sort = sort;
  setDateHead();
  assert.strictEqual(el("dateHead").textContent, head, sort);
  const cell = lastCell(rowHtml(dated));
  assert.ok(text(cell).startsWith(value), `${sort}: ${cell}`);
  assert.ok(cell.includes(`data-label="${head.replace("'", "&#39;")}"`), "telefonda başlık hücrededir: " + sort);
  assert.strictEqual(text(lastCell(rowHtml(none))), "–", sort);
}
state.sort = "changed";
assert.ok(rowHtml({ ...row, last_change: "2026-12-20T10:00:00Z" }).includes("20.12.2026"));
assert.ok(lastCell(rowHtml(dated)).includes("E1 → E3"));
assert.ok(lastCell(rowHtml({ ...dated, e_level: 2 })).includes("E1 → E3"), "yükselme olayının kendi seviyeleri");
for (const v of [row, { ...row, last_change: "2026-12-20T10:00:00Z" }]) assert.ok(!rowHtml(v).includes("→"));
assert.strictEqual(text(lastCell(rowHtml(row))), "–", "yayın tarihi yükselme diye gösterilmez");
state.sort = "speed";
assert.ok(lastCell(rowHtml(dated)).includes("açıklamadan 3 gün önce (0-day)"));
assert.ok(lastCell(rowHtml({ ...dated, first_active_at: "2026-12-04" })).includes("açıklamadan 3 gün sonra"));
state.sort = "published";

// --- Çekmece ---
assert.ok((detail({ affected: Array(100).fill({ vendor: "v", product: "p" }) }).split('<details class="more"')[0].match(/class="aff"/g) || []).length <= 20);
const many = detail({ affected: Array(100).fill({ vendor: "v", product: "p" }) });
assert.deepStrictEqual([many.split('<details class="more"')[0].match(/class="aff"/g).length, many.match(/class="aff"/g).length], [20, 100]);
assert.ok(many.includes("80 ürün daha") && many.indexOf("Bağlantılar") < many.indexOf("Etkilenen ürünler"));
assert.ok(!detail({ affected: Array(20).fill({ vendor: "v", product: "p" }) }).includes('<details class="more"'));
assert.ok(!detail({ vendor: "n/a", product: "n/a", affected: [{ vendor: "n/a", product: "n/a", versions: '[{"version":"n/a","status":"affected"}]' }] }).includes("n/a"));
assert.ok(detail({ affected: [{ vendor: "v", product: "p", versions: '[{"version":"n/a","lessThan":"2.0","status":"affected"}]' }] }).includes("&lt; 2.0 affected"));
assert.ok(detail({}).includes(">Kanıtlar ·"));
// Kanıt ve PoC listesinde ilk 5'i açık; kalanı, gizlenen şüpheli depo sayısıyla birlikte tek düğmenin altında
{
  const ev = n => Array.from({ length: n }, (_, i) => ({ source: "euvd", kind: "active", confidence: "high", url: "https://x.example/" + i, detail: "kanıt" + i, first_seen: "2026-12-20T10:00:00Z" }));
  const repos = Array.from({ length: 9 }, (_, i) => ({ url: "https://github.com/a/depo" + i, verdict: i > 6 ? "supheli" : "guvenilir", stars: 1, reasons: [], analyzed_at: "2026-12-20T10:00:00Z" }));
  const html = detail({ evidence: ev(8), poc_repos: repos }), [open, evRest, pocRest] = html.split('<details class="more"');
  assert.deepStrictEqual([open.match(/>kanıt\d/g).length, evRest.split("</details>")[0].match(/>kanıt\d/g).length], [5, 3]);
  assert.deepStrictEqual([evRest.match(/>a\/depo\d/g).length, pocRest.split("</details>")[0].match(/>a\/depo\d/g).length], [5, 4]);
  assert.ok(evRest.includes("Tümünü göster: 3 kanıt daha") && pocRest.includes("Tümünü göster: 4 depo daha (2 şüpheli veya kaldırılmış)"));
  assert.ok(!detail({ evidence: ev(5), poc_repos: repos.slice(0, 5) }).includes("Tümünü göster"));
  // Bölüm bağlantıları yalnızca sayfada olan bölümlere gider
  for (const page of [html, detail({}), detail({ seen_7d: 1, context: [{ kind: "workaround", source: "cisco", value: "x", url: "https://x.example/", seen_at: "2026-12-20" }] })]) {
    const links = [...page.matchAll(/data-sec="(\w+)"/g)].map(m => m[1]), heads = [...page.matchAll(/<h3 id="(\w+)"/g)].map(m => m[1]);
    assert.deepStrictEqual(links, heads);
  }
}
for (const [vector, version] of [["CVSS:4.0/AV:N", "v4.0"], ["CVSS:3.1/AV:N", "v3.1"], ["AV:N/AC:L/Au:N/C:P/I:P/A:P", "v2.0"]])
  assert.ok(detail({ cvss_vector: vector }).includes(`<div class="sub">${version}</div>`), version);
for (const vector of [null, "", "bozuk"]) assert.ok(!/<div class="sub">v\d/.test(detail({ cvss_vector: vector })));
// Düşüşün nedeni: Exploit-DB'nin tür değişikliği kaldırılmış kanıt gibi anlatılmaz
const fall = (kind, reclassified) => text(detail({ events: [{ kind, old_level: 2, new_level: 1, at: "2026-12-20T10:00:00Z", source: "exploitdb", reclassified }] }));
assert.ok(fall("drop", true).includes("Exploit-DB kaydı artık silahlanmış exploit değil, public PoC sayılıyor") && !fall("drop", true).includes("kaldırıldı"));
assert.ok(fall("drop", false).includes("kanıt kaldırıldı, güveni düşürüldü ya da türü değişti"));
assert.ok(fall("restore", false).includes("önceki 14 günde"));
// 🔥 yalnızca sosyal medya listesinden de gelir: kişi sayısı yoksa sıfır yazılmaz
const hot = seen_24h => rowHtml({ ...row, trending: true, seen_24h }).match(/<span[^>]*>🔥[^<]*/)[0];
assert.ok(hot(7).endsWith("🔥 Gündemde · 7") && hot(7).includes("7 farklı kişi"));
for (const none of [0, null]) assert.ok(hot(none).endsWith("🔥 Gündemde") && !hot(none).includes("kişi"), hot(none));
// Düşük güvenin nedeni yazar; nedeni farklı kanıtlar tek satırda birleşmez
const lowRow = low_reason => ({ source: "circl", kind: "poc", confidence: "low", detail: "Public PoC: github.com", url: "https://ornek.test/" + low_reason, first_seen: "2026-12-20T10:00:00Z", low_reason });
const lows = detail({ evidence: ["topluluk bildirimi", "topluluk bildirimi", "şüpheli/kaldırılmış PoC deposu"].map(lowRow) });
assert.strictEqual(lows.match(/düşük güven: topluluk bildirimi/g).length, 1);
assert.strictEqual(lows.match(/düşük güven: şüpheli\/kaldırılmış PoC deposu/g).length, 1);
// Olay kaynakları adıyla yazılır
const events = detail({ events: ["cvelist", "vulnrichment", "poc_trust", "onarım"].map(source => ({ kind: "level", old_level: 0, new_level: 1, at: "2026-12-20T10:00:00Z", source })) });
for (const name of ["CVE Program", "CISA Vulnrichment", "PoC güven analizi", "Heimdal düzeltmesi"]) assert.ok(events.includes(`E0 → E1 · ${name}`), name);

// --- Dışarıdan gelen metin HTML olarak çalışmaz, http(s) olmayan adres bağlantı olmaz ---
const bad = `"'><img src=x onerror=alert(1)>`, js = "javascript:alert(1)";
const safe = html => {
  assert.ok(!html.includes("<img"), html.slice(Math.max(0, html.indexOf("<img") - 80), html.indexOf("<img") + 40));
  assert.ok(!/href="(javascript|#")/i.test(html));
  assert.ok(!html.includes("undefined"));
};
for (const sort of sorts) {
  state.sort = sort;
  safe(rowHtml({ ...row, cve_id: bad, title: bad, vendor: bad, product: bad, level_label: bad, e3_basis: bad, evidence: { [bad]: 2 }, evidence_kind: { [bad]: bad },
    published: bad, last_change: bad, kev_date: bad, kev_due: bad, first_active_at: bad, old_level: bad, new_level: bad, cvss: bad, hype: bad, hype_rank: bad, seen_24h: bad }));
}
state.sort = "published";
const evil = detail({ cve_id: bad, title: bad, description: bad, vendor: bad, product: bad, level_label: bad, cvss_vector: bad, e3_basis: bad, independent_groups: [bad], cwe: bad, cwe_name: bad,
  conflict: true, seen_24h: 1, seen_7d: 1, first_poc_at: bad, first_active_at: bad,
  evidence: [{ source: bad, kind: "active", confidence: "high", url: js, detail: bad, first_seen: "2026-12-20T10:00:00Z", source_date: bad },
             { source: "poc_github", kind: "poc", confidence: "low", url: js, detail: null, first_seen: "2026-12-20T10:00:00Z" }],
  affected: [{ vendor: bad, product: bad, versions: JSON.stringify([{ version: bad, status: bad }]) }],
  events: [{ kind: "level", old_level: 0, new_level: 1, at: "2026-12-20T10:00:00Z", source: bad }],
  context: ["denial", "zdi", "workaround", "patch_status"].map(kind => ({ kind, source: bad, value: bad, url: js, source_date: bad, seen_at: bad, contradicts: true })),
  poc_repos: [{ url: js, verdict: bad, stars: 1, reasons: [bad], error: bad, analyzed_at: bad }],
  sightings: { counts: { seen: 1 }, recent_seen: [{ source: js, ts: bad }] } });
safe(evil);
assert.ok(evil.includes("&lt;img"));
assert.ok(detail({ evidence: [{ source: "euvd", kind: "active", confidence: "high", url: "https://x.example/a?b=1&c", detail: "d", first_seen: "2026-12-20T10:00:00Z" }] })
  .includes('<a href="https://x.example/a?b=1&amp;c" target="_blank" rel="noopener noreferrer">d</a>'));

// Çelişki kutusunda yalnızca çelişkiyi doğuran beyanlar; ötekiler "Resmî beyan" satırında
{
  const st = (source, kind, contradicts) => ({ source, kind, contradicts, value: source + " beyanı", url: "https://x.example/", source_date: "2026-05-01" });
  const html = detail({ conflict: true, context: [st("fortinet", "denial", true), st("cisco", "correction", false)] });
  const box = html.slice(html.indexOf("Çelişkili kanıt."), html.indexOf("iki tarafın kaynağını"));
  assert.ok(box.includes("fortinet beyanı") && !box.includes("cisco beyanı") && box.includes("sonradan sömürüden haberdar olmadığını"));
  assert.ok(/Resmî beyan<\/dt><dd>.*cisco beyanı/.test(html) && !/Resmî beyan<\/dt><dd>.*fortinet beyanı/.test(html));
  assert.ok(!detail({ conflict: true, context: [st("fortinet", "denial", true)] }).includes("Resmî beyan</dt>"));
  assert.ok(/Resmî beyan<\/dt><dd>.*fortinet beyanı/.test(detail({ conflict: false, context: [st("fortinet", "denial", false)] })));
}

// --- Kopyalanan özet: düz metin, yalnızca bilinenler yazar ---
{
  const v = { ...row, epss: 0.944, kev_date: "2026-12-02", kev_due: "2026-12-23", ransomware: 1, exposure: "open", independent_groups: ["CISA", "Cisco"] };
  assert.strictEqual(shareText(v), ["CVE-2026-1 · E3 Aktif sömürü", "Cisco · IOS XE: Başlık",
    "CVSS 9.8 · EPSS 94.4% · KEV'e eklenme 02.12.2026, yama son tarihi 23.12.2026 · ransomware'de kullanılmış · internetten sömürülebilir, giriş gerekmez",
    "Aktif sömürü kanıtı: CISA, Cisco", "https://ornek.test/?cve=CVE-2026-1"].join("\n"));
  const bare = { cve_id: "CVE-2026-2", e_level: 0, level_label: "Kanıt yok", vendor: "n/a", product: null, title: null, cvss: null, epss: null };
  assert.strictEqual(shareText(bare), "CVE-2026-2 · E0 Kanıt yok\nhttps://ornek.test/?cve=CVE-2026-2");
  assert.ok(shareText({ ...v, conflict: true }).includes("Çelişkili kanıt"));
  const gone = shareText({ ...bare, record_status: "rejected", title: "REJECTED" });
  assert.ok(gone.includes("geri çekildi") && gone.split("\n").length === 3);
  assert.ok(shareText({ ...bare, record_status: "missing" }).includes("kayıt yok"));
}
(async () => {
  el("drawer").append = () => {};
  await copyText("a"); clipboardOn = false; await copyText("b"); legacyCopy = false; await copyText("c");
  assert.deepStrictEqual([copied, toasts.map(t => t.split(";")[0])], [["a"], ["Kopyalandı", "Kopyalandı", "Kopyalanamadı"]]);
})().catch(e => { console.error(e); process.exit(1); });

// --- Satır tıklaması, odak, Esc ---
const on = {}, opened = [], calls = [];
let selection = "", active = null, menu = null, copyMenu = null, rowThere = true;
const doc = { getElementById: id => ({ addEventListener: (t, fn) => { on[id + ":" + t] = fn; }, focus: o => calls.push([id, o]), classList: { contains: () => false } }),
  querySelector: q => q.startsWith("details.dd") ? menu : q === "#copyDD[open]" ? copyMenu : q.endsWith("a.cvelink") && rowThere ? { focus: () => calls.push(q) } : null, get activeElement() { return active; },
  addEventListener: (t, fn) => { on["doc:" + t] = fn; } };
const { focusRow, cveOf, setOpen } = new Function("document", "getSelection", "openDetail", "closeDetail", "CSS", "history", "location", "addEventListener", `
  let detailCve = null;
  ${cut('document.getElementById("rows").addEventListener("click"', 'addEventListener("popstate"')}
  ${cut('document.addEventListener("keydown"', "function toast(")}
  ${cut("const cveOf", "// Düzeltildiği sürüm")}
  return { focusRow, cveOf, setOpen: c => { detailCve = c; } };`)(doc, () => selection, c => opened.push(c), () => calls.push("close"), { escape: String }, { pushState() {} }, { href: "http://x/" }, () => {});
const tr = { dataset: { cve: "CVE-2026-1" }, querySelector: () => null };
const click = link => { let prevented = false;
  on["rows:click"]({ button: 0, preventDefault() { prevented = true; }, target: { closest: s => s === "tr[data-cve]" ? tr : s === "a.cvelink" && link ? {} : null } });
  return prevented; };
click(); assert.strictEqual(opened.length, 1);
selection = "10.0.4"; click(); assert.strictEqual(opened.length, 1, "metin seçmek çekmeceyi açmaz");
assert.ok(click(true)); assert.strictEqual(opened.length, 2, "CVE bağlantısı (Enter) seçim varken de açar");
focusRow(cveOf({ closest: () => tr }));
assert.deepStrictEqual(calls.splice(0), ['#rows tr[data-cve="CVE-2026-1"] a.cvelink']);
focusRow(cveOf(null)); focusRow(cveOf({}));
assert.deepStrictEqual(calls, []);
rowThere = false; focusRow("CVE-2026-1");
assert.deepStrictEqual(calls.splice(0), [["vulnTable", { preventScroll: true }]], "satır listeden çıktıysa odak tabloda kalır, sayfa kaymaz");
focusRow(undefined);
assert.deepStrictEqual(calls, []);
const press = key => on["doc:keydown"]({ key });
menu = { open: true, contains: () => true, querySelector: () => ({ focus: () => calls.push("summary") }) };
press("a"); assert.ok(menu.open);
press("Escape"); assert.deepStrictEqual([menu.open, calls.splice(0)], [false, ["summary"]]);
menu = { open: true }; setOpen("CVE-1"); press("Escape"); assert.deepStrictEqual([menu.open, calls.splice(0)], [true, ["close"]], "önce çekmece kapanır"); setOpen(null);
copyMenu = { open: true, contains: () => false }; setOpen("CVE-1"); press("Escape");
assert.deepStrictEqual([copyMenu.open, calls.splice(0)], [false, []], "çekmecedeki açık menü önce kapanır"); copyMenu = null; setOpen(null);
menu = null; press("Escape"); assert.deepStrictEqual(calls.splice(0), ["close"]);

// --- Tarama etiketi ve telefondaki arıza bandı ---
const poller = new Function("document", "getJSON", "fetch", "Date", `
  const esc = String, day = s => "gün:" + s, toast = () => {}, setTimeout = () => 0, clearTimeout = () => {}, loadStats = toast, loadList = toast, loadSources = toast, listDue = () => false;
  ${cut("// ---- Sunucu hataları ----", "const sev =").replace(/async function getJSON[\s\S]*?\n}\n/, "")}
  ${cut("const time =", "// ---- Kaynaklar ----")}
  ${cut("let lastFinished", 'document.getElementById("scanBtn").onclick')}
  return pollScan;`);
const now = new Date(2026, 11, 28, 14, 0);
class Clock extends Date { constructor(...a) { super(...(a.length ? a : [now])); } static now() { return +now; } }
const scans = [], health = { ok: true, problems: [] };
const poll = poller({ getElementById: el, addEventListener() {}, hidden: false }, async () => { const s = scans.shift(); if (s instanceof Error) throw s; return s; }, async () => ({ json: async () => health }), Clock);
const label = async last => { scans.push({ running: false, interval_seconds: 300, last_finished: last }); await poll(); return [text(el("scanStatus").innerHTML), el("scanStatus").className]; };
(async () => {
  const at = (...a) => new Date(2026, 11, ...a).toISOString();
  assert.deepStrictEqual(await label(at(28, 13, 55)), ["Son tarama 13:55", ""]);
  assert.deepStrictEqual(await label(at(28, 0, 5)), ["Son tarama 00:05", ""]);
  assert.deepStrictEqual(await label(at(18, 14, 0)), ["Son tarama 10 gün önce", "old"]);
  assert.deepStrictEqual(await label(at(27, 23, 0)), ["Son tarama 15 sa önce", "old"]);
  assert.deepStrictEqual(await label(null), ["Henüz tarama yapılmadı", "old"]);
  now.setHours(0, 3);   // gece yarısından hemen sonra: birkaç dakikalık tarama eski sayılmaz
  assert.deepStrictEqual(await label(at(27, 23, 58)), ["Son tarama 23:58", ""]);
  // Dar ekranda .wide gizlenir: kalan yazı tek başına anlamlıdır, tamamı ipucundadır
  {
    const short = async (scan, h = { ok: true, problems: [] }) => {
      const before = { ...health }; Object.assign(health, h);
      scans.push({ running: false, interval_seconds: 300, ...scan }); await poll(); Object.assign(health, before);
      let html = el("scanStatus").innerHTML;
      while (/<span class="wide">[^<]*<\/span>/.test(html)) html = html.replace(/<span class="wide">[^<]*<\/span>/g, "");
      return [text(html), el("scanStatus").title];
    };
    now.setHours(14, 0);
    assert.strictEqual((await short({ last_finished: at(28, 13, 55), next_at: at(28, 14, 5) }))[0], "13:55");
    assert.strictEqual((await short({ last_finished: at(18, 14, 0), next_at: at(28, 14, 5) }))[0], "10 gün önce");
    assert.deepStrictEqual(await short({ running: true, trigger: "elle", current: "nvd" }), ["Taranıyor", "Taranıyor (elle): nvd"]);
    const [bad, tip] = await short({}, { ok: false, problems: ["cvelist okunamadı"] });
    assert.ok(bad === "Tarama sorunu" && tip.startsWith("Tarama sorunu: cvelist okunamadı"), tip);
    await short({});
    now.setHours(0, 3);
  }
  // Arıza: telefonda tarama etiketi yoktur, bantta yazar; düzelince kalkar. Bağlantı kopunca bant onu söyler
  const band = () => [el("netbar").hidden, el("netbar").className, el("netbar").textContent];
  assert.strictEqual(band()[0], true);
  Object.assign(health, { ok: false, problems: ["tarama 90 dakikadır sürüyor"] });
  await label(at(27, 23, 58));
  assert.deepStrictEqual(band(), [false, "health", "⚠ Tarama sorunu: tarama 90 dakikadır sürüyor"]);
  scans.push(Object.assign(new Error("429"), { status: 429, retryAfter: 5 })); await poll();
  assert.strictEqual(band()[0], false, "hız sınırı arızayı gizlemez");
  scans.push(new TypeError("ağ")); await poll();
  assert.ok(!band()[0] && band()[1] === "" && band()[2].includes("ulaşılamıyor"));
  await label(at(27, 23, 58));
  assert.strictEqual(band()[1], "health");
  health.ok = true; await label(at(27, 23, 58));
  assert.strictEqual(band()[0], true);

  // --- Sayfa ve stil ---
  assert.ok(/<select id="days" aria-label="[^"]+"/.test(page) && /<select id="sort" aria-label="[^"]+"/.test(page));
  assert.ok(/<span id="count" role="status">/.test(page));
  const legend = page.match(/<details[^>]*id="legend"[\s\S]*?<\/details>/)[0];
  assert.ok(!/^<details[^>]*\sopen/.test(legend) && page.indexOf('id="legend"') < page.indexOf('id="vulnTable"'));
  assert.ok(legend.includes("düşük güvenli (haber, topluluk, aktarım, şüpheli PoC)"));
  // Satır kodunun çizebildiği her rozet açıklamada aynı renk ve aynı ilk sözcükle vardır
  const badges = html => [...html.matchAll(/<span class="badge([^"]*)"[^>]*>([^<]+)/g)].map(m => `${m[1].trim()}|${m[2].trim().split(" ")[0]}`);
  const rowCode = cut("function dueBadge(v)", "// Exploit hızı ilk") + cut("const EXPO =", "// \"Vendor · Ürün\"") + cut("function rowHtml(v)", "const emptyRow");
  const drawn = badges(rowCode.replace("${EXPO[t].badge}", "🌐 internet")), fixed = drawn.filter(b => !b.includes("${"));
  assert.deepStrictEqual(drawn.filter(b => b.includes("${")), ["b-${esc(kindOf(s))}|${esc(SRC[s]"]);   // kaynak rozeti: dört türü aşağıda
  assert.strictEqual(drawn.length, (rowCode.match(/class="badge/g) || []).length, "çözümlenemeyen rozet var");
  const explained = new Set(badges(legend));
  for (const b of [...fixed, "b-active|KEV", "b-weaponized|MSF", "b-poc|EDB", "b-low|kesikli"]) assert.ok(explained.has(b), "açıklamada yok: " + b);
  // Dar ekranda satırlar karta döner (display: grid): tablo anlamı açık rollerle korunur, başlıklar ekran okuyucudan gizlenmez
  const tableHtml = page.match(/<table id="vulnTable"[\s\S]*?<\/table>/)[0];
  assert.ok(/^<table id="vulnTable" role="table" tabindex="-1" aria-label="[^"]+"/.test(tableHtml));
  for (const html of [tableHtml, rowHtml({ ...row, evidence: {} }), cut("const emptyRow", "const suggestText")])
    for (const [tag, role] of [["thead", "rowgroup"], ["tbody", "rowgroup"], ["tr", "row"], ["th", "columnheader"], ["td", "cell"]])
      for (const m of html.matchAll(new RegExp(`<${tag}\\b[^>]*>`, "g"))) assert.ok(m[0].includes(` role="${role}"`), m[0]);
  assert.ok(!/#vulnTable thead \{[^}]*display: none/.test(css));
  assert.ok(/#drawer \{[^}]*overflow-wrap: anywhere/.test(css));
  for (const [file, rule] of [["nasil.css", /#verdict \{[^}]*overflow-wrap: anywhere/], ["istatistik.css", /#vendorsT td[^{]*\{[^}]*overflow-wrap: anywhere/]])
    assert.ok(rule.test(fs.readFileSync(__dirname + "/../../web/" + file, "utf8")), file);
  // Üst çubukta daralan yalnızca tarama etiketidir
  assert.ok(/#scanStatus \{ min-width: 0;/.test(css) && /\.toolbar > :not\(#scanStatus\) \{ flex: none; \}/.test(css) && /\.brand \{ flex: none; \}/.test(css));
  // … ama kısa hâli hiç kaybolmaz; bant, etiketin ayrıntıyı yazmadığı bütün genişliklerde görünür
  assert.ok(/max-width: 1240px\) \{ #scanStatus \{ min-width: 100px; \} #scanStatus \.wide \{ display: none; \} \}/.test(css));
  assert.ok(/min-width: 1241px\) \{ #netbar\.health \{ display: none; \} \}/.test(css));
  assert.ok(/id="scanBtn"[^>]*aria-label="Şimdi tara"/.test(page));
  assert.ok(page.includes("24 saatte en az 5 farklı kişi ve önceki 7 günün günlük ortalamasının en az 3 katı"));
  const luminance = hex => [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255).map(c => c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)
    .reduce((sum, c, i) => sum + c * [0.2126, 0.7152, 0.0722][i], 0);
  const contrast = (a, b) => { const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x); return (hi + 0.05) / (lo + 0.05); };
  for (const file of ["index.css", "nasil.css", "istatistik.css"]) {
    const sheet = fs.readFileSync(__dirname + "/../../web/" + file, "utf8"), color = name => sheet.match(new RegExp(`--${name}: (#[0-9a-f]{6})`))[1];
    assert.ok(contrast(color("e0"), color("bg")) >= 4.5, `${file}: E0 kontrastı ${contrast(color("e0"), color("bg")).toFixed(2)}`);
  }
  assert.ok(/max-width: 860px[\s\S]*?\.srcs \{ display: none; \}/.test(css) && !/\.c-ev[^{}]*\{ display: none/.test(css));
  console.log("JS gösterim testleri geçti");
})().catch(e => { console.error(e); process.exit(1); });
