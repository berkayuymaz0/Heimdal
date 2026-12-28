// Karar inceleyici: nasil.js sahte DOM ile çalıştırılır; hata türleri, sayımlar, uyarılar, yarış ve örnek düğmeleri.
const fs = require("fs");
const assert = require("assert");
const src = fs.readFileSync(__dirname + "/../../web/nasil.js", "utf8");
const text = html => html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
const tick = () => new Promise(r => setTimeout(r, 0));
const reply = (status, body, headers = {}) => ({ ok: status < 400, status, headers: { get: k => headers[k] ?? null },
  json: async () => { if (body === undefined) throw new SyntaxError("JSON değil"); return body; } });

// Sayfayı açar. on(url): yanıt, Promise ya da fırlatılacak Error; örnek listesi ve sayfanın diğer istekleri boş döner
async function open({ search = "", on = () => null } = {}) {
  const els = {}, asked = [];
  const $ = id => els[id] ??= { id, innerHTML: "", textContent: "", value: "", on: {}, scrolled: 0,
    addEventListener(type, fn) { this.on[type] = fn; }, scrollIntoView(o) { this.scrolled++; this.behavior = o?.behavior; } };
  const location = { search, pathname: "/nasil.html" }, page = {};
  const address = { now: "/nasil.html" + search };
  const visit = url => { address.now = url; location.search = (url.match(/\?[^#]*/) || [""])[0]; };
  const fetch = async url => {
    asked.push(url);
    const r = await on(url);
    if (r instanceof Error) throw r;
    return r || reply(200, url.startsWith("/api/vulns?") ? { items: [] } : url === "/api/stats" ? { total: 0, levels: {} } : []);
  };
  new Function("document", "location", "history", "fetch", "IntersectionObserver", "addEventListener", src)(
    { getElementById: $, querySelectorAll: () => [] }, location,
    { replaceState: (_, __, url) => visit(url) }, fetch, class { observe() {} }, (type, fn) => { page[type] = fn; });
  await tick();
  const click = (id, attr, value) => $(id).on.click({ target: { closest: sel => sel === `[data-${attr}]` ? { dataset: { [attr]: value } } : null } });
  const back = async url => { visit(url); page.popstate?.(); await tick(); };   // tarayıcı adresi değiştirir, sonra olay gelir
  return { $, asked, address, click, back, ask: async cve => { $("cveInput").value = cve; $("inspectForm").on.submit({ preventDefault() {} }); await tick(); },
    get html() { return $("verdict").innerHTML; }, get text() { return text($("verdict").innerHTML); } };
}
const CVE = "CVE-2026-1001";
const ev = (source, kind = "active", o = {}) => ({ source, kind, url: "https://ornek.test/" + source, detail: source + " kaydı", confidence: "high",
  first_seen: "2026-12-20T10:00:00Z", source_date: null, ...o });
const record = v => ({ cve_id: CVE, title: "Başlık", e_level: 3, evidence: [], events: [], poc_repos: [], context: [], independent_groups: [],
  e3_basis: null, conflict: false, trending: false, record_status: "ok", cvss: 9.8, epss: 0.5, kev_date: null, ...v });
const show = async v => {
  const p = await open({ on: url => url === "/api/vulns/" + CVE ? reply(200, record(v)) : null });
  await p.ask(CVE);
  return p;
};
const failing = async r => {
  const p = await open({ on: url => url.startsWith("/api/vulns/") ? r : null });
  await p.ask(CVE);
  return p;
};

(async () => {
  // 1) Her hatanın kendi metni vardır; "izlenmiyor" yalnızca 404'te yazar
  let p = await failing(reply(404, { detail: "CVE bulunamadı" }));
  assert.ok(p.text.includes("izlenen kayıtlar arasında yok") && !p.html.includes("data-retry"), p.html);
  p = await failing(reply(429, { detail: "Çok sık istek" }, { "Retry-After": "37" }));
  assert.ok(/çok fazla istek/i.test(p.text) && p.text.includes("37 sn") && p.html.includes("data-retry"), p.text);
  p = await failing(reply(429));
  assert.ok(/çok fazla istek/i.test(p.text) && !/null|undefined|NaN/.test(p.text), p.text);
  const failures = [reply(500), reply(503, { detail: "Veritabanı <b>meşgul</b>" }), new TypeError("fetch failed"), reply(200), reply(200, {})].map(failing);
  const [e500, e503, network, broken, empty] = await Promise.all(failures);
  for (const x of [e500, e503, network, broken, empty])
    assert.ok(/kayıt yüklenemedi/i.test(x.text) && x.html.includes("data-retry") && !x.text.includes("izlenen kayıtlar"), x.text);
  assert.ok(e500.text.includes("500") && !e500.text.includes("ulaşılamıyor"));
  assert.ok(e503.text.includes("meşgul") && !e503.html.includes("<b>meşgul"));
  assert.ok(network.text.includes("ulaşılamıyor") && ![broken, empty].some(x => x.text.includes("ulaşılamıyor")));

  // 2) Yeniden dene, son istenen CVE'yi ister (kutuya sonradan yazılanı değil)
  let up = false;
  p = await open({ on: url => url.startsWith("/api/vulns/") ? up ? reply(200, record({ evidence: [ev("cisa_kev")] })) : reply(500) : null });
  await p.ask(CVE);
  p.$("cveInput").value = "CVE-2026-9";
  up = true;
  p.click("verdict", "retry", "1");
  await tick();
  assert.strictEqual(p.asked.filter(u => u === "/api/vulns/" + CVE).length, 2);
  assert.ok(p.text.includes("Sonuç") && p.$("cveInput").value === CVE);

  // 3) Kanıt satırı bağımsız teyit değildir: kurum sayısı sunucudan gelir
  const five = [ev("cisa_kev"), ev("cisa_ssvc"), ev("circl_kev"), ev("vulncheck_kev"), ev("euvd")];
  p = await show({ evidence: [...five, ev("nuclei", "weaponized")], independent_groups: ["CISA"], kev_date: "2026-12-01" });
  assert.ok(p.text.includes("5 kanıt kaydı, 1 bağımsız kurum: CISA"), p.text);
  assert.ok(!p.text.includes("5 bağımsız") && p.text.includes("CISA KEV'e eklenme"));
  p = await show({ evidence: five, independent_groups: ["CISA", "Microsoft"] });
  assert.ok(p.text.includes("2 bağımsız kurum: CISA, Microsoft") && p.text.includes("CISA KEV kaydı yok"));
  p = await show({ e_level: 1, evidence: [ev("poc_github", "poc"), ev("exploitdb", "poc")] });
  assert.ok(p.text.includes("2 kanıt kaydı") && !p.text.includes("bağımsız kurum"), "kurum sayısı yalnızca E3'te hesaplanır");
  // Yalnız derleyici: kurum teyidi diye sayılmaz
  p = await show({ evidence: [ev("vulncheck_kev"), ev("circl_kev")], independent_groups: ["CIRCL", "VulnCheck"], e3_basis: "CIRCL, VulnCheck" });
  assert.ok(!/\d bağımsız kurum/.test(p.text) && p.text.includes("yalnızca derleyici") && p.text.includes("CIRCL, VulnCheck"), p.text);

  // 4) Uyarı satırları; olağan kayıtta hiçbiri yoktur
  const warned = async v => ((await show({ evidence: [ev("cisa_kev")], independent_groups: ["CISA"], ...v })).html.match(/class="note warn"/g) || []).length;
  assert.strictEqual(await warned({}), 0);
  for (const [v, words] of [[{ record_status: "rejected" }, "geri çekildi"], [{ record_status: "missing" }, "kayıt bulunamadı"],
                            [{ conflict: true }, "Çelişkili kanıt"], [{ e3_basis: "VulnCheck" }, "VulnCheck"]]) {
    assert.strictEqual(await warned(v), 1, words);
    assert.ok((await show(v)).text.includes(words), words);
  }
  assert.strictEqual(await warned({ record_status: "missing", conflict: true, e3_basis: "VulnCheck" }), 3);

  // 5) Düşük güvenin nedeni API'den gelir, satırında ve özetinde yazar
  p = await show({ e_level: 1, evidence: [ev("exploitdb", "poc"),
    ev("rapid7", "active", { confidence: "low", low_reason: "başkasından aktarım" }),
    ev("circl", "poc", { confidence: "low", detail: "Public PoC: github.com", low_reason: "topluluk bildirimi" }),
    ev("circl", "poc", { confidence: "low", detail: "Public PoC: github.com", low_reason: "şüpheli/kaldırılmış PoC deposu" })],
    poc_repos: [{ url: "https://github.com/a/b", verdict: "supheli", reasons: ["gizlenmiş kod"] }, { url: "https://github.com/a/c", verdict: "belirsiz", reasons: [] }] });
  for (const r of ["başkasından aktarım", "topluluk bildirimi", "şüpheli/kaldırılmış PoC deposu"])
    assert.strictEqual(p.text.split(r).length - 1, 2, r + ": özet ve satır");
  assert.ok(p.text.includes("1 PoC deposu şüpheli") && p.text.includes("gizlenmiş kod") && !p.text.includes("a/c"));
  p = await show({ e_level: 1, evidence: [ev("nuclei", "poc")], poc_repos: [{ url: "https://github.com/a/b", verdict: "supheli", reasons: [] }] });
  assert.ok(p.text.includes("hiçbir kanıtın güveni") && !p.text.includes("dayanan yok"), p.text);
  p = await show({ e_level: 1, evidence: [ev("poc_github", "poc", { unanalyzed: true })] });
  assert.ok(p.text.includes("henüz güven analizi yapılmadı"));

  // 6) Olaylar kendi etiketiyle; çelişki seviye değişimi gibi görünmez
  const event = (kind, old_level, new_level) => ({ kind, old_level, new_level, at: "2026-12-20T10:00:00Z", source: "cvelist" });
  p = await show({ evidence: [ev("cisa_kev")], independent_groups: ["CISA"],
    events: [event("late", 0, 1), event("level", 1, 3), event("conflict", 3, 3), event("drop", 3, 1), event("restore", 1, 3), event("trend", 3, 3)] });
  for (const label of ["Geç bulunan kanıt: E0 → E1", "Yükseldi: E1 → E3", "Çelişki", "Düştü: E3 → E1", "Geri yükseldi: E1 → E3", "CVE Program"])
    assert.ok(p.text.includes(label), label + " / " + p.text);
  assert.ok(!p.text.includes("E3 → E3") && !p.text.includes("sessizce"));
  assert.ok(p.text.includes("kanıt kaldırıldı, güveni düşürüldü ya da türü değişti") && p.text.includes("önceki 14 günde"), p.text);
  p = await show({ e_level: 1, evidence: [ev("exploitdb", "poc")], events: [{ ...event("drop", 2, 1), source: "exploitdb", reclassified: true }] });
  assert.ok(p.text.includes("Exploit-DB kaydı artık silahlanmış exploit değil, public PoC sayılıyor") && !p.text.includes("kaldırıldı"), p.text);
  // İlk tur ve onarım olay yazmaz: seviyenin geçmişi yoksa nedeni söylenir
  p = await show({ evidence: [ev("cisa_kev")], independent_groups: ["CISA"], events: [event("conflict", 3, 3)] });
  assert.ok(p.text.includes("sessizce"));
  assert.ok(!(await show({ e_level: 0 })).text.includes("sessizce"));

  // 7) Kayıtlı seviye kanıtla uyuşmuyorsa ne zaman düzeleceği yazar
  p = await show({ e_level: 1, evidence: [ev("cisa_kev")] });
  assert.ok(p.text.includes("günlük bakımda düzeltilecek") && !p.text.includes("sonraki taramada"));
  assert.ok(!(await show({ e_level: 0 })).text.includes("günlük bakımda"));

  // 8) Ters sırada dönen yanıtlarda son istenen kalır; geçersiz girdi de bekleyen yanıtı geçersizleştirir
  const waiting = {};
  p = await open({ on: url => url.startsWith("/api/vulns/") ? new Promise(r => { waiting[url.slice(11)] = r; }) : null });
  await p.ask("CVE-2026-1111");
  await p.ask("CVE-2026-2222");
  waiting["CVE-2026-2222"](reply(200, record({ cve_id: "CVE-2026-2222", e_level: 0 })));
  await tick();
  waiting["CVE-2026-1111"](reply(500));
  await tick();
  assert.ok(p.text.includes("CVE-2026-2222") && !/yüklenemedi/.test(p.text) && p.address.now.includes("CVE-2026-2222"));
  await p.ask("CVE-2026-3333");
  assert.ok(p.address.now.includes("?cve=CVE-2026-3333"));
  await p.ask("log4j");
  waiting["CVE-2026-3333"](reply(200, record({ cve_id: "CVE-2026-3333" })));
  await tick();
  assert.ok(p.text.includes("Geçerli bir CVE ID") && !p.address.now.includes("cve="), p.address.now);
  p = await open({ search: "?cve=<img src=x>" });
  assert.ok(!p.address.now.includes("cve=") && !p.html.includes("<img") && p.$("inceleyici").scrolled === 1);

  // İlk açılışta inceleyiciye animasyonsuz gidilir: görünmeyen sekmede yumuşak kaydırma hiç ilerlemez
  assert.strictEqual(p.$("inceleyici").behavior, "instant");
  // Geri tuşu: adresteki CVE gösterilir ve adres değişmez; aynı CVE yeniden istenmez, adreste CVE yoksa sonuç kalkar
  p = await open({ on: url => url.startsWith("/api/vulns/") ? reply(200, record({ cve_id: url.slice(11) })) : null });
  await p.ask("CVE-2026-1111");
  await p.ask("CVE-2026-2222");
  await p.back("?cve=CVE-2026-1111#kaynaklar");
  assert.ok(p.text.includes("CVE-2026-1111") && p.$("cveInput").value === "CVE-2026-1111" && p.address.now.endsWith("#kaynaklar"), p.text);
  const before = p.asked.length;
  await p.back("?cve=CVE-2026-1111#poc");
  assert.strictEqual(p.asked.length, before);
  await p.back("/nasil.html#poc");
  assert.ok(p.html === "" && p.$("cveInput").value === "" && p.asked.length === before);
  await p.ask("log4j");
  await p.back("/nasil.html#akis");
  assert.ok(p.text.includes("Geçerli bir CVE ID") && p.$("cveInput").value === "log4j", "sayfa içi bağlantı hatayı silmez");

  // 9) Dışarıdan gelen metin HTML olmaz, http(s) olmayan adres bağlantı olmaz
  const bad = `"'><img src=x onerror=alert(1)>`, js = "javascript:alert(1)";
  p = await show({ title: bad, cve_id: bad, independent_groups: [bad], e3_basis: bad, kev_date: bad, ssvc_automatable: bad, cvss: bad, trending: true,
    evidence: [ev(bad, "active", { url: js, detail: bad }), ev("nuclei", "weaponized", { url: js, detail: null }),
      ev(bad, "poc", { url: bad, detail: bad, confidence: "low", low_reason: bad })],
    events: [{ kind: "drop", old_level: bad, new_level: bad, at: bad, source: bad }], poc_repos: [{ url: bad, verdict: "supheli", reasons: [bad] }] });
  assert.ok(p.text.includes("Sonuç") && !p.html.includes("<img") && !/href="(javascript|#")/i.test(p.html) && !p.html.includes("undefined"), p.html);

  // 10) Örnekler: adı söylenen duruma uyan kayıt; yoksa ya da alınamadıysa öyle yazar
  p = await open({ on: url => url === "/api/vulns/" + CVE ? reply(200, record()) : !url.startsWith("/api/vulns?") ? null : url.includes("levels=2") ? reply(500)
    : url.includes("levels=1&") || url.includes("levels=0") ? reply(200, { items: [] }) : reply(200, { items: [{ cve_id: CVE }] }) });
  const examples = p.$("examples").innerHTML;
  const queries = p.asked.filter(u => u.startsWith("/api/vulns?")).map(u => new URLSearchParams(u.slice(11)));
  assert.strictEqual(queries.find(q => q.get("poc") === "suspicious").get("levels"), "1");
  assert.ok(examples.includes(">E3 · KEV&#39;de değil</button>") && !/vendor/i.test(examples), examples);
  assert.ok(text(examples).includes("E1 · şüpheli PoC'li".replace("'", "&#39;") + " (şu an yok)"), examples);
  assert.ok(text(examples).includes("E2 · erken uyarı (alınamadı)") && (examples.match(/data-cve/g) || []).length === 2);
  p.click("examples", "cve", CVE);
  await tick();
  assert.ok(p.asked.includes("/api/vulns/" + CVE));
  assert.ok((await show({ e_level: 0, trending: true })).text.includes("Gündemde") && !(await show({ e_level: 0 })).text.includes("Gündemde"));
  console.log("JS karar inceleyici testleri geçti");
})().catch(e => { console.error(e); process.exit(1); });
