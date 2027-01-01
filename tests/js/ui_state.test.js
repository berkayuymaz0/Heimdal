const fs = require("fs");
const assert = require("assert");
const esc = x => x;
const src = fs.readFileSync(__dirname + "/../../web/index.js", "utf8"), page = fs.readFileSync(__dirname + "/../../web/index.html", "utf8");
// Sahte kontroller; açılır listelerin seçenekleri index.html'den
const els = {};
const el = id => els[id] ??= { value: "", checked: false, textContent: "", innerHTML: "", hidden: false, classList: { toggle() {} } };
const optionsOf = id => [...page.match(new RegExp(`<select id="${id}"[\\s\\S]*?</select>`))[0].matchAll(/<option value="([^"]*)">([^<]*)/g)].map(m => ({ value: m[1], text: m[2] }));
Object.assign(el("days"), { options: optionsOf("days"), add(o) { this.options.push(o); } });
class Option { constructor(text, value) { Object.assign(this, { text, value, dataset: {} }); } remove() { el("days").options = el("days").options.filter(o => o !== this); } }
const T = new Function("esc", "document", "Option", src.slice(src.indexOf("const SRC ="), src.indexOf("const KIND ="))
  + src.slice(src.indexOf("// ---- Filtre durumu ----"), src.indexOf("function applyState("))
  + `; return { DEFAULT_STATE, PRESETS, CHOICES, SRC, presetState, applyPreset, currentPreset, cleanState, stateToParams, paramsToState, norm, sameState, typing,
       sync: st => { state = st; syncControls(); } };`)(esc, { getElementById: el, querySelectorAll: () => [] }, Option);
const { DEFAULT_STATE, PRESETS, CHOICES, SRC, presetState, applyPreset, cleanState, stateToParams, paramsToState, norm, sameState, typing, sync } = T;
const cur = T.currentPreset;

// 1) Varsayılan durum URL'ye hiçbir şey yazmaz ve "all" preset'i olarak tanınır
assert.strictEqual(stateToParams(DEFAULT_STATE).toString(), "");
assert.strictEqual(cur(DEFAULT_STATE), "all");
// 2) Her preset URL'ye yazılıp geri okunduğunda aynı preset olarak tanınır (gidiş-dönüş)
for (const p of PRESETS) {
  const st = presetState(p.id);
  const back = paramsToState(new URLSearchParams(stateToParams(st).toString()));
  assert.ok(sameState(norm(back), norm(st)), "gidiş-dönüş: " + p.id);
  assert.strictEqual(cur(back), p.id, "tanınma: " + p.id);
}
// Telefonda kapalı duran filtrelerden etkin olanların sayısı düğmede yazar; arama ve seviye zaten görünür
for (const [st, n] of [[{}, ""], [{ q: "x", levels: [3] }, ""], [{ vendor: "Cisco", days: "7", kev: "yes", sources: ["euvd"], conflict: true, poc: "trusted" }, 6]]) {
  sync({ ...structuredClone(DEFAULT_STATE), ...st });
  assert.strictEqual(el("filterCount").textContent, n);
}
// 3) ?preset=urgent (bildirim linki)
assert.strictEqual(cur(paramsToState(new URLSearchParams("preset=urgent"))), "urgent");
// Özet bildiriminin bağlantısı (telegram.summary_url): bütün parametreler uygulanır, listeye ve URL'ye aynen taşınır
const sum = paramsToState(new URLSearchParams("levels=2,1&date_field=change&days=1&sort=changed"));
assert.deepStrictEqual(sum, { ...DEFAULT_STATE, levels: [2, 1], days: "1", sort: "changed" });
assert.strictEqual(stateToParams(sum).toString(), "levels=2%2C1&days=1&sort=changed");
// 4) Seviye sırası farklı olsa da aynı preset (E2,E3 == E3,E2)
assert.strictEqual(cur({ ...presetState("remote"), levels: [2, 3] }), "remote");
// 5) Preset üzerinde değişiklik -> özel görünüm
assert.strictEqual(cur({ ...presetState("early"), automatable: true }), null);
// Hazır görünüm seçilince üretici ve arama korunur; görünüm seçili kalır
const kept = applyPreset({ ...DEFAULT_STATE, vendor: "Microsoft", q: "exchange", trending: true }, "urgent");
assert.deepStrictEqual(kept, { ...presetState("urgent"), vendor: "Microsoft", q: "exchange" });
assert.strictEqual(cur(kept), "urgent");
// 6) Geçersiz seviyeler atılır, boş kalırsa varsayılan
assert.deepStrictEqual(paramsToState(new URLSearchParams("levels=9,x")).levels, [3, 2, 1]);
// 7) Boolean ve çoklu kaynak
const st = paramsToState(new URLSearchParams("sources=nuclei,cisa_kev&trending=1&kev=no"));
assert.deepStrictEqual(st.sources, ["nuclei", "cisa_kev"]);
assert.strictEqual(st.trending, true); assert.strictEqual(st.kev, "no");
// 8) Preset'ler birbirinden farklı (iki preset aynı durumu üretmiyor)
const keys = PRESETS.map(p => JSON.stringify(norm(presetState(p.id))));
assert.strictEqual(new Set(keys).size, PRESETS.length);
// 9) KEV son tarihi ve exploit hızı URL'den okunur, geri yazılır
const st9 = paramsToState(new URLSearchParams("kev_due=overdue&fast=7&sort=speed"));
assert.strictEqual(st9.kev_due, "overdue"); assert.strictEqual(st9.fast, "7"); assert.strictEqual(st9.sort, "speed");
assert.strictEqual(new URLSearchParams(stateToParams(st9).toString()).get("kev_due"), "overdue");
console.log("JS durum testleri: 9/9 geçti");
// 🌐 İnternetten sömürülebilir: yeni parametre gidiş-dönüş ve eski remote_noauth bağlantısı
const stx = paramsToState(new URLSearchParams("exposure=any"));
assert.strictEqual(stx.exposure, "any");
assert.strictEqual(new URLSearchParams(stateToParams(stx).toString()).get("exposure"), "any");
assert.strictEqual(paramsToState(new URLSearchParams("remote_noauth=1")).exposure, "open");
assert.strictEqual(cur(paramsToState(new URLSearchParams("levels=3,2&remote_noauth=1"))), "remote");
// VulnRadar'dan uyarlanan filtreler: çelişki, tek kaynak, ZDI 0-day, dağıtım yaması, CWE türü
const sv = paramsToState(new URLSearchParams("conflict=1&single_source=1&zdi_0day=1&distro_pending=1&cwe_type=cmd"));
assert.ok(sv.conflict && sv.single_source && sv.zdi_0day && sv.distro_pending);
assert.strictEqual(sv.cwe_type, "cmd");
const back = new URLSearchParams(stateToParams(sv).toString());
for (const k of ["conflict", "single_source", "zdi_0day", "distro_pending"]) assert.strictEqual(back.get(k), "1", k);
assert.strictEqual(back.get("cwe_type"), "cmd");
assert.strictEqual(cur(sv), null);
console.log("JS yeni filtre testleri geçti");
// Geçersiz adres varsayılana düşer
assert.deepStrictEqual(paramsToState(new URLSearchParams("kev=evet&days=abc&sort=yok")), DEFAULT_STATE);
assert.deepStrictEqual(paramsToState(new URLSearchParams("levels=,4,-1,1.5,3x&sources=uydurma,__proto__,toString&date_field=x&poc=x&kev_due=0&fast=-1&exposure=x&cwe_type=constructor")), DEFAULT_STATE);
assert.deepStrictEqual(paramsToState(new URLSearchParams("levels=3,&sources=euvd,uydurma")), { ...DEFAULT_STATE, levels: [3], sources: ["euvd"] });
assert.strictEqual(paramsToState(new URLSearchParams("days=14")).days, "14");          // geçerli, listede olmayan değer
for (const [given, days] of [["1", "1"], ["3650", "3650"], ["007", "7"], ["0", ""], ["3651", ""], ["-7", ""], ["7.5", ""], ["²", ""], ["1e2", ""]])
  assert.strictEqual(paramsToState(new URLSearchParams({ days: given })).days, days, given);
assert.strictEqual(paramsToState(new URLSearchParams("kev=true")).kev, "yes");         // eski biçim
assert.strictEqual(paramsToState(new URLSearchParams({ q: "a".repeat(300) })).q.length, 200);
// Kayıtlı filtre: ne yazılmış olursa olsun sunucunun kabul edeceği, eksiksiz bir durum çıkar
for (const junk of [null, undefined, 5, "x", [], [1], {}, { levels: 3, sources: "euvd", q: 5, vendor: null, days: {}, trending: "evet", eski: 1 }])
  assert.deepStrictEqual(cleanState(junk), DEFAULT_STATE, JSON.stringify(junk));
assert.deepStrictEqual(cleanState({ sources: ["kaldirildi", "euvd", "euvd"], levels: [], days: 7, trending: true, q: " a " }),
  { ...DEFAULT_STATE, sources: ["euvd"], days: "7", trending: true, q: "a" });
for (const p of PRESETS) assert.deepStrictEqual(cleanState(presetState(p.id)), presetState(p.id), p.id);
assert.deepStrictEqual(cleanState({ ...sv, vendor: "Cisco" }), { ...sv, vendor: "Cisco" });
assert.ok(sameState(norm(cleanState({ ...sv })), norm(sv)));   // alan sırası da aynı
cleanState(null).levels.pop();
assert.strictEqual(DEFAULT_STATE.levels.length, 3);
// İzin listeleri sayfadaki seçeneklerle aynıdır
for (const [k, allowed] of Object.entries(CHOICES))
  assert.deepStrictEqual([...allowed].sort(), optionsOf(k).map(o => o.value).filter(Boolean).sort(), k);

// Yazarken sondaki boşluk korunur; metin gerçekten değiştiyse kutu güncellenir
el("q").value = "apache ";
sync({ ...DEFAULT_STATE, q: "apache" });
assert.strictEqual(el("q").value, "apache ");
sync({ ...DEFAULT_STATE, q: "nginx" });
assert.strictEqual(el("q").value, "nginx");
// Henüz uygulanmamış metin başka bir filtre değişince silinmez
el("vendor").value = "forti"; typing.vendor = true;
sync({ ...DEFAULT_STATE, trending: true });
assert.deepStrictEqual([el("vendor").value, el("trending").checked], ["forti", true]);
typing.vendor = false;
sync(DEFAULT_STATE);
assert.strictEqual(el("vendor").value, "");
// Listede olmayan süre geçici seçenekle gösterilir, sonra kalkar
const days = () => el("days").options.map(o => o.value).join();
sync({ ...DEFAULT_STATE, days: "14" });
assert.deepStrictEqual([el("days").value, el("days").options.at(-1).text, days()], ["14", "Son 14 gün", ",1,3,7,30,90,14"]);
sync({ ...DEFAULT_STATE, days: "45" });
assert.strictEqual(days(), ",1,3,7,30,90,45");
sync({ ...DEFAULT_STATE, days: "7" });
assert.deepStrictEqual([el("days").value, days()], ["7", ",1,3,7,30,90"]);
console.log("JS geçersiz durum ve kontrol testleri geçti");
// Üretici ve ürün: Telegram'daki kural (core/telegram.py, _product)
const productText = new Function(src.slice(src.indexOf("function productText("), src.indexOf("function rowHtml(")) + "; return productText;")();
for (const [vendor, product, shown] of [["Android", "Android", "Android"], ["Red Hat", "Red Hat Enterprise Linux", "Red Hat Enterprise Linux"],
  ["PHP Group", "PHP", "PHP"], ["Cisco", "IOS XE", "Cisco · IOS XE"], ["n/a", "Zimbra", "Zimbra"], ["Cisco", " N/A ", "Cisco"], [null, null, ""], ["Cisco", null, "Cisco"]])
  assert.strictEqual(productText({ vendor, product }), shown);
// Düzeltildiği sürüm: dal, not, kesilme bilgisi; dışarıdan gelen metin kaçışlı; eski (dizi) ya da eksik yanıt satır göstermez
const fixedVersionsRow = new Function(src.match(/^const esc = .*$/m)[0] + src.slice(src.indexOf("function fixedVersionsRow("), src.indexOf("function pocSection(")) + "; return fixedVersionsRow;")();
const item = (versions, more = 0, product = "ADC") => ({ vendor: "NetScaler", product, versions, more });
const two = fixedVersionsRow({ items: [item([{ branch: "14.1", fixed: "43.56" }, { branch: null, fixed: "58.32" }], 2)], more_products: 3 });
assert.ok(two.includes("NetScaler · ADC: 14.1 dalı: <b>43.56</b>, <b>58.32</b>"));
assert.ok(two.includes("Kendi sürüm dalınız için geçerlidir; üretici bülteniyle doğrulayın"));
assert.ok(two.includes("+2 sürüm") && two.includes("+3 ürün"));
const single = fixedVersionsRow({ items: [item([{ branch: null, fixed: "2.5.1" }])], more_products: 0 });
assert.ok(single.includes("CVE kaydındaki sürüm aralığından") && !single.includes("dalı") && !single.includes("+"));
assert.ok(fixedVersionsRow({ items: [item([{ branch: "3.0 öncesi", fixed: "2.0.8" }])], more_products: 0 }).includes("ADC: 3.0 öncesi: <b>2.0.8</b>"));
const top = fixedVersionsRow({ items: [{ ...item([{ branch: null, fixed: "27.3" }]), highest_only: true }, item([{ branch: null, fixed: "9" }])], more_products: 0 });
assert.ok(top.includes("<b>27.3</b>*") && !top.includes("<b>9</b>*"));
assert.ok(top.includes("* En yüksek dalın düzeltmesi; eski dallar için üretici bültenine bakın") && !single.includes("En yüksek"));
const bad = "<img src=x onerror=alert(1)>";
assert.ok(!fixedVersionsRow({ items: [{ vendor: bad, product: bad, versions: [{ branch: bad, fixed: bad }], more: 0 }], more_products: 0 }).includes("<img"));
for (const none of [undefined, null, [], [{ versions: ["1.0"] }], { items: [], more_products: 0 }]) assert.strictEqual(fixedVersionsRow(none), "");
console.log("JS düzeltildiği sürüm testleri geçti");
// Linux yama durumu: yeni durumlar, tanınmayan ve eksik değerler arayüzü bozmaz; dışarıdan gelen metin kaçışlı
const cutTo = (a, b) => src.slice(src.indexOf(a), src.indexOf(b));
const patchStatusRow = new Function("const day = String;" + src.match(/^const esc = .*$/m)[0] + cutTo("const safeUrl", "const pct")
  + cutTo("// Linux yama durumu: [etiket", "function pocSection(") + "; return patchStatusRow;")();
const ps = (source, value) => ({ kind: "patch_status", source, value, url: "https://x", seen_at: "2026-12-28" });
const row = patchStatusRow([ps("redhat", "fixed_except_eol · 3 RHSA"), ps("ubuntu", "wont_fix"), ps("debian", "investigating")]);
assert.ok(row.includes("düzeltildi · düzeltme almayacak sürümler hariç · 3 RHSA") && row.includes(">düzeltilmeyecek<") && row.includes(">inceleniyor<"));
assert.ok(!row.includes("okunamadı"));
assert.ok(patchStatusRow([ps("ubuntu", "fixed")]).includes("Red Hat <span") && patchStatusRow([ps("ubuntu", "fixed")]).includes(">okunamadı<"));
for (const odd of ["yeni_durum", "constructor", "toString", "__proto__", "", null, bad]) {
  const html = patchStatusRow([ps("redhat", odd), ps("baska", "fixed")]);
  assert.ok(html.includes("Linux yama durumu") && !html.includes("<img") && !html.includes("undefined"), String(odd));
}
assert.strictEqual(patchStatusRow([]), "");
assert.strictEqual(patchStatusRow([ps("redhat", "no_record"), ps("ubuntu", "no_record")]), "");
console.log("JS Linux yama durumu testleri geçti");
