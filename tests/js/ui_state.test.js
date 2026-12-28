const fs = require("fs");
const assert = require("assert");
const esc = x => x;
const T = new Function("esc", "structuredClone", (() => { const h = fs.readFileSync(__dirname + "/../../web/index.js", "utf8"); return h.slice(h.indexOf("// ---- Filtre durumu ----"), h.indexOf("function syncControls()")); })()
  + "; return { DEFAULT_STATE, PRESETS, presetState, stateToParams, paramsToState, norm, sameState };")(esc, structuredClone);
const { DEFAULT_STATE, PRESETS, presetState, stateToParams, paramsToState, norm, sameState } = T;
let state;
const cur = st => PRESETS.find(p => sameState(norm(presetState(p.id)), norm(st)))?.id ?? null;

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
// 3) ?preset=urgent (bildirim linki)
assert.strictEqual(cur(paramsToState(new URLSearchParams("preset=urgent"))), "urgent");
// Özet bildiriminin bağlantısı (telegram.summary_url): bütün parametreler uygulanır, listeye ve URL'ye aynen taşınır
const sum = paramsToState(new URLSearchParams("levels=2,1&date_field=change&days=1&sort=changed"));
assert.deepStrictEqual(sum, { ...DEFAULT_STATE, levels: [2, 1], days: "1", sort: "changed" });
assert.strictEqual(stateToParams(sum).toString(), "levels=2%2C1&days=1&sort=changed");
// 4) Seviye sırası farklı olsa da aynı preset (E2,E3 == E3,E2)
assert.strictEqual(cur({ ...presetState("remote"), levels: [2, 3] }), "remote");
// 5) Preset üzerinde değişiklik -> özel görünüm
assert.strictEqual(cur({ ...presetState("early"), vendor: "Cisco" }), null);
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
// Düzeltildiği sürüm: dal, not, kesilme bilgisi; dışarıdan gelen metin kaçışlı; eski (dizi) ya da eksik yanıt satır göstermez
const src = fs.readFileSync(__dirname + "/../../web/index.js", "utf8");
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
const patchStatusRow = new Function("const day = String, safeUrl = String;" + src.match(/^const esc = .*$/m)[0]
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
