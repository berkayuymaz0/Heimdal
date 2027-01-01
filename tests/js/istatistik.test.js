// İstatistik sayfası: kova ipuçları, boş seri, kayıt başlangıcı, dönem ve klavye bağlantıları.
const assert = require("assert");
const { statsPage } = require("./stats_pages.js");

const ago = n => new Date(Date.now() - n * 864e5).toISOString().slice(0, 10);
const buckets = (before, n) => [{ label: before, count: n, before: true }, { label: "0–7 gün", count: 90, before: false }];
const series = (days, extra = {}) => ({
  days, since: ago(days), events_since: ago(10), daily: [], vendors: [{ vendor: "Acme & Co", count: 1234 }],
  sources: [{ source: "cisa_kev", active: 3, weaponized: 0, poc: 0 }],
  single_group_e3: { total: 6003, by_group: [{ group: "CISA", n: 6003 }] },
  speed: { active: buckets("açıklamadan önce (0-day)", 40), poc_recent: buckets("CVE kaydından önce", 310) },
  kev_lead: { total: 5, earlier: 2, median_days: 3, by_source: [{ source: "euvd", n: 2 }], items: [] },
  trending: [{ cve_id: "CVE-2026-1", e_level: 1, seen_24h: 1, seen_7d: 9, trending: false },
             { cve_id: "CVE-2026-2", e_level: 1, seen_24h: 6, seen_7d: 8, trending: true }],
  conflicts: { count: 201, items: [] }, ...extra,
});
const texts = (host, cls) => host.all(n => n.tag === "text" && (!cls || n.attrs.class === cls)).map(n => n.textContent);
const hits = host => host.all(n => (n.attrs.class || "").startsWith("hit"));

(async () => {
  // 1) İlk kova "açıklamadan sonra" değildir
  let p = await statsPage(series(30));
  const speed = id => p.tip(hits(p.$(id))[0]);
  assert.ok(speed("speedP").startsWith("CVE kaydından önce · 310 CVE"), speed("speedP"));
  assert.ok(speed("speedA").startsWith("Açıklamadan önce (0-day) · 40 CVE"), speed("speedA"));
  assert.ok(p.tip(hits(p.$("speedP"))[1]).startsWith("Açıklamadan sonra 0–7 gün · 90 CVE"));

  // 2) Boş seri bunu yazar; ölçek uydurmaz. Kayıtsız günü olan dönem için "bu dönemde yok" denmez
  const none30 = "Kayıtlı günlerde yükselme yok", full = await statsPage(series(30, { events_since: ago(200) }));
  assert.strictEqual(texts(full.$("ups")).filter(t => t === "Bu dönemde yükselme yok").length, 3);
  assert.strictEqual(full.$("t3s").textContent, "son 30 gün");
  assert.strictEqual(texts(p.$("ups")).filter(t => t === none30).length, 3);
  assert.ok(!texts(p.$("ups")).includes("Bu dönemde yükselme yok"));
  for (const id of ["t3s", "t2s"]) assert.strictEqual(p.$(id).textContent, "son 30 günün yalnızca 11 günü kayıtlı");
  assert.strictEqual(p.$("tks").textContent, "son 30 gün");                      // KEV tarihi CISA'nındır
  assert.ok(!texts(p.$("ups")).some(t => t.startsWith("ölçek")));
  p = await statsPage(series(30, { daily: [{ date: ago(2), 1: 4, 2: 0, 3: 0, kev: 0 }] }));
  assert.strictEqual(texts(p.$("ups")).filter(t => t === none30).length, 2);

  // 3) Kayıt başlamadan önceki günler taralıdır (yalnızca renk değil) ve sıfır gibi okunmaz
  const shade = page => page.$("ups").all(n => n.attrs.class === "norec");
  assert.strictEqual(shade(p).length, 3);
  assert.ok(texts(p.$("ups")).includes("kayıt yok") && texts(p.$("ups")).includes("UTC"));
  assert.ok(p.tip(hits(p.$("ups"))[0]).includes("kayıt başlamamıştı") && p.tip(hits(p.$("ups"))[28]).endsWith("E3 aktif: 0"));
  assert.ok(/^Heimdal \d+ \S+ \d{4} tarihinden beri kaydediyor/.test(p.$("upsNote").textContent), p.$("upsNote").textContent);
  const late = texts((await statsPage(series(365, { events_since: ago(3) }), { width: 330 })).$("ups"));   // dar: yazılar çakışmaz
  assert.ok(late.includes(none30) && !late.includes("kayıt yok"));
  assert.strictEqual(shade(await statsPage(series(30, { events_since: ago(200) }))).length, 0);
  const none = await statsPage(series(30, { events_since: null }));
  assert.ok(shade(none).length === 3 && !texts(none.$("ups")).some(t => t.endsWith("yükselme yok")));
  assert.deepStrictEqual([none.$("t3").textContent, none.$("t3s").textContent], ["–", "henüz kayıt yok"]);
  assert.ok(none.$("upsNote").textContent.includes("henüz"));
  assert.strictEqual(p.$("kev").all(n => n.attrs.class === "norec").length, 0);   // KEV tarihi CISA'nındır

  assert.ok(!texts(p.$("kev")).includes("UTC") && !p.tip(hits(p.$("kev"))[3]).includes("UTC"));
  assert.ok(p.tip(hits(p.$("ups"))[3]).includes("(UTC)"));

  // 4) Dönem: yalnızca düğmelerdeki değerler; 180 gün ve üstünde yıl yazılır
  for (const [search, days] of [["?days=9999", 90], ["?days=abc", 90], ["", 90], ["?days=-30", 90], ["?days=365", 365]])
    assert.deepStrictEqual((await statsPage(series(90), { search })).urls, [`/api/stats/series?days=${days}`], search);
  const axis = async days => texts((await statsPage(series(days))).$("kev")).filter(t => /^\d+ (?!toplam)\S+( \d{4})?$/.test(t));
  assert.ok((await axis(90)).every(t => !/\d{4}$/.test(t)) && (await axis(180)).every(t => /\d{4}$/.test(t)));
  assert.ok((await axis(90)).length > 1 && (await axis(180)).length > 1);

  // 5) Üretici çubukları klavyeyle odaklanabilen gerçek bağlantılardır
  const [a] = p.$("vendors").all(n => n.tag === "a");
  assert.strictEqual(a.attrs.href, "/?levels=3&vendor=Acme%20%26%20Co");
  assert.strictEqual(a.attrs["aria-label"], "Acme & Co: 1.234 E3 CVE, radarda aç");
  assert.notStrictEqual(p.$("vendors").children[0].attrs.role, "img");            // img içindeki bağlantı okunmaz

  // 6) Tablo görünümü ve gündem işareti
  assert.ok(p.$("kevLeadT").innerHTML.includes("ENISA EUVD"));
  const rows = p.$("trending").innerHTML.split("<li>").slice(1);
  assert.deepStrictEqual(rows.map(r => r.includes("🔥")), [false, true]);
  assert.deepStrictEqual(texts(p.$("sources"), "v").slice(0, 3), ["PoC kanıtı", "Silahlanmış exploit kanıtı", "Aktif sömürü kanıtı"]);

  // 7) Ölçek yazısı grafiğin üstündeki boşluktadır: en yüksek çubuk bile yazıya değmez
  p = await statsPage(series(30, { events_since: ago(200), daily: [0, 1, 2].map(n => ({ date: ago(n), 1: 50, 2: 20, 3: 5, kev: 1 })) }));
  for (const id of ["ups", "kev"]) {
    const scales = p.$(id).all(n => n.tag === "text" && n.text.startsWith("ölçek"));
    const tops = p.$(id).all(n => n.attrs.class === "hit").map(n => +n.attrs.y);
    assert.ok(scales.length > 0);
    for (const t of scales) {
      const y = +t.attrs.y, above = Math.min(...tops.filter(x => x > y - 1)), bottoms = tops.filter(x => x < y).map(x => x + 70);
      assert.ok(y < above && y >= 10 && bottoms.every(b => b <= y - 10), `${id}: ${y}`);
    }
  }

  // 8) Yüklenme bitince iskelet kalkar
  assert.strictEqual(p.$("page").attrs["aria-busy"], "false");
  console.log("JS istatistik sayfası testleri geçti");
})().catch(e => { console.error(e); process.exit(1); });
