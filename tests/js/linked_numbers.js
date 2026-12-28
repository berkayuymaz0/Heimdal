// Sayfalarda bir listeye bağlanan bütün sayılar (test_stats_consistency.py): stdin { stats, series } -> [{ where, shown, url }]
const { statsPage, radarCards, num } = require("./stats_pages.js");

(async () => {
  const { stats, series } = JSON.parse(require("fs").readFileSync(0, "utf8"));
  const out = (await radarCards(stats)).map(c => ({ where: "kart:" + c.act, shown: c.shown, url: c.url }));
  const { $ } = await statsPage(series);
  for (const a of $("vendors").all(n => n.tag === "a"))
    out.push({ where: "üretici çubuğu", shown: num(a.attrs["aria-label"].match(/([\d.]+) E3/)[1]), url: a.attrs.href });
  const links = (id, where, rx) => {
    for (const [, url, n] of $(id).innerHTML.matchAll(rx)) out.push({ where, shown: num(n), url: url.replace(/&amp;/g, "&") });      // [^"]+: kaçırılmamış tırnak adresi keser
  };
  links("vendorsT", "üretici tablosu", /href="([^"]+)">[^<]*<\/a><\/td><td class="n">([\d.]+)</g);
  links("singleAll", "tek kurum", /href="([^"]+)">[^<\d]*([\d.]+) CVE/g);
  links("conflictAll", "çelişki", /href="([^"]+)">[^<\d]*([\d.]+) CVE/g);
  console.log(JSON.stringify(out));
})().catch(e => { console.error(e); process.exit(1); });
