// web/data.js filtre mantığının testleri (eski tests/test_filters.py'nin karşılığı).
const assert = require("assert");
const HD = require("../../web/data.js");

const NOW = new Date("2026-12-17T12:00:00Z");
const P = o => HD.parse(Object.fromEntries(Object.entries(o).map(([k, v]) => [k, String(v)])));

// ---------------- parse ----------------
{
  const f = P({});
  assert.deepStrictEqual(f.levels, [3, 2, 1]);
  assert.strictEqual(f.sort, "level"); assert.strictEqual(f.date_field, "change"); assert.strictEqual(f.kev, null);
}
for (const [params, levels] of [[{ levels: "2" }, [2]], [{ levels: "1,3,3" }, [3, 1]], [{ min_level: "2" }, [3, 2]],
                                [{ min_level: "0" }, [3, 2, 1, 0]]])
  assert.deepStrictEqual(HD.parse(params).levels, levels, JSON.stringify(params));
for (const params of [{ levels: "9" }, { levels: "a" }, { levels: "," }, { date_field: "foo" }, { days: "0" },
                      { kev: "maybe" }, { poc: "bad" }, { min_level: "7" }])
  assert.throws(() => HD.parse(params), HD.FilterError, JSON.stringify(params));
assert.strictEqual(P({ sort: "newest" }).sort, "published");
assert.strictEqual(P({ sort: "DROP TABLE" }).sort, "level");
assert.strictEqual(P({ kev: "true" }).kev, "yes");
assert.deepStrictEqual(P({ source: "cisa_kev" }).sources, ["cisa_kev"]);

// ---------------- küçük veri kümesi ----------------
const index = {
  columns: ["cve_id", "title", "vendor", "product", "cvss", "remote_noauth", "epss", "epss_pct", "published",
            "e_level", "kev_date", "ransomware", "automatable", "seen_24h", "seen_7d", "trending_at",
            "last_change", "evidence", "filter_sources", "poc_trust"],
  sources: ["circl", "metasploit", "thehackernews"],
  verdicts: ["guvenilir", "belirsiz", "supheli", "kaldirilmis"],
  rows: [
    ["CVE-2026-0001", "Log thing", "Cisco", "IOS", 9.8, 1, 0.5, 0.9, "2026-12-10T00:00:00Z", 3, "2026-12-15", 1, 1, 0, 0, null, "2026-12-16T00:00:00Z", null, null, null],
    ["CVE-2026-0002", null, "cisco", null, 7.5, 1, 0.9, 0.99, "2026-12-16T00:00:00Z", 2, null, 0, 1, 7, 9, "2026-12-17T01:00:00Z", null, [1, 1], [1], [1, 0, 0, 0]],
    ["CVE-2026-0003", null, "Microsoft", null, null, 0, null, null, "2025-01-01T00:00:00Z", 2, "2026-01-01", 0, 0, 0, 0, null, "2026-11-01T00:00:00Z", null, null, null],
    ["CVE-2026-0004", null, "Apache", "Struts", 5.0, 0, 0.01, 0.2, "2026-12-14T00:00:00Z", 1, null, 0, 0, 0, 0, null, null, [0, 1, 2, 1], [2], [0, 0, 1, 0]],
    ["CVE-2026-0005", null, "Apache", null, null, 0, null, null, "2026-12-16T00:00:00Z", 0, null, 0, 0, 0, 0, null, null, null, null, null],
  ],
};
const rows = HD.decode(index);
const run = o => HD.query(rows, Object.fromEntries(Object.entries(o).map(([k, v]) => [k, String(v)])), NOW)
  .items.map(v => v.cve_id).sort();

assert.deepStrictEqual(rows[1].evidence, { metasploit: 1 });
assert.deepStrictEqual(rows[3].evidence, { circl: 1, thehackernews: 1 });
assert.deepStrictEqual(rows[1].poc_trust, { guvenilir: 1 });
// Erken uyarı KEV'dekileri dışlar
assert.deepStrictEqual(run({ levels: "2", kev: "no" }), ["CVE-2026-0002"]);
assert.deepStrictEqual(run({ levels: "3,2,1,0", remote_noauth: 1 }), ["CVE-2026-0001", "CVE-2026-0002"]);
assert.deepStrictEqual(run({ levels: "3,2,1,0", poc: "suspicious" }), ["CVE-2026-0004"]);
assert.deepStrictEqual(run({ levels: "3,2,1,0", poc: "trusted" }), ["CVE-2026-0002"]);
assert.deepStrictEqual(run({ vendor: "CISCO" }), ["CVE-2026-0001", "CVE-2026-0002"]);
// Zaman alanları
assert.deepStrictEqual(run({ days: 7, date_field: "change" }), ["CVE-2026-0001"]);
assert.deepStrictEqual(run({ days: 7, date_field: "published" }), ["CVE-2026-0002", "CVE-2026-0004"]);
assert.deepStrictEqual(run({ days: 7, date_field: "kev" }), ["CVE-2026-0001"]);
assert.deepStrictEqual(run({ days: 7, date_field: "any" }), ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0004"]);
// Kaynak: yalnızca yüksek güvenli (haber kaynakları hariç)
assert.deepStrictEqual(run({ sources: "circl" }), []);
assert.deepStrictEqual(run({ sources: "thehackernews" }), ["CVE-2026-0004"]);
assert.deepStrictEqual(run({ sources: "metasploit,circl" }), ["CVE-2026-0002"]);
// Facet'ler seviye filtresinden bağımsız
assert.deepStrictEqual(HD.query(rows, { levels: "3", vendor: "apache" }, NOW).facets.levels, { 0: 1, 1: 1, 2: 0, 3: 0 });
// Bayraklar
assert.deepStrictEqual(run({ ransomware: 1 }), ["CVE-2026-0001"]);
assert.deepStrictEqual(run({ automatable: 1 }), ["CVE-2026-0001", "CVE-2026-0002"]);
assert.deepStrictEqual(run({ kev: "yes", levels: "3,2,1,0" }), ["CVE-2026-0001", "CVE-2026-0003"]);
assert.deepStrictEqual(run({ trending: 1, levels: "3,2,1,0" }), ["CVE-2026-0002"]);
// Arama: tam CVE eşleşmesi, metin arama büyük/küçük harf duyarsız
assert.deepStrictEqual(run({ q: "cve-2026-0001" }), ["CVE-2026-0001"]);
assert.deepStrictEqual(run({ q: "STRUTS" }), ["CVE-2026-0004"]);
// Sıralamalar: hepsi çalışır, null'lar sona
for (const sort of ["level", "changed", "published", "kev", "epss", "cvss", "trend"])
  assert.strictEqual(HD.query(rows, { levels: "3,2,1,0", sort }, NOW).total, 5, sort);
assert.deepStrictEqual(HD.query(rows, { levels: "3,2,1,0", sort: "cvss" }, NOW).items.map(v => v.cvss), [9.8, 7.5, 5.0, null, null]);
assert.deepStrictEqual(HD.query(rows, { sort: "level" }, NOW).items.map(v => v.cve_id),
  ["CVE-2026-0001", "CVE-2026-0003", "CVE-2026-0002", "CVE-2026-0004"]);
// Sayfalama ve gündem işareti
const pg = HD.query(rows, { levels: "3,2,1,0", limit: "2", offset: "2", sort: "cvss" }, NOW);
assert.strictEqual(pg.total, 5); assert.strictEqual(pg.items.length, 2);
assert.strictEqual(HD.query(rows, { q: "CVE-2026-0002" }, NOW).items[0].trending, true);
// Uygulanan filtre özeti
assert.deepStrictEqual(HD.query(rows, { days: "7", date_field: "kev" }, NOW).applied, [{ key: "days", label: "Son 7 gün (KEV'e eklenme)" }]);
// Vendor facet: E1+, büyük/küçük harf birleşik
assert.deepStrictEqual(HD.vendors(rows, "cis"), [{ vendor: "Cisco", count: 2 }]);
assert.deepStrictEqual(HD.vendors(rows, "apa"), [{ vendor: "Apache", count: 1 }]);
// Parça seçimi Python tarafıyla aynı
assert.strictEqual(HD.shardOf("CVE-2021-44228"), "228");
assert.strictEqual(HD.shardOf("CVE-2024-5"), "005");
console.log("filters ok");
