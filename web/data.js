// Heimdal statik veri katmanı.
// GitHub Pages'te sunucu yoktur: GitHub Actions taramayı yapıp data/*.json dosyalarını üretir,
// filtreleme, sıralama ve sayfalama burada, tarayıcıda yapılır. Sayfalar eski API yollarını
// ("/api/vulns?..." vb.) HD.get() ile çağırır; böylece arayüz kodu sunuculu sürümle aynı kalır.
//
// Filtre kuralları (eski api/filters.py ile aynı):
// - Tüm filtreler VE ile birleşir; çok değerli filtreler (levels, sources) kendi içinde VEYA'dır.
// - Zaman filtresi neye uygulandığını date_field ile açıkça söyler.
// - Seviye facet'leri, seviye filtresi hariç diğer tüm filtreler uygulanarak sayılır.
(function (root) {
  "use strict";

  const CVE_EXACT = /^CVE-\d{4}-\d{4,}$/i;
  const DEFAULT_LEVELS = [3, 2, 1];
  const DATE_FIELDS = ["change", "published", "kev", "any"];
  const DATE_LABELS = { change: "seviye değişimi", published: "yayın", kev: "KEV'e eklenme", any: "herhangi bir aktivite" };
  const TRENDING_HOURS = 48;
  const LEVEL_LABEL = { 3: "Aktif sömürü", 2: "Silahlanmış exploit", 1: "Public PoC", 0: "Kanıt yok" };
  const SORTS = ["level", "changed", "published", "kev", "epss", "cvss", "trend"];

  class FilterError extends Error {}

  const csv = s => String(s ?? "").split(",").map(x => x.trim()).filter(Boolean);
  const flag = s => ["1", "true", "yes", "on"].includes(String(s ?? "").toLowerCase());
  const iso = d => d.toISOString().slice(0, 19) + "Z";
  const since = (hours, now) => iso(new Date(now.getTime() - hours * 3600e3));

  function parse(params) {
    const g = k => (params[k] ?? "") === "" ? null : String(params[k]);
    const f = { levels: [...DEFAULT_LEVELS], q: null, vendor: null, sources: [], date_field: "change", days: null,
      kev: null, ransomware: false, trending: false, remote_noauth: false, automatable: false, poc: null, sort: "level" };
    if (g("levels") !== null) {
      const raw = csv(g("levels"));
      const lv = [...new Set(raw.map(Number))].sort((a, b) => b - a);
      if (!raw.length || lv.some(x => ![0, 1, 2, 3].includes(x)) || raw.some(x => !/^\d+$/.test(x)))
        throw new FilterError("levels yalnızca 0-3 arası sayılar olabilir");
      f.levels = lv;
    } else if (g("min_level") !== null) {
      const m = Number(g("min_level"));
      if (![0, 1, 2, 3].includes(m)) throw new FilterError("min_level 0-3 olmalı");
      f.levels = [3, 2, 1, 0].filter(x => x >= m);
    }
    f.q = (g("q") || "").trim() || null;
    f.vendor = (g("vendor") || "").trim() || null;
    f.sources = [...new Set(csv(g("sources") ?? g("source")))];
    const df = g("date_field") || "change";
    if (!DATE_FIELDS.includes(df)) throw new FilterError("date_field şunlardan biri olmalı: " + DATE_FIELDS.join(", "));
    f.date_field = df;
    if (g("days") !== null) {
      const d = Number(g("days"));
      if (!Number.isInteger(d) || d < 1 || d > 3650) throw new FilterError("days 1-3650 arası olmalı");
      f.days = d;
    }
    let kev = g("kev");
    if (kev === "true" || kev === "1") kev = "yes";
    if (![null, "yes", "no"].includes(kev)) throw new FilterError("kev 'yes' veya 'no' olmalı");
    f.kev = kev;
    for (const k of ["ransomware", "trending", "remote_noauth", "automatable"]) f[k] = flag(params[k]);
    const poc = g("poc");
    if (![null, "trusted", "suspicious"].includes(poc)) throw new FilterError("poc 'trusted' veya 'suspicious' olmalı");
    f.poc = poc;
    let sort = g("sort") || "level";
    if (sort === "newest") sort = "published";
    f.sort = SORTS.includes(sort) ? sort : "level";
    return f;
  }

  // (eşleştirici, seviye hariç eşleştirici, uygulanan filtre özeti)
  function build(f, now = new Date()) {
    const preds = [], applied = [];
    const levelSet = new Set(f.levels);
    if (JSON.stringify(f.levels) !== JSON.stringify(DEFAULT_LEVELS))
      applied.push({ key: "levels", label: "Seviye: " + f.levels.map(x => "E" + x).join(", ") });
    if (f.q) {
      if (CVE_EXACT.test(f.q)) {
        const id = f.q.toUpperCase();
        preds.push(v => v.cve_id === id);
      } else {
        const q = f.q.toLowerCase();
        preds.push(v => [v.cve_id, v.title, v.vendor, v.product].some(x => x && x.toLowerCase().includes(q)));
      }
      applied.push({ key: "q", label: "Arama: " + f.q });
    }
    if (f.vendor) {
      const ven = f.vendor.toLowerCase();
      preds.push(v => (v.vendor || "").toLowerCase() === ven);
      applied.push({ key: "vendor", label: "Vendor: " + f.vendor });
    }
    if (f.sources.length) {
      preds.push(v => f.sources.some(s => v.filter_sources.includes(s)));
      applied.push({ key: "sources", label: "Kaynak: " + f.sources.join(", ") });
    }
    if (f.days) {
      const s = since(f.days * 24, now), sd = s.slice(0, 10);
      const change = v => !!v.last_change && v.last_change >= s;
      const pub = v => !!v.published && v.published >= s;
      const kev = v => !!v.kev_date && v.kev_date >= sd;
      preds.push({ change, published: pub, kev, any: v => pub(v) || kev(v) || change(v) }[f.date_field]);
      const span = f.days === 1 ? "24 saat" : `${f.days} gün`;
      applied.push({ key: "days", label: `Son ${span} (${DATE_LABELS[f.date_field]})` });
    }
    if (f.kev === "yes") { preds.push(v => !!v.kev_date); applied.push({ key: "kev", label: "KEV'de" }); }
    else if (f.kev === "no") { preds.push(v => !v.kev_date); applied.push({ key: "kev", label: "KEV'de değil" }); }
    if (f.ransomware) { preds.push(v => v.ransomware === 1); applied.push({ key: "ransomware", label: "Ransomware" }); }
    if (f.trending) {
      const s = since(TRENDING_HOURS, now);
      preds.push(v => !!v.trending_at && v.trending_at >= s);
      applied.push({ key: "trending", label: "🔥 Gündemde" });
    }
    if (f.remote_noauth) { preds.push(v => v.remote_noauth === 1); applied.push({ key: "remote_noauth", label: "Uzaktan + yetkisiz" }); }
    if (f.automatable) { preds.push(v => v.automatable === 1); applied.push({ key: "automatable", label: "Otomatize edilebilir" }); }
    if (f.poc === "trusted") {
      preds.push(v => (v.poc_trust.guvenilir || 0) > 0);
      applied.push({ key: "poc", label: "Güvenilir PoC var" });
    } else if (f.poc === "suspicious") {
      preds.push(v => (v.poc_trust.supheli || 0) + (v.poc_trust.kaldirilmis || 0) > 0);
      applied.push({ key: "poc", label: "Şüpheli PoC var" });
    }
    const rest = v => preds.every(p => p(v));
    return { match: v => levelSet.has(v.e_level) && rest(v), matchNoLevel: rest, applied };
  }

  // SQL "DESC NULLS LAST" karşılığı
  const desc = k => (a, b) => {
    const x = a[k], y = b[k];
    if (x == null || x === "") return y == null || y === "" ? 0 : 1;
    if (y == null || y === "") return -1;
    return x < y ? 1 : x > y ? -1 : 0;
  };
  const chain = (...fs) => (a, b) => { for (const f of fs) { const r = f(a, b); if (r) return r; } return a.cve_id < b.cve_id ? 1 : -1; };
  const epss0 = (a, b) => (b.epss || 0) - (a.epss || 0);
  const SORT_FN = {
    level: chain(desc("e_level"), desc("last_change"), epss0),
    changed: chain(desc("last_change"), desc("e_level")),
    published: chain(desc("published")),
    kev: chain(desc("kev_date"), desc("e_level")),
    epss: chain(desc("epss")),
    cvss: chain(desc("cvss")),
    trend: chain(desc("seen_24h"), desc("seen_7d"), desc("e_level")),
  };

  function decode(index) {
    const c = index.columns, src = index.sources, verdicts = index.verdicts;
    const at = Object.fromEntries(c.map((k, i) => [k, i]));
    return index.rows.map(r => {
      const v = {};
      for (const k of c) v[k] = r[at[k]];
      const ev = {};
      const e = v.evidence || [];
      for (let i = 0; i < e.length; i += 2) ev[src[e[i]]] = e[i + 1];
      v.evidence = ev;
      v.filter_sources = (v.filter_sources || []).map(i => src[i]);
      const pt = {};
      (v.poc_trust || []).forEach((n, i) => { if (n) pt[verdicts[i]] = n; });
      v.poc_trust = pt;
      v.level_label = LEVEL_LABEL[v.e_level];
      return v;
    });
  }

  function query(rows, params, now = new Date()) {
    const f = parse(params);
    const { match, matchNoLevel, applied } = build(f, now);
    const facets = { 0: 0, 1: 0, 2: 0, 3: 0 };
    const hits = [];
    for (const v of rows) {
      if (!matchNoLevel(v)) continue;
      facets[v.e_level]++;
      if (match(v)) hits.push(v);
    }
    hits.sort(SORT_FN[f.sort]);
    const limit = Math.min(500, Math.max(1, Number(params.limit) || 50));
    const offset = Math.max(0, Number(params.offset) || 0);
    const trendSince = since(TRENDING_HOURS, now);
    const items = hits.slice(offset, offset + limit)
      .map(v => ({ ...v, trending: !!v.trending_at && v.trending_at >= trendSince }));
    return { total: hits.length, items, facets: { levels: facets }, applied, levels: f.levels, sort: f.sort };
  }

  function vendors(rows, q, limit = 20) {
    const needle = (q || "").trim().toLowerCase(), m = new Map();
    for (const v of rows) {
      if (!v.vendor || v.e_level < 1 || !v.vendor.toLowerCase().includes(needle)) continue;
      const k = v.vendor.toLowerCase(), cur = m.get(k);
      if (cur) cur.count++; else m.set(k, { vendor: v.vendor, count: 1 });
    }
    return [...m.values()].sort((a, b) => b.count - a.count).slice(0, limit);
  }

  const shardOf = cve => {
    const d = cve.split("-").pop();
    return /^\d+$/.test(d) ? String(Number(d) % 1000).padStart(3, "0") : "000";
  };

  // ---- Yükleme ----
  const base = typeof document !== "undefined" ? document.baseURI : "http://localhost/";
  const url = (p, q) => new URL(p + (q ? "?" + q : ""), base).href;
  let meta = null, rows = null, version = null, rowsPromise = null;
  const shards = new Map();

  async function fetchJSON(u) {
    const r = await fetch(u);
    if (!r.ok) throw new Error(r.status + " " + u);
    return r.json();
  }
  // meta.json küçük ve her yoklamada sorgu parametresiyle önbellek atlanarak alınır
  async function refreshMeta() {
    meta = await fetchJSON(url("data/meta.json", "t=" + Date.now()));
    if (meta.version !== version) {
      version = meta.version;
      rows = null; rowsPromise = null; shards.clear();
      return true;
    }
    return false;
  }
  async function ensureMeta() { if (!meta) await refreshMeta(); return meta; }
  async function ensureRows() {
    await ensureMeta();
    if (rows) return rows;
    if (!rowsPromise) rowsPromise = fetchJSON(url("data/index.json", "v=" + version)).then(d => (rows = decode(d)));
    return rowsPromise;
  }
  async function detail(cve) {
    await ensureMeta();
    const id = cve.toUpperCase(), s = shardOf(id);
    if (!shards.has(s)) shards.set(s, fetchJSON(url(`data/cve/${s}.json`, "v=" + version)).catch(e => { shards.delete(s); throw e; }));
    const d = (await shards.get(s))[id];
    if (!d) throw new Error("404 CVE bulunamadı");
    return d;
  }

  // Eski API yollarını karşılar
  async function get(path) {
    const u = new URL(path, "http://x");
    const p = Object.fromEntries(u.searchParams);
    const m = u.pathname;
    if (m === "/api/stats") return (await ensureMeta()).stats;
    if (m === "/api/sources") return (await ensureMeta()).sources;
    if (m === "/api/events") return (await ensureMeta()).events.slice(0, Number(p.limit) || 50);
    if (m === "/api/scan") {
      const mt = await ensureMeta();
      const fin = mt.scan.finished || mt.generated_at;
      return { running: false, last_finished: fin, generated_at: mt.generated_at, interval_seconds: mt.interval_seconds,
        next_at: new Date(new Date(fin).getTime() + mt.interval_seconds * 1000).toISOString(), results: [] };
    }
    if (m === "/api/vulns") {
      try { return query(await ensureRows(), p); }
      catch (e) { if (e instanceof FilterError) throw new Error("422 " + e.message); throw e; }
    }
    if (m === "/api/facets/vendors") return vendors(await ensureRows(), p.q, Number(p.limit) || 20);
    const dm = m.match(/^\/api\/vulns\/(.+)$/);
    if (dm) return detail(decodeURIComponent(dm[1]));
    throw new Error("404 " + path);
  }

  const api = { get, refreshMeta, ensureRows, meta: () => meta, parse, build, query, vendors, decode, shardOf, FilterError,
    DATE_LABELS, LEVEL_LABEL };
  root.HD = api;
  if (typeof module !== "undefined") module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
