const SRC = { cisa_kev: "CISA KEV", cisa_ssvc: "CISA SSVC", euvd: "ENISA EUVD", msrc: "Microsoft MSRC", vulncheck_kev: "VulnCheck KEV",
  fortinet: "Fortinet PSIRT", cisco: "Cisco PSIRT", paloalto: "Palo Alto", zeroday_itw: "Project Zero 0-day ITW", certcc: "CERT/CC",
  jpcert: "JPCERT/CC", metasploit: "Metasploit", nuclei: "Nuclei", exploitdb: "Exploit-DB", poc_github: "PoC-in-GitHub",
  thehackernews: "The Hacker News", bleepingcomputer: "BleepingComputer", circl: "CIRCL", circl_kev: "CIRCL KEV katalogları", shadowserver: "Shadowserver", cvemon: "Intruder cvemon", ycombinator: "Hacker News (YC)",
  ivanti: "Ivanti PSIRT", apple: "Apple", chrome: "Google Chrome", android: "Android bülteni", certfr: "CERT-FR",
  cisa_ics: "CISA ICS", trickest: "Trickest", cna_exploits: "CNA beyanı", securityweek: "SecurityWeek",
  therecord: "The Record", helpnetsecurity: "Help Net Security", rapid7: "Rapid7 Labs", cvelist: "CVE Program", vulnrichment: "CISA Vulnrichment" };
const NS = "http://www.w3.org/2000/svg";
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = n => Number(n || 0).toLocaleString("tr-TR");
// Uzun dönemde (180 gün ve üstü) aynı ay iki kez görünebilir: yıl da yazılır
const withYear = () => !!data && data.days >= 180;
const dayTr = (d, year = withYear()) => new Date(d + "T00:00:00Z").toLocaleDateString("tr-TR",
  { day: "numeric", month: "short", timeZone: "UTC", ...(year && { year: "numeric" }) });
const $ = id => document.getElementById(id);

// ---- tooltip ----
const tip = $("tip");
function showTip(e, html) {
  tip.innerHTML = html; tip.style.display = "block";
  const w = tip.offsetWidth, h = tip.offsetHeight;
  let x = e.clientX + 14, y = e.clientY - h - 10;
  if (x + w > innerWidth - 8) x = e.clientX - w - 14;
  if (y < 8) y = e.clientY + 16;
  tip.style.left = Math.max(8, x) + "px"; tip.style.top = y + "px";
}
const hideTip = () => { tip.style.display = "none"; };
addEventListener("scroll", hideTip, { passive: true });   // dokunmatikte mouseleave gelmez

function el(tag, attrs = {}, parent) {
  const n = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  if (parent) parent.appendChild(n);
  return n;
}
// Taban çizgisine oturan, uç kısmı 4px yuvarlatılmış çubuk (dikey: üstü, yatay: sağı)
function barPath(x, y, w, h, vertical) {
  if (w <= 0 || h <= 0) return "";
  const r = Math.min(4, vertical ? w / 2 : h / 2, vertical ? h : w);
  return vertical
    ? `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`
    : `M${x},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h - r}Q${x + w},${y + h} ${x + w - r},${y + h}H${x}Z`;
}
function niceMax(v) {
  if (v <= 4) return Math.max(1, v);
  const p = 10 ** Math.floor(Math.log10(v)), m = v / p;
  return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p;
}
function table(cols, rows) {
  return `<table><thead><tr>${cols.map(c => `<th class="${c.n ? "n" : ""}">${esc(c.h)}</th>`).join("")}</tr></thead><tbody>` +
    rows.map(r => `<tr>${cols.map(c => `<td class="${c.n ? "n" : ""}">${c.html ? c.html(r) : esc(c.n ? fmt(c.v(r)) : c.v(r))}</td>`).join("")}</tr>`).join("") +
    "</tbody></table>";
}

// ---- dikey zaman çubukları (küçük çoklu; her satırın ölçeği kendine ait ve yazılı) ----
// opts.utc: günler UTC günüdür (CISA'nın KEV tarihi değildir). opts.empty: hiç değeri olmayan satırın yazısı.
// opts.recorded: kaydın başladığı gün (null: hiç başlamadı); öncesi taranır, çünkü o günlerin değeri sıfır değil bilinmiyordur
function timeBars(host, days, rows, opts = {}) {
  host.innerHTML = "";
  const W = host.clientWidth || 1000, labelW = 86, padR = 8, rowH = opts.rowH || 70, axisH = 20;
  const gapY = 20;   // her satırın üstündeki boşluk: ölçek yazısı burada durur, yüksek çubukların üstüne binmez
  const H = rows.length * (rowH + gapY) + axisH;
  const svg = el("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": opts.aria || "" }, host);
  const plotW = W - labelW - padR, step = plotW / days.length, bw = Math.max(1, step - 2);   // 2px yüzey boşluğu
  const unknown = d => opts.recorded !== undefined && (opts.recorded === null || d < opts.recorded);
  const nUnknown = days.filter(unknown).length;
  if (nUnknown) {
    const p = el("pattern", { id: "hatch", width: 6, height: 6, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" }, el("defs", {}, svg));
    el("line", { x1: 0, x2: 0, y1: 0, y2: 6, stroke: "var(--line)", "stroke-width": 2 }, p);
  }
  rows.forEach((r, i) => {
    const y0 = gapY + i * (rowH + gapY), max = niceMax(Math.max(1, ...days.map(d => r.get(d))));
    el("line", { x1: labelW, x2: W - padR, y1: y0 + rowH + .5, y2: y0 + rowH + .5, stroke: "var(--line)" }, svg);
    el("line", { x1: labelW, x2: W - padR, y1: y0 + .5, y2: y0 + .5, stroke: "var(--grid)", "stroke-dasharray": "2 3" }, svg);
    const total = days.reduce((s, d) => s + r.get(d), 0);
    const empty = !total && nUnknown < days.length;
    if (nUnknown) {
      el("rect", { class: "norec", x: labelW, y: y0, width: nUnknown * step, height: rowH, fill: "url(#hatch)" }, svg);
      if (nUnknown * step > 70 && !(empty && plotW - nUnknown * step < 190)) {   // boş satırın yazısıyla çakışmasın
        const t = el("text", { x: labelW + nUnknown * step / 2, y: y0 + rowH / 2 + 4, "text-anchor": "middle", class: "scale" }, svg);
        t.textContent = "kayıt yok";
      }
    }
    const lab = el("text", { x: 0, y: y0 + rowH / 2 - 2, class: "v", "font-weight": 600 }, svg); lab.textContent = r.label;
    const tot = el("text", { x: 0, y: y0 + rowH / 2 + 13 }, svg); tot.textContent = `${fmt(total)} toplam`;
    days.forEach((d, j) => {
      const v = r.get(d), x = labelW + j * step + 1, h = v / max * rowH;
      const g = el("g", { class: "row" }, svg);
      if (v > 0) el("path", { class: "mark", d: barPath(x, y0 + rowH - Math.max(h, 2), bw, Math.max(h, 2), true), fill: r.color }, g);
      const hit = el("rect", { class: "hit", x: labelW + j * step, y: y0, width: step, height: rowH }, g);
      hit.addEventListener("mousemove", e => showTip(e, `${dayTr(d)}${opts.utc ? " (UTC)" : ""}<br>${unknown(d) ? "kayıt başlamamıştı" : `${esc(r.label)}: <b>${fmt(v)}</b>`}`));
      hit.addEventListener("mouseleave", hideTip);
    });
    if (empty) {
      const t = el("text", { x: W - padR, y: y0 + rowH / 2 + 4, "text-anchor": "end", class: "scale" }, svg);
      t.textContent = opts.empty;
    }
    if (!total) return;
    const sc = el("text", { x: W - padR, y: y0 - 5, "text-anchor": "end", class: "scale" }, svg);
    sc.textContent = `ölçek üst: ${fmt(max)}/gün`;
  });
  // tarih ekseni: en çok 6 etiket, dar ekranda sığdığı kadar
  const labels = Math.max(2, Math.min(6, Math.floor(plotW / (withYear() ? 84 : 50))));
  const yA = rows.length * (rowH + gapY) + 15, every = Math.ceil(days.length / labels);
  if (opts.utc) el("text", { x: 0, y: yA }, svg).textContent = "UTC";
  days.forEach((d, j) => {
    if (j % every) return;
    const t = el("text", { x: labelW + j * step + step / 2, y: yA, "text-anchor": "middle" }, svg); t.textContent = dayTr(d);
  });
}

// ---- yatay çubuklar (href verilen öge klavyeyle de açılan gerçek bir bağlantıdır; aria: ekran okuyucu adı) ----
function hBars(host, items, opts) {
  host.innerHTML = "";
  if (!items.length) { host.innerHTML = '<div class="empty">Henüz veri yok</div>'; return; }
  const W = host.clientWidth || 500, labelW = opts.labelW || 130, valW = 54, rowH = 22, gap = 4;
  const H = items.length * (rowH + gap), linked = items.some(i => i.href);   // role="img" içindeki bağlantılar okunmaz
  const svg = el("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: linked ? "group" : "img", "aria-label": opts.aria || "" }, host);
  const max = Math.max(1, ...items.map(i => i.value)), plotW = W - labelW - valW;
  items.forEach((it, i) => {
    const y = i * (rowH + gap), w = it.value / max * plotW;
    const g = el("g", { class: "row" }, it.href ? el("a", { href: it.href, "aria-label": it.aria }, svg) : svg);
    const t = el("text", { x: labelW - 8, y: y + rowH / 2 + 4, "text-anchor": "end", class: "v" }, g);
    t.textContent = it.label.length > 20 ? it.label.slice(0, 19) + "…" : it.label;
    el("path", { class: "mark", d: barPath(labelW, y + 3, Math.max(w, 2), rowH - 6, false), fill: opts.color }, g);
    const v = el("text", { x: labelW + Math.max(w, 2) + 6, y: y + rowH / 2 + 4 }, g); v.textContent = fmt(it.value);
    const hit = el("rect", { class: "hit" + (it.href ? " link" : ""), x: 0, y, width: W, height: rowH }, g);
    hit.addEventListener("mousemove", e => showTip(e, it.tip || `${esc(it.label)}: <b>${fmt(it.value)}</b>`));
    hit.addEventListener("mouseleave", hideTip);
  });
}

// ---- histogram (kategorik kovalar) ----
// Açıklamadan önceki kovanın adı kendi başına yeter; ötekiler açıklamadan sonra geçen süredir
const bucketName = b => b.before ? b.label[0].toLocaleUpperCase("tr-TR") + b.label.slice(1) : `Açıklamadan sonra ${b.label}`;
function histogram(host, title, buckets, color, scope) {
  host.innerHTML = `<div class="sub" style="margin-bottom:4px"><b style="color:var(--text)">${esc(title)}</b> · ${esc(scope)} · ${fmt(buckets.reduce((s, b) => s + b.count, 0))} CVE</div>`;
  const W = host.clientWidth || 500, H = 120, top = 14;
  const max = Math.max(1, ...buckets.map(b => b.count)), step = W / buckets.length, bw = step - 8;
  const wrap = step < 150, axisH = wrap ? 45 : 18;   // dar alanda kova etiketinin her kelimesi ayrı satırda
  const svg = el("svg", { class: "chart", viewBox: `0 0 ${W} ${H + axisH}`, role: "img", "aria-label": title }, host);
  el("line", { x1: 0, x2: W, y1: H + .5, y2: H + .5, stroke: "var(--line)" }, svg);
  const total = buckets.reduce((s, b) => s + b.count, 0) || 1;
  buckets.forEach((b, i) => {
    const h = b.count / max * (H - top), x = i * step + 4;
    const g = el("g", { class: "row" }, svg);
    if (b.count) el("path", { class: "mark", d: barPath(x, H - Math.max(h, 2), bw, Math.max(h, 2), true), fill: color }, g);
    const v = el("text", { x: x + bw / 2, y: H - Math.max(h, 2) - 4, "text-anchor": "middle", class: "v" }, g); v.textContent = fmt(b.count);
    const l = el("text", { x: x + bw / 2, y: H + 14, "text-anchor": "middle" }, g);
    if (wrap) {
      b.label.split(" ").forEach((part, k) => {
        const ts = el("tspan", { x: x + bw / 2, dy: k ? 13 : 0 }, l); ts.textContent = part;
      });
    } else l.textContent = b.label;
    const hit = el("rect", { class: "hit", x: i * step, y: 0, width: step, height: H + axisH }, g);
    hit.addEventListener("mousemove", e => showTip(e, `${esc(bucketName(b))}<br><b>${fmt(b.count)}</b> CVE (%${Math.round(b.count / total * 100)})`));
    hit.addEventListener("mouseleave", hideTip);
  });
}

// ---- kaynak katkısı: her sütun ayrı ölçekli küçük çoklu ----
function sourceGrid(host, rows) {
  host.innerHTML = "";
  if (!rows.length) { host.innerHTML = '<div class="empty">Henüz veri yok</div>'; return; }
  const cols = [["poc", "PoC kanıtı", "var(--e1)"], ["weaponized", "Silahlanmış exploit kanıtı", "var(--e2)"],
                ["active", "Aktif sömürü kanıtı", "var(--e3)"]];
  // dar ekranda matris sıkışmasın: en az 640 px çizilir, kart içinde yatay kaydırılır
  const fit = host.clientWidth || 1000, W = Math.max(fit, 640), labelW = W < 760 ? 160 : 170, rowH = 22, headH = 22, gapX = 18;
  host.style.overflowX = W > fit ? "auto" : "";
  const colW = (W - labelW - gapX * (cols.length - 1)) / cols.length, H = headH + rows.length * rowH;
  const svg = el("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Kaynak katkısı" }, host);
  if (W > fit) svg.style.width = W + "px";
  cols.forEach(([k, title], ci) => {
    const t = el("text", { x: labelW + ci * (colW + gapX), y: 12, class: "v", "font-weight": 600 }, svg); t.textContent = title;
  });
  rows.forEach((r, i) => {
    const y = headH + i * rowH, g = el("g", { class: "row" }, svg);
    const t = el("text", { x: labelW - 10, y: y + rowH / 2 + 4, "text-anchor": "end", class: "v" }, g); t.textContent = SRC[r.source] || r.source;
    cols.forEach(([k, title, color], ci) => {
      const max = Math.max(1, ...rows.map(x => x[k])), x0 = labelW + ci * (colW + gapX), w = r[k] / max * (colW - 54);
      if (r[k]) el("path", { class: "mark", d: barPath(x0, y + 4, Math.max(w, 2), rowH - 8, false), fill: color }, g);
      const v = el("text", { x: x0 + (r[k] ? Math.max(w, 2) + 6 : 0), y: y + rowH / 2 + 4 }, g); v.textContent = r[k] ? fmt(r[k]) : "–";
    });
    const hit = el("rect", { class: "hit", x: 0, y, width: W, height: rowH }, g);
    hit.addEventListener("mousemove", e => showTip(e, `<b>${esc(SRC[r.source] || r.source)}</b><br>${cols.map(([k, title]) => `${title}: <b>${fmt(r[k])}</b> CVE`).join("<br>")}`));
    hit.addEventListener("mouseleave", hideTip);
  });
}

// "Microsoft" + "Microsoft Windows 10" -> "Microsoft Windows 10"
const prodName = t => !t.vendor ? (t.product || "") : !t.product ? t.vendor
  : t.product.toLowerCase().startsWith(t.vendor.toLowerCase()) ? t.product : `${t.vendor} ${t.product}`;

// ---- veri ----
const PERIODS = [30, 90, 180, 365];   // düğmelerdeki dönemler
let period = Number(new URLSearchParams(location.search).get("days"));
if (!PERIODS.includes(period)) period = 90;
let data = null;

function daysList(since, n) {
  const out = [], t0 = Date.parse(since + "T00:00:00Z");
  for (let i = 0; i <= n; i++) out.push(new Date(t0 + i * 864e5).toISOString().slice(0, 10));
  return out.filter(d => d <= new Date().toISOString().slice(0, 10));
}

function render() {
  if (!data) return;
  const days = daysList(data.since, data.days), by = Object.fromEntries(data.daily.map(d => [d.date, d]));
  const get = k => d => (by[d] || {})[k] || 0;
  const sum = k => days.reduce((s, d) => s + get(k)(d), 0);
  // Yükselmeleri Heimdal kaydeder; kayıttan önceki günler sıfır değil bilinmiyordur
  const recorded = data.events_since ? days.filter(d => d >= data.events_since).length : 0;
  $("t3").textContent = recorded ? fmt(sum("3")) : "–"; $("t2").textContent = recorded ? fmt(sum("2")) : "–";
  $("tk").textContent = fmt(sum("kev"));
  $("tks").textContent = `son ${data.days} gün`;
  $("t3s").textContent = $("t2s").textContent = !recorded ? "henüz kayıt yok"
    : recorded < days.length ? `son ${data.days} günün yalnızca ${recorded} günü kayıtlı` : `son ${data.days} gün`;
  const fast = data.speed.active.filter(b => b.label === "0–7 gün").reduce((s, b) => s + b.count, 0);
  $("tf").textContent = fmt(fast);

  timeBars($("ups"), days, [
    { label: "E3 aktif", color: "var(--e3)", get: get("3") },
    { label: "E2 silahlanmış", color: "var(--e2)", get: get("2") },
    { label: "E1 PoC", color: "var(--e1)", get: get("1") },
  ], { aria: "Günlük seviye yükselmeleri", utc: true, recorded: data.events_since,
    empty: recorded < days.length ? "Kayıtlı günlerde yükselme yok" : "Bu dönemde yükselme yok" });
  $("upsNote").textContent = data.events_since
    ? `Heimdal ${dayTr(data.events_since, true)} tarihinden beri kaydediyor.`
      + (data.events_since > data.since ? " Taralı günlerdeki yükselmeler bilinmiyor." : "")
    : "Heimdal henüz kayda başlamadı.";
  $("upsT").innerHTML = table([{ h: "Gün (UTC)", v: r => r }, { h: "E3", n: 1, v: get("3") }, { h: "E2", n: 1, v: get("2") }, { h: "E1", n: 1, v: get("1") }],
    days.filter(d => get("3")(d) + get("2")(d) + get("1")(d)).reverse());

  timeBars($("kev"), days, [{ label: "KEV", color: "var(--accent)", get: get("kev") }], { rowH: 90, aria: "KEV eklemeleri", empty: "Bu dönemde KEV'e eklenen yok" });
  $("kevT").innerHTML = table([{ h: "Gün", v: r => r }, { h: "Eklenen", n: 1, v: get("kev") }], days.filter(d => get("kev")(d)).reverse());

  const L = data.kev_lead || { total: 0, earlier: 0, by_source: [], items: [] };
  $("kevLeadSum").innerHTML = L.total
    ? `<b>${fmt(L.earlier)}</b> / ${fmt(L.total)} KEV kaydında aktif sömürü kanıtı KEV'den önce vardı`
      + (L.median_days != null ? ` · medyan <b>${fmt(L.median_days)}</b> gün önce` : "")
    : "Bu dönemde KEV'e eklenen kayıt yok";
  hBars($("kevLeadSrc"), L.by_source.map(s => ({ label: SRC[s.source] || s.source, value: s.n })),
    { color: "var(--e3)", aria: "KEV'den önce kanıt veren kaynaklar" });
  $("kevLeadT").innerHTML = table([{ h: "İlk kanıtı veren kaynak", v: r => SRC[r.source] || r.source }, { h: "CVE", n: 1, v: r => r.n }], L.by_source);
  $("kevLeadItems").innerHTML = L.items.length ? table([
    { h: "CVE", html: r => `<a class="mono" href="/?cve=${encodeURIComponent(r.cve_id)}&q=${encodeURIComponent(r.cve_id)}&levels=3,2,1,0">${esc(r.cve_id)}</a>` },
    { h: "Kaynak", v: r => SRC[r.source] || r.source },
    { h: "KEV", v: r => dayTr(r.kev_date) },
    { h: "Gün önce", n: 1, v: r => r.days }], L.items) : '<div class="empty">Henüz veri yok</div>';

  hBars($("vendors"), data.vendors.map(v => ({ label: v.vendor, value: v.count, aria: `${v.vendor}: ${fmt(v.count)} E3 CVE, radarda aç`,
    href: `/?levels=3&vendor=${encodeURIComponent(v.vendor)}`, tip: `<b>${esc(v.vendor)}</b>: ${fmt(v.count)} E3 kayıt<br><span class="sub">tıkla: radarda aç</span>` })),
    { color: "var(--e3)", aria: "Vendor'lar" });
  $("vendorsT").innerHTML = table([{ h: "Vendor", html: r => `<a href="/?levels=3&vendor=${encodeURIComponent(r.vendor)}">${esc(r.vendor)}</a>` }, { h: "E3", n: 1, v: r => r.count }], data.vendors);

  histogram($("speedA"), "İlk aktif sömürü", data.speed.active, "var(--e3)", "tüm zamanlar");
  histogram($("speedP"), "İlk public exploit (PoC veya silahlanmış)", data.speed.poc_recent, "var(--e1)", `son ${data.days} günde yayımlananlar`);
  $("speedT").innerHTML = table([{ h: "Süre", v: r => r.label }, { h: "İlk sömürü (tüm zamanlar)", n: 1, v: r => r.a },
    { h: `İlk exploit (son ${data.days} günde yayımlananlar)`, n: 1, v: r => r.p }],
    data.speed.active.map((b, i) => ({ label: b.before ? `${b.label} / ${data.speed.poc_recent[i].label}` : b.label,
      a: b.count, p: data.speed.poc_recent[i].count })));

  sourceGrid($("sources"), data.sources);
  $("sourcesT").innerHTML = table([{ h: "Kaynak", v: r => SRC[r.source] || r.source }, { h: "PoC kanıtı", n: 1, v: r => r.poc },
    { h: "Silahlanmış exploit kanıtı", n: 1, v: r => r.weaponized }, { h: "Aktif sömürü kanıtı", n: 1, v: r => r.active }], data.sources);

  const G = data.single_group_e3;
  $("singleAll").innerHTML = G.total ? `<a href="/?levels=3&single_source=1">Radarda ${fmt(G.total)} CVE →</a>` : "";
  hBars($("single"), G.by_group.map(g => ({ label: g.group, value: g.n })), { color: "var(--e3)", aria: "Tek kuruma dayanan E3'ler" });
  $("singleT").innerHTML = table([{ h: "Kurum", v: r => r.group }, { h: "E3", n: 1, v: r => r.n }], G.by_group);

  $("trending").innerHTML = data.trending.length ? `<ol class="trend">${data.trending.map((t, i) => `<li>
      <span class="sub num">${i + 1}</span><span class="lvl l${t.e_level}">E${t.e_level}</span>
      <a class="mono" href="/?q=${encodeURIComponent(t.cve_id)}&levels=3,2,1,0">${esc(t.cve_id)}${t.trending ? ' <span role="img" aria-label="gündemde" title="Şu anda gündemde: son 48 saatte ani artış ya da sosyal medyada en çok konuşulan 10 CVE arasında">🔥</span>' : ""}</a>
      <span class="t sub">${esc(prodName(t) || t.title || "")}</span>
      <span class="sub num" title="bahseden farklı kişi, son 24 saat / 7 gün (otomatik CVE hesapları hariç)">${fmt(t.seen_24h)} / ${fmt(t.seen_7d)} kişi</span></li>`).join("")}</ol>`
    : '<div class="empty">Son 7 günde bildirim yok</div>';

  const C = data.conflicts || { count: 0, items: [] };
  $("conflictAll").innerHTML = C.count ? `<a href="/?conflict=1&levels=3,2,1,0">Radarda ${fmt(C.count)} CVE →</a>` : "";
  $("conflicts").innerHTML = C.items.length ? `<ol class="trend">${C.items.map((t, i) => `<li>
      <span class="sub num">${i + 1}</span><span class="lvl l${t.e_level}">E${t.e_level}</span>
      <a class="mono" href="/?cve=${encodeURIComponent(t.cve_id)}&q=${encodeURIComponent(t.cve_id)}&levels=3,2,1,0">${esc(t.cve_id)}</a>
      <span class="t sub">${esc(prodName(t) || t.title || "")}</span>
      <span class="sub" title="${t.denial_kind === "correction" ? "sömürü raporlarını düzeltti" : "sömürüden haberdar olmadığını bildirdi"}">${esc(SRC[t.denied_by] || t.denied_by || "")} ${t.denial_kind === "correction" ? "düzeltti" : "reddetti"}</span></li>`).join("")}</ol>`
    : '<div class="empty">Çelişkili kanıt yok</div>';
}

let loadSeq = 0;   // hızlı dönem değişiminde geç gelen eski yanıt yenisini ezmesin
async function load() {
  const seq = ++loadSeq;
  for (const b of document.querySelectorAll("#period button")) b.setAttribute("aria-pressed", String(Number(b.dataset.d) === period));
  $("note").textContent = "yükleniyor…";
  $("page").setAttribute("aria-busy", "true");   // boş alanlar iskelet, dolu olanlar soluk görünür
  try {
    const r = await fetch(`/api/stats/series?days=${period}`);
    if (r.status === 429) throw new Error(`Çok sık istek; ${r.headers.get("Retry-After") || "birkaç"} sn sonra tekrar deneyin`);
    if (!r.ok) throw new Error(`Sunucu hatası (${r.status})`);
    const body = await r.json();
    if (seq !== loadSeq) return;
    data = body;
    $("page").setAttribute("aria-busy", "false");
    $("err").style.display = "none";
    $("note").textContent = `${dayTr(data.since)} – bugün (UTC günleri)`;
    render();
  } catch (e) {
    if (seq !== loadSeq) return;
    $("page").setAttribute("aria-busy", "false");
    $("err").textContent = "İstatistikler yüklenemedi: " + e.message; $("err").style.display = "block";
    $("note").textContent = "";
  }
}
document.getElementById("period").addEventListener("click", e => {
  const d = Number(e.target.dataset?.d);
  if (!d) return;
  period = d;
  history.replaceState(null, "", `?days=${d}`);
  load();
});
let rt; addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(render, 150); });
load();
