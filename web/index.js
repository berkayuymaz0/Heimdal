const SRC = { cisa_kev: "KEV", cisa_ssvc: "SSVC", metasploit: "MSF", nuclei: "Nuclei", exploitdb: "EDB", poc_github: "PoC-GH",
  euvd: "EUVD", msrc: "MSRC", vulncheck_kev: "VC-KEV", fortinet: "Fortinet", cisco: "Cisco", paloalto: "PAN",
  thehackernews: "THN", bleepingcomputer: "Bleeping", circl: "CIRCL", circl_kev: "CIRCL-KEV", shadowserver: "Shadowserver", cvemon: "cvemon", ycombinator: "HN",
  zeroday_itw: "P0-ITW", certcc: "CERT/CC", jpcert: "JPCERT", ivanti: "Ivanti", apple: "Apple", chrome: "Chrome",
  android: "Android", certfr: "CERT-FR", cisa_ics: "CISA ICS", trickest: "Trickest", cna_exploits: "CNA",
  securityweek: "SecWeek", therecord: "Record", helpnetsecurity: "HelpNet", rapid7: "Rapid7",
  cvelist: "CVE Program", vulnrichment: "Vulnrichment", poc_trust: "PoC analizi", nvd: "NVD", epss: "EPSS", zdi: "ZDI",
  patchstatus: "Linux yama", onarım: "Düzeltme" };
// Rozet kısaltmalarının açılımı (rozetin ipucunda ve çekmecede)
const SRC_NAME = { cisa_kev: "CISA KEV", cisa_ssvc: "CISA SSVC", metasploit: "Metasploit", nuclei: "Nuclei", exploitdb: "Exploit-DB",
  poc_github: "PoC-in-GitHub", euvd: "ENISA EUVD", msrc: "Microsoft MSRC", vulncheck_kev: "VulnCheck KEV", fortinet: "Fortinet PSIRT",
  cisco: "Cisco PSIRT", paloalto: "Palo Alto PSIRT", thehackernews: "The Hacker News", bleepingcomputer: "BleepingComputer",
  circl: "CIRCL Vulnerability-Lookup", circl_kev: "CIRCL KEV katalogları", shadowserver: "Shadowserver honeypot", cvemon: "Intruder cvemon",
  ycombinator: "Hacker News (YC)", zeroday_itw: "Project Zero 0-day ITW", certcc: "CERT/CC", jpcert: "JPCERT/CC", ivanti: "Ivanti PSIRT",
  apple: "Apple güvenlik bülteni", chrome: "Google Chrome Releases", android: "Android güvenlik bülteni", certfr: "CERT-FR", cisa_ics: "CISA ICS",
  trickest: "Trickest CVE (GitHub PoC depoları)", cna_exploits: "CNA beyanı (CVE kaydı)", securityweek: "SecurityWeek", therecord: "The Record",
  helpnetsecurity: "Help Net Security", rapid7: "Rapid7 Labs", cvelist: "CVE Program", vulnrichment: "CISA Vulnrichment",
  poc_trust: "PoC güven analizi", nvd: "NVD", epss: "FIRST EPSS", zdi: "Zero Day Initiative", patchstatus: "Linux yama durumu",
  onarım: "Heimdal düzeltmesi" };
const srcName = s => SRC_NAME[s] || s;
// Seviye olaylarında adı geçebilen ama kanıt yazmayan kaynaklar: süzgeçte yer almaz
const LABEL_ONLY = new Set(["cvelist", "vulnrichment", "poc_trust", "nvd", "epss", "zdi", "patchstatus", "onarım"]);
const isEvidenceSource = s => Object.hasOwn(SRC, s) && !LABEL_ONLY.has(s);
const KIND = { cisa_kev: "active", cisa_ssvc: "active", euvd: "active", msrc: "active", vulncheck_kev: "active",
  fortinet: "active", cisco: "active", paloalto: "active", metasploit: "weaponized", nuclei: "weaponized",
  exploitdb: "poc", poc_github: "poc", thehackernews: "low", bleepingcomputer: "low", circl: "poc", circl_kev: "active", shadowserver: "active",
  zeroday_itw: "active", certcc: "active", jpcert: "active", ivanti: "active", apple: "active", chrome: "active",
  android: "active", certfr: "active", cisa_ics: "active", trickest: "poc", cna_exploits: "active",
  securityweek: "low", therecord: "low", helpnetsecurity: "low", rapid7: "active" };
// Kanıtı metin sınıflandırmasıyla (kural tabanlı cümle eşleşmesi) üreten kaynaklar
const TEXT_SOURCES = new Set(["fortinet", "cisco", "paloalto", "ivanti", "apple", "chrome", "android", "certcc",
  "jpcert", "certfr", "cisa_ics", "cna_exploits"]);
const VERDICT = {
  guvenilir: ["✓ Güvenilir", "b-ok"], belirsiz: ["? Belirsiz", ""], supheli: ["⚠ Şüpheli", "b-warn"],
  kaldirilmis: ["✕ Kaldırılmış", "b-low"],
};
const SOURCE_LABEL = {};
const PAGE = 50;
let offset = 0;

const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const safeUrl = u => /^https?:\/\//i.test(u || "") ? u : "#";
// Dış bağlantı (html: kaçışlı içerik); http(s) olmayan adres tıklanabilir olmaz, yalnızca metin kalır
const extLink = (u, html, title = "") => safeUrl(u) === "#" ? html
  : `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer"${title ? ` title="${esc(title)}"` : ""}>${html}</a>`;
const pct = x => x == null ? "–" : (x * 100).toFixed(x < 0.1 ? 2 : 1) + "%";
// Saat bilgisi olan değerler yerel saatle "gg.aa.yyyy ss:dd", yalnızca tarih olanlar (ör. KEV) "gg.aa.yyyy".
// Saati tam gece yarısı UTC olanlar (CVE kayıtlarında saatsiz yayın tarihi) da yalnızca tarih: yerel saate
// çevrilince uydurma bir "03:00" görünmesin.
const day = s => {
  if (!s) return "–";
  if (!/T\d{2}:\d{2}/.test(s) || /T00:00(:00(\.0+)?)?Z$/.test(s)) {
    const [y, m, d] = s.slice(0, 10).split("-");
    return d && m && y ? `${d}.${m}.${y}` : s;
  }
  const t = new Date(s);
  if (isNaN(t)) return s;
  return t.toLocaleString("tr-TR", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" });
};
const fmt = n => Number(n || 0).toLocaleString("tr-TR");

// ---- Sunucu hataları ----
// status: HTTP durumu; retryAfter: sunucunun istediği bekleme (sn) ya da null; detail: sunucunun açıklaması ya da ""
class HttpError extends Error {
  constructor(status, url, { retryAfter = null, detail = "" } = {}) {
    super(status + " " + url);
    Object.assign(this, { status, retryAfter, detail });
  }
}
let lastLimitToast = 0;
async function getJSON(url) {
  const r = await fetch(url);
  if (r.ok) return r.json();
  const wait = Number(r.headers.get("Retry-After")), detail = (await r.json().catch(() => null))?.detail;
  const err = new HttpError(r.status, url, { retryAfter: wait > 0 ? Math.min(wait, 3600) : null, detail: typeof detail === "string" ? detail : "" });
  if (r.status === 429 && Date.now() - lastLimitToast > 10000) {
    lastLimitToast = Date.now();
    toast(`Çok sık istek; ${err.retryAfter || "birkaç"} sn sonra tekrar deneyin`);
  }
  throw err;
}
// Sunucuya ulaşılamadı ya da çalışmıyor (durum kodu yoksa ağ hatasıdır); 4xx yanıtı veren sunucu ayaktadır
const serverDown = e => !(e.status < 500);
const errorText = e => e.detail || (e.status ? "sunucu " + e.status : "sunucuya ulaşılamıyor");
const limitWait = e => e.status === 429 ? e.retryAfter || 10 : 0;   // yeniden istemeden önce beklenecek süre (sn)

const sev = c => c == null ? "s0" : c >= 9 ? "s3" : c >= 7 ? "s2" : c >= 4 ? "s1" : "s0";
const epc = e => e == null ? "s0" : e >= 0.5 ? "s3" : e >= 0.1 ? "s2" : e >= 0.01 ? "s1" : "s0";

async function loadStats() {
  let s;
  try { s = await getJSON("/api/stats"); } catch { return; }   // bağlantı bandı ayrıca gösterilir
  const L = s.levels, E = s.events_24h, total = s.total || 1;
  const LV = [[3, "Aktif sömürü", "KEV, EUVD, MSRC, vendor PSIRT, honeypot"],
              [2, "Silahlanmış exploit", "Metasploit, Nuclei"],
              [1, "Public PoC", "PoC-in-GitHub, Exploit-DB, SSVC poc"]];
  const main = LV.map(([l, t, src]) => `<button class="stat lvcard v${l}" data-act="level${l}" title="${esc(src)} · tıkla: yalnızca E${l}">
      <div class="k"><span class="lvl l${l}">E${l}</span>${esc(t)}</div>
      <b>${fmt(L[l])}</b>
      <div class="d">${E[l] ? `<span class="up">▲ ${fmt(E[l])}</span> son 24 saatte yükseldi` : "son 24 saatte yükselme yok"}</div></button>`).join("")
    + `<button class="stat" data-act="all_levels" title="Tıkla: E0 dahil tümü">
      <div class="k">Toplam izlenen</div><b>${fmt(s.total)}</b>
      <div class="dist">${[3, 2, 1, 0].map(l => `<i class="l${l}" style="flex:${L[l] || 0}" title="E${l}: ${fmt(L[l])} (${((L[l] || 0) / total * 100).toFixed(1)}%)"></i>`).join("")}</div>
      <div class="d">${fmt(L[0])} kayıtta henüz kanıt yok (E0)</div></button>`;
  const sus = (s.poc_repos.supheli || 0) + (s.poc_repos.kaldirilmis || 0);
  const analyzed = Object.values(s.poc_repos).reduce((a, b) => a + b, 0);
  const mini = [
    ["⏫", "Son 24 saatte yükselen", s.raised_24h, "Heimdal'ın gözlemlediği", "urgent24"],
    ["🆕", "Son 24 saatte yayınlanan", s.published_exploitable_24h, "E1+ yeni CVE", "new24"],
    ["💀", "Ransomware ile ilişkili", s.ransomware, "KEV kampanya kullanımı", "ransomware"],
    ["🔥", "Gündemde", s.trending_48h, "son 48 saatte ani artış ya da 📣", "trending"],
    ["⚠", "Şüpheli PoC'si olan CVE", s.poc_suspicious_cves, `${fmt(sus)} / ${fmt(analyzed)} depo şüpheli`, "suspicious"],
  ].map(([ic, t, v, sub, act]) => `<button class="stat mini${v ? "" : " zero"}" data-act="${act}">
      <span class="ic">${ic}</span><div><b>${fmt(v)}</b><div class="t">${esc(t)}</div><div class="d">${esc(sub)}</div></div></button>`).join("");
  document.getElementById("stats").innerHTML = `<div class="stats-main">${main}</div><div class="stats-sub">${mini}</div>`;
}

// ---- Filtre durumu ----
const BOOL_KEYS = ["ransomware", "trending", "automatable", "include_missing", "conflict", "single_source", "zdi_0day",
  "distro_pending"];
const STR_KEYS = ["q", "vendor", "date_field", "days", "kev", "poc", "kev_due", "fast", "exposure", "cwe_type", "sort"];
// Tek doğruluk kaynağı: state. Kontroller, URL, aktif filtre çipleri ve preset vurgusu buradan türetilir.
const DEFAULT_STATE = { levels: [3, 2, 1], q: "", vendor: "", sources: [], date_field: "change", days: "", kev: "",
  ransomware: false, trending: false, automatable: false, include_missing: false, poc: "", kev_due: "", fast: "", exposure: "",
  conflict: false, single_source: false, zdi_0day: false, distro_pending: false, cwe_type: "", sort: "published" };
const PRESETS = [
  { id: "all", label: "↺ Varsayılan", tip: "Tüm exploitable (E1+) zafiyetler, en yeni yayınlanan üstte (arama ve vendor kalır; hepsini silmek için Temizle)", set: {} },
  { id: "urgent", label: "🚨 Acil", tip: "Son 7 günde aktif sömürüye (E3) geçenler veya KEV'e eklenenler; CISA, üretici veya CERT'in doğruladıkları önce, yalnızca toplayıcı kaynağa (ör. VulnCheck KEV) dayananlar sonra",
    set: { levels: [3], date_field: "any", days: "7", sort: "urgent" } },
  { id: "early", label: "⚡ Erken uyarı", tip: "Son 30 günde: silahlanmış exploit var ama henüz sömürü kanıtı ve KEV kaydı yok (EPSS'e göre)",
    set: { levels: [2], kev: "no", days: "30", date_field: "any", sort: "epss" } },
  { id: "new", label: "🆕 Yeni exploitable", tip: "Son 7 günde yayınlanmış ve PoC/exploit'i çıkmış",
    set: { days: "7", date_field: "published", sort: "published" } },
  { id: "remote", label: "🌐 İnternetten sömürülebilir", tip: "Dışarıdan, giriş gerektirmeden ve kimsenin tıklaması gerekmeden sömürülebilen E2/E3 (internete açık yüzeyler için en acil grup)",
    set: { levels: [3, 2], exposure: "open" } },
  { id: "trending", label: "🔥 Gündemde", tip: "Son 48 saatte bahseden kişi sayısında ani artış ya da 📣 sosyal medyada en çok konuşulan 10 CVE'den biri (seviyeden bağımsız, E0 dahil)",
    set: { levels: [3, 2, 1, 0], trending: true, sort: "trend" } },
  { id: "ransomware", label: "💀 Ransomware", tip: "Ransomware kampanyalarında kullanıldığı bilinenler",
    set: { levels: [3, 2, 1, 0], ransomware: true, sort: "kev" } },
  { id: "kevdue", label: "⏰ Yama tarihi yaklaşan", tip: "CISA KEV'in belirlediği yama son tarihi 14 gün içinde dolan aktif sömürüler",
    set: { levels: [3], kev_due: "14", sort: "kev_due" } },
  { id: "suspicious", label: "⚠ Şüpheli PoC", tip: "Zararlı olabilecek PoC deposu bulunanlar (seviyeden bağımsız)",
    set: { levels: [3, 2, 1, 0], poc: "suspicious" } },
];
const CARD_ACTIONS = {
  level3: { levels: [3] }, level2: { levels: [2] }, level1: { levels: [1] }, all_levels: { levels: [3, 2, 1, 0] },
  urgent24: { levels: [3, 2, 1], date_field: "change", days: "1", sort: "changed" },
  new24: { days: "1", date_field: "published", sort: "published" },
  ransomware: "ransomware", trending: "trending", suspicious: "suspicious",
};
// Açılır listelerin değerleri (index.html ile aynı); izin listesinde olmayan değer varsayılana döner
const CHOICES = {
  date_field: ["change", "published", "kev", "any"], kev: ["yes", "no"], poc: ["trusted", "suspicious"],
  kev_due: ["7", "14", "30", "overdue"], fast: ["0", "7", "30"], exposure: ["open", "any"],
  cwe_type: ["cmd", "deser", "upload", "memory", "auth", "privesc", "sqli", "xss", "ssrf", "path"],
  sort: ["level", "changed", "urgent", "published", "kev", "epss", "cvss", "trend", "kev_due", "speed"],
};
const MAX_DAYS = 3650, MAX_TEXT = 200;   // sunucunun sınırları (api/filters.py)
let state = structuredClone(DEFAULT_STATE);

const presetState = id => ({ ...structuredClone(DEFAULT_STATE), ...structuredClone(PRESETS.find(p => p.id === id).set) });
const sameState = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const norm = st => ({ ...st, levels: [...new Set(st.levels)].sort((x, y) => y - x), sources: [...st.sources].sort() });
// Hazır görünüm üreticiyi ve aramayı değiştirmez
const applyPreset = (st, id) => ({ ...presetState(id), vendor: st.vendor, q: st.q });
function currentPreset(st = state) {
  const p = PRESETS.find(p => sameState(norm(applyPreset(st, p.id)), norm(st)));
  return p ? p.id : null;
}
// Adresten ya da kayıtlı filtreden gelen durum: eksik, bozuk veya artık geçersiz değerlerin yerine varsayılanlar konur.
// Yoksa sunucu isteği reddeder ve liste her açılışta boş kalırdı.
function cleanState(st) {
  const out = structuredClone(DEFAULT_STATE), given = st && typeof st === "object" ? st : {};
  const list = v => Array.isArray(v) ? [...new Set(v.map(String))] : [];
  const levels = list(given.levels).filter(x => /^[0-3]$/.test(x)).map(Number);
  if (levels.length) out.levels = levels;
  out.sources = list(given.sources).filter(isEvidenceSource);
  for (const k of ["q", "vendor"]) if (typeof given[k] === "string") out[k] = given[k].trim().slice(0, MAX_TEXT).trim();
  for (const [k, allowed] of Object.entries(CHOICES)) if (allowed.includes(String(given[k]))) out[k] = String(given[k]);
  if (/^\d{1,9}$/.test(given.days) && +given.days >= 1 && +given.days <= MAX_DAYS) out.days = String(+given.days);
  for (const k of BOOL_KEYS) out[k] = given[k] === true;
  return out;
}

function stateToParams(st) {
  const p = new URLSearchParams();
  for (const [k, def] of Object.entries(DEFAULT_STATE)) {
    const v = st[k];
    if (Array.isArray(v)) { if (!sameState([...v].sort(), [...def].sort())) p.set(k, v.join(",")); }
    else if (v !== def && v !== "" && v !== false) p.set(k, v === true ? "1" : v);
  }
  if (p.has("levels") && !st.levels.length) p.set("levels", "3,2,1");
  return p;
}
function paramsToState(p) {
  if (p.get("preset") && PRESETS.some(x => x.id === p.get("preset"))) return presetState(p.get("preset"));
  const st = {};
  for (const k of ["levels", "sources"]) st[k] = (p.get(k) || "").split(",").map(x => x.trim());
  for (const k of STR_KEYS) st[k] = p.get(k) || "";
  for (const k of BOOL_KEYS) st[k] = ["1", "true"].includes(p.get(k));
  if (["1", "true"].includes(st.kev)) st.kev = "yes";   // eski bağlantılar
  // Eski bağlantılar: remote_noauth=1 -> internetten, giriş gerektirmeyen
  if (!st.exposure && ["1", "true"].includes(p.get("remote_noauth"))) st.exposure = "open";
  return cleanState(st);
}

// Kutuya yazılmış ama henüz uygulanmamış (ya da eşleşmediği için uygulanmayan) metin: başka bir filtre değişince silinmez
const typing = { q: false, vendor: false }, typeTimer = {};
let vendorSeq = 0;   // üretici alanı değiştiyse ya da başka bir seçim yapıldıysa yoldaki denetimin sonucu uygulanmaz
function stopTyping(k) {
  typing[k] = false;
  clearTimeout(typeTimer[k]);
  if (k === "vendor") { vendorSeq++; document.getElementById("vendorHint").hidden = true; }
}
function showDays(days) {
  const el = document.getElementById("days");
  [...el.options].find(o => o.dataset?.extra)?.remove();
  if (![...el.options].some(o => o.value === days)) {   // geçerli ama listede olmayan süre (ör. ?days=14)
    const o = new Option(`Son ${days} gün`, days);
    o.dataset.extra = "1";
    el.add(o);
  }
  el.value = days;
}
function pressed(button, cls, on) {
  button.classList.toggle(cls, on);
  button.setAttribute("aria-pressed", String(on));
}
// Telefonda hazır görünümler yana kayan şerittir: etkin olan görünür kalsın (sayfa dikeyde kaymaz)
function showPreset(id) {
  const strip = document.getElementById("presets"), b = id && strip.querySelector?.(`[data-preset="${id}"]`);
  if (strip.scrollWidth > strip.clientWidth) strip.scrollLeft = b ? b.offsetLeft - strip.offsetLeft - 12 : 0;
}
function syncControls() {
  for (const k of ["q", "vendor"]) {
    // Yazarken sondaki boşluk korunsun: kutudaki metin zaten bu filtreyse dokunulmaz
    const el = document.getElementById(k);
    if (!typing[k] && el.value.trim() !== state[k]) el.value = state[k];
  }
  showDays(state.days);
  for (const k of Object.keys(CHOICES)) document.getElementById(k).value = state[k];
  for (const k of BOOL_KEYS) document.getElementById(k).checked = state[k];
  document.querySelectorAll("#levelChips button").forEach(b => pressed(b, "on", state.levels.includes(+b.dataset.level)));
  document.querySelectorAll("#srcBoxes input").forEach(c => (c.checked = state.sources.includes(c.value)));
  document.getElementById("srcCount").textContent = state.sources.length ? `(${state.sources.length})` : "";
  document.getElementById("srcDD").classList.toggle("has", state.sources.length > 0);
  const more = BOOL_KEYS.filter(k => state[k]).length + ["poc", "kev_due", "fast", "exposure", "cwe_type"].filter(k => state[k]).length;
  document.getElementById("moreCount").textContent = more ? `(${more})` : "";
  document.getElementById("moreDD").classList.toggle("has", more > 0);
  document.getElementById("date_field").disabled = !state.days;
  // Telefonda kapalı duran filtrelerden etkin olanların sayısı
  const folded = more + ["vendor", "days", "kev"].filter(k => state[k]).length + (state.sources.length ? 1 : 0);
  document.getElementById("filterCount").textContent = folded || "";
  const cur = currentPreset();
  document.querySelectorAll("#presets button[data-preset]").forEach(b => pressed(b, "active", b.dataset.preset === cur));
  document.getElementById("presetHint").textContent = cur ? "" : "Özel görünüm";
  showPreset(cur);
}

// Son çalışan filtre: yalnızca sunucunun yanıtladığı saklanır, reddettiği sonraki açılışta geri gelmez.
// Depo engelli ya da dolu olabilir; sayfa onsuz çalışır.
let unsaved = false;
function savedFilters() {
  try {
    const saved = JSON.parse(localStorage.getItem("heimdalFilters"));
    return saved && cleanState(saved);
  } catch { return null; }
}
function saveFilters() {
  try { localStorage.setItem("heimdalFilters", JSON.stringify(state)); } catch { /* saklanamadı */ }
}
function pageUrl(cve) {
  const p = stateToParams(state);
  if (cve) p.set("cve", cve);
  return p.toString() ? "?" + p : location.pathname;
}
// keepTyping: kutulara yazılmakta olan metin kalır; yoksa kutular da yeni duruma döner
function applyState(next, { push = true, keepTyping = false } = {}) {
  if (!keepTyping) { stopTyping("q"); stopTyping("vendor"); }
  state = norm({ ...structuredClone(DEFAULT_STATE), ...next });
  if (!state.levels.length) state.levels = [...DEFAULT_STATE.levels];
  offset = 0;
  syncControls();
  if (push) {
    history.replaceState(null, "", pageUrl(new URLSearchParams(location.search).get("cve")));
    unsaved = true;
  }
  loadList();
}
function patch(changes) {
  for (const k of ["q", "vendor"]) if (k in changes) stopTyping(k);
  applyState({ ...state, ...changes }, { keepTyping: true });
}

function renderPresets() {
  document.getElementById("presets").innerHTML = PRESETS.map(p =>
    `<button data-preset="${p.id}" title="${esc(p.tip)}">${esc(p.label)}</button>`).join("")
    + '<span class="hint" id="presetHint"></span>';
}

function renderActive(d) {
  const levels = d.levels || state.levels;   // tam CVE aramasında sunucu seviye filtresini uygulamaz, hepsini döner
  const levelTxt = levels.map(l => "E" + l).join(", ");
  const chips = d.applied.map(a => `<span class="fchip">${esc(a.label)}<button data-clear="${esc(a.key)}" title="Kaldır">✕</button></span>`).join("");
  // Seviye filtresi yüzünden gizlenen kayıtlar (ör. gündemdeki E0'lar) için ipucu
  const otherFilters = d.applied.some(a => a.key !== "levels");
  const hidden = otherFilters ? [0, 1, 2, 3].filter(l => !levels.includes(l) && d.facets.levels[l] > 0) : [];
  const hint = hidden.length
    ? `<span class="hint">${hidden.map(l => `${fmt(d.facets.levels[l])} × E${l}`).join(", ")} seviye filtresi nedeniyle gizli ·
       <button class="linkbtn" data-showlevels="${hidden.join(",")}">göster</button></span>` : "";
  const sortTxt = document.getElementById("sort").selectedOptions[0]?.textContent.replace("Sırala: ", "") || "";
  document.getElementById("activebar").innerHTML =
    `<span class="summary"><b>${fmt(d.total)}</b> kayıt · ${esc(levelTxt)} · ${esc(sortTxt)}</span>${chips}`
    + (d.applied.length || !sameState(norm(state), norm(DEFAULT_STATE)) ? '<button class="linkbtn" data-reset="1">Temizle</button>' : "")
    + hint;
  document.querySelectorAll("#levelChips button").forEach(b => {
    b.querySelector("small").textContent = fmt(d.facets.levels[b.dataset.level] || 0);
  });
}

const KIND_ORDER = { active: 0, weaponized: 1, poc: 2, low: 3 };
const KIND_TEXT = { active: "aktif sömürü", weaponized: "silahlanmış exploit", poc: "public PoC", low: "düşük güvenli (haber, topluluk, aktarım, şüpheli PoC)" };
// Detayda aynı türün kanıtları: önce resmî kataloglar, sonra üretici (PSIRT/CNA), CERT'ler, honeypot, exploit
// depoları, toplayıcılar (VulnCheck KEV, CIRCL, Project Zero) ve en son haber/blog. Aynı sıradakiler tarihe göre kalır.
const SRC_TIER = [
  ["cisa_kev", "msrc", "euvd", "cisa_ssvc"],
  ["fortinet", "cisco", "paloalto", "ivanti", "chrome", "android", "apple", "cna_exploits"],
  ["certfr", "certcc", "jpcert", "cisa_ics"],
  ["shadowserver"],
  ["metasploit", "nuclei", "exploitdb", "poc_github", "trickest"],
  ["vulncheck_kev", "circl_kev", "circl", "zeroday_itw"],
];
const srcRank = s => { const i = SRC_TIER.findIndex(t => t.includes(s)); return i < 0 ? SRC_TIER.length : i; };
// Tarih farkı (gün): b - a; 'YYYY-MM-DD' veya ISO
const dayDiff = (a, b) => Math.round((Date.parse(String(b).slice(0, 10)) - Date.parse(String(a).slice(0, 10))) / 864e5);
const todayIso = () => new Date().toISOString().slice(0, 10);
// KEV yama son tarihine kalan gün (negatif: geçti)
const dueIn = v => v.kev_due ? dayDiff(todayIso(), v.kev_due) : null;
function dueBadge(v) {
  const d = dueIn(v);
  if (d == null || d > 7 || d < -30) return "";   // eski KEV kayıtlarının çoğunun süresi geçmiştir; yalnızca yakın olanlar
  return d < 0 ? `<span class="badge b-active" title="CISA KEV yama son tarihi ${esc(day(v.kev_due))}">⏰ yama süresi ${-d} gün önce doldu</span>`
    : `<span class="badge b-warn" title="CISA KEV yama son tarihi ${esc(day(v.kev_due))}">⏰ ${d === 0 ? "yama için bugün son gün" : `yama için ${d} gün`}</span>`;
}
// Exploit hızı ilk kamuya açıklamaya göre ölçülür: CVE kaydı veya ondan önce çıkan üretici bülteni
// Yalnız gün içeren tarih (KEV'e eklenme, bülten günü) saatli olaylarla sıralanırken o günün sonuna konur:
// "2026-12-16" < "2026-12-16T19:22" olduğundan KEV eklenmesi aynı günkü CVE yayınının önüne geçiyordu
const timeKey = s => /^\d{4}-\d{2}-\d{2}$/.test(s) ? s + "T23:59:59Z" : s;
const earlyDisclosure = v => v.disclosed_at && v.published && v.disclosed_at < v.published.slice(0, 10);
// 0-day yalnızca açıklamadan önceki sömürüdür. Kayıttan önceki PoC için öyle denmez: CVE kaydı çoğu zaman PoC'den sonra yayımlanır
function speedText(v) {
  const published = v.published?.slice(0, 10), ref = v.disclosed_at || published;
  const has = kind => Array.isArray(v.evidence) && v.evidence.some(e => e.kind === kind && e.confidence === "high");
  const when = (at, exploited) => {
    const d = ref ? dayDiff(ref, at) : NaN;
    if (Number.isNaN(d)) return `<b>${esc(day(at))}</b> (açıklama tarihi bilinmiyor)`;
    const after = d > 0 ? `açıklamadan ${d} gün sonra` : d === 0 ? "açıklamayla aynı gün" : "";
    if (exploited) return `<b>${after || `açıklamadan ${-d} gün önce (0-day)`}</b>`;
    const early = published ? dayDiff(at, published) : 0;   // bozuk tarihte NaN: kayda göre süre yazılmaz
    const beforeRecord = early > 0 && `CVE kaydından ${early} gün önce`;
    return `<b>${[after, beforeRecord].filter(Boolean).join(", ") || `açıklamadan ${-d} gün önce`}</b>`;
  };
  const part = (label, at, kind) => at ? `${label}: ${when(at, kind === "active")}` : has(kind) ? `${label}: tarihi bilinmiyor` : null;
  return [part("ilk public exploit", v.first_poc_at, "poc"), part("ilk silahlanmış exploit", v.first_weapon_at, "weaponized"),
          part("ilk sömürü", v.first_active_at, "active")].filter(Boolean).join(" · ");
}
// Son sütun etkin sıralamanın tarihidir: [başlık, tarih, ek bilgi]. Tarih yoksa "–" yazılır, yerine başka tarih konmaz.
// Seviye sıralamasında eşit seviyeler son yükselmeye göre dizilir; EPSS, CVSS ve gündemin tarihi yoktur, yayın gösterilir
const PUBLISHED_COLUMN = ["Yayın", v => v.published];
const RISE_COLUMN = ["Yükselme", v => v.last_change, v => v.old_level == null ? "" : `E${v.old_level} → E${v.new_level ?? v.e_level}`];
const DATE_COLUMNS = {
  level: RISE_COLUMN, changed: RISE_COLUMN, urgent: RISE_COLUMN,
  kev: ["KEV'e eklenme", v => v.kev_date], kev_due: ["Son tarih", v => v.kev_due],
  speed: ["İlk sömürü", v => v.first_active_at, v => {
    const d = dayDiff(v.disclosed_at || v.published, v.first_active_at);
    return Number.isNaN(d) ? "" : d < 0 ? `açıklamadan ${-d} gün önce (0-day)` : d === 0 ? "açıklamayla aynı gün" : `açıklamadan ${d} gün sonra`;
  }],
};
const dateColumn = () => DATE_COLUMNS[state.sort] || PUBLISHED_COLUMN;
const setDateHead = () => { document.getElementById("dateHead").textContent = dateColumn()[0]; };
function dateCell(v) {
  const [label, at, extra] = dateColumn(), value = at(v);
  const [date, time] = day(value).split(" ");
  const sub = [value && extra?.(v), time].filter(Boolean).join(" · ");
  return `<td role="cell" class="num c-date" data-label="${esc(label)}">${esc(date)}${sub ? `<div class="sub">${esc(sub)}</div>` : ""}</td>`;
}
// İnternetten sömürülebilirlik (core/exposure.py ile aynı tanım)
const EXPO = {
  open: { badge: "🌐 internet", label: "İNTERNETTEN SÖMÜRÜLEBİLİR",
          tip: "Dışarıdaki bir IP, internete açık yüzeye doğrudan istekle sömürebilir: giriş gerektirmez, kimsenin tıklaması gerekmez" },
  account: { badge: "🌐 internetten · hesap gerekir", label: "İNTERNETTEN · HESAP GEREKİR",
             tip: "Dışarıdan sömürülebilir ama sıradan bir kullanıcı hesabı gerekir (ör. müşteri hesabı); kullanıcı etkileşimi gerekmez" },
};
const expoBadge = t => EXPO[t] ? `<span class="badge b-net" title="${esc(EXPO[t].tip)}">${EXPO[t].badge}</span>` : "";
// "Vendor · Ürün"; biri diğerinin başıysa yalnızca ürün (core/telegram.py, _product ile aynı kural)
function productText(v) {
  const [vendor, product] = [v.vendor, v.product].map(x => x && x.trim().toLowerCase() !== "n/a" ? x : "");
  const a = vendor.toLowerCase(), b = product.toLowerCase();
  return a && b && (a.startsWith(b) || b.startsWith(a)) ? product : [vendor, product].filter(Boolean).join(" · ");
}
function rowHtml(v) {
  // Rozet rengi kaynağın bu CVE'deki gerçek kanıt türüdür (ör. SSVC "poc" ise sarı); eski API yanıtında kaynak varsayılanı
  const kindOf = s => (v.evidence_kind || {})[s] || KIND[s] || "poc";
  const ev = Object.entries(v.evidence)
    .sort((a, b) => (KIND_ORDER[kindOf(a[0])] ?? 2) - (KIND_ORDER[kindOf(b[0])] ?? 2) || b[1] - a[1])
    .map(([s, n]) => `<span class="badge b-${esc(kindOf(s))}" title="${esc(`${srcName(s)} · ${KIND_TEXT[kindOf(s)] || kindOf(s)} · ${n} kanıt`)}">${esc(SRC[s] || s)}${n > 1 ? `<span class="n">×${n}</span>` : ""}</span>`).join("");
  const bad = (v.poc_trust.supheli || 0) + (v.poc_trust.kaldirilmis || 0);
  const sig = [
    expoBadge(v.exposure),
    v.e_level === 3 && v.e3_basis && `<span class="badge b-low" title="Aktif sömürü kanıtı yalnızca toplayıcı kaynağa (${esc(v.e3_basis)}) dayanıyor; CISA, üretici veya CERT henüz doğrulamadı. Toplayıcılar başka kurumların raporlarını toplar, kriterleri daha geniştir.">yalnız ${esc(v.e3_basis)}</span>`,
    v.ransomware && '<span class="badge b-ransom">Ransomware</span>',
    v.hype != null && `<span class="badge b-trend" title="Intruder cvemon: sosyal medyada (X dahil) son 24 saatin en çok konuşulan CVE'leri arasında, sıra #${esc(v.hype_rank)}. Hype puanı 0–100, yılın en çok konuşulanlarına göre.">📣 sosyal · ${esc(v.hype)}</span>`,
    v.trending ? `<span class="badge b-trend" title="${v.seen_24h ? `24 saatte ${esc(v.seen_24h)} farklı kişi bahsetti (otomatik CVE hesapları hariç)` : "Son 48 saatte gündeme girdi"}">🔥 Gündemde${v.seen_24h ? ` · ${esc(v.seen_24h)}` : ""}</span>`
      : v.seen_24h ? `<span class="badge" title="24 saatte bahseden farklı kişi (otomatik CVE hesapları hariç)">💬 ${esc(v.seen_24h)}</span>` : "",
    bad && `<span class="badge b-warn" title="Şüpheli veya kaldırılmış PoC deposu">⚠ şüpheli PoC ×${bad}</span>`,
    v.poc_trust.guvenilir && `<span class="badge b-ok">✓ güvenilir PoC ×${v.poc_trust.guvenilir}</span>`,
    v.ssvc_automatable === "yes" && '<span class="badge" title="SSVC: otomatize edilebilir">🤖 otomatize</span>',
    dueBadge(v),
    v.conflict && '<span class="badge b-conflict" title="Resmî bir kaynak, aktif sömürü kanıtından sonra sömürüyü reddetmiş veya raporları düzeltmiş (ayrıntı için tıklayın)">⚖ çelişkili</span>',
    v.zdi_0day && '<span class="badge" title="Zero Day Initiative bu zafiyeti üretici yamasından önce (0Day) açıkladı; üretici sonradan yamalamış olabilir">⏳ ZDI 0-day</span>',
  ].filter(Boolean).join("");
  const prod = productText(v);
  return `<tr role="row" class="r${v.e_level}" data-cve="${esc(v.cve_id)}">
    <td role="cell"><span class="lvl l${v.e_level}" title="${esc(v.level_label)}">E${v.e_level}</span></td>
    <td role="cell" class="cve"><a class="cvelink" href="/?cve=${encodeURIComponent(v.cve_id)}">${esc(v.cve_id)}</a></td>
    <td role="cell" class="title"><div class="t" title="${esc(v.title || "")}">${v.record_status === "missing"
      ? '<span class="badge b-low" title="CVE Program\'da bu ID için kayıt yok: yayınlanmamış veya hatalı bir ID olabilir">👻 CVE kaydı yok</span>'
      : esc(v.title || "(metadata bekleniyor)")}</div>
      ${prod ? `<div class="sub" title="${esc(prod)}">${esc(prod)}</div>` : ""}</td>
    <td role="cell" class="ev"><div class="srcs">${ev}</div>${sig ? `<div class="sig">${sig}</div>` : ""}</td>
    <td role="cell" class="num">${pct(v.epss)}${v.epss != null ? `<div class="meter"><i class="${epc(v.epss)}" style="width:${Math.max(2, v.epss * 100)}%"></i></div>` : ""}</td>
    <td role="cell" class="num c-cvss"><span class="cvss ${sev(v.cvss)}">${esc(v.cvss ?? "–")}</span></td>
    ${dateCell(v)}
  </tr>`;
}

const emptyRow = html => `<tr role="row"><td role="cell" colspan="7" class="empty">${html}</td></tr>`;
const suggestText = names => "Şunu mu demek istediniz: "
  + names.map(n => `<button class="linkbtn" data-vendor="${esc(n)}">${esc(n)}</button>`).join(", ");
function emptyText(d) {
  if (d.note === "rejected") return "Bu CVE geri çekilmiş (REJECTED); listede gösterilmez.";
  if (d.note === "filtered") {
    return 'Bu CVE Heimdal\'da kayıtlı, ama seçtiğiniz filtreler gizliyor.<br><button class="linkbtn" data-clearfilters="1">Filtreleri temizle</button>';
  }
  return `Bu filtrelerle eşleşen kayıt yok.${d.suggestions?.length ? "<br>" + suggestText(d.suggestions) : ""}
    <br><button class="linkbtn" data-reset="1">Filtreleri temizle</button>`;
}
let listSeq = 0;   // yalnızca en son isteğin yanıtı çizilir; geç gelen eski arama yenisini ezmesin
let shownQuery = null, listRetry = null;   // tablodaki kayıtların sorgusu (null: kayıt gösterilmiyor); 429'dan sonraki deneme
// Liste isteği ağ hatası ya da 5xx aldıysa ilk başarılı yoklama (pollScan) yeniler; sürerse aralık uzar (20 sn → 2 dk)
let listFails = 0, listDueAt = Infinity;
const listDue = (now = Date.now()) => now >= listDueAt;
let shownTotal = 0;
function setPager() {
  document.getElementById("prev").disabled = offset === 0;
  document.getElementById("next").disabled = offset + PAGE >= shownTotal;
}
async function loadList() {
  const table = document.getElementById("vulnTable"), seq = ++listSeq;
  clearTimeout(listRetry);
  listDueAt = Infinity;   // istek yolda
  const p = stateToParams(state);
  p.set("limit", PAGE);
  p.set("offset", offset);
  const query = p.toString();
  if (query !== shownQuery) table.setAttribute("aria-busy", "true");   // aynı listenin yenilenmesi soluklaştırmaz
  let d;
  try { d = await getJSON("/api/vulns?" + query); } catch (e) {
    if (seq === listSeq) listFailed(e, query);
    return;
  }
  if (seq !== listSeq) return;
  if (!d.items.length && offset > 0) {   // liste kısaldı: son sayfaya dönülür
    offset = Math.max(0, Math.min(offset - PAGE, (Math.ceil(d.total / PAGE) - 1) * PAGE));
    return loadList();
  }
  shownQuery = query;
  shownTotal = d.total;
  listFails = 0;
  if (unsaved) { unsaved = false; saveFilters(); }
  table.setAttribute("aria-busy", "false");
  table.classList.toggle("stale", false);
  document.getElementById("listWarn").hidden = true;
  renderActive(d);
  // Satırlar yeniden çizilince klavye odağı ve açık kaydın vurgusu aynı CVE'de kalır
  const focused = cveOf(document.activeElement);
  setDateHead();
  document.getElementById("rows").innerHTML = d.items.map(rowHtml).join("") || emptyRow(emptyText(d));
  markRow(detailCve);
  if (detailCve) updateNav();
  focusRow(focused);
  const end = Math.min(offset + PAGE, d.total);
  const count = document.getElementById("count"), range = d.total
    ? `${fmt(offset + 1)}–${fmt(end)} / ${fmt(d.total)} · sayfa ${fmt(Math.floor(offset / PAGE) + 1)}/${fmt(Math.ceil(d.total / PAGE))}` : "";
  if (count.textContent !== range) count.textContent = range;   // ekran okuyucu her yenilemede yeniden okumasın
  setPager();
}
// Eldeki kayıtlar silinmez, uyarı satırı çıkar. Sunucu filtreyi reddettiyse (422) ya da kayıt yoksa açıklama tabloya yazılır.
function listFailed(e, query) {
  const table = document.getElementById("vulnTable"), warn = document.getElementById("listWarn"), wait = limitWait(e);
  if (wait) listRetry = setTimeout(loadList, wait * 1000);
  listFails = serverDown(e) ? listFails + 1 : 0;
  if (listFails) listDueAt = Date.now() + (listFails === 1 ? 0 : Math.min(120000, 10000 * 2 ** (listFails - 1)));
  const refused = e.status === 422, current = query === shownQuery;
  const text = `Liste alınamadı: ${wait ? `çok sık istek (${wait} sn sonra yeniden denenecek)` : esc(errorText(e))}`;
  const button = refused ? '<button class="linkbtn" data-reset="1">Filtreleri sıfırla</button>'
    : '<button class="linkbtn" data-retry="1">Tekrar dene</button>';
  if (refused) shownQuery = null;
  const keep = shownQuery !== null;
  table.setAttribute("aria-busy", "false");
  table.classList.toggle("stale", keep && !current);
  warn.hidden = !keep;
  if (keep) {
    warn.innerHTML = `⚠ ${text}. ${current ? "Son alınan liste gösteriliyor." : "Aşağıdaki liste önceki seçime ait."} ${button}`;
    if (current) return setPager();
  } else {
    document.getElementById("rows").innerHTML = emptyRow(`${text}<br>${button}`);
    document.getElementById("activebar").innerHTML = document.getElementById("count").textContent = "";
  }
  document.getElementById("prev").disabled = document.getElementById("next").disabled = true;
}

// Çekmece açıkken arka plan klavye ve ekran okuyucu için devre dışı (inert); kapanınca odak açan öğeye döner
let detailOpener = null, detailSeq = 0, detailCve = null;   // detailCve: çekmecede açık kayıt
function setBackgroundInert(on) {
  for (const el of document.body.children) {
    if (!["drawer", "backdrop", "toast"].includes(el.id) && el.tagName !== "SCRIPT") el.inert = on;
  }
}
// Yüklenirken ve hata durumunda da kapatılabilsin: telefonda çekmece tüm ekranı kaplar, Esc ve arka plan yoktur
function detailMessage(cve, html) {
  document.getElementById("drawer").innerHTML = `<div class="dhead"><div><h2 id="dcve">${esc(cve)}</h2></div>${headButtons()}</div>
    <div class="dbody" role="status">${html}</div>`;
  bindHead();
}
const headButtons = () => `<span class="dnav">
      <button id="prevCve" title="Listedeki önceki kayıt (←)" aria-label="Önceki kayıt">‹</button>
      <button id="nextCve" title="Listedeki sonraki kayıt (→)" aria-label="Sonraki kayıt">›</button>
      <button class="close" id="close" title="Kapat (Esc)" aria-label="Kapat">✕</button></span>`;
let stepping = false, stepFocus = null;   // stepFocus: basılan gezinme düğmesi; yeni kayıt çizilince odak onda kalır
function bindHead() {
  document.getElementById("close").onclick = closeDetail;
  document.getElementById("prevCve").onclick = () => { stepFocus = "prevCve"; stepDetail(-1); };
  document.getElementById("nextCve").onclick = () => { stepFocus = "nextCve"; stepDetail(1); };
  updateNav();
  const kept = stepFocus && document.getElementById(stepFocus);
  (kept && !kept.disabled ? kept : document.getElementById("close")).focus({ preventScroll: true });
}
// Açık kaydın listedeki komşusu: { cve } bu sayfada, { page } komşu sayfada; yoksa null (listede olmayan kaydın komşusu da yoktur)
function neighbour(dir) {
  const cves = [...document.querySelectorAll("#rows tr[data-cve]")].map(tr => tr.dataset.cve), i = cves.indexOf(detailCve);
  if (i < 0) return null;
  if (cves[i + dir]) return { cve: cves[i + dir] };
  const page = offset + dir * PAGE;
  return page >= 0 && page < shownTotal ? { page } : null;
}
function updateNav() {
  for (const [id, dir] of [["prevCve", -1], ["nextCve", 1]]) {
    const b = document.getElementById(id);
    if (b) b.disabled = !neighbour(dir);
  }
}
async function stepDetail(dir) {
  const to = detailCve && !stepping && neighbour(dir), from = detailCve;
  if (!to) return;
  if (!to.cve) {   // sayfanın ucu: komşu sayfa yüklenir, kayıt onun başından ya da sonundan açılır
    const back = offset;
    stepping = true;
    offset = to.page;
    try { await loadList(); } finally { stepping = false; }
    const cves = [...document.querySelectorAll("#rows tr[data-cve]")].map(tr => tr.dataset.cve);
    if (detailCve !== from) return;            // beklerken kapatıldı ya da başka kayıt açıldı
    if (shownQuery === null || !cves.length || cves.includes(from)) { offset = back; updateNav(); return toast("Komşu sayfa alınamadı"); }
    to.cve = dir > 0 ? cves[0] : cves[cves.length - 1];
  }
  // Geçmişe yeni adım eklenmez: geri tuşu ve kapatma tek seferde listeye döner
  const url = new URL(location.href);
  url.searchParams.set("cve", to.cve);
  history.replaceState(history.state, "", url.href);
  openDetail(to.cve);
  const row = document.querySelector(`#rows tr[data-cve="${CSS.escape(to.cve)}"]`);
  row?.scrollIntoView({ block: "nearest" });
  detailOpener = row?.querySelector("a.cvelink") || null;   // kapanınca odak son bakılan satırda
}
async function openDetail(cve) {
  const dr = document.getElementById("drawer"), seq = ++detailSeq;
  if (!dr.contains(document.activeElement) && document.activeElement !== document.body) detailOpener = document.activeElement;
  dr.inert = false;
  setBackgroundInert(true);
  detailMessage(cve, '<span class="sub">Yükleniyor…</span>');
  dr.classList.add("open");
  dr.setAttribute("aria-hidden", "false");
  document.getElementById("backdrop").classList.add("show");
  markRow(detailCve = cve);
  updateNav();
  try {
    const v = await getJSON("/api/vulns/" + encodeURIComponent(cve));
    if (seq === detailSeq) renderDetail(dr, v);
  } catch (e) {
    if (seq !== detailSeq) return;
    if (String(e.message).startsWith("404")) {
      detailMessage(cve, "Bu CVE Heimdal'da bulunamadı. Numarayı kontrol edin; yeni yayınlandıysa sonraki taramalarda eklenebilir.");
    } else {
      detailMessage(cve, `<p>Ayrıntılar alınamadı: ${esc(errorText(e))}</p><button id="retry">Tekrar dene</button>`);
      document.getElementById("retry").onclick = () => openDetail(cve);
    }
  }
}
function renderDetail(dr, v) {
  const evItem = e => `<li><div class="evl"><span class="badge b-${e.confidence === "high" ? esc(e.kind) : "low"}" title="${esc(srcName(e.source))}">${esc(SRC[e.source] || e.source)}${e.more?.length ? `<span class="n">×${e.more.length + 1}</span>` : ""}</span>
      ${extLink(e.url, esc(e.detail || e.url))}</div>
      <div class="sub">${e.source_date && e.source_date !== e.first_seen.slice(0, 10)
        ? `<span title="Kaynağın iddiayı yayımladığı gün (bildirim tazeliği, exploit hızı ve KEV karşılaştırmasında bu kullanılır)">kaynak tarihi: ${esc(day(e.source_date))}</span> · Heimdal gördü: ${esc(day(e.first_seen))}`
        : `Heimdal gördü: ${esc(day(e.first_seen))}${e.source_date ? "" : ' <span title="Kaynak tarih vermiyor">(kaynak tarihi yok)</span>'}`}${e.confidence !== "high" ? ` · düşük güven${e.low_reason ? `: ${esc(e.low_reason)}` : ""}` : ""}${e.unanalyzed
        ? ` · <span class="unanalyzed" title="Sahte PoC depoları arka kapı veya bilgi çalan zararlı içerebilir">⚠ henüz güven analizi yapılmadı — kodu incelemeden çalıştırmayın</span>` : ""}${e.more?.length
        ? ` · diğer bağlantılar: ${e.more.map((u, i) => extLink(u, i + 2)).join(" ")}` : ""}</div></li>`;
  // Aynı kaynak + aynı açıklama (ör. aynı Apple notu iOS/macOS/tvOS bültenlerinde) tek satırda, diğer linkler numaralı
  const grouped = [];
  const byKey = new Map();
  for (const e of v.evidence) {
    const k = `${e.source}|${e.confidence}|${e.low_reason}|${e.detail || ""}`;
    const g = e.detail && byKey.get(k);
    if (g) {
      g.more.push(e.url);
      if (e.source_date && (!g.source_date || e.source_date < g.source_date)) g.source_date = e.source_date;
    }
    else { const x = { ...e, more: [] }; byKey.set(k, x); grouped.push(x); }
  }
  const hi = grouped.filter(e => e.confidence === "high"), lo = grouped.filter(e => e.confidence !== "high");
  // Aktif sömürünün kaç bağımsız kuruma dayandığı (aynı kurumun kayıtları, ör. CISA KEV + SSVC, tek kurum);
  // tek kuruma dayanıyorsa uyar, kaynak bir metin sınıflandırmasıysa (vendor/CERT metni) cümleyi kontrol ettir
  const activeSrc = [...new Set(hi.filter(e => e.kind === "active").map(e => e.source))];
  const groups = v.independent_groups || [];
  const singleNote = v.e_level === 3 && groups.length === 1
    ? `<div class="warnbox">Aktif sömürü kanıtı tek kuruma dayanıyor: <b>${esc(groups[0])}</b>${activeSrc.length > 1
        ? ` (${activeSrc.map(x => esc(srcName(x))).join(", ")} aynı kurumun kayıtları veya toplayıcı kaynaklar)` : ""}. Başka bir kurum henüz doğrulamadı.${
        activeSrc.length === 1 && TEXT_SOURCES.has(activeSrc[0]) ? " Bu kanıt bülten metninin otomatik sınıflandırılmasına dayanır; aşağıdaki kaynak cümlesini kontrol edin." : ""}${
        v.e3_basis ? ` <b>${esc(v.e3_basis)}</b> bir toplayıcıdır: kamuya açık sömürü raporlarını toplar ve CISA'dan daha geniş bir kriterle listeler. Atıf yaptığı kaynağı aşağıdaki bağlantıdan kontrol edin.` : ""}</div>`
    : "";
  const ctx = v.context || [];
  const denials = ctx.filter(c => c.kind === "denial" || c.kind === "correction");
  const disputing = denials.filter(c => c.contradicts), others = denials.filter(c => !c.contradicts);
  const conflictNote = v.conflict
    ? `<div class="warnbox">⚖ <b>Çelişkili kanıt.</b> Aktif sömürü kanıtı varken resmî bir kaynak ${disputing[0]?.kind === "correction"
        ? "sömürü raporlarının yanlış olduğunu açıkladı" : "sonradan sömürüden haberdar olmadığını bildirdi"}:
        <ul class="lst">${disputing.map(c => `<li><span class="badge b-conflict">${esc(SRC[c.source] || c.source)}</span>
          ${extLink(c.url, esc(c.value))}
          <div class="sub">${c.kind === "correction" ? "düzeltme" : "yalanlama"} · ${esc(day(c.source_date || c.seen_at))}</div></li>`).join("")}</ul>
        Seviye değişmedi; iki tarafın kaynağını karşılaştırın.</div>`
    : "";
  // Çelişki oluşturmayan beyanlar: sömürü başlamadan önceki "henüz sömürü yok", başka üreticinin beyanı
  const priorDenials = others.length
    ? `<dt>Resmî beyan</dt><dd>${others.map(c => `<div>${extLink(c.url, esc(srcName(c.source)))}: <span class="sub">${esc(c.value)} · ${esc(day(c.source_date || c.seen_at))}</span></div>`).join("")}</dd>`
    : "";
  const groupsRow = v.e_level === 3 && groups.length
    ? `<dt>Bağımsız kurum</dt><dd><b>${groups.length}</b> bağımsız kurum: ${groups.map(esc).join(", ")}
        <div class="sub">Aynı kurumun kayıtları (ör. CISA KEV ve SSVC) tek kurum sayılır; VulnCheck KEV ve CIRCL gibi toplayıcılar yalnızca başka kurum yoksa sayılır.</div></dd>`
    : "";
  const cweRow = v.cwe
    ? `<dt>Zafiyet türü</dt><dd><a href="https://cwe.mitre.org/data/definitions/${esc(v.cwe.slice(4))}.html" target="_blank" rel="noopener">${esc(v.cwe)}</a>${v.cwe_name ? ` · ${esc(v.cwe_name)}` : ""}${v.cwe_type_label ? ` <span class="badge">${esc(v.cwe_type_label)}</span>` : ""}</dd>`
    : "";
  const fixedRow = fixedVersionsRow(v.fixed_versions);
  const patchRow = patchStatusRow(ctx);
  const zdi = ctx.filter(c => c.kind === "zdi" || c.kind === "zdi_0day");
  const zdiRow = zdi.length
    ? `<dt>ZDI</dt><dd>${zdi.map(c => `<div>${c.kind === "zdi_0day" ? '<span class="badge b-warn" title="Üretici yama yayımlamadan açıklandı; sonradan yamalanmış olabilir">⏳ yamasız açıklandı</span> ' : ""}${extLink(c.url, esc(c.value))} <span class="sub">· ${esc(day(c.source_date || c.seen_at))}</span></div>`).join("")}</dd>`
    : "";
  const workarounds = ctx.filter(c => c.kind === "workaround");
  const workaroundSection = workarounds.length
    ? `<h3 id="secFix" tabindex="-1">Geçici çözüm / azaltım</h3><ul class="lst">${workarounds.map(c => `<li><span class="badge">${esc(SRC[c.source] || DISTRO[c.source] || c.source)}</span>
        ${esc(c.value)} ${extLink(c.url, "kaynak ↗")}</li>`).join("")}</ul>
        <div class="sub">Üreticinin yayımladığı geçici önlem; kalıcı çözüm yamadır.</div>`
    : "";
  const strong = hi.sort((a, b) => (KIND_ORDER[a.kind] ?? 2) - (KIND_ORDER[b.kind] ?? 2)
      || srcRank(a.source) - srcRank(b.source)).map(evItem);
  const ev = firstFew(strong, "kanıt")
    + (lo.length ? `<li><details class="more"><summary>${fmt(lo.reduce((n, e) => n + 1 + e.more.length, 0))} düşük güvenli kanıt (haber, topluluk, aktarım, şüpheli PoC · seviyeyi yükseltmez)</summary>
        <ul class="lst">${lo.map(evItem).join("")}</ul></details></li>` : "");
  const aff = v.affected.map(a => {
    const vers = JSON.parse(a.versions || "[]").map(x => {
      const range = [x.version !== "n/a" && x.version, x.lessThan && "< " + x.lessThan, x.lessThanOrEqual && "≤ " + x.lessThanOrEqual].filter(Boolean);
      return range.length ? [...range, x.status].filter(Boolean).join(" ") : "";
    }).filter(Boolean).join("; ");
    return `<li class="aff">${esc(productText(a) || "Ürün adı verilmemiş")}${vers ? `<div class="sub">${esc(vers)}</div>` : ""}</li>`;
  });
  const affRest = aff.length - AFFECTED_SHOWN;
  const affected = `<ul class="lst">${aff.slice(0, AFFECTED_SHOWN).join("") || "<li class='sub'>–</li>"}</ul>${affRest > 0
    ? `<details class="more"><summary>${fmt(affRest)} ürün daha</summary><ul class="lst">${aff.slice(AFFECTED_SHOWN).join("")}</ul></details>` : ""}`;
  const timeline = [
    v.published && ["CVE kaydı yayınlandı", v.published, ""],
    earlyDisclosure(v) && ["İlk kamuya açıklama (üretici bülteni / yama)", v.disclosed_at, ""],
    v.kev_date && ["KEV'e eklendi", v.kev_date, "up"],
    ...denials.map(c => [`${c.kind === "correction" ? "Resmî düzeltme" : "Resmî beyan: sömürüden haberdar değil"} · ${srcName(c.source)}`,
      c.source_date || c.seen_at, ""]),
    ...v.events.map(e => {
      const by = e.source ? ` · ${srcName(e.source)}` : "";
      if (e.kind === "trend") return ["🔥 Gündeme girdi", e.at, "up"];
      if (e.kind === "conflict") return [`⚖ Çelişki: resmî kaynak sömürüyü reddetti veya düzeltti${by}`, e.at, "down"];
      if (e.kind === "drop") return [`Seviye düştü: E${e.old_level} → E${e.new_level}${by} (${e.reclassified ? "Exploit-DB kaydı artık silahlanmış exploit değil, public PoC sayılıyor"
        : "kanıt kaldırıldı, güveni düşürüldü ya da türü değişti"})`, e.at, "down"];
      if (e.kind === "late") return [`Seviye E${e.old_level} → E${e.new_level}${by} (tetikleyen kanıt 30 günden eski tarihli; yeni bir gelişme olmadığı için bildirilmedi)`, e.at, "up"];
      if (e.kind === "restore") return [`Seviye geri yükseldi: E${e.old_level} → E${e.new_level}${by} (önceki 14 günde zaten bu seviyede olduğu için bildirilmedi)`, e.at, "up"];
      return [`Seviye E${e.old_level} → E${e.new_level}${by}`, e.at, "up"];
    }),
  ].filter(Boolean).sort((a, b) => timeKey(a[1]).localeCompare(timeKey(b[1])));
  const poc = pocSection(v), signals = signalSection(v);
  const sections = [["secEvidence", "Kanıtlar"], workaroundSection && ["secFix", "Geçici çözüm"], poc && ["secPoc", "PoC"], signals && ["secSignals", "Topluluk"],
    ["secTime", "Zaman çizelgesi"], ["secLinks", "Bağlantılar"], ["secAffected", "Etkilenen ürünler"]].filter(Boolean);
  dr.innerHTML = `<div class="dhead">
      <span class="lvl l${v.e_level}">E${v.e_level}</span>
      <div><h2 id="dcve">${esc(v.cve_id)}</h2><div class="sub">${esc(v.level_label)}</div></div>
      ${headButtons()}
      <div class="dtools">
        <nav class="dsecs" aria-label="Bölümler">${sections.map(([id, label]) => `<button data-sec="${id}">${label}</button>`).join("")}</nav>
        <details class="dd" id="copyDD"><summary>Kopyala <span class="car">▼</span></summary><div>
          <button data-copy="cve">CVE numarası</button><button data-copy="link">Bağlantı</button><button data-copy="text">Kısa özet</button></div></details>
      </div>
    </div>
    <div class="dbody">
      ${v.record_status === "rejected" ? `<div class="warnbox">⛔ Bu CVE, CVE Program tarafından geri çekildi (REJECTED).
        Listede, sayılarda ve bildirimlerde gösterilmez; kanıtlar kaynaklardan geldiği gibi aşağıda duruyor.</div>` : ""}
      ${v.record_status === "missing" ? `<div class="warnbox">👻 CVE Program'da bu ID için kayıt bulunamadı. Henüz yayınlanmamış (RESERVED)
        ya da kaynaktaki hatalı bir ID olabilir; haftada bir yeniden kontrol edilir. Kanıtlar kaynaklardan geldiği gibi gösterilir.</div>` : ""}
      ${v.title && v.record_status !== "rejected" ? `<p class="dtitle">${esc(v.title)}</p>` : ""}
      ${v.description ? `<p class="desc">${esc(v.description)}</p>` : ""}
      <div class="facts">
        <div class="fact"><small>EPSS</small><b>${pct(v.epss)}</b><div class="sub">${v.epss_pct != null ? "yüzdelik " + pct(v.epss_pct) : "&nbsp;"}</div></div>
        <div class="fact"><small>CVSS</small><b><span class="cvss ${sev(v.cvss)}">${esc(v.cvss ?? "–")}</span></b>${v.cvss != null && cvssVersion(v.cvss_vector) ? `<div class="sub">v${cvssVersion(v.cvss_vector)}</div>` : ""}</div>
        <div class="fact"><small>KEV</small><b>${esc(v.kev_date ? day(v.kev_date) : "–")}</b>${v.kev_due ? `<div class="sub" title="CISA'nın federal kurumlara verdiği yama son tarihi">yama son tarihi ${esc(day(v.kev_due))} · ${dueIn(v) < 0 ? `${-dueIn(v)} gün geçti` : dueIn(v) === 0 ? "bugün son gün" : `${dueIn(v)} gün kaldı`}</div>` : ""}${v.ransomware ? '<div><span class="badge b-ransom">Ransomware</span></div>' : ""}</div>
        <div class="fact"><small title="CVE kaydının CVE Program'da yayımlandığı gün">CVE kaydı</small><b>${esc(day(v.published).split(" ")[0])}</b>${earlyDisclosure(v) ? `<div class="sub" title="Üretici bülteni, ZDI veya Project Zero yaması CVE kaydından önce; exploit hızı buna göre ölçülür">ilk açıklama ${esc(day(v.disclosed_at))}</div>` : ""}</div>
      </div>
      <dl>
        <dt>Ürün</dt><dd>${esc(productText(v) || "–")}</dd>
        <dt>Erişim</dt><dd>${v.exposure ? `${expoBadge(v.exposure)} <b>${EXPO[v.exposure].label}</b><div class="sub">${esc(v.exposure_reason || "")}</div>`
          : '<span class="sub">İnternetten doğrudan sömürülebilir görünmüyor veya bilinmiyor (iç ağ, yerel, kullanıcı etkileşimi ya da yüksek yetki gerekir; CVSS vektörü yoksa bilinmez)</span>'}</dd>
        <dt>CVSS vektörü</dt><dd class="mono sub">${esc(v.cvss_vector || "–")}</dd>
        ${cweRow}${groupsRow}${priorDenials}${fixedRow}${patchRow}${zdiRow}
        <dt>Exploit hızı</dt><dd>${speedText(v) || '<span class="sub">ölçülecek exploit veya sömürü kanıtı yok</span>'}</dd>
        <dt>SSVC</dt><dd>Exploitation: ${esc(v.ssvc_exploitation || "–")} · Automatable: ${esc(v.ssvc_automatable || "–")} · Impact: ${esc(v.ssvc_impact || "–")}</dd>
      </dl>
      ${conflictNote}${singleNote}
      <h3 id="secEvidence" tabindex="-1">Kanıtlar · <a href="/nasil.html?cve=${encodeURIComponent(v.cve_id)}#inceleyici" style="text-transform:none;letter-spacing:0">Bu karar nasıl verildi? →</a></h3><ul class="lst">${ev || "<li class='sub'>Kanıt yok</li>"}</ul>
      ${workaroundSection}
      ${poc}
      ${signals}
      <h3 id="secTime" tabindex="-1">Zaman çizelgesi</h3><ul class="timeline">${timeline.map(([t, d, c]) => `<li class="${c}">${esc(t)} <span class="sub">· ${esc(day(d))}</span></li>`).join("")}</ul>
      <h3 id="secLinks" tabindex="-1">Bağlantılar</h3><div class="links">
        <a href="https://www.cve.org/CVERecord?id=${esc(v.cve_id)}" target="_blank" rel="noopener">cve.org ↗</a>
        <a href="https://nvd.nist.gov/vuln/detail/${esc(v.cve_id)}" target="_blank" rel="noopener">NVD ↗</a>
        <a href="https://euvd.enisa.europa.eu/search?search=${esc(v.cve_id)}" target="_blank" rel="noopener">ENISA EUVD ↗</a>
      </div>
      <h3 id="secAffected" tabindex="-1">Etkilenen ürünler${aff.length > 1 ? ` (${fmt(aff.length)})` : ""}</h3>${affected}
    </div>`;
  bindHead();
  document.getElementById("copyDD").onclick = e => {
    const what = e.target.closest("[data-copy]")?.dataset.copy;
    if (!what) return;
    document.getElementById("copyDD").open = false;
    copyText({ cve: v.cve_id, link: cveLink(v), text: shareText(v) }[what]);
  };
}
const AFFECTED_SHOWN = 20;   // çekmecede açık gelen etkilenen ürün
const LIST_SHOWN = 5;        // çekmecede açık gelen kanıt ve PoC deposu
// Liste öğeleri: ilk LIST_SHOWN açık, kalanı tek düğmenin altında. note: gizli kalan önemli bilgi (ör. şüpheli depo sayısı)
function firstFew(items, what, note = "") {
  const rest = items.slice(LIST_SHOWN);
  return items.slice(0, LIST_SHOWN).join("") + (rest.length
    ? `<li><details class="more"><summary>Tümünü göster: ${fmt(rest.length)} ${what} daha${note}</summary><ul class="lst">${rest.join("")}</ul></details></li>` : "");
}

const cveLink = v => `${location.origin}/?cve=${encodeURIComponent(v.cve_id)}`;
// Mesaja ya da kayda yapıştırılacak düz metin: yalnızca ayrıntıda da yazan bilgiler
function shareText(v) {
  const product = productText(v), groups = v.e_level === 3 ? v.independent_groups || [] : [];
  const facts = [
    v.cvss != null && `CVSS ${v.cvss}`, v.epss != null && `EPSS ${pct(v.epss)}`,
    v.kev_date && `KEV'e eklenme ${day(v.kev_date)}${v.kev_due ? `, yama son tarihi ${day(v.kev_due)}` : ""}`,
    v.ransomware && "ransomware'de kullanılmış",
    v.exposure === "open" && "internetten sömürülebilir, giriş gerekmez", v.exposure === "account" && "internetten sömürülebilir, hesap gerekir",
  ].filter(Boolean).join(" · ");
  return [
    `${v.cve_id} · E${v.e_level} ${v.level_label}`,
    v.record_status === "rejected" && "Bu CVE geri çekildi (REJECTED).",
    v.record_status === "missing" && "CVE Program'da bu numara için kayıt yok.",
    v.record_status !== "rejected" && [product, v.title].filter(Boolean).join(": "),
    facts,
    groups.length && `Aktif sömürü kanıtı: ${groups.join(", ")}`,
    v.conflict && "Çelişkili kanıt: resmî bir kaynak sömürüyü reddetti veya raporları düzeltti.",
    cveLink(v),
  ].filter(Boolean).join("\n");
}
// Pano API'si yalnızca https'te ve localhost'ta vardır; yerel ağdan http ile açılan sayfada eski yöntem kullanılır
async function copyText(text) {
  let ok = true;
  try { await navigator.clipboard.writeText(text); } catch {
    const box = Object.assign(document.createElement("textarea"), { value: text });
    document.getElementById("drawer").append(box);   // arka plan inert: kutu çekmecede olmalı
    box.select();
    try { ok = document.execCommand("copy"); } catch { ok = false; }
    box.remove();
  }
  document.querySelector("#copyDD summary")?.focus({ preventScroll: true });
  toast(ok ? "Kopyalandı" : "Kopyalanamadı; tarayıcı panoya izin vermedi");
}
// "CVSS:4.0/AV:N/…" -> "v4.0"; sürüm 2 vektörünün öneki yoktur
const cvssVersion = vector => /^CVSS:(\d\.\d)\//.exec(vector || "")?.[1] || (/^AV:.*\bAu:/.test(vector || "") ? "2.0" : "");
// Öğenin (listeden kaldırılmış olsa da) bulunduğu satırın CVE'si
const cveOf = node => node?.closest?.("tr[data-cve]")?.dataset.cve;
// Satır listeden çıktıysa odak tabloda kalır; yoksa sayfanın başına düşerdi
function focusRow(cve) {
  if (!cve) return;
  const link = document.querySelector(`#rows tr[data-cve="${CSS.escape(cve)}"] a.cvelink`);
  (link || document.getElementById("vulnTable")).focus({ preventScroll: true });
}
function markRow(cve) {
  document.querySelectorAll("#rows tr.sel").forEach(t => t.classList.remove("sel"));
  if (cve) document.querySelector(`#rows tr[data-cve="${CSS.escape(cve)}"]`)?.classList.add("sel");
}

// Düzeltildiği sürüm: dal yazılıysa sürüm yalnızca o dal içindir (14.1 dalı: 43.56)
function fixedVersionsRow(f) {
  const items = f?.items || [];
  if (!items.length) return "";
  const lines = items.map(i => {
    const name = [i.vendor, i.product].filter(x => x && x !== "n/a").join(" · ") || "–";
    const versions = i.versions.map(x => `${x.branch ? esc(x.branch) + (x.branch.endsWith(" öncesi") ? ": " : " dalı: ") : ""}<b>${esc(x.fixed)}</b>`).join(", ");
    return `<div>${esc(name)}: ${versions}${i.highest_only ? "*" : ""}${i.more ? ` <span class="sub">+${esc(i.more)} sürüm</span>` : ""}</div>`;
  }).join("");
  const note = items.some(i => i.versions.length > 1)
    ? "Kendi sürüm dalınız için geçerlidir; üretici bülteniyle doğrulayın" : "CVE kaydındaki sürüm aralığından";
  return `<dt>Düzeltildiği sürüm</dt><dd>${lines}${f.more_products ? `<div class="sub">+${esc(f.more_products)} ürün</div>` : ""}
        ${items.some(i => i.highest_only) ? '<div class="sub">* En yüksek dalın düzeltmesi; eski dallar için üretici bültenine bakın</div>' : ""}
        <div class="sub">${note}</div></dd>`;
}

// Linux yama durumu: [etiket, renk, açıklama]
const PATCH = {
  fixed: ["düzeltildi", "b-ok"],
  fixed_except_eol: ["düzeltildi · düzeltme almayacak sürümler hariç", "b-ok", "Kalan ürünler düzeltme almayacak: destek dışı ya da dağıtım düzeltmeyeceğini bildirdi"],
  partial: ["kısmen düzeltildi", "b-warn", "Bazı paket ya da sürümlerde düzeltme bekleniyor veya yalnız Ubuntu Pro abonelerine açık"],
  pending: ["yama bekliyor", "b-warn"],
  wont_fix: ["düzeltilmeyecek", "b-weaponized", "Dağıtım etkilenen ürünlerini düzeltmeyecek"],
  investigating: ["inceleniyor", "", "Dağıtım etkilenip etkilenmediğini inceliyor"],
  not_affected: ["etkilenmiyor", ""],
  no_record: ["kayıt yok", "b-low"],
};
const DISTRO = { redhat: "Red Hat", ubuntu: "Ubuntu", debian: "Debian" };
function patchStatusRow(ctx) {
  const patches = ctx.filter(c => c.kind === "patch_status");
  // Üç dağıtımda da kaydı olmayan (Linux dışı ürünler) CVE'lerde satır gösterilmez
  if (patches.every(c => String(c.value || "").startsWith("no_record"))) return "";
  const cells = Object.keys(DISTRO).map(d => {
    const c = patches.find(x => x.source === d);
    if (!c) return `${DISTRO[d]} <span class="badge b-low" title="Dağıtımın yanıtı okunamadı ya da belgesi çok büyük">okunamadı</span>`;
    const [st, extra] = String(c.value || "").split(" · ");
    // Tanınmayan durum (yeni sürümün yazdığı) olduğu gibi gösterilir
    const [label, cls, title] = Object.hasOwn(PATCH, st) ? PATCH[st] : [st || "bilinmiyor", ""];
    return `${extLink(c.url, DISTRO[d], "son kontrol: " + day(c.seen_at))}
      <span class="badge ${cls}"${title ? ` title="${esc(title)}"` : ""}>${esc(label)}${extra ? " · " + esc(extra) : ""}</span>`;
  });
  return `<dt>Linux yama durumu</dt><dd>${cells.join(" ")}<div class="sub">son kontrol: ${esc(day(patches.map(c => c.seen_at).sort().pop()))}</div></dd>`;
}
function pocSection(v) {
  if (!v.poc_repos.length) return "";
  const isBad = r => r.verdict === "supheli" || r.verdict === "kaldirilmis";
  const bad = v.poc_repos.filter(isBad).length;
  const items = v.poc_repos.map(r => {
    const [label, cls] = VERDICT[r.verdict] || [r.verdict, ""];
    return `<li><span class="badge ${cls}">${esc(label)}</span>
      ${extLink(r.url, esc(r.url.replace("https://github.com/", "")))}
      <span class="sub">${r.stars != null ? `★ ${fmt(r.stars)} · ` : ""}analiz: ${esc(day(r.analyzed_at))}</span>
      ${r.reasons.length ? `<ul class="reasons">${r.reasons.map(x => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}
      ${r.error ? `<div class="sub">Analiz hatası: ${esc(r.error)}</div>` : ""}</li>`;
  });
  const hiddenBad = v.poc_repos.slice(LIST_SHOWN).filter(isBad).length;
  return `<h3 id="secPoc" tabindex="-1">PoC depoları · güven analizi</h3>
    ${bad ? `<div class="warnbox">⚠ ${bad} depo şüpheli veya kaldırılmış. Bu depolara dayanan kanıtlar seviyeyi yükseltmez.
      Sahte PoC'ler arka kapı veya bilgi çalan zararlı içerebilir: kodu incelemeden ve izole bir ortam dışında çalıştırmayın.</div>` : ""}
    <ul class="lst">${firstFew(items, "depo", hiddenBad ? ` (${fmt(hiddenBad)} şüpheli veya kaldırılmış)` : "")}</ul>
    <div class="sub">Analiz edilmemiş PoC depoları kuyrukta (GitHub API limitine bağlı).</div>`;
}

const hostOf = u => /^https?:\/\/([^/?#]+)/i.exec(u)?.[1] || u;
function signalSection(v) {
  const c = v.sightings.counts;
  const hypeFresh = v.hype_at && Date.now() - Date.parse(v.hype_at) < 48 * 3600e3 && v.hype != null;
  if (!Object.keys(c).length && !v.seen_7d && !hypeFresh) return "";
  const recent = v.sightings.recent_seen.map(r =>
    `<li>${extLink(r.source, esc(hostOf(r.source)))}
     <span class="sub">${esc(day(r.ts))}${r.automated ? " · otomatik hesap" : ""}</span></li>`).join("");
  const auto = v.sightings.auto_7d || 0;
  return `<h3 id="secSignals" tabindex="-1">Topluluk sinyalleri</h3>
    <dl>
      ${hypeFresh ? `<dt>Sosyal gündem</dt><dd><span class="badge b-trend">📣 hype ${esc(v.hype)}</span> · gündem sırası #${esc(v.hype_rank)}
        · <a href="https://cvemon.intruder.io/cves/${encodeURIComponent(v.cve_id)}" target="_blank" rel="noopener noreferrer">Intruder cvemon ↗</a>
        <div class="sub">X dahil sosyal medyada son 24 saatin en çok konuşulan 10 CVE'si arasında (son: ${esc(day(v.hype_at))}). Seviyeyi etkilemez.</div></dd>` : ""}
      <dt>Bahsetmeler</dt><dd><span class="sub">Mastodon, Bluesky, Telegram (CIRCL) ve Hacker News</span><br>Bahseden kişi — 24 saat: ${fmt(v.seen_24h)} · 7 gün: ${fmt(v.seen_7d)}
        <div class="sub">Otomatik CVE hesapları (ayda 50+ farklı CVE paylaşan botlar, yayın siteleri) sayılmaz${auto ? `; 7 günde ayrıca ${fmt(auto)} otomatik paylaşım` : ""}. Son 90 günde toplam ${fmt(c.seen || 0)} bahsetme.</div>
        ${v.trending_at ? ` · <span class="badge b-trend">🔥 gündeme girdi ${esc(day(v.trending_at))}</span>` : ""}</dd>
      <dt>Sömürü bildirimi</dt><dd>${fmt(c.exploited || 0)}</dd>
      <dt>PoC bildirimi</dt><dd>${fmt(c["published-proof-of-concept"] || 0)}</dd>
    </dl>
    ${recent ? `<div class="sub" style="margin-top:10px">Son bahsetmeler</div><ul class="lst">${recent}</ul>` : ""}`;
}

function hideDetail() {
  const dr = document.getElementById("drawer");
  if (!dr.classList.contains("open")) return;
  detailSeq++;   // yoldaki yanıt kapalı çekmeceyi doldurmasın
  dr.classList.remove("open");
  dr.setAttribute("aria-hidden", "true");
  dr.inert = true;
  setBackgroundInert(false);
  if (detailOpener?.isConnected) detailOpener.focus({ preventScroll: true });
  else focusRow(cveOf(detailOpener));   // çekmece açıkken liste yenilendi: aynı CVE'nin yeni satırı
  detailOpener = null;
  document.getElementById("backdrop").classList.remove("show");
  markRow(detailCve = null);
  stepFocus = null;
}
// Açık kayıt adreste ?cve= ile durur. Listeden açılan kayıt geçmişe eklenir (geri tuşu kapatır); doğrudan bağlantıyla
// açılanda kapatınca adrese listenin filtreleri yazılır (kayıtlı filtreler açılışta adrese eklenmemişti).
function closeDetail() {
  if (!document.getElementById("drawer").classList.contains("open")) return;
  hideDetail();
  if (history.state?.drawer) return history.back();
  history.replaceState(null, "", pageUrl());
}

document.getElementById("q").addEventListener("input", e => {
  stopTyping("q");
  typing.q = true;
  typeTimer.q = setTimeout(() => patch({ q: e.target.value.trim() }), 300);
});
document.getElementById("vendor").addEventListener("input", e => {
  stopTyping("vendor");
  typing.vendor = true;
  const v = e.target.value.trim(), seq = vendorSeq;
  typeTimer.vendor = setTimeout(async () => {
    const list = await getJSON("/api/facets/vendors?q=" + encodeURIComponent(v)).catch(() => []);
    if (seq !== vendorSeq) return;
    document.getElementById("vendorList").innerHTML = list.map(x => `<option value="${esc(x.vendor)}">${fmt(x.count)} kayıt</option>`).join("");
    // Listeden tam eşleşme seçildiyse veya alan temizlendiyse filtrele
    if (!v || list.some(x => x.vendor.toLowerCase() === v.toLowerCase())) patch({ vendor: v });
  }, 250);
});
// Yazma bitti (Enter ya da alandan çıkış): adı sunucu tanıyorsa uygulanır ("Cisco Systems, Inc." gibi başka yazımlar da),
// tanımıyorsa süzgeç değişmez ve benzer adlar önerilir. Sunucuya sorulamadıysa uygulanır; hatayı liste gösterir.
document.getElementById("vendor").addEventListener("change", async e => {
  const v = e.target.value.trim();
  if (!typing.vendor) return;
  if (v === state.vendor) return stopTyping("vendor");
  if (!v) return patch({ vendor: "" });
  clearTimeout(typeTimer.vendor);
  const seq = ++vendorSeq;
  const query = new URLSearchParams({ vendor: v, levels: "3,2,1,0", include_missing: "1", limit: "1" });
  const d = await getJSON("/api/vulns?" + query).catch(() => null);
  if (seq !== vendorSeq) return;
  if (!d || d.total) return patch({ vendor: v });
  const hint = document.getElementById("vendorHint");
  hint.innerHTML = `“${esc(v)}” adlı vendor bulunamadı, filtre uygulanmadı.${d.suggestions.length ? " " + suggestText(d.suggestions) : ""}`;
  hint.hidden = false;
});
document.getElementById("vendorHint").addEventListener("click", e => {
  const b = e.target.closest("[data-vendor]");
  if (b) patch({ vendor: b.dataset.vendor });
});
for (const k of ["date_field", "days", "kev", "poc", "kev_due", "fast", "exposure", "cwe_type", "sort"]) {
  document.getElementById(k).addEventListener("change", e => patch({ [k]: e.target.value }));
}
for (const k of BOOL_KEYS) {
  document.getElementById(k).addEventListener("change", e => patch({ [k]: e.target.checked }));
}
document.getElementById("filterBtn").addEventListener("click", e => {
  const open = document.getElementById("filters").classList.toggle("open");
  e.currentTarget.setAttribute("aria-expanded", String(open));
});
document.getElementById("levelChips").addEventListener("click", e => {
  const b = e.target.closest("button[data-level]");
  if (!b) return;
  const l = +b.dataset.level;
  // Alt+tık: yalnızca bu seviye
  const levels = e.altKey ? [l] : state.levels.includes(l) ? state.levels.filter(x => x !== l) : [...state.levels, l];
  if (!levels.length) { toast("En az bir seviye seçili olmalı"); return; }
  patch({ levels });
});
document.getElementById("srcBoxes").addEventListener("change", () => {
  patch({ sources: [...document.querySelectorAll("#srcBoxes input:checked")].map(c => c.value) });
});
document.getElementById("presets").addEventListener("click", e => {
  const b = e.target.closest("button[data-preset]");
  if (b) applyState(applyPreset(state, b.dataset.preset), { keepTyping: true });
});
document.getElementById("activebar").addEventListener("click", e => {
  const c = e.target.closest("[data-clear]"), r = e.target.closest("[data-reset]"), s = e.target.closest("[data-showlevels]");
  if (r) return applyState(structuredClone(DEFAULT_STATE));
  if (s) return patch({ levels: [...state.levels, ...s.dataset.showlevels.split(",").map(Number)] });
  if (!c) return;
  const key = c.dataset.clear;
  patch(key === "days" ? { days: "", date_field: "change" } : { [key]: structuredClone(DEFAULT_STATE[key]) });
});
document.getElementById("stats").addEventListener("click", e => {
  const card = e.target.closest("[data-act]");
  if (!card) return;
  const act = CARD_ACTIONS[card.dataset.act];
  applyState(typeof act === "string" ? presetState(act) : { ...structuredClone(DEFAULT_STATE), ...structuredClone(act) });
  document.getElementById("filtercard").scrollIntoView({ behavior: "smooth", block: "start" });
});
// Açılır panellerin dışına tıklanınca kapat
document.addEventListener("click", e => {
  document.querySelectorAll("details.dd[open]").forEach(d => { if (!d.contains(e.target)) d.open = false; });
});
async function goPage(next) {
  offset = Math.max(0, next);
  await loadList();
  document.getElementById("vulnTable").scrollIntoView({ block: "start" });
}
document.getElementById("prev").onclick = () => goPage(offset - PAGE);
document.getElementById("next").onclick = () => goPage(offset + PAGE);
document.getElementById("backdrop").onclick = closeDetail;
// Bölüm bağlantıları: adrese # yazılmaz, geri tuşu çekmeceyi kapatmayı sürdürür
document.getElementById("drawer").addEventListener("click", e => {
  const id = e.target.closest("[data-sec]")?.dataset.sec, head = id && document.getElementById(id);
  if (!head) return;
  head.scrollIntoView({ block: "start" });
  head.focus({ preventScroll: true });
});
document.getElementById("listWarn").addEventListener("click", e => { if (e.target.closest("[data-retry]")) loadList(); });
document.getElementById("rows").addEventListener("click", e => {
  if (e.target.closest("[data-reset]")) return applyState(structuredClone(DEFAULT_STATE));
  if (e.target.closest("[data-clearfilters]")) return applyState({ ...structuredClone(DEFAULT_STATE), q: state.q });
  if (e.target.closest("[data-retry]")) return loadList();
  const suggested = e.target.closest("[data-vendor]");
  if (suggested) return patch({ vendor: suggested.dataset.vendor });
  const tr = e.target.closest("tr[data-cve]");
  if (!tr) return;
  const a = e.target.closest("a.cvelink");
  // Ctrl/⌘/orta tıklama bağlantıyı yeni sekmede açar; normal tıklama (veya Enter) çekmeceyi açar
  if (a && (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0)) return;
  if (!a && String(getSelection())) return;   // satırdan metin seçiliyor
  e.preventDefault();
  if (!a) tr.querySelector("a.cvelink")?.focus({ preventScroll: true });
  const url = new URL(location.href);
  url.searchParams.set("cve", tr.dataset.cve);
  history.pushState({ drawer: true }, "", url.href);
  openDetail(tr.dataset.cve);
});
addEventListener("popstate", () => {
  const p = new URLSearchParams(location.search), st = norm(paramsToState(p));
  if (!sameState(st, norm(state))) applyState(st, { push: false });
  if (p.get("cve")) openDetail(p.get("cve"));
  else hideDetail();
});
document.addEventListener("keydown", e => {
  const dir = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
  if (dir && detailCve && !e.repeat && !(e.altKey || e.ctrlKey || e.metaKey || e.shiftKey)) return stepDetail(dir);
  if (e.key !== "Escape") return;
  const menu = document.querySelector(detailCve ? "#copyDD[open]" : "details.dd[open]");
  if (!menu) return closeDetail();
  const inside = menu.contains(document.activeElement);
  menu.open = false;
  if (inside) menu.querySelector("summary").focus();
});

function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.style.display = "block";
  clearTimeout(t._h);
  t._h = setTimeout(() => (t.style.display = "none"), 4000);
}
const time = s => s ? new Date(s).toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit" }) : "–";
const ago = s => {
  if (!s) return "hiç";
  const m = Math.round((Date.now() - new Date(s)) / 60000);
  return m < 1 ? "az önce" : m < 60 ? `${m} dk önce` : m < 1440 ? `${Math.round(m / 60)} sa önce` : `${Math.round(m / 1440)} gün önce`;
};

// ---- Kaynaklar ----
async function loadSources() {
  let list;
  try { list = await getJSON("/api/sources"); } catch { return; }
  const boxes = document.getElementById("srcBoxes");
  if (!boxes.children.length) {
    boxes.innerHTML = [...list, { source: "cisa_ssvc", label: "CISA SSVC (Vulnrichment)" },
                       { source: "shadowserver", label: "Shadowserver honeypot" },
                       { source: "cna_exploits", label: "CNA exploit beyanı (CVE kaydı)" }]
      // Kanıt üretmeyen toplayıcılar (EPSS, CVE kayıtları, ZDI, yama durumu…) süzgeçte yoktur; son ikisi yalnızca gündem sayar
      .filter(s => isEvidenceSource(s.source) && !["cvemon", "ycombinator"].includes(s.source))
      .map(s => {
        SOURCE_LABEL[s.source] = s.label;
        return `<label><input type="checkbox" value="${esc(s.source)}"> <span>${esc(s.label)}</span>
          ${s.confidence === "low" ? '<span class="badge b-low">haber</span>' : ""}
          ${s.status === "disabled" ? '<span class="badge b-low">kapalı</span>' : ""}</label>`;
      }).join("");
    syncControls();
  }
  const errs = list.filter(s => s.status === "error" || s.status === "warn" || s.stale_hours).length;
  const badge = document.getElementById("srcBadge");
  badge.textContent = errs ? `${errs} sorun` : `${list.filter(s => s.status === "ok").length}/${list.length}`;
  badge.classList.toggle("bad", errs > 0);
  document.getElementById("srcRows").innerHTML = list.map(s => `<tr>
    <td>${esc(s.label)}${s.confidence === "low" ? ' <span class="badge b-low">düşük güven</span>' : ""}</td>
    <td class="st-${esc(s.status || "")}">${esc({ ok: "çalışıyor", warn: "uyarı", error: "hata", disabled: "kapalı" }[s.status] || "bekliyor")}${s.stale_hours ? ` <span class="badge b-warn" title="Son başarılı çalışma ${esc(String(Math.round(s.stale_hours)))} saat önce (periyodunun 3 katından eski)">bayat · ${esc(String(Math.round(s.stale_hours)))} sa</span>` : ""}</td>
    <td>${esc(day(s.last_run))} <span class="sub">(${esc(ago(s.last_run))})</span></td>
    <td>${s.interval_minutes} dk</td>
    <td class="num" title="Son turda işlenen kayıt: ${s.count != null ? fmt(s.count) : "–"}">${s.evidence_total == null ? "–" : fmt(s.evidence_total)}</td>
    <td class="sub">${esc(s.message || "")}</td></tr>`).join("");
}

// ---- Tarama ve bağlantı durumu ----
// Sunucuya ulaşılamazsa (ağ hatası, 5xx) üstte uyarı bandı gösterilir ve yoklama aralığı uzar (10 sn → en fazla 2 dk);
// bağlantı geri gelince her şey yenilenir. 429'da sunucu ayaktadır: bant çıkmaz, istediği kadar beklenir. Gizli sekme
// dakikada bir yoklar. Sağlık kontrolü 503 dönerse durum etiketi kırmızı olur.
let lastFinished = null, netFails = 0, pollTimer = null, pollSeq = 0, polledAt = 0, pollPause = 0;
function setNet(ok) {
  const bar = document.getElementById("netbar");
  if (ok) {
    if (netFails) { bar.hidden = true; bar.className = ""; loadStats(); loadList(); loadSources(); toast("Sunucu bağlantısı geri geldi"); }
    netFails = 0;
  } else {
    netFails++;
    bar.textContent = `⚠ Sunucuya ulaşılamıyor (yeniden başlatılıyor olabilir). ${Math.round(nextPollMs() / 1000)} sn sonra yeniden denenecek; liste son alınan haliyle gösteriliyor.`;
    bar.className = "";
    bar.hidden = false;
  }
}
// Tarama arızasının ayrıntısı dar ekranda (tarama etiketi orada kısadır ya da yoktur) aynı bantta yazar; geniş ekranda bandı CSS gizler
function setHealthBar(text) {
  const bar = document.getElementById("netbar");
  if (!text) { if (bar.className === "health") bar.hidden = true; return; }
  if (bar.textContent !== text) bar.textContent = text;   // role=alert: aynı arıza her yoklamada yeniden okunmasın
  bar.className = "health";
  bar.hidden = false;
}
const nextPollMs = () => Math.max(document.hidden ? 60000 : 0, pollPause, Math.min(120000, 10000 * 2 ** Math.max(0, netFails - 1)));
document.addEventListener("visibilitychange", () => {
  if (document.hidden) return;
  clearTimeout(pollTimer);   // öne gelen sekme dakikalık beklemeyi sürdürmesin
  pollTimer = setTimeout(pollScan, Math.max(0, polledAt + nextPollMs() - Date.now()));
});
async function pollScan() {
  clearTimeout(pollTimer);
  const seq = ++pollSeq;   // aynı anda iki yoklama (düğme, öne gelen sekme) iki zamanlayıcı bırakmasın
  polledAt = Date.now();
  let s, h = null;
  try {
    s = await getJSON("/api/scan");
    h = await fetch("/api/health").then(r => r.json()).catch(() => null);
    if (seq !== pollSeq) return;
    pollPause = 0;
    setNet(true);
  } catch (e) {
    if (seq !== pollSeq) return;
    pollPause = limitWait(e) * 1000;
    if (serverDown(e)) setNet(false);
    else if (document.getElementById("netbar").className !== "health") document.getElementById("netbar").hidden = true;   // netFails kalır: ilk başarılı yoklama listeyi yeniler
    pollTimer = setTimeout(pollScan, nextPollMs());
    return;
  }
  // Beklenmeyen biçimde bir yanıt yoklamayı durdurmasın
  try { showScan(s, h); } catch (e) { console.error("tarama durumu gösterilemedi", e); }
  if (listDue()) loadList();
  pollTimer = setTimeout(pollScan, nextPollMs());
}
// .wide: dar ekranda gizlenen ayrıntı ("11 gün önce", "13:55" ve "Taranıyor" kalır); tamamı ipucundadır
function showScan(s, h) {
  const joined = v => [].concat(v ?? []).join("; ");
  const problems = h && !h.ok ? joined(h.problems) || "ayrıntı yok" : "", warnings = joined(h?.warnings);
  const el = document.getElementById("scanStatus"), btn = document.getElementById("scanBtn");
  setHealthBar(problems && `⚠ Tarama sorunu: ${problems}`);
  if (problems) {
    el.className = "bad";
    el.innerHTML = `<span>Tarama sorunu<span class="wide">: ${esc(problems)}</span></span>`;
    el.title = `Tarama sorunu: ${problems}\nSon başarılı tarama: ${day(h.last_finished)}`;
  } else if (s.running) {
    el.className = "busy";
    el.innerHTML = `<span>Taranıyor<span class="wide"> (${esc(s.trigger)}): ${esc(s.current || "…")}</span></span>`;
    el.title = `Taranıyor (${s.trigger}): ${s.current || "…"}`;
  } else {
    // Bugün yapılmamış tarama saatiyle değil yaşıyla yazılır; son bir saatinki gece yarısını geçse de eski sayılmaz
    const last = s.last_finished && new Date(s.last_finished);
    const old = !last || (Date.now() - last > 3600e3 && last.toDateString() !== new Date().toDateString());
    el.className = old ? "old" : "";
    el.innerHTML = `<span>${last ? `<span class="wide">Son tarama </span>${esc(old ? ago(s.last_finished) : time(s.last_finished))}` : "Henüz tarama yapılmadı"}${s.next_at ? `<span class="wide"> · sonraki ${esc(time(s.next_at))}</span>` : ""}</span>`;
    el.title = (last ? `Son tarama: ${day(s.last_finished)} · ` : "") + (s.next_at ? `sonraki ${time(s.next_at)} · ` : "") + `Otomatik tarama her ${Math.round(s.interval_seconds / 60)} dakikada bir`
      + (s.last_error ? ` · son hata: ${s.last_error}` : "");
  }
  if (warnings) el.title += (el.title ? "\n" : "") + "Uyarılar: " + warnings;
  btn.disabled = !!s.running;
  if (s.last_finished && s.last_finished !== lastFinished && !s.from_db) {
    const first = lastFinished === null;
    lastFinished = s.last_finished;
    if (!first) {
      loadStats(); loadList(); loadSources();
      const ev = (s.results || []).reduce((a, r) => a + (r.events || 0), 0);
      toast(ev ? `Tarama bitti: ${ev} yeni seviye yükselmesi` : "Tarama bitti: yeni seviye yükselmesi yok");
    }
  }
}
document.getElementById("scanBtn").onclick = async () => {
  const r = await fetch("/api/scan", { method: "POST" }).catch(() => null);
  if (!r) return toast("Tarama başlatılamadı: sunucuya ulaşılamıyor");
  if (r.status === 409) toast("Tarama zaten sürüyor");
  else if (!r.ok) toast("Tarama başlatılamadı: " + r.status);
  else toast("Tarama başlatıldı");
  setTimeout(pollScan, 500);
};

// ---- API anahtarları ----
const SRC_TXT = { ui: "arayüzden girildi", env: "ortam değişkeninden", default: "varsayılan" };
async function loadKeys() {
  const box = document.getElementById("keyRows"), st = document.getElementById("keysState");
  let list;
  try { list = await getJSON("/api/settings"); }
  catch (e) {
    st.textContent = String(e.message).startsWith("403") ? "yalnızca localhost'tan yönetilebilir" : "alınamadı";
    box.innerHTML = "";
    return;
  }
  const set = list.filter(k => k.is_set).length;
  st.textContent = `${set}/${list.length} tanımlı`;
  document.getElementById("keysBadge").textContent = `${set}/${list.length}`;
  box.innerHTML = list.map(k => `
    <div class="keyrow" data-key="${esc(k.key)}">
      <div><b>${esc(k.label)}</b><div class="sub">${esc(k.key)}</div>
        <div>${k.is_set ? `<span class="badge b-ok">tanımlı · ${esc(SRC_TXT[k.source])}</span>`
              : k.source === "default" ? `<span class="badge">${esc(SRC_TXT.default)}</span>` : '<span class="badge b-low">tanımlı değil</span>'}</div></div>
      <div>
        <div class="ctl">
          <input type="${k.secret ? "password" : "text"}" autocomplete="off" spellcheck="false"
            placeholder="${esc(k.masked ? "Mevcut: " + k.masked : "Değer girin")}">
          ${k.secret ? '<button data-act="show" title="Göster/gizle">👁</button>' : ""}
          <button data-act="test">Test et</button>
          <button data-act="save" class="primary">Kaydet</button>
          ${k.source === "ui" ? '<button data-act="del">Sil</button>' : ""}
        </div>
        <div class="sub">${esc(k.help)} ${k.url ? `<a href="${esc(safeUrl(k.url))}" target="_blank" rel="noopener noreferrer">Anahtar al ↗</a>` : ""}
          ${k.updated_at ? ` · son güncelleme ${esc(day(k.updated_at))}` : ""}</div>
        <div class="keymsg"></div>
      </div>
    </div>`).join("");
}
document.getElementById("keyRows").addEventListener("click", async e => {
  const btn = e.target.closest("button[data-act]");
  if (!btn) return;
  const row = btn.closest(".keyrow"), key = row.dataset.key, input = row.querySelector("input");
  const msg = row.querySelector(".keymsg");
  const say = (t, ok) => { msg.textContent = t; msg.className = "keymsg " + (ok ? "ok" : "bad"); };
  const call = async (method, path, body) => {
    const r = await fetch(path, { method, headers: { "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.detail || r.status);
    return j;
  };
  try {
    if (btn.dataset.act === "show") { input.type = input.type === "password" ? "text" : "password"; return; }
    btn.disabled = true;
    if (btn.dataset.act === "test") {
      say("Deneniyor…", true);
      const r = await call("POST", `/api/settings/${key}/test`, { value: input.value || null });
      say(r.message, r.ok);
    } else if (btn.dataset.act === "save") {
      if (!input.value.trim()) { say("Önce bir değer girin", false); return; }
      await call("PUT", `/api/settings/${key}`, { value: input.value });
      input.value = "";
      await loadKeys();
      toast("Kaydedildi. Bir sonraki taramada kullanılacak (⟳ Şimdi tara ile hemen deneyebilirsiniz)");
      loadSources();
    } else if (btn.dataset.act === "del") {
      if (!confirm("Bu anahtar silinsin mi?")) return;
      await call("DELETE", `/api/settings/${key}`);
      await loadKeys();
      toast("Anahtar silindi");
    }
  } catch (err) { say("Hata: " + err.message, false); }
  finally { btn.disabled = false; }
});
// Üst bardaki butonlar ayar panellerini açar; aynı anda tek panel açık
document.querySelectorAll("[data-panel]").forEach(btn => btn.addEventListener("click", () => {
  const target = document.getElementById(btn.dataset.panel), open = !target.open;
  document.querySelectorAll("details.panel").forEach(p => (p.open = false));
  target.open = open;
  if (open) window.scrollTo({ top: 0, behavior: "smooth" });
}));
document.querySelectorAll("details.panel").forEach(p => p.addEventListener("toggle", () => {
  document.querySelector(`[data-panel="${p.id}"]`)?.classList.toggle("on", p.open);
}));
const setHdr = () => document.documentElement.style.setProperty("--hdr", document.getElementById("top").offsetHeight + "px");
setHdr();
addEventListener("resize", setHdr);

// ---- Web Push ----
const pushSupported = "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;
let pushReg = null;
// Sunucunun bu abonelik için bildiği: {known, min_level, notify_trending}; null: henüz sorulmadı ya da yanıt alınamadı
let pushServer = null;
function b64ToBytes(b64) {
  const pad = "=".repeat((4 - (b64.length % 4)) % 4);
  const raw = atob((b64 + pad).replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}
// body yoksa GET. Hata iletisi sunucunun açıklamasıdır (JSON değilse durum kodu); e.status HTTP durumudur.
async function pushApi(name, body) {
  const r = await fetch("/api/push/" + name, { signal: AbortSignal.timeout?.(15000), ...(body && {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }) });
  const data = await r.json().catch(() => null);
  if (!r.ok) throw Object.assign(new Error(typeof data?.detail === "string" ? data.detail : "sunucu " + r.status), { status: r.status });
  return data;
}
const currentSub = async () => pushReg ? pushReg.pushManager.getSubscription() : null;
// localStorage'a yazılamayan değer (gizlilik ayarı, dolu kota) bu sayfa açık kaldıkça bellekte durur ve depodaki eskisinin önüne geçer
const pushMemory = {};
function pushGet(k) {
  if (k in pushMemory) return pushMemory[k];
  try { return localStorage.getItem(k); } catch { return null; }
}
function pushSet(k, v) {
  try {
    v == null ? localStorage.removeItem(k) : localStorage.setItem(k, v);
    delete pushMemory[k];
  } catch { pushMemory[k] = v; }
}
// Service worker'ın da okuyabildiği depo (localStorage'ı okuyamaz). Yoksa ya da yazılamıyorsa bildirimler onsuz çalışır.
// PUSH_OFF: kullanıcı kapattı; tarayıcı aboneliğin bırakılmasını worker'a yenileme diye bildirirse yeniden abone olunmaz.
const PUSH_SAVED = "/push-abonelik", PUSH_OFF = "/push-kapali";   // sw.js ile aynı
async function pushCache(use) {
  try { return await use(await caches.open("heimdal-push")); } catch (e) { console.warn("push bilgisi saklanamadı", e); }
}
const turnedOff = async () => !!await pushCache(c => c.match(PUSH_OFF));
// İşaret silinmeden açılırsa sonraki sayfa açılışı bildirimleri sessizce kapatırdı: silinemezse açma hata verir.
// Depo hiç açılamıyorsa işaret de okunamaz, engel değildir.
async function clearTurnedOff() {
  let failed;
  for (let i = 0; i < 2; i++) {
    failed = false;
    await pushCache(async c => { failed = true; await c.delete(PUSH_OFF); failed = false; });
    if (!failed) return;
  }
  throw new Error("önceki kapatma bilgisi silinemedi; sayfayı yenileyip yeniden deneyin");
}
let pushOff = false;   // bu sayfada kapatıldı: worker'ın geri almakta olduğu abonelik panelde görünmesin
// Yenileme, açma ve kapatma sekmeler arasında sırayla yapılır: hepsi aynı aboneliği ve yenileme işaretini değiştirir.
// Kilit yoksa ya da LOCK_WAIT içinde alınamazsa (onu tutan sekme donmuş olabilir) kilitsiz sürer.
const LOCK_WAIT = 15000;
async function pushExclusive(work) {
  if (!navigator.locks?.request) return work();
  const wait = new AbortController(), timeout = setTimeout(() => wait.abort(), LOCK_WAIT);
  let started = false;
  const run = () => { started = true; clearTimeout(timeout); return work(); };
  try {
    return await navigator.locks.request("heimdal-push", { signal: wait.signal }, run);
  } catch (e) {
    if (started) throw e;   // işin kendi hatası
    return run();
  }
}
// Yenileme işareti: tarayıcı aboneliği bırakılmadan hemen önce yazılan eski adres; yenisi sunucuya kaydedilince silinir.
// Duruyorsa yenileme yarıda kesilmiştir (sekme kapandı, ağ koptu) ve sonraki sayfa açılışı kaldığı yerden sürdürür.
const RENEWING = "pushRenewing";
function savedPrefs() {
  const level = Number(pushGet("pushLevel"));
  return { min_level: [1, 2, 3].includes(level) ? level : 3, notify_trending: pushGet("pushTrend") === "1" };
}
// Tercihler yerelde de durur: sayfa yeniden kaydederken, service worker abonelik yenilenirken kullanır
function savePrefs({ min_level, notify_trending }) {
  pushSet("pushLevel", String(min_level));
  pushSet("pushTrend", notify_trending ? "1" : "0");
}
async function rememberPush(sub, { min_level, notify_trending }) {
  pushServer = { known: true, min_level, notify_trending };
  savePrefs(pushServer);
  await pushCache(async c => {
    await c.put(PUSH_SAVED, new Response(JSON.stringify({ endpoint: sub.endpoint, min_level, notify_trending })));
  });
}
async function registerPush(sub, prefs) {
  await pushApi("subscribe", { subscription: sub.toJSON(), ...prefs });
  pushSet(RENEWING, null);
  await rememberPush(sub, prefs);
}
// Sunucunun anahtarıyla yapılmış abonelik; yoksa oluşturur. Şu durumlarda yenisi alınır ve sunucudaki kayıt tercihleriyle
// ona taşınır (kayıt yoksa prefs ile yapılır): anahtar değişmiş, önceki yenileme yarım kalmış ya da dead (sunucu bu adresi
// silmiş; ölü olabilir, yeniden kaydedilmez). Yalnızca izin varken çağrılır.
async function matchingSub(prefs, dead = false) {
  const key = b64ToBytes((await pushApi("key")).publicKey);
  const reg = await navigator.serviceWorker.ready;
  let sub = await reg.pushManager.getSubscription(), old = pushGet(RENEWING);
  const used = sub?.options?.applicationServerKey, keyChanged = used && String(new Uint8Array(used)) !== String(key);
  if (sub && (dead || keyChanged || sub.endpoint === old)) {
    // Önceki yenileme de sürüyorsa ilk adres korunur: sunucudaki kayıt odur
    old ||= sub.endpoint;
    pushSet(RENEWING, old);
    await sub.unsubscribe();
    sub = null;
  }
  sub ??= await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
  if (!old) return sub;
  try {
    await pushApi("renew", { old_endpoint: old, subscription: sub.toJSON() });
  } catch (e) {
    if (e.status !== 404) throw e;
    // Kayıt silinmiş ya da önceki denemede taşınmış ama yanıtı kaybolmuş; taşınmışsa tercihi ezilmez
    pushServer = await pushApi("status", { endpoint: sub.endpoint });
    if (!pushServer.known) await registerPush(sub, prefs);
  }
  pushSet(RENEWING, null);
  return sub;
}
// Sayfa açılışında bir kez: sunucudaki durum sorulur; kayıt silinmişse ya da yenileme yarım kalmışsa sessizce tamamlanır.
// İzin sorulmaz; izin yoksa abone olunmaz ve yarım kalan yenilemeden vazgeçilir.
// Kullanıcının kapatması her zaman üstündür: abonelik duruyorsa (kapatma yarıda kesilmiş ya da araya bir yenileme girmiş) o tamamlanır.
async function syncPush() {
  await pushExclusive(async () => {
    if (!await turnedOff()) await syncSubscription();
    if (!await turnedOff()) return;   // kilitsiz tarayıcıda başka sekme bu arada kapatmış olabilir
    if (await currentSub() || pushGet(RENEWING)) {
      await removeSubscription().catch(e => console.warn("kapatma tamamlanamadı", e));   // işaret kalır, sonraki açılış dener
    }
  });
  return renderPush();
}
async function syncSubscription() {
  const granted = Notification.permission === "granted";
  if (!granted) pushSet(RENEWING, null);
  let sub = await currentSub();
  if (sub || pushGet(RENEWING)) {
    try {
      if (granted) sub = await matchingSub(savedPrefs());
      if (!pushServer?.known) pushServer = await pushApi("status", { endpoint: sub.endpoint });
      if (!pushServer.known && granted) {
        sub = await matchingSub(savedPrefs(), true);
        if (!pushServer.known) pushServer = await pushApi("status", { endpoint: sub.endpoint });
      }
      if (pushServer.known) await rememberPush(sub, pushServer);
    } catch (e) {
      console.warn("push durumu eşitlenemedi", e);
      if (!await currentSub()) toast("Bildirim aboneliği yenilenemedi; sayfa yeniden açılınca denenecek");
    }
  }
}
// keepChoice: seçilmiş ama henüz kaydedilmemiş eşik ve gündem tercihi yerinde kalır
async function renderPush(keepChoice = false) {
  const st = document.getElementById("pushState"), bell = document.getElementById("pushBtn");
  const en = document.getElementById("pushEnable"), te = document.getElementById("pushTest"), di = document.getElementById("pushDisable");
  const sub = pushOff ? null : await currentSub(), on = !!sub && pushServer?.known === true;
  const { min_level, notify_trending } = on ? pushServer : savedPrefs();
  const renewing = !sub && !!pushGet(RENEWING);
  if (!keepChoice) {
    document.getElementById("pushTrend").checked = notify_trending;
    document.getElementById("pushLevel").value = String(min_level);
  }
  if (Notification.permission === "denied") st.textContent = "tarayıcı izni reddedilmiş (site ayarlarından açın)";
  else if (renewing) st.textContent = "yenileme yarım kaldı, bildirim gelmez (sayfa yeniden açılınca denenir)";
  else if (!sub) st.textContent = "kapalı";
  else if (on) st.textContent = `açık (E${min_level} ve üstü${notify_trending ? " + gündem" : ""})`;
  else st.textContent = pushServer ? "sunucuda kayıtlı değil, bildirim gelmez (yeniden açın)" : "durum sunucudan alınamadı";
  const bellText = on ? "Bildirimler açık" : sub && !pushServer ? "Bildirimler" : "Bildirimler kapalı";
  bell.innerHTML = `${on || (sub && !pushServer) ? "🔔" : "🔕"} <span class="lbl">${bellText}</span>`;
  bell.setAttribute("aria-label", bellText);
  bell.classList.toggle("on", on || document.getElementById("pushPanel").open);
  en.textContent = on ? "Eşiği kaydet" : "Bildirimleri aç";
  en.disabled = false;
  te.disabled = !sub || pushServer?.known === false;
  di.disabled = !sub && !renewing;
}
function pushUnavailable(text) {
  document.getElementById("pushState").textContent = text;
  for (const id of ["pushEnable", "pushTest", "pushDisable"]) document.getElementById(id).disabled = true;
}
async function enablePush() {
  const prefs = { min_level: Number(document.getElementById("pushLevel").value),
                  notify_trending: document.getElementById("pushTrend").checked };
  try {
    if (await Notification.requestPermission() !== "granted") { toast("Bildirim izni verilmedi"); return renderPush(); }
    const wasOn = pushServer?.known === true;
    await pushExclusive(async () => {
      await clearTurnedOff();
      pushOff = false;
      savePrefs(prefs);   // abonelikle kayıt arasında kesilirse sonraki sayfa açılışı seçilen eşikle kaydeder
      await registerPush(await matchingSub(prefs, pushServer?.known === false), prefs);
    });
    toast(wasOn ? "Eşik kaydedildi" : "Bildirimler açıldı");
  } catch (e) { toast("Bildirim açılamadı: " + e.message); }
  return renderPush();
}
async function testPush() {
  const sub = await currentSub();
  if (!sub) return renderPush();
  try {
    await pushApi("test", { endpoint: sub.endpoint });
    toast("Test bildirimi gönderildi");
  } catch (e) {
    toast("Test başarısız: " + e.message);
    // Push servisi aboneliği iptal ettiyse sunucu kaydı silmiştir: panel yeni durumu gösterir, yeniden kayıt yapılmaz
    pushServer = await pushApi("status", { endpoint: sub.endpoint }).catch(() => null);
    return renderPush(true);
  }
}
async function disablePush() {
  try {
    await pushExclusive(() => removeSubscription().catch(async e => {
      await pushCache(c => c.delete(PUSH_OFF));   // kapatılamadı, abonelik sürüyor
      throw e;
    }));
    toast("Bildirimler kapatıldı");
  } catch (e) { toast("Bildirimler kapatılamadı: " + e.message); }
  return renderPush();
}
async function removeSubscription() {
  // Kapalı işareti abonelik olmasa da yazılır (yarım kalmış yenileme) ve aboneliğe ondan sonra bakılır: worker işareti
  // önceden okuyup abone olduysa abonelik ya burada görülür ya da worker işini bitirirken işareti görüp kendisi geri alır.
  await pushCache(c => c.put(PUSH_OFF, new Response("1")));
  const renewing = pushGet(RENEWING);
  pushSet(RENEWING, null);   // sonraki adım kesilse de yarım kalan yenileme bildirimleri geri açmaz
  const sub = await currentSub();
  // Önce tarayıcı: yalnızca sunucu kaydı silinseydi sonraki sayfa açılışı aboneliği yeniden kaydederdi.
  // Sunucuya ulaşılamazsa push servisi ilk gönderimde 410 döner ve kayıt o zaman silinir.
  await sub?.unsubscribe();
  pushOff = true;
  for (const endpoint of [sub?.endpoint, renewing].filter(Boolean)) {
    await pushApi("unsubscribe", { endpoint }).catch(e => console.warn("abonelik sunucudan silinemedi", e));
  }
  pushServer = null;
  await pushCache(c => c.delete(PUSH_SAVED));
}
document.getElementById("pushEnable").onclick = enablePush;
document.getElementById("pushTest").onclick = testPush;
document.getElementById("pushDisable").onclick = disablePush;
if (pushSupported) {
  pushUnavailable("kontrol ediliyor…");   // eşitleme bitene kadar düğmeler kapalı: aynı anda iki kayıt birbirini ezmesin
  navigator.serviceWorker.register("/sw.js").then(reg => { pushReg = reg; return syncPush(); }).catch(e => {
    console.warn("service worker", e);
    pushUnavailable("Bu tarayıcıda bildirim kullanılamıyor");
  });
} else pushUnavailable(window.isSecureContext ? "bu tarayıcı desteklemiyor" : "HTTPS veya localhost gerekli");

// ---- URL parametreleri (bildirime tıklayınca) ----
const qp = new URLSearchParams(location.search);
renderPresets();
{
  // Öncelik: URL (paylaşılan link / bildirim) > son kullanılan görünüm > varsayılan
  const urlHasFilters = [...qp.keys()].some(k => Object.hasOwn(DEFAULT_STATE, k) || ["preset", "remote_noauth"].includes(k));
  const saved = urlHasFilters ? null : savedFilters();
  // Tek kayıt bağlantısının (?cve=) adresine kayıtlı filtreler eklenmez: bağlantı olduğu gibi paylaşılabilsin
  applyState(urlHasFilters ? paramsToState(qp) : saved || DEFAULT_STATE, { push: urlHasFilters || (!!saved && !qp.has("cve")) });
}
history.replaceState(null, "", location.href);   // yenilemeden kalan "listeden açıldı" işareti geçersiz
if (qp.get("cve")) openDetail(qp.get("cve"));

loadStats();
loadSources();
getJSON("/api/config").then(cfg => {
  // Herkese açık kurulumda anahtar yönetimi ve elle tarama sunucuda kapalıdır; butonlar gösterilmez.
  document.getElementById("scanBtn").hidden = !cfg.manual_scan;
  document.getElementById("keysBtn").hidden = !cfg.settings;
  if (cfg.settings) loadKeys();
}).catch(() => {});
pollScan();
