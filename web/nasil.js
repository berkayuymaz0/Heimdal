const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
// Dış bağlantı (html: kaçışlı içerik); http(s) olmayan adres tıklanabilir olmaz, yalnızca metin kalır (index.js ile aynı kural)
const extLink = (u, html) => /^https?:\/\//i.test(u || "") ? `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${html}</a>` : html;
const fmt = n => Number(n || 0).toLocaleString("tr-TR");
const pct = x => x == null ? "–" : (x * 100).toFixed(x < 0.1 ? 2 : 1) + "%";
// status: HTTP durumu (0: sunucuya ulaşılamadı); retryAfter: sunucunun istediği bekleme (sn) ya da null; detail: açıklama ya da ""
class HttpError extends Error {
  constructor(status, { retryAfter = null, detail = "" } = {}) {
    super(String(status));
    Object.assign(this, { status, retryAfter, detail });
  }
}
async function getJSON(url) {
  const r = await fetch(url).catch(() => { throw new HttpError(0, { detail: "sunucuya ulaşılamıyor" }); });
  const body = await r.json().catch(() => null);
  if (r.ok && body !== null) return body;
  if (r.ok) throw new HttpError(r.status, { detail: "sunucunun yanıtı okunamadı" });
  const wait = Number(r.headers.get("Retry-After"));
  throw new HttpError(r.status, { retryAfter: wait > 0 ? Math.min(Math.ceil(wait), 3600) : null, detail: typeof body?.detail === "string" ? body.detail : "" });
}
const KIND_LEVEL = { active: 3, weaponized: 2, poc: 1 };
const KIND_TXT = { active: "aktif sömürü", weaponized: "silahlanmış exploit", poc: "public PoC" };
const LEVEL_TXT = { 3: "Aktif sömürü", 2: "Silahlanmış exploit", 1: "Public PoC", 0: "Kanıt yok" };
const SRC = { cisa_kev: "CISA KEV", cisa_ssvc: "CISA SSVC", metasploit: "Metasploit", nuclei: "Nuclei", exploitdb: "Exploit-DB",
  poc_github: "PoC-in-GitHub", euvd: "ENISA EUVD", msrc: "Microsoft MSRC", vulncheck_kev: "VulnCheck KEV", fortinet: "Fortinet",
  cisco: "Cisco", paloalto: "Palo Alto", thehackernews: "The Hacker News", bleepingcomputer: "BleepingComputer",
  circl: "CIRCL", circl_kev: "CIRCL KEV katalogları", cvemon: "Intruder cvemon", ycombinator: "Hacker News (YC)", shadowserver: "Shadowserver", zeroday_itw: "Project Zero 0-day ITW", certcc: "CERT/CC", jpcert: "JPCERT/CC",
  ivanti: "Ivanti", apple: "Apple", chrome: "Google Chrome", android: "Android", certfr: "CERT-FR", cisa_ics: "CISA ICS",
  trickest: "Trickest", cna_exploits: "CNA beyanı", securityweek: "SecurityWeek", therecord: "The Record",
  helpnetsecurity: "Help Net Security", nvd: "NVD", rapid7: "Rapid7 Labs", zdi: "Zero Day Initiative",
  patchstatus: "Linux yama durumu", vulnrichment: "CISA Vulnrichment",
  cvelist: "CVE Program", poc_trust: "PoC güven analizi", epss: "FIRST EPSS", onarım: "Heimdal düzeltmesi" };

// Kaynak -> ürettiği kanıt (collectors/ ile aynı)
const B = (k, t) => `<span class="badge b-${k}">${t}</span>`;
const ROLE = {
  cisa_kev: [B("active", "aktif sömürü"), "yüksek", "Resmi katalog; ransomware kullanımı da buradan"],
  euvd: [B("active", "aktif sömürü"), "yüksek", "ENISA'nın sömürülen zafiyetler listesi"],
  msrc: [B("active", "aktif sömürü"), "yüksek", "Patch Tuesday CVRF belgelerinde Exploited: Yes"],
  vulncheck_kev: [B("active", "aktif sömürü") + B("poc", "PoC"), "yüksek", "KEV + XDB exploit depoları (token gerekir)"],
  fortinet: [B("active", "aktif") + B("poc", "PoC"), "yüksek", "PSIRT bülten metninden sınıflandırma"],
  cisco: [B("active", "aktif") + B("poc", "PoC"), "yüksek", "CSAF 'Exploitation' notundan"],
  paloalto: [B("active", "aktif") + B("poc", "PoC"), "yüksek", "Bültenin exploit alanlarından"],
  zeroday_itw: [B("active", "aktif sömürü"), "yüksek", "Google Project Zero'nun gerçek saldırıda yakalanan 0-day tablosu"],
  certcc: [B("active", "aktif") + B("poc", "PoC"), "yüksek", "Vulnerability Note metninden sınıflandırma"],
  jpcert: [B("active", "aktif") + B("poc", "PoC"), "yüksek", "Duyuru metninden; çok CVE'li duyuruda yalnızca ilgili cümleler"],
  ivanti: [B("active", "aktif") + B("poc", "PoC"), "yüksek", "Güvenlik güncellemesi yazısındaki sömürü ifadesi"],
  apple: [B("active", "aktif sömürü"), "yüksek", "Bültendeki \"may have been exploited\" notu, ilgili CVE için"],
  chrome: [B("active", "aktif sömürü"), "yüksek", "Sürüm notundaki \"exploit … exists in the wild\" cümlesi"],
  android: [B("active", "aktif sömürü"), "yüksek", "Aylık bültendeki \"limited, targeted exploitation\" notu"],
  certfr: [B("active", "aktif") + B("poc", "PoC"), "yüksek", "Fransızca bildirim metni ve zaman çizelgesi tablosu"],
  cisa_ics: [B("active", "aktif") + B("poc", "PoC"), "yüksek", "ICS bildirimindeki kamuya açık sömürü ifadesi"],
  trickest: [B("poc", "PoC"), "yüksek*", "Adında CVE numarası geçen GitHub depoları (*şüpheliler düşük)"],
  securityweek: [B("active", "aktif") + B("poc", "PoC"), "düşük", "Haber metninden sınıflandırma; özetinde CVE yoksa ve başlığı sömürüden söz ediyorsa yazının sayfası okunur"],
  nvd: [B("info", "CVSS"), "–", "CVE kaydında olmayan CVSS puanını ve üretici/ürün bilgisini tamamlar, kaydın kendi puanını değiştirmez; seviyeyi etkilemez"],
  metasploit: [B("weaponized", "silahlanmış") + B("poc", "PoC"), "yüksek", "Modül referanslarındaki CVE'ler; yalnızca hizmet engelleyen auxiliary/dos modülleri PoC sayılır"],
  nuclei: [B("weaponized", "silahlanmış"), "yüksek", "CVE tarama şablonları (çoğu yalnızca tespit eder; toplu hedef bulmayı sağlar)"],
  exploitdb: [B("poc", "PoC"), "yüksek", "Tüm girdiler PoC; \"doğrulanmış\" (OffSec bir kez test etmiş) açıklamada belirtilir"],
  poc_github: [B("poc", "PoC"), "yüksek*", "GitHub PoC depoları (*şüpheli depolar düşük)"],
  thehackernews: [B("active", "aktif") + B("poc", "PoC"), "düşük", "Haber metninden sınıflandırma"],
  bleepingcomputer: [B("active", "aktif") + B("poc", "PoC"), "düşük", "Haber metninden sınıflandırma; özetinde CVE yoksa ve başlığı sömürüden söz ediyorsa yazının sayfası okunur"],
  circl: [B("active", "aktif") + B("poc", "PoC") + B("trend", "gündem"), "karışık", "Shadowserver honeypot yüksek; topluluk bildirimleri düşük"],
  circl_kev: [B("active", "aktif sömürü"), "karışık", "CIRCL'in aktardığı KEV kataloglarının tam listesi: CISA, ENISA, Shadowserver ve CIRCL yüksek; Previdian, SiberKapan ve şüpheli kayıtlar düşük"],
  ycombinator: [B("trend", "gündem"), "–", "Hacker News'te CVE geçen hikâye ve yorumlar (Algolia API); bahseden kişi sayısına ve gündem tespitine katılır, seviyeyi etkilemez"],
  cvemon: [B("trend", "gündem"), "–", "Intruder'ın sosyal medya (X dahil) gündem listesi: saatlik ilk 10 ve hype puanı; seviyeyi etkilemez"],
  poc_trust: [B("info", "güven analizi"), "–", "PoC-in-GitHub, Trickest ve CIRCL'in doğrudan GitHub deposu bağlantılarını inceler; şüpheli ya da kaldırılmış depo kanıtını düşük güvene indirir"],
  cvelist: [B("info", "metadata") + B("active", "SSVC / CNA"), "yüksek", "Başlık, ürün, CVSS, CISA SSVC kararları ve CNA'nın kayıttaki exploit beyanı (ör. Juniper)"],
  vulnrichment: [B("active", "SSVC") + B("poc", "PoC"), "yüksek", "CISA'nın tüm SSVC arşivi; CVE kaydı başka yoldan hiç okunmamış eski CVE'lerin poc/active kararlarını tamamlar, mevcut kararı değiştirmez"],
  epss: [B("info", "skor"), "–", "Sömürülme olasılığı; seviyeyi etkilemez"],
  rapid7: [B("active", "aktif") + B("poc", "PoC"), "karışık", "Kendi MDR/IR sömürü gözlemi yüksek; aktardığı haber ve PoC bilgisi düşük"],
  zdi: [B("info", "bağlam"), "–", "Yayımlanmış advisory'ler; yamasız (0Day) açıklananlar işaretlenir; seviyeyi etkilemez"],
  patchstatus: [B("info", "yama durumu"), "–", "Red Hat CSAF/VEX, Ubuntu ve Debian (OSV); yalnızca E2/E3, 7 günde bir; seviyeyi etkilemez"],
};

async function loadSources() {
  const list = await getJSON("/api/sources");
  document.getElementById("srcRows").innerHTML = list.map(s => {
    const [kind, conf, note] = ROLE[s.source] || ["–", "–", ""];
    return `<tr><td><b>${esc(s.label)}</b><div class="sub">${esc(note)}</div></td><td>${kind}</td><td>${esc(conf)}</td>
      <td class="sub">${s.interval_minutes >= 1440 ? s.interval_minutes / 1440 + " gün" : s.interval_minutes >= 60 ? s.interval_minutes / 60 + " saat" : s.interval_minutes + " dk"}</td>
      <td class="st-${esc(s.status || "")}">${esc({ ok: "çalışıyor", warn: "uyarı", error: "hata", disabled: "kapalı" }[s.status] || "bekliyor")}${s.stale_hours ? ` <span class="badge b-warn" title="Son başarılı çalışma ${esc(String(Math.round(s.stale_hours)))} saat önce (periyodunun 3 katından eski)">bayat · ${esc(String(Math.round(s.stale_hours)))} sa</span>` : ""}</td>
      <td class="num">${s.evidence_total == null ? "–" : fmt(s.evidence_total)}</td></tr>`;
  }).join("");
}

async function loadStats() {
  const s = await getJSON("/api/stats");
  document.querySelectorAll("[data-n]").forEach(el => (el.textContent = `şu an ${fmt(s.levels[el.dataset.n])} CVE`));
  document.getElementById("liveSummary").textContent =
    `Şu an ${fmt(s.total)} CVE izleniyor: ${fmt(s.levels[3])} aktif sömürü, ${fmt(s.levels[2])} silahlanmış, ${fmt(s.levels[1])} public PoC.`;
}

// ---- Karar inceleyici ----
const VERDICT = { supheli: "şüpheli", kaldirilmis: "kaldırılmış" };
const SUSPECT_REASON = "şüpheli/kaldırılmış PoC deposu";
function evRow(e, n) {
  const notes = [n > 1 && `×${fmt(n)}`, e.low_reason, e.unanalyzed && "⚠ henüz güven analizi yapılmadı"].filter(Boolean);
  return `<div class="${e.confidence === "high" ? "" : "dim"}"><span class="badge b-${e.confidence === "high" ? e.kind : "low"}">${esc(SRC[e.source] || e.source)}</span>
    ${extLink(e.url, esc(e.detail || e.url))}${notes.length ? ` <span class="sub">· ${esc(notes.join(" · "))}</span>` : ""}</div>`;
}
function group(list) {
  return [3, 2, 1].map(l => {
    const xs = list.filter(e => KIND_LEVEL[e.kind] === l);
    if (!xs.length) return "";
    // Aynı kaynak + açıklamaya sahip kanıtlar (ör. aynı kanaldan onlarca bildirim) tek satırda sayılır
    const groups = new Map();
    for (const e of xs) {
      const k = [e.source, e.detail || e.url, e.low_reason, e.unanalyzed].join("|");
      groups.has(k) ? groups.get(k).n++ : groups.set(k, { e, n: 1 });
    }
    const rows = [...groups.values()].sort((a, b) => b.n - a.n);
    const shown = rows.slice(0, 6).map(({ e, n }) => evRow(e, n)).join("");
    return `<div class="k">E${l} · ${fmt(xs.length)}</div><div>${shown}${rows.length > 6 ? `<div class="sub">… ve ${fmt(rows.length - 6)} farklı kanıt daha</div>` : ""}</div>`;
  }).join("");
}

// Seviyeyi değiştirmeyen ama kararı okurken bilinmesi gerekenler
function warnings(v) {
  return [
    v.record_status === "rejected" && `⛔ Bu CVE, CVE Program tarafından geri çekildi (REJECTED). Listede, sayılarda ve bildirimlerde gösterilmez;
      aşağıdaki karar kaynaklardan gelen kanıtlara göredir.`,
    v.record_status === "missing" && `👻 CVE Program'da bu ID için kayıt bulunamadı: henüz yayınlanmamış ya da kaynaktaki hatalı bir ID olabilir.`,
    v.conflict && `⚖ <b>Çelişkili kanıt.</b> Aktif sömürü kanıtı varken resmî bir kaynak sömürüden haberdar olmadığını bildirdi veya sömürü raporlarını
      düzeltti. Seviye bundan değişmez; beyanı radardaki ayrıntılarda okuyup karşılaştırın.`,
    v.e3_basis && `Aktif sömürü kanıtı yalnızca toplayıcı kaynağa dayanıyor: <b>${esc(v.e3_basis)}</b>. Toplayıcı, başka kurumların raporlarını toplar, kriteri
      CISA'dan geniştir; CISA, üretici veya CERT henüz doğrulamadı.`,
  ].filter(Boolean).map(t => `<div class="note warn">${t}</div>`).join("");
}

// Belirleyici kanıtların dökümü. Kayıt sayısı teyit sayısı değildir; bağımsız kurumları sunucu hesaplar (yalnızca E3'te)
function decisiveText(v, decisive) {
  const names = [...new Set(decisive.map(e => SRC[e.source] || e.source))].map(esc).join(", ");
  const orgs = v.independent_groups || [];
  const count = `${fmt(decisive.length)} kanıt kaydı`;
  const head = v.e3_basis ? `${count}, hepsi toplayıcı kaynaktan`
    : orgs.length ? `${count}, ${fmt(orgs.length)} bağımsız kurum: ${orgs.map(esc).join(", ")}` : count;
  return `Bunu belirleyen <b>${head}</b>. Kaynaklar: ${names}.${decisive.length > 1 ? " Tek kayıt bile yeterdi." : ""}${orgs.length && !v.e3_basis && decisive.length > orgs.length
    ? ' <span class="sub">Aynı kurumun kayıtları, aktarımlar ve toplayıcı kaynaklar ayrı teyit sayılmaz.</span>' : ""}`;
}

const LEVEL_EVENT = {
  level: "Yükseldi", restore: "Geri yükseldi", late: "Geç bulunan kanıt", drop: "Düştü",
};
const RECLASSIFIED = "Exploit-DB kaydı artık silahlanmış exploit değil, public PoC sayılıyor";
const EVENT_NOTE = {
  restore: "önceki 14 günde zaten bu seviyedeydi, bildirilmedi", late: "kanıt 30 günden eski tarihli, bildirilmedi",
  drop: "kanıt kaldırıldı, güveni düşürüldü ya da türü değişti",
};
function historyStep(v) {
  const shown = (v.events || []).filter(e => e.kind === "conflict" || LEVEL_EVENT[e.kind]);
  const last = shown.filter(e => LEVEL_EVENT[e.kind]).at(-1);
  const rows = shown.map(e => {
    const what = e.kind === "conflict" ? "⚖ Çelişki: resmî kaynak sömürüyü reddetti veya düzeltti"
      : `${LEVEL_EVENT[e.kind]}: E${esc(e.old_level)} → E${esc(e.new_level)}`;
    const notes = [new Date(e.at).toLocaleString("tr-TR", { dateStyle: "short", timeStyle: "short" }), e.source && (SRC[e.source] || e.source), e.reclassified ? RECLASSIFIED : EVENT_NOTE[e.kind]];
    return `<li>${what} <span class="sub">(${esc(notes.filter(Boolean).join(" · "))})</span></li>`;
  });
  // Kaynağın ilk turu, toplu yeniden okuma ve onarım olay yazmaz
  if (last ? last.new_level !== v.e_level : v.e_level > 0)
    rows.push(`<li>Şimdiki seviye (E${esc(v.e_level)}) sessizce yazıldı: kaynağın ilk taraması, toplu yeniden okuma veya onarım olay ve bildirim üretmez.</li>`);
  return rows.length ? `<li><b class="t">Seviye geçmişi</b><ul class="muted-list">${rows.join("")}</ul></li>` : "";
}

function verdictHtml(v) {
  const ev = v.evidence.filter(e => KIND_LEVEL[e.kind]);
  const high = ev.filter(e => e.confidence === "high"), low = ev.filter(e => e.confidence !== "high");
  const lvl = Math.max(0, ...high.map(e => KIND_LEVEL[e.kind]));
  const decisive = high.filter(e => KIND_LEVEL[e.kind] === lvl);
  const sus = (v.poc_repos || []).filter(r => VERDICT[r.verdict]);
  const lowered = low.filter(e => e.low_reason === SUSPECT_REASON).length;
  const lowReasons = [...new Set(low.map(e => e.low_reason).filter(Boolean))];
  const stored = v.e_level;

  const steps = [];
  steps.push(`<li><b class="t">Kanıtlar toplandı</b>
    ${ev.length ? `${fmt(ev.length)} kanıt bulundu: <b>${fmt(high.length)}</b> yüksek güvenli, <b>${fmt(low.length)}</b> düşük güvenli. Bunlar ${fmt(new Set(ev.map(e => e.source)).size)} farklı kaynaktan geliyor.`
      : "Hiçbir kaynakta bu CVE için sömürü, exploit veya PoC kanıtı yok."}</li>`);
  if (low.length) steps.push(`<li><b class="t">Düşük güvenli kanıtlar ayıklandı</b>
    ${fmt(low.length)} kanıt seviye hesabına katılmadı. Nedeni: ${esc(lowReasons.join(", "))}.
    <div class="evgrid">${group(low)}</div></li>`);
  if (sus.length) steps.push(`<li><b class="t">PoC güven analizi</b>
    ${fmt(sus.length)} PoC deposu şüpheli veya kaldırılmış bulundu; ${lowered ? `bunlara dayanan ${fmt(lowered)} kanıt düşük güvene indirildi` : "bu yüzden hiçbir kanıtın güveni düşürülmedi"}.
    <ul class="muted-list">${sus.slice(0, 4).map(r => `<li>${esc(r.url.replace("https://github.com/", ""))}: ${VERDICT[r.verdict]}${r.reasons?.[0] ? ` · ${esc(r.reasons[0])}` : ""}</li>`).join("")}${sus.length > 4 ? `<li>… ve ${fmt(sus.length - 4)} depo daha</li>` : ""}</ul></li>`);
  if (high.length) steps.push(`<li><b class="t">Yüksek güvenli kanıtlar türe göre gruplandı</b>
    <div class="evgrid">${group(high)}</div></li>`);
  steps.push(`<li><b class="t">En güçlü tür seçildi</b>
    ${lvl ? `En güçlü yüksek güvenli kanıt türü <span class="badge b-${decisive[0].kind}">${KIND_TXT[decisive[0].kind]}</span>. ${decisiveText(v, decisive)}`
      : "Yüksek güvenli kanıt olmadığı için seviye E0."}</li>`);
  steps.push(`<li><b class="t">Skorlar karara katılmadı</b>
    CVSS ${esc(v.cvss ?? "–")} · EPSS ${pct(v.epss)} · SSVC Automatable: ${esc(v.ssvc_automatable || "–")}${v.trending ? " · 🔥 Gündemde" : ""}. Bunlar sıralama ve filtre içindir; seviyeyi değiştirmez.</li>`);
  steps.push(historyStep(v));
  steps.push(`<li class="final"><b class="t">Sonuç: <span class="lvl l${stored}">E${stored}</span> ${esc(LEVEL_TXT[stored])}</b>
    ${stored !== lvl ? `<span class="sub">Kayıtlı seviye bu hesaptan farklı; günlük bakımda düzeltilecek.</span>` : ""}
    <div class="sub">${v.kev_date ? `CISA KEV'e eklenme: ${esc(v.kev_date)}${v.ransomware ? " · ransomware kampanyalarında kullanılıyor" : ""}` : "CISA KEV kaydı yok"}</div></li>`);

  return `<div class="vhead"><span class="lvl l${stored}">E${stored}</span>
      <div><h3>${esc(v.cve_id)}</h3><div class="sub">${esc(v.title || "")}</div></div>
      <a href="/?cve=${encodeURIComponent(v.cve_id)}">Radarda aç →</a></div>
    ${warnings(v)}<ol class="steps">${steps.join("")}</ol>`;
}

function errorHtml(cve, e) {
  if (e.status === 404)
    return `<p class="err" role="alert">${esc(cve)} izlenen kayıtlar arasında yok. Heimdal yalnızca bir kaynakta adı geçen CVE'leri izler.</p>`;
  const text = e.status === 429 ? `Çok fazla istek gönderildi; ${e.retryAfter ? e.retryAfter + " sn" : "birkaç saniye"} sonra yeniden deneyin.`
    : `${cve} için kayıt yüklenemedi: ${e.detail || (e.status ? `sunucu hatası (${e.status})` : "beklenmeyen yanıt")}.`;
  return `<p class="err" role="alert">${esc(text)}</p><button type="button" data-retry="1">Yeniden dene</button>`;
}

let inspectSeq = 0, lastCve = null;   // yalnızca son isteğin yanıtı gösterilir; lastCve: gösterilen ya da beklenen CVE
async function inspect(input, keepAddress = false) {
  const box = document.getElementById("verdict"), seq = ++inspectSeq;
  const cve = (input || "").trim().toUpperCase();
  if (!/^CVE-\d{4}-\d{4,}$/.test(cve)) {
    lastCve = null;
    history.replaceState(null, "", location.pathname + "#inceleyici");
    box.innerHTML = '<p class="err" role="alert">Geçerli bir CVE ID girin (ör. CVE-2021-44228).</p>';
    return;
  }
  document.getElementById("cveInput").value = lastCve = cve;
  if (!keepAddress) history.replaceState(null, "", `?cve=${cve}#inceleyici`);
  box.innerHTML = '<p class="sub">İnceleniyor…</p>';
  let html;
  try { html = verdictHtml(await getJSON("/api/vulns/" + encodeURIComponent(cve))); }
  catch (e) { html = errorHtml(cve, e); }
  if (seq === inspectSeq) box.innerHTML = html;
}

const addressCve = () => (new URLSearchParams(location.search).get("cve") || "").trim().toUpperCase();
// Geri/ileri tuşu: adresteki CVE gösterilir. Sayfa içi bağlantılar da bu olayı doğurur; CVE aynıysa bir şey değişmez
addEventListener("popstate", () => {
  const cve = addressCve();
  if (cve === (lastCve || "")) return;
  if (cve) return void inspect(cve, true);
  inspectSeq++;
  lastCve = null;
  document.getElementById("cveInput").value = document.getElementById("verdict").innerHTML = "";
});

const EXAMPLES = [["E3 · KEV'de", "levels=3&kev=yes&sort=epss"], ["E3 · KEV'de değil", "levels=3&kev=no&sort=epss"],
  ["E2 · erken uyarı", "levels=2&kev=no&days=30&date_field=any&sort=epss"], ["E1 · şüpheli PoC'li", "levels=1&poc=suspicious"],
  ["E0 · gündemde", "levels=0&trending=1&sort=trend"]];
async function loadExamples() {
  const res = await Promise.all(EXAMPLES.map(([, q]) => getJSON(`/api/vulns?${q}&limit=1`).catch(() => null)));
  document.getElementById("examples").innerHTML = "Örnekler: " + EXAMPLES.map(([name], i) => {
    const cve = res[i]?.items[0]?.cve_id;
    return cve ? `<button type="button" data-cve="${esc(cve)}" title="${esc(cve)}">${esc(name)}</button>`
      : `<span class="none">${esc(name)} (${res[i] ? "şu an yok" : "alınamadı"})</span>`;
  }).join(" ");
}

document.getElementById("inspectForm").addEventListener("submit", e => { e.preventDefault(); inspect(document.getElementById("cveInput").value); });
document.getElementById("examples").addEventListener("click", e => { const b = e.target.closest("[data-cve]"); if (b) inspect(b.dataset.cve); });
document.getElementById("verdict").addEventListener("click", e => { if (e.target.closest("[data-retry]")) inspect(lastCve); });

// İçindekiler: görünen bölümü vurgula
const links = [...document.querySelectorAll("#toc a")];
const obs = new IntersectionObserver(entries => {
  entries.forEach(en => { if (en.isIntersecting) links.forEach(a => a.classList.toggle("on", a.getAttribute("href") === "#" + en.target.id)); });
}, { rootMargin: "-80px 0px -70% 0px" });
document.querySelectorAll("article > section").forEach(s => obs.observe(s));

loadStats().catch(() => {});
loadSources().catch(() => { document.getElementById("srcRows").innerHTML = '<tr><td colspan="6" class="err">Kaynak durumu alınamadı</td></tr>'; });
loadExamples().catch(() => {});
// Animasyonsuz: arka planda açılan sekmede yumuşak kaydırma ilerlemez, sayfa başta kalırdı
if (addressCve()) inspect(addressCve()).then(() => document.getElementById("inceleyici").scrollIntoView({ behavior: "instant" }));
