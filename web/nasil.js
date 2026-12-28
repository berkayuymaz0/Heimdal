const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const safeUrl = u => /^https?:\/\//i.test(u || "") ? u : "#";
const fmt = n => Number(n || 0).toLocaleString("tr-TR");
const pct = x => x == null ? "–" : (x * 100).toFixed(x < 0.1 ? 2 : 1) + "%";
const getJSON = async u => { const r = await fetch(u); if (!r.ok) throw new Error(r.status); return r.json(); };
const KIND_LEVEL = { active: 3, weaponized: 2, poc: 1 };
const KIND_TXT = { active: "aktif sömürü", weaponized: "silahlanmış exploit", poc: "public PoC" };
const LEVEL_TXT = { 3: "Aktif sömürü", 2: "Silahlanmış exploit", 1: "Public PoC", 0: "Kanıt yok" };
const SRC = { cisa_kev: "CISA KEV", cisa_ssvc: "CISA SSVC", metasploit: "Metasploit", nuclei: "Nuclei", exploitdb: "Exploit-DB",
  poc_github: "GitHub PoC", euvd: "ENISA EUVD", msrc: "Microsoft MSRC", vulncheck_kev: "VulnCheck", fortinet: "Fortinet",
  cisco: "Cisco", paloalto: "Palo Alto", thehackernews: "The Hacker News", bleepingcomputer: "BleepingComputer",
  circl: "CIRCL", circl_kev: "CIRCL KEV katalogları", cvemon: "Intruder cvemon", ycombinator: "Hacker News (YC)", shadowserver: "Shadowserver", zeroday_itw: "Project Zero 0-day ITW", certcc: "CERT/CC", jpcert: "JPCERT/CC",
  ivanti: "Ivanti", apple: "Apple", chrome: "Google Chrome", android: "Android", certfr: "CERT-FR", cisa_ics: "CISA ICS",
  trickest: "Trickest", cna_exploits: "CNA beyanı", securityweek: "SecurityWeek", therecord: "The Record",
  helpnetsecurity: "Help Net Security", nvd: "NVD", rapid7: "Rapid7 Labs", zdi: "Zero Day Initiative",
  patchstatus: "Linux yama durumu", vulnrichment: "CISA Vulnrichment" };

// Kaynak -> ürettiği kanıt (koddaki toplayıcılarla aynı)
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
  ycombinator: [B("trend", "gündem"), "–", "Hacker News'te CVE geçen hikâye ve yorumlar (Algolia API); bahsetme sayısına ve gündem tespitine katılır, seviyeyi etkilemez"],
  cvemon: [B("trend", "gündem"), "–", "Intruder'ın sosyal medya (X dahil) gündem listesi: saatlik ilk 10 ve hype puanı; seviyeyi etkilemez"],
  poc_trust: [B("info", "güven analizi"), "–", "Şüpheli PoC kanıtlarını düşük güvene indirir"],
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
function evRow(e, dim) {
  return `<div class="${dim ? "dim" : ""}"><span class="badge b-${e.confidence === "high" ? e.kind : "low"}">${esc(SRC[e.source] || e.source)}</span>
    <a href="${esc(safeUrl(e.url))}" target="_blank" rel="noopener noreferrer">${esc(e.detail || e.url)}</a></div>`;
}
function group(list, dim) {
  return [3, 2, 1].map(l => {
    const xs = list.filter(e => KIND_LEVEL[e.kind] === l);
    if (!xs.length) return "";
    // Aynı kaynak + açıklamaya sahip kanıtlar (ör. aynı kanaldan onlarca bildirim) tek satırda sayılır
    const groups = new Map();
    for (const e of xs) {
      const k = e.source + "|" + (e.detail || e.url);
      groups.has(k) ? groups.get(k).n++ : groups.set(k, { e, n: 1 });
    }
    const rows = [...groups.values()].sort((a, b) => b.n - a.n);
    const shown = rows.slice(0, 6).map(({ e, n }) => evRow(e, dim).replace(/<\/div>$/, n > 1 ? ` <span class="sub">×${fmt(n)}</span></div>` : "</div>")).join("");
    return `<div class="k">E${l} · ${xs.length}</div><div>${shown}${rows.length > 6 ? `<div class="sub">… ve ${rows.length - 6} farklı kanıt daha</div>` : ""}</div>`;
  }).join("");
}

async function inspect(cve) {
  const box = document.getElementById("verdict");
  cve = (cve || "").trim().toUpperCase();
  if (!/^CVE-\d{4}-\d{4,}$/.test(cve)) { box.innerHTML = '<p class="err">Geçerli bir CVE ID girin (ör. CVE-2021-44228).</p>'; return; }
  document.getElementById("cveInput").value = cve;
  history.replaceState(null, "", `?cve=${cve}#inceleyici`);
  box.innerHTML = '<p class="sub">İnceleniyor…</p>';
  let v;
  try { v = await getJSON("/api/vulns/" + encodeURIComponent(cve)); }
  catch { box.innerHTML = `<p class="err">${esc(cve)} izlenen kayıtlar arasında yok. Heimdal yalnızca bir kaynakta adı geçen CVE'leri izler.</p>`; return; }

  const ev = v.evidence.filter(e => KIND_LEVEL[e.kind]);
  const high = ev.filter(e => e.confidence === "high"), low = ev.filter(e => e.confidence !== "high");
  const lvl = Math.max(0, ...high.map(e => KIND_LEVEL[e.kind]));
  const decisive = high.filter(e => KIND_LEVEL[e.kind] === lvl);
  const sus = (v.poc_repos || []).filter(r => r.verdict === "supheli" || r.verdict === "kaldirilmis");
  const lowReasons = [...new Set(low.map(e =>
    ["thehackernews", "bleepingcomputer"].includes(e.source) ? "haber kaynağı (ikinci el)"
    : e.source === "circl" ? "topluluk bildirimi"
    : e.source === "circl_kev" ? "ticari/topluluk KEV kataloğu veya doğrulanmamış kayıt"
    : e.source === "poc_github" || e.kind === "poc" ? "şüpheli/kaldırılmış PoC deposu" : "düşük güvenli kaynak"))];
  const levelEvents = (v.events || []).filter(e => e.kind !== "trend");
  const stored = v.e_level;

  const steps = [];
  steps.push(`<li><b class="t">Kanıtlar toplandı</b>
    ${ev.length ? `${fmt(ev.length)} kanıt bulundu: <b>${fmt(high.length)}</b> yüksek güvenli, <b>${fmt(low.length)}</b> düşük güvenli. Bunlar ${fmt(new Set(ev.map(e => e.source)).size)} farklı kaynaktan geliyor.`
      : "Hiçbir kaynakta bu CVE için sömürü, exploit veya PoC kanıtı yok."}</li>`);
  if (low.length) steps.push(`<li><b class="t">Düşük güvenli kanıtlar ayıklandı</b>
    ${fmt(low.length)} kanıt seviye hesabına katılmadı. Nedeni: ${esc(lowReasons.join(", "))}.
    <div class="evgrid">${group(low, true)}</div></li>`);
  if (sus.length) steps.push(`<li><b class="t">PoC güven analizi</b>
    ${fmt(sus.length)} PoC deposu şüpheli veya kaldırılmış bulundu; bunlara dayanan kanıtlar düşük güvene indirildi.
    <ul class="muted-list">${sus.slice(0, 4).map(r => `<li>${esc(r.url.replace("https://github.com/", ""))}: ${esc((r.reasons || [])[0] || r.verdict)}</li>`).join("")}</ul></li>`);
  if (high.length) steps.push(`<li><b class="t">Yüksek güvenli kanıtlar türe göre gruplandı</b>
    <div class="evgrid">${group(high, false)}</div></li>`);
  steps.push(`<li><b class="t">En güçlü tür seçildi</b>
    ${lvl ? `En güçlü yüksek güvenli kanıt türü <span class="badge b-${decisive[0].kind}">${KIND_TXT[decisive[0].kind]}</span>.
      Bunu belirleyen ${decisive.length > 1 ? `${fmt(decisive.length)} bağımsız kanıt var; tek biri bile yeterdi` : "tek kanıt yeterli"}:
      ${[...new Set(decisive.map(e => SRC[e.source] || e.source))].map(esc).join(", ")}.`
      : "Yüksek güvenli kanıt olmadığı için seviye E0."}</li>`);
  steps.push(`<li><b class="t">Skorlar karara katılmadı</b>
    CVSS ${v.cvss ?? "–"} · EPSS ${pct(v.epss)} · SSVC Automatable: ${esc(v.ssvc_automatable || "–")}. Bunlar sıralama ve filtre içindir; seviyeyi değiştirmez.</li>`);
  if (levelEvents.length) steps.push(`<li><b class="t">Seviye geçmişi</b>
    ${levelEvents.map(e => `E${e.old_level} → E${e.new_level} <span class="sub">(${esc(new Date(e.at).toLocaleString("tr-TR", { dateStyle: "short", timeStyle: "short" }))})</span>`).join(" · ")}</li>`);
  steps.push(`<li class="final"><b class="t">Sonuç: <span class="lvl l${stored}">E${stored}</span> ${esc(LEVEL_TXT[stored])}</b>
    ${stored !== lvl ? `<span class="sub">Kayıtlı seviye bu hesaptan farklı; bir sonraki taramada yeniden hesaplanacak.</span>` : ""}
    ${v.kev_date ? `<div class="sub">CISA KEV'e eklenme: ${esc(v.kev_date)}${v.ransomware ? " · ransomware kampanyalarında kullanılıyor" : ""}</div>` : ""}</li>`);

  box.innerHTML = `<div class="vhead"><span class="lvl l${stored}">E${stored}</span>
      <div><h3>${esc(v.cve_id)}</h3><div class="sub">${esc(v.title || "")}</div></div>
      <a href="/?cve=${encodeURIComponent(v.cve_id)}">Radarda aç →</a></div>
    <ol class="steps">${steps.join("")}</ol>`;
}

async function loadExamples() {
  const box = document.getElementById("examples");
  const picks = [["E3 · KEV'de", "levels=3&kev=yes&sort=epss"], ["E3 · yalnızca vendor/VulnCheck", "levels=3&kev=no&sort=epss"],
                 ["E2 · erken uyarı", "levels=2&kev=no&days=30&date_field=any&sort=epss"], ["E1 · şüpheli PoC'li", "levels=3,2,1,0&poc=suspicious"],
                 ["E0 · gündemde", "levels=0&trending=1&sort=trend"]];
  const res = await Promise.all(picks.map(([, q]) => getJSON(`/api/vulns?${q}&limit=1`).catch(() => null)));
  box.innerHTML = "Örnekler:" + picks.map(([t], i) => {
    const it = res[i]?.items?.[0];
    return it ? ` <button type="button" data-cve="${esc(it.cve_id)}" title="${esc(it.cve_id)}">${esc(t)}</button>` : "";
  }).join("");
}

document.getElementById("inspectForm").addEventListener("submit", e => { e.preventDefault(); inspect(document.getElementById("cveInput").value); });
document.getElementById("examples").addEventListener("click", e => { const b = e.target.closest("[data-cve]"); if (b) inspect(b.dataset.cve); });

// İçindekiler: görünen bölümü vurgula
const links = [...document.querySelectorAll("#toc a")];
const obs = new IntersectionObserver(entries => {
  entries.forEach(en => { if (en.isIntersecting) links.forEach(a => a.classList.toggle("on", a.getAttribute("href") === "#" + en.target.id)); });
}, { rootMargin: "-80px 0px -70% 0px" });
document.querySelectorAll("article > section").forEach(s => obs.observe(s));

loadStats().catch(() => {});
loadSources().catch(() => { document.getElementById("srcRows").innerHTML = '<tr><td colspan="6" class="err">Kaynak durumu alınamadı</td></tr>'; });
loadExamples().catch(() => {});
const q = new URLSearchParams(location.search).get("cve");
if (q) inspect(q).then(() => document.getElementById("inceleyici").scrollIntoView());
