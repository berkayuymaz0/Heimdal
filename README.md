# Heimdal

Skordan bağımsız, **kanıta dayalı** exploitable zafiyet radarı. Her CVE için CVSS yerine
bir *kanıt seviyesi* (E-level) ve bu seviyeyi doğuran kanıtlar tutulur.

| Seviye | Anlamı | Kaynaklar |
|---|---|---|
| E3 | Aktif sömürü (in-the-wild) | CISA KEV, ENISA EUVD exploited, MSRC `Exploited:Yes`, Fortinet/Cisco/Palo Alto PSIRT resmi ifadeleri, CISA SSVC `active`, Shadowserver honeypot ve CIRCL/CISA/ENISA KEV katalogları (CIRCL Vulnerability-Lookup üzerinden), VulnCheck KEV* |
| E2 | Silahlanmış exploit | Metasploit (exploit/auxiliary), Nuclei, Exploit-DB doğrulanmış (DoS hariç) |
| E1 | Public PoC | PoC-in-GitHub, Exploit-DB (doğrulanmamış/DoS), SSVC `poc`, vendor "PoC mevcut" ifadeleri, CIRCL PoC bildirimleri (GitHub depo/advisory, Exploit-DB, Packet Storm), VulnCheck XDB* |
| E0 | Kanıt yok | — |

\* `VULNCHECK_API_TOKEN` ile açılır (ücretsiz community hesabı).

**Düşük güvenli** kanıtlar detayda gösterilir ama seviyeyi yükseltmez: The Hacker News ve BleepingComputer
haber çıkarımları, CIRCL'deki ticari/topluluk KEV katalogları (Previdian, SiberKapan), Telegram/blog sömürü
bildirimleri ve **şüpheli veya kaldırılmış PoC depoları**. EPSS, CVSS, SSVC Automatable ve ransomware bilgisi
yalnızca sıralama/bağlam içindir.

## Nasıl çalışır (mimari)

Sunucu yoktur. Site **GitHub Pages** üzerinde statik olarak yayınlanır:

1. **GitHub Actions** (`.github/workflows/scan.yml`) yaklaşık 5 dakikada bir çalışır. Süresi dolan kaynakları tarar
   (EUVD/MSRC 30 dk, EPSS ve VulnCheck 60 dk, diğerleri 5 dk; değişmeyen dosyalar ETag ile indirilmez).
2. SQLite veritabanı turlar arasında **Actions önbelleğinde** saklanır.
3. Tarama sonunda `scheduler.py --export site` veritabanını statik JSON dosyalarına dönüştürür
   (`data/meta.json`, `data/index.json`, `data/cve/NNN.json`) ve site Pages'e yüklenir.
4. Filtreleme, sıralama, arama ve sayfalama tarayıcıda `web/data.js` ile yapılır.
5. Açık sayfa her dakika `meta.json`'ı yoklar; yeni bir sonuç varsa listeyi yeniler ve bildirim gösterir.

GitHub zamanlanmış işleri yoğunlukta birkaç dakika geciktirebilir. Depoda 60 gün hiç etkinlik olmazsa
GitHub zamanlanmış iş akışlarını durdurur; **Actions → Tara ve yayınla → Enable workflow** ile yeniden açılır.

## GitHub Pages kurulumu

1. Depo **Settings → Pages → Build and deployment → Source: GitHub Actions** seçilir.
2. İsteğe bağlı **Settings → Secrets and variables → Actions → New repository secret**:
   - `VULNCHECK_API_TOKEN`: VulnCheck KEV kaynağını açar (ücretsiz community hesabı).
   - `HEIMDAL_GITHUB_TOKEN`: Kendi GitHub token'ınız (yalnızca public repo okuma). Verilmezse Actions'ın otomatik
     token'ı kullanılır; PoC güven analizi için çoğu zaman yeterlidir.
3. **Actions → Tara ve yayınla → Run workflow** ile ilk çalıştırma başlatılır. İsterseniz "Tüm kaynakları tara"
   işaretlenir. İlk tur tüm geçmişi çeker (uzun sürebilir) ve bildirim üretmez.
4. Site `https://<kullanıcı>.github.io/<depo>/` adresinde yayınlanır.

Anahtarlar yalnızca Actions ortam değişkeni olarak kullanılır; veritabanına ve yayınlanan dosyalara yazılmaz.
Actions önbelleği silinirse (7 gün kullanılmazsa) tarama sıfırdan başlar ve seviye geçmişi kaybolur.

## Yerelde çalıştırma

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python scheduler.py --once --export site     # tüm kaynakları tara + siteyi üret
python3 -m http.server -d site 8000                     # http://localhost:8000
```

`--due` yalnızca süresi dolan kaynakları tarar; `--export` tek başına taramadan siteyi üretir;
`--only cisa_kev nuclei` belirli kaynakları çalıştırır. Testler: `.venv/bin/python -m pytest -q` (JS testleri için Node gerekir).

| Ortam değişkeni | Açıklama |
|---|---|
| `GITHUB_TOKEN` | GitHub API limiti (tokensız 60/saat) |
| `VULNCHECK_API_TOKEN` | VulnCheck KEV kaynağını açar |
| `HEIMDAL_DATA_DIR` | Veritabanı klasörü (varsayılan `data/`) |
| `HEIMDAL_SCAN_INTERVAL` | Tarama aralığı (sn), varsayılan 300; arayüzdeki "sonraki tarama" tahmini için de kullanılır |

## Nasıl çalışır sayfası

`nasil.html` (üst bardaki "❓ Nasıl çalışır"): karar akışı, seviye ve güven kuralları, kaynak tablosu (canlı),
tarama döngüsü, gündem ve PoC güven analizi. **Karar inceleyici** bir CVE için seviyenin hangi kanıtlarla, hangi adımlarla
belirlendiğini gösterir; detay panelindeki "Bu karar nasıl verildi?" bağlantısı da buraya gelir.

## Filtreler ve hazır görünümler

Filtreler VE ile birleşir; çok seçimli filtreler (seviye, kaynak) kendi içinde VEYA'dır. Filtre durumu URL'ye yazılır
(link paylaşılabilir, sayfa yenilenince korunur).

- **Seviye çipleri** (E3/E2/E1/E0): seçilen seviyeler gösterilir; her çipte diğer filtrelere göre kayıt sayısı. Alt+tık: yalnızca o seviye.
- **Zaman**: süre + neye uygulandığı: *seviye yükselmesi* (Heimdal'ın gözlemlediği), *CVE yayını*, *KEV'e eklenme* veya *herhangi biri*.
- **KEV**: hepsi / KEV'de / KEV'de değil. **Kaynak**: seçilen kaynaklardan en az birinde yüksek güvenli kanıt (haber kaynaklarında düşük güven de sayılır).
- **Diğer**: uzaktan + yetkisiz (CVSS AV:N ve PR:N; CVSS vektörü olmayan kayıtlar dahil edilmez), SSVC otomatize edilebilir, ransomware, gündemde, PoC güveni.

| Hazır görünüm | Soru |
|---|---|
| 🚨 Acil | Son 7 günde E3'e geçen veya KEV'e eklenenler |
| ⚡ Erken uyarı | Son 30 günde silahlanmış (E2) ama sömürü kanıtı ve KEV kaydı olmayanlar, EPSS'e göre |
| 🆕 Yeni exploitable | Son 7 günde yayınlanmış ve PoC/exploit'i çıkmış (E1+) |
| 🎯 Uzaktan + yetkisiz | Ağdan, yetkisiz sömürülebilen E2/E3 |
| 🔥 Gündemde / 💀 Ransomware / ⚠ Şüpheli PoC | Seviyeden bağımsız ilgili kesit |

Sayaç kartlarına tıklamak da ilgili görünümü açar.

## Gündem (sosyal medya sinyali)

CIRCL Vulnerability-Lookup'taki `seen` kayıtları (Bluesky, Mastodon, infosec.exchange…) CVE başına sayılır.
24 saatte ≥5 bahsetme ve önceki 7 günün günlük ortalamasının ≥3 katı olursa CVE **🔥 Gündemde** işaretlenir
(aynı CVE için 7 günde bir). Gündem, seviyeden bağımsızdır: henüz kanıtı olmayan (E0) bir CVE de gündeme girebilir.

## PoC güven analizi

GitHub PoC depolarının ~%2'si zararlıdır (El Yadmani ve ark., *Beyond the Surface*; SecurePoC, USENIX WOOT 2025).
Her PoC deposu statik sinyallerle **Güvenilir / Belirsiz / Şüpheli / Kaldırılmış** olarak etiketlenir:

- Güçlü sinyal (tek başına şüpheli): derlenmiş dosya/arşiv (köklü depolarda yalnızca bilgi), çözülüp
  çalıştırılan gizlenmiş kod, `powershell -enc`, veri sızdırma uç noktaları (Discord/Telegram webhook, pastebin),
  README/kurulum betiğinde `curl | sh`.
- Zayıf sinyal (iki tanesi şüpheli): 30 günden yeni sahip hesabı, 3 günden yeni ve yıldızsız depo, CVE'nin hiç geçmemesi.
- Güvenilir: ≥20 yıldız, ≥1 yıllık hesap ve hiç sinyal yok.

Yalnızca PoC deposu olan URL'ler analiz edilir (projenin kendi advisory/issue sayfaları değil). Analiz depo başına
3 GitHub API isteği kullanır: **tokensız saatte ~15 depo**, `GITHUB_TOKEN` ile tur başına 150 depo. 30 günde bir yenilenir.

## Tarayıcı bildirimleri

🔔 **Bildirimler** → eşik seç (E3 / E2+ / E1+) → **Bildirimleri aç**. Site statik olduğu için bildirimler
**yalnızca sekme açıkken** gelir: sayfa her dakika yeni tarama sonucunu kontrol eder ve seviyesi eşiğe yükselen
CVE'leri bildirir. Sayfa yeniden açıldığında son 24 saatte kaçırılan yükselmeler bildirilir. 3'ten fazla olay
tek özet bildirimde toplanır. "🔥 Gündemdeki zafiyetler için de bildir" gündeme girenleri de ekler.
Ayarlar yalnızca tarayıcıda (localStorage) saklanır. Bir kaynağın ilk çalıştırması (bootstrap) olay üretmez.

## Yapı

- `collectors/` kaynak başına modül; `feeds.py` RSS tabanlı vendor PSIRT ve haber kaynakları.
- `core/exploitability.py` E-level hesabı ve seviye yükselme olayları.
- `core/textclass.py` vendor/haber metninden exploitation sınıflandırması (olumsuz cümleleri ayıklar).
- `core/scanner.py` tarama motoru, `core/export.py` statik site üretimi.
- `scheduler.py` komut satırı (tarama + dışa aktarma).
- `web/index.html` radar, `web/nasil.html` nasıl çalışır sayfası, `web/data.js` tarayıcı tarafı veri katmanı ve filtreler.
- `.github/workflows/scan.yml` zamanlanmış tarama + Pages yayını, `test.yml` testler.

## Yol haritası

1. ✅ MVP: KEV, SSVC, Metasploit, Nuclei, Exploit-DB, PoC-in-GitHub, EPSS, cvelistV5
2. ✅ Bildirimler, 5 dk otomatik tarama; EUVD, MSRC, Fortinet, Cisco, Palo Alto, THN, BleepingComputer, VulnCheck KEV
3. ✅ CIRCL sightings (Shadowserver honeypot, KEV katalogları, gündem), PoC güven analizi
4. (Ertelendi) Envanter + eşleştirme, SSVC karar ağacı, Nuclei ile aktif doğrulama
5. ✅ GitHub Actions + GitHub Pages ile sunucusuz yayın
