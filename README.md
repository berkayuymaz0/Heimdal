# Heimdal

Skordan bağımsız, **kanıta dayalı** exploitable zafiyet radarı. Her CVE için CVSS yerine
bir *kanıt seviyesi* (E-level) ve bu seviyeyi doğuran kanıtlar tutulur.

| Seviye | Anlamı | Kaynaklar |
|---|---|---|
| E3 | Aktif sömürü (in-the-wild) | CISA KEV, ENISA EUVD exploited, MSRC `Exploited:Yes`, Fortinet/Cisco/Palo Alto/Ivanti PSIRT resmi ifadeleri, Rapid7'nin kendi sömürü gözlemi (MDR/IR), Apple / Chrome / Android bülten notları, CVE kaydındaki CNA exploit beyanı (ör. Juniper), Google Project Zero 0-day ITW listesi, CERT/CC, JPCERT/CC, CERT-FR ve CISA ICS duyuruları, CISA SSVC `active`, Shadowserver honeypot ve CIRCL/CISA/ENISA/Shadowserver KEV katalogları (CIRCL Vulnerability-Lookup üzerinden), VulnCheck KEV* |
| E2 | Silahlanmış exploit | Metasploit (exploit/auxiliary; `auxiliary/dos` hariç), Nuclei (toplu tarama şablonu; çoğu yalnızca tespit eder ama internet çapında hedef bulmayı sağlar) |
| E1 | Public PoC | PoC-in-GitHub, Trickest (adında CVE geçen GitHub depoları), Exploit-DB (tümü; "doğrulanmış" yalnızca OffSec'in bir kez test ettiğini gösterir, açıklamada belirtilir), SSVC `poc`, vendor "PoC mevcut" ifadeleri, Metasploit `auxiliary/dos` modülleri (yalnızca hizmet engeller), CIRCL PoC bildirimleri (GitHub depo/advisory, Exploit-DB, Packet Storm), VulnCheck XDB* |
| E0 | Kanıt yok | — |

\* `VULNCHECK_API_TOKEN` ile açılır (ücretsiz community hesabı).

**Düşük güvenli** kanıtlar detayda gösterilir ama seviyeyi yükseltmez: The Hacker News, BleepingComputer ve SecurityWeek
haber çıkarımları (belirsiz cümleler — "reportedly", "could be", "according to" — iddia sayılmaz), Rapid7'nin başkasından aktardığı sömürü/PoC bilgisi, CIRCL'deki ticari/topluluk KEV katalogları (Previdian, SiberKapan) ve doğrulanmamış ("suspected") katalog kayıtları, Telegram/blog sömürü
bildirimleri ve **şüpheli veya kaldırılmış PoC depoları**. EPSS, CVSS, SSVC Automatable ve ransomware bilgisi
yalnızca sıralama/bağlam içindir.

**Birden çok CVE içeren metin**: Bülten, haber veya CVE kaydındaki sömürü ve yalanlama cümlesi CVE adı veriyorsa yalnızca adı
geçen CVE'lere yazılır ("yalnızca CVE-A sömürülüyor" cümlesi aynı bültendeki CVE-B'yi E3 yapmaz). CVE adı vermeyen cümle
("bu açıklar sömürülüyor") Fortinet, Cisco, Palo Alto bültenlerinde, CERT-FR uyarılarında (*alerte*) ve CISA ICS bildirimlerinde
öğenin tüm CVE'leri için, diğer bülten ve haber beslemelerinde (CERT-FR *avis* dahil) öğe en fazla 3 CVE içeriyorsa geçerlidir. Aynı öğe bir CVE için
hem sömürü kanıtı hem yalanlama üretmez. Başka bir CVE'ye ait beyan ("CVE-B'ye benzer, o
sömürülmüştü", "CVE-B'nin sömürüldüğü biliniyor") bültenin veya CVE kaydının kendi CVE'lerine yazılmaz (cümlenin geri kalanı yine okunur); bültenin kendi açığından
da söz eden ("bu açık ve CVE-B sömürülüyor", "bu açık CVE-B yamasını aşıyor ve sömürülüyor") ya da kime ait olduğu açık olmayan
cümle yazılır. CERT-FR zaman çizelgesi tablosunda sütun başlığı, içi boş satır ve "Aucune connue" gibi olumsuz satır kanıt sayılmaz.
Ivanti yazılarında CVE numaraları advisory bağlantılarının adreslerinden de okunur; görünür metin 1-3 CVE anıyorsa genel cümle yalnızca onlara yazılır.

## Çalıştırma

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn api.app:app --port 8000      # http://localhost:8000
```

Sunucu açılır açılmaz tarama motoru başlar ve **5 dakikada bir** tarar (`HEIMDAL_SCAN_INTERVAL`, saniye).
Her kaynağın kendi en kısa aralığı vardır ([tablo](#kaynaklar-ve-tarama-aralığı)); süresi dolmamış kaynak o turda atlanır.
Haber kaynakları (The Hacker News, BleepingComputer, SecurityWeek) yalnızca düşük güvenli kanıt üretir. BleepingComputer ve SecurityWeek
özetlerinde CVE vermez: başlığı sömürü, 0-day veya KEV'den söz eden yazının sayfası okunur (yalnızca sitenin kendi alan adından). Site sayfayı
vermezse (ör. bot denetimi) kaynak o tur "warn" durumuna geçer ("N haber sayfası okunamadı") ve yazı özetiyle işlenmiş sayılır.
NVD kanıt üretmez; CVE kaydında eksik olan CVSS puanını/vektörünü ve vendor/ürün bilgisini (NVD'nin CPE eşleşmesinden) tamamlar. CVE kaydının puanının
üzerine yazmaz, CVE kaydı da yeniden okununca NVD'nin tamamladığını silmez (ayrıntı: "CVE kaydı ve NVD").
Bir bültenin ham metninde (bağlantı adresleri dahil) CVE olduğu hâlde hiç CVE çıkarılamazsa kaynak o tur "warn" durumuna geçer ("N öğede CVE okunamadı");
uydurma numaralar, Heimdal'ın bilerek atladığı öğeler ve haber/Rapid7 yazılarında yalnızca bağlantıda geçen CVE'ler sayılmaz.
Değişmeyen dosyalar ETag ile tekrar indirilmez. Arayüzdeki **⟳ Şimdi tara** tüm kaynakları hemen çalıştırır.

İlk kurulumda geçmiş veriyi tek seferde doldurmak için (~20 dk):

```bash
HEIMDAL_SCANNER=0 .venv/bin/python scheduler.py --once --enrich-limit 60000
```

Tek süreç/tek worker çalıştırın: tarama motoru API sürecinin içinde bir iş parçacığıdır. Aynı anda tek süreç tarar
(`DATA_DIR/scan.lock`): sunucu o anda tarıyorsa `scheduler.py --once` bunu söyleyip çıkar, komut tararken sunucu o turu atlar.
Süreç ölünce kilit kendiliğinden kalkar; 90 dakikayı aşan `--once` da kapatılır (`HEIMDAL_WATCHDOG_MINUTES`).

### Kaynaklar ve tarama aralığı

Hata veren kaynak en geç 60 dakikada bir yeniden denenir, aralığı daha uzun olsa da. Vulnrichment'ın 10080 dakikası bir haftadır.

| Kaynak | Ad | En kısa aralık |
|---|---|---|
| `cisa_kev` | CISA KEV | 5 dk |
| `euvd` | ENISA EUVD | 30 dk |
| `msrc` | Microsoft MSRC | 30 dk |
| `vulncheck_kev` | VulnCheck KEV | 60 dk |
| `circl_kev` | CIRCL KEV katalogları | 60 dk |
| `fortinet` | Fortinet PSIRT | 5 dk |
| `cisco` | Cisco PSIRT | 5 dk |
| `paloalto` | Palo Alto PSIRT | 5 dk |
| `ivanti` | Ivanti PSIRT | 60 dk |
| `apple` | Apple güvenlik güncellemeleri | 180 dk |
| `chrome` | Google Chrome Releases | 60 dk |
| `android` | Android Güvenlik Bülteni | 360 dk |
| `zeroday_itw` | Project Zero 0-day ITW | 360 dk |
| `certcc` | CERT/CC Vulnerability Notes | 60 dk |
| `jpcert` | JPCERT/CC | 60 dk |
| `certfr` | CERT-FR (ANSSI) | 60 dk |
| `cisa_ics` | CISA ICS bildirimleri | 60 dk |
| `rapid7` | Rapid7 Labs | 60 dk |
| `metasploit` | Metasploit | 5 dk |
| `nuclei` | Nuclei | 5 dk |
| `exploitdb` | Exploit-DB | 5 dk |
| `poc_github` | PoC-in-GitHub | 5 dk |
| `trickest` | Trickest CVE (GitHub PoC depoları) | 720 dk |
| `thehackernews` | The Hacker News | 5 dk |
| `bleepingcomputer` | BleepingComputer | 5 dk |
| `securityweek` | SecurityWeek | 5 dk |
| `circl` | CIRCL Vulnerability-Lookup | 5 dk |
| `ycombinator` | Hacker News (YC) tartışmaları | 30 dk |
| `cvemon` | Intruder cvemon (sosyal medya gündemi, X dahil) | 60 dk |
| `zdi` | Zero Day Initiative | 60 dk |
| `poc_trust` | PoC güven analizi | 5 dk |
| `cvelist` | CVE Program (cvelistV5) | 5 dk |
| `vulnrichment` | CISA Vulnrichment (SSVC arşivi) | 10080 dk |
| `nvd` | NVD (CVSS tamamlama) | 120 dk |
| `patchstatus` | Linux yama durumu (Red Hat, Ubuntu, Debian) | 60 dk |
| `epss` | FIRST EPSS | 60 dk |

### API anahtarları

Arayüzdeki **🔑 API anahtarları** bölümünden girilir: GitHub, VulnCheck KEV ve NVD anahtarları, Telegram ayarları, sitenin genel adresi
ve bildirim iletişim adresi ([tabloda](#ortam-değişkenleri) "evet" yazanlar). **Test et** değeri kaydetmeden dener: GitHub, VulnCheck KEV, NVD ve
bot token'ı ilgili servise sorulur, grup kimliğine deneme mesajı gönderilir; diğer ayarların yalnızca biçimi denetlenir. Anahtarlar `data/heimdal.db` içinde
saklanır (dosya izni 600), API'den yalnızca maskeli döner ve uç noktalar yalnızca localhost'tan kabul edilir: bağlantı loopback olmalı, `Host`
başlığı `localhost`/`127.0.0.1`/`[::1]` olmalı ve tarayıcı `Origin` gönderdiyse o da yerel olmalı (DNS rebinding ve
aynı makinedeki ters vekile karşı). Ters vekil başlığı (`X-Real-IP`, `X-Forwarded-For`, `Forwarded`, `Via`) taşıyan istek de
reddedilir. Hiç başlık eklemeyen bir vekil (varsayılan ayarlı nginx) ayırt edilemez: **ters vekil arkasında `HEIMDAL_PUBLIC=1`
şarttır**; yönetim uçları o zaman hiç tanımlanmaz. Manuel tarama (`POST /api/scan`) da aynı kurala tabidir.
Arayüzden girilen değer aynı adlı ortam değişkeninin önüne geçer. [Herkese açık modda](#herkese-açık-mod) tersidir: panel yoktur ve ortam değişkeni,
veritabanında kalmış eski değerin (ör. yerelden taşınan yedek) önüne geçer; ezilen ayarın adı günlüğe yazılır, değeri yazılmaz.

### Ortam değişkenleri

Son sütun, ayarın 🔑 panelinden de girilip girilemediğini gösterir. "Yalnızca ortam" yazanlar panelde yoktur ve değişince yeniden başlatma gerekir.

| Değişken | Açıklama | Panelden |
|---|---|---|
| `GITHUB_TOKEN` | PoC güven analizini hızlandırır: GitHub API sınırı saatte 60 yerine 5000 istek olur | evet |
| `VULNCHECK_API_TOKEN` | VulnCheck KEV kaynağını açar | evet |
| `NVD_API_KEY` | İsteğe bağlı; NVD'den CVSS ve vendor/ürün tamamlamasını hızlandırır | evet |
| `TELEGRAM_BOT_TOKEN` | Telegram botunun token'ı ([kurulum](#telegram-grubu)) | evet |
| `TELEGRAM_CHAT_ID` | Bildirimlerin gideceği grup veya kanalın kimliği; bot komutları yalnızca grupta ve sayısal kimlikle çalışır | evet |
| `TELEGRAM_MIN_LEVEL` | Gruba gidecek en düşük seviye: `3`, `2` veya `1` (varsayılan 2 = E2 ve üstü) | evet |
| `TELEGRAM_TRENDING` | Gündem olayları da gruba gitsin mi: `1` veya `0` (varsayılan 1) | evet |
| `TELEGRAM_HEARTBEAT_MINUTES` | Durum mesajı aralığı, dakika (varsayılan 60, panelde en az 5; `0` kapatır). Sorunlar aralık beklenmeden bildirilir | evet |
| `TELEGRAM_DIGEST_HOUR` | Günlük özetin saati, Türkiye saatiyle (varsayılan 9; `off` kapatır) | yalnızca ortam |
| `TELEGRAM_COMMANDS` | Bot komutları (varsayılan 1; `0` kapatır) | yalnızca ortam |
| `HEIMDAL_PUBLIC_URL` | Telegram mesajlarındaki bağlantıların ve paylaşım önizlemesindeki resmin adresi. Railway'de boşsa Railway alan adı kullanılır, başka yerde boşsa mesajda panel bağlantısı olmaz | evet |
| `HEIMDAL_VAPID_SUB` | Web Push iletişim adresi (`mailto:...` veya `https://...`) | evet |
| `HEIMDAL_PUBLIC` | [Herkese açık mod](#herkese-açık-mod): Railway'de açıktır, yalnızca `0` kapatır; başka yerde kapalıdır, yalnızca `1` (ya da `true`, `yes`, `on`) açar | yalnızca ortam |
| `HEIMDAL_DATA_DIR` | Veritabanı, yedekler ve VAPID anahtarının klasörü (varsayılan depodaki `data/`) | yalnızca ortam |
| `HEIMDAL_SCAN_INTERVAL` | Tarama döngüsü, saniye (varsayılan 300) | yalnızca ortam |
| `HEIMDAL_SCANNER` | `0`: sunucu taramaz; elle tarama, Telegram durum mesajı, günlük özet ve bot komutları da kapanır (varsayılan 1) | yalnızca ortam |
| `HEIMDAL_STALL_MINUTES` | Bu süreyi aşan tarama `/api/health`'te sorun sayılır (varsayılan 60) | yalnızca ortam |
| `HEIMDAL_WATCHDOG_MINUTES` | Bu süreyi aşan taramada süreç kapanır; Railway veya systemd yeniden başlatır (varsayılan 90) | yalnızca ortam |
| `HEIMDAL_RATE_LIMIT` | IP başına dakikada en fazla `/api` isteği (varsayılan 120, `0` kapalı) | yalnızca ortam |
| `HEIMDAL_MAX_SUBSCRIPTIONS` | En fazla Web Push aboneliği (varsayılan 2000) | yalnızca ortam |
| `HEIMDAL_BACKUP_KEEP` | Saklanacak günlük yedek sayısı (varsayılan 7, en az 1) | yalnızca ortam |

## Dayanıklılık

- **`GET /api/health`**: API, veritabanı ve tarama motoru sağlıklıysa 200, değilse 503 ve sorun listesi döner
  (iş parçacığı durmuş, tarama 60 dakikayı aşmış veya art arda 3 tur başarısız). Railway sağlık kontrolü bunu kullanır;
  VDS kurulum betiği de açılışı bununla doğrular; dışarıdan bir uptime servisiyle de izlenebilir. 503 vermeyen uyarılar `warnings`'tedir (arayüzde tarama durumunun ipucunda da
  görünür): bayat kaynak, bir günden uzun süredir hata veren ve hiç başarılı olmamış kaynak, alınamayan veya 48 saatten eski
  yedek, yapılamayan bakım, az disk, Telegram gönderim hatası. Kapalı veya yapılandırılmamış kaynak uyarı vermez. `issues` hepsini
  değişmeyen bir anahtarla (`stale:cisa_kev`, `backup` …) verir. Başarısız yedek ve bakım saatte bir yeniden denenir;
  bakımın son adımları (`VACUUM`, `PRAGMA optimize`, WAL kesme) başarısızsa ertesi günkü bakımda. "Yedek eski" ve "hiç başarılı olmadı"
  uyarıları açılıştan sonraki ilk tur bitmeden verilmez (son tarama bir saatten yeniyse hemen verilir).
- Tarama turu hata verirse motor durmaz; art arda hatalarda aralık 5 → 10 → 20 → 30 dakikaya uzar. Aralık tur başlangıcından
  sayılır, iki tur arasında en az 30 saniye beklenir. Çalışan kaynakların hepsi hata verirse (tam ağ kesintisi) tur başarısızdır;
  kapalı kaynaklar ve o tur ağa soracak bir şeyi olmayanlar hesaba katılmaz, "değişmedi" (304) yanıtı başarıdır. Tek bir
  kaynağın hatası turu başarısız yapmaz. Kesinti bitince hatalı kaynaklar bir sonraki turda sıralarını beklemeden denenir.
- **Takılan kaynak diğerlerini durdurmaz.** Her isteğin toplam süre sınırı vardır; bağlantı, yönlendirmeler, yeniden denemeler ve
  indirme aynı süreyi paylaşır: genelde 300 sn, tek bülten ve GitHub isteği 60, CVE kaydı 40, yama durumu belgesi 180, SSVC arşivi
  1.200 sn. Bağlantı kurma ayrıca 10 saniyeyle sınırlıdır (sunucunun her adresi için); 40 saniyedir bağlanılamıyorsa istek
  yeniden denenmez. Yavaş kaynaklar (PoC güven analizi, CVE Program, SSVC arşivi, NVD, yama durumu) kanıt kaynaklarından sonra çalışır,
  onlardan sonra yalnızca EPSS gelir. Bir tarama yine de 90 dakikayı aşarsa süreç kapanır; Railway (`restartPolicyType: ALWAYS`) veya
  systemd (`Restart=always`) yeniden başlatır. Elle başlatılan yerel sunucu kapalı kalır. Kesilen kaynak sonraki turda bir kez en sona alınır.
- **Bildirimler yavaş kaynakları beklemez:** bekleyenler ilk yavaş (ya da önceki turda kesilmiş) kaynaktan önce ve tur bitince
  gönderilir; arada yalnızca yeni bir E3 varsa. Kaydı henüz okunmamış CVE'lerin (en fazla 100) başlığı, ürünü ve
  "kaydı yok/reddedildi" bilgisi gönderimden önce okunur. Yalnızca analiz edilmemiş GitHub depolarına dayanan E1 yükselmesi aynı
  turdaki güven analizini bekler (tur kesilirse en fazla 30 dakika sonraki ilk gönderimde gider).
- Bir kaynağın turu yazma sırasında hata verirse yazdıkları son kayıt noktasına (commit) kadar geri alınır ve kaynak "hata" durumuna
  geçer. Çoğu kaynakta bu, turun tamamıdır; uzun işlerini parça parça kaydedenlerde (CIRCL, CVE Program, NVD, CISA Vulnrichment,
  PoC güven analizi) önceki parçalar kalır.
- Tam liste kaynaklarında bir turda kayıtların %20'sinden (en az 50) fazlası kaybolursa silme atlanır ve kaynak
  "uyarı" durumuna geçer; yarım gelen bir dosya seviyeleri düşürüp sahte bildirim üretemez. EUVD, VulnCheck KEV ve
  CIRCL KEV sayfalaması eksik kalırsa tur hata sayılır.
- Değişmeyen kaynak (304) son işlenen içeriğin durumunu korur: "uyarı", içerik düzelene kadar sürer; araya giren ağ hatasından
  sonra o durum geri gelir (CERT-FR'nin iki beslemesinde okunamayan öğeler besleme başına izlenir). ETag yalnızca içerik işlenip kaydedilince saklandığından işlenememiş içerik "çalışıyor" görünmez.
  Dosyanın değil zamanın yarattığı uyarı (3 günden eski EPSS skor tarihi) her turda bugüne göre yeniden hesaplanır. EPSS dosyası
  değişmediyse, yalnızca skoru eksik yeni bir CVE izlemeye girdiyse yeniden indirilir.
- Kaynak tablosundaki kanıt sayısı, kaynağın başka adla yazdıklarını da içerir: CVE Program'da CISA SSVC ve CNA beyanları, CIRCL'de
  Shadowserver gözlemleri. Kanıt yazmayan kaynaklarda (EPSS, NVD, ZDI, gündem, güven analizi, yama durumu, SSVC arşivi) "–" görünür
  (`/api/sources`: `evidence_total: null`).
- **CIRCL KEV katalogları** (`circl_kev`, saatte bir): CISA, ENISA, Shadowserver, CIRCL, Previdian ve SiberKapan kataloglarının
  tam listesi okunur; geri çekilen kayıt silinir, kurumun adı kaydın kendisinden gelir, bir katalog kaydını çekince diğerininki
  kalır, uuid'si yenilenen kayıt aynı kanıt sayılır. KEV katalogları artık `circl`'den ayrı bir kaynaktır: `circl` seçili kayıtlı
  bir filtreye bu kanıtlar için `circl_kev` de eklenmelidir. Liste okunurken değişirse (sayı farkı, iki kez gelen kayıt) baştan, en çok üç kez okunur; yine tutmazsa ya da
  yanıtın biçimi değişmişse tur hata sayılır ve hiçbir şey değişmez. Silme sınırı katalog başınadır: yüksek güvenli (kurumsal)
  bir katalog bir turda kayıtlarının %20'sinden (en az 10) fazlasını kaybederse ya da tarihlerini yitirirse onun kanıtı korunur ve
  kaynak "uyarı"da katalogun adını yazar; diğerleri olağan işlenir. Previdian ve SiberKapan seviyeyi değiştiremez, sınırları yoktur.
  Açıkça geri çekilen kayıt sınıra bakılmadan silinir. Kurumsal bir katalog kalıcı olarak kalktıysa uyarı kendiliğinden geçmez:
  `collectors/circl_kev.py` içindeki `KEV_CATALOGS` tablosundan satırını çıkarıp yeniden başlatın, kanıtı sonraki tam turda silinir.
  Eski sürümün `circl` adıyla yazdığı KEV kanıtları ilk eksiksiz turda, aynı işlemde silinir; o tura kadar geçerlidir.
- Olayın "gönderildi" işareti ve Telegram mesajı aynı veritabanı işleminde yazılır, gönderim ondan sonra başlar: süreç
  arada ölürse Telegram mesajı kuyrukta kalır ve sonraki turda gider. Süreç tam gönderim ile kayıt arasında ölürse ya da
  Telegram'ın cevabı yolda kaybolursa o tek mesaj ikinci kez gidebilir.
- Push bildirimlerinin kuyruğu yoktur: en fazla bir kez gönderilir, süreç o anda ölürse kaybolur; push hatası Telegram'ı
  etkilemez. Paralel gönderilir. Bir turda kaç bildirim ulaşmazsa ulaşmasın tek başarısızlık sayılır (biri bile ulaşırsa
  sayaç sıfırlanır); art arda 5 turda başarısız olan abonelik silinir, push servisinin iptal edildi dediği (404/410) hemen.
  Bildirim olayın gerçekleştiği zamanı taşır (gecikmeli teslimde varış anını değil); 24 saatten eski olaylar
  (ör. uzun kesinti sonrası) bildirilmez. Yedekten geri yüklemeden sonraki ilk tur bütünüyle sessizdir (bkz. Yedekleme).
- Seviye yükselmesi olayı yalnızca kanıt gerçekten yeni olduğunda üretilir: bir kaynağın ilk taraması, CVE Program'ın
  birikmiş kayıtlarının ilk okunuşu ve önceki sürümün okuduğu bültenlerin yükseltmeden sonraki ilk yeniden okunuşu
  (turda kaynak başına en fazla 40 bülten; Apple ve Android'de tek turda, kaynağın son başarılı turundan sonra yayımlananlar
  hariç) seviyeyi sessizce günceller. Sessiz okunan eski beyan yükseltme gününü değil, bültenin yayın gününü
  (CERT-FR'de revizyonunkini) alır. Gönderilmeden iptal edilen yükselme özet ve istatistiklerde sayılmaz. Her olay onu tetikleyen kaynağı saklar (`/api/events`).
- Son 14 günde aynı veya daha yüksek bir seviyeye yükselmesi bildirilmiş bir CVE'nin geri yükselmesi bildirilmez.
  Yükselmesi bildirilmemiş (ilk tarama, eski tarihli kanıt) bir CVE'de yalnızca seviyeyi düşüren kaynağın kendi kaydını
  geri eklemesi susturulur; başka bir kaynağın yükseltmesi bildirilir. Yükselmesi 14 günden
  önce bildirilmiş bir CVE'nin seviyesini düşüren kaynak kaydını 14 gün içinde geri eklerse bu geri yükselme de bildirilmez. Yanlış seviyeyi kaldıran onarım düşüşleri
  sayılmaz. Seviye, yükselme bildirimi gönderilmeden düşerse bildirim (varsa çelişki uyarısıyla) iptal edilir ve
  "son yükselme" tarihi hâlâ geçerli olan önceki yükselmeye döner. CVE yine de başladığı seviyenin üstünde kaldıysa
  (E0 → E3 bekliyordu, E2'ye düştü) onun yerine kalan yükselme (E0 → E2) bildirilir. İptal edilen yükselme hiç duyulmadığı için sonraki
  gerçek yükselmeyi susturmaz.
- CVE Program'da kaydı olmayan ID'ler (👻) varsayılan listede gizlidir ("Diğer → Kaydı olmayan CVE'leri göster"),
  haftada bir yeniden kontrol edilir. 90 günden eski sosyal medya bahsetmeleri silinir.
- Arayüz sunucuya ulaşamazsa uyarı bandı gösterir ve bağlantı gelince kendiliğinden yenilenir.
- **Yanıt boyutu sınırı**: Bir yanıtın açılmış hâli en fazla 64 MB olabilir. Sınır şu tek belgelerde 20 MB'tır: Fortinet, Cisco,
  Palo Alto, Ivanti, JPCERT, CERT-FR ve CISA ICS bildirimleri, haber yazıları, Linux yama durumu belgeleri (Red Hat, Ubuntu, Debian).
  Aşan yanıt kesilir; bozuk veya sonsuz bir yanıt sunucuda belleği dolduramaz. Sonra:
  - Toplu listede o kaynağın turu hata sayılır. CIRCL bildirimlerinde ise aynı sayfa önce daha küçük parçalarla yeniden okunur.
  - Tek belgede yalnızca o belge atlanır. Bülten ve bildirimde (Apple, Android, MSRC dahil) kaynak "warn" durumuna geçer ve belge sonraki turlarda
    yeniden denenir; haber yazısı özetiyle işlenir; CVE kaydı yeniden deneme kuyruğunda kalır; yama durumu belgesi 7 gün sonra
    yeniden sorulur; bir dosyası okunamayan PoC deposu güvenilir sayılmaz.
  - SSVC arşivi (Vulnrichment) belleğe alınmadan akış hâlinde okunur, sınırı sıkıştırılmış 600 MB'tır. Aşarsa tur hata sayılır, o ana
    kadar okunan kararlar kalır.
- **Güvenlik başlıkları**: Sayfalar `Content-Security-Policy` ile sunulur. Yalnızca kendi kaynaklarımıza izin verilir;
  satır içi script'e izin yoktur (tüm JS ayrı dosyalardadır); `frame-ancestors 'none'` ve
  `object-src 'none'` uygulanır. Tüm yanıtlarda `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` ve
  `X-Frame-Options: DENY` başlıkları bulunur.
- **Hız sınırı ve önbellek**: IP başına dakikada 120 `/api` isteği (aşılırsa 429 + `Retry-After`; `/api/health` muaf).
  IPv6'da adres değil /64 öneki sayılır. Liste, sayaç, kaynak ve istatistik yanıtları 60 sn önbellekte tutulur (en çok 500
  yanıt ve 32 MB; 256 KB'ı aşan yanıt saklanmaz); tarama bitince önbellek geçersizleşir. İstatistik sayfasının dört dönemi
  ayrıca arka planda hazırlanır (bkz. "İstatistik").
  Herkese açık modda istemci adresi ters vekilin yazdığı `X-Real-IP`'tir (Railway ve VDS kurulumundaki Caddy yazar); yoksa
  `X-Forwarded-For`'un son girdisi, o da yoksa ya da değer bir adres değilse bağlantı adresi. Başka bir vekil kullanıyorsan bu başlığı
  istemciden geleni ezerek yazdır, yoksa istemci kendi sınırını seçebilir.
- **Girdi sınırları**: `/api/vulns` yalnızca bilinen kaynak adlarını kabul eder; `q` ve `vendor` en çok 200 karakter, `offset` en
  çok 1.000.000 olabilir. Geçersiz değer 422 döner; nedeni `detail` alanında Türkçe yazar.
- **`/api/vulns` yanıtındaki ipuçları**: `suggestions`, `vendor` hiçbir kayıtla eşleşmediğinde benzer üretici adları; `note`, tam CVE araması
  boş döndüğünde nedeni (`rejected`: geri çekilmiş, `filtered`: kayıt var ama diğer filtreler eliyor; kayıt yoksa `null`).

## Yedekleme ve geri yükleme

Tarama motoru günde bir kez veritabanının tutarlı bir kopyasını alır: `DATA_DIR/backups/heimdal-YYYYMMDD.db.gz`
(izin 600, son 7 yedek). Web Push anahtarı yanına `heimdal-YYYYMMDD.vapid.pem` adıyla konur ve yedekle birlikte silinir. İkisi de
gizlidir (yedek, API anahtarlarını da içerebilir); paylaşma. Son yedek `/api/health` → `last_backup`'ta görünür.

```bash
.venv/bin/python scheduler.py --backup-now                              # hemen yedek al (sunucu açıkken de olur)
.venv/bin/python scheduler.py --restore data/backups/heimdal-20261217.db.gz   # sunucu KAPALIYKEN
```

Geri yükleme yedeği ayrı bir dosyada denetler (bütünlük, Heimdal veritabanı olması, bu sürüme göçü), mevcut veritabanını son yazılarıyla
birlikte `heimdal.db.before-restore-<zaman>` olarak saklar (en yeni iki kopya ve geri yüklenen kopya kalır) ve dosyayı tek adımda değiştirir. Hangi adımda
kesilirse kesilsin yerinde ya eski ya yeni veritabanı durur. Diskte yedeğin açılmış hâli ile mevcut veritabanının kopyası kadar boş
yer gerekir.

- Heimdal çalışırken geri yükleme reddedilir: önce sunucuyu ve `scheduler.py`'yi durdur. Geri yükleme sürerken de Heimdal açılmaz.
  Veritabanını başka bir program (ör. açık bir `sqlite3`) kilitli tutuyorsa komut sonsuza dek beklemez, hata verir ve hiçbir şeyi değiştirmez.
- Komut, veri klasörünün sahibi olan kullanıcıyla çalıştırılmalıdır; değilse hangi `sudo -u …` ile çalışacağını söyleyip çıkar.
- VAPID anahtarı yalnızca yerinde anahtar yoksa yedekten konur; olan anahtarın üzerine yazılmaz. Yeni bir makineye taşırken iki
  dosyayı aynı klasöre koy, yoksa mevcut push abonelikleri geçersizleşir.
- Geri yüklemeden sonraki **ilk tur sessizdir**: yedekten bu yana olan ve büyük bölümü zaten bildirilmiş yükselmeler yeniden
  gönderilmez, listede ve günlük özette görünür. Bu turda sırası gelmemiş kaynaklar da okunur. Yedek alındığında gönderilmeyi bekleyen 24 saatten yeni olaylar yine gider. Yarıda
  kesilen, hiçbir kaynağın okunamadığı ya da yalnızca seçili kaynakları tarayan (`--only`) tur sessizliği bitirmez.

Railway'de: `railway ssh` ile `ls /data/backups` çalıştırıp yedeği seç. Başlatma komutunu (`railway.json` → `startCommand`)
`python scheduler.py --restore-once /data/backups/<dosya> && uvicorn api.app:app --host 0.0.0.0 --port ${PORT:-8000}` yapıp yeniden deploy et
(geri yükleme sunucu açılmadan önce çalışır). `--restore-once` aynı dosyayı (adı ve boyutu `DATA_DIR/.restored` içinde ve veritabanının kendisinde) ikinci kez
yüklemez: komut unutulsa da sonraki yeniden başlatmalar yeni veriyi ezmez. Açıldıktan sonra komutu eski haline getir. Yedekler aynı
volume'de durur; volume'ün kendisine karşı korunmak için ara sıra bir yedeği ve anahtarını bilgisayarına indir.

Günlük bakım (`core/maintenance.py`, yedekten sonra): seviyesi kanıtıyla uyuşmayan CVE'lerin sessizce onarılması
(açılışta, ilk turdan önce de yapılır; bildirim gitmez), `PRAGMA optimize`, WAL dosyasının kesilmesi,
60 günden eski yama-durumu işaretlerinin budanması; boş sayfalar dosyanın %15'ini aşarsa ve diskte yer varsa haftada en fazla bir `VACUUM`.
`/api/health` → `disk` veri klasörünün boş alanını ve veritabanı/WAL boyutunu gösterir; boş alan %10'un veya 1 GB'ın
altına inerse uyarı verir (Telegram durum mesajında da görünür), %12'nin ve 1,2 GB'ın üstüne çıkınca uyarı kalkar.

## İstatistik

`/istatistik.html` (üst bardaki "📊 İstatistik"): günlük seviye yükselmeleri, KEV eklemeleri, en çok aktif sömürülen
vendor'lar (yazımlar birleştirilir; tıklayınca radarda aynı sayıda kayıt açılır), kaynak katkısı, tek kuruma dayanan E3'ler, exploit hızı dağılımı ve
**CISA KEV'den önce**: dönemde KEV'e eklenenlerden kaçında CISA dışı bir kaynağın aktif sömürü kanıtının KEV'den önce
tarihli olduğu (medyan gün farkı, ilk kanıtı veren kaynak; CISA'nın kendi kayıtları — KEV, SSVC, ICS ve CIRCL'deki CISA kopyası — sayılmaz,
başka kaynakların KEV kopyaları KEV'den önce tarihli olamayacağı için ayrıca elenmez; tarih kaynağın kendi tarihidir).
Her grafiğin altında tablo görünümü vardır.

Sayfanın dört dönemi (30, 90, 180, 365 gün) her taramadan sonra arka planda hesaplanır (`api/prepared.py`); yenisi bitene kadar önceki
sonuç gösterilir, bu yüzden sayılar radardakinden kısa süre geride kalabilir. Uzun taramada 10 dakikada bir yenilenir, 30 dakikadan eski ya da
dünden kalan sonuç sunulmaz. Hazır sonuç yoksa (açılışın ilk saniyeleri, API'den istenen başka bir dönem) istek anında hesaplanır.

- **Sayılar listelerle aynıdır.** Radardaki sayaç kartlarında ve bu sayfada bir listeye bağlanan her sayı, açtığı listenin toplamıdır; geri
  çekilmiş veya CVE kaydı olmayan CVE'ler ikisinde de sayılmaz. Şüpheli PoC kartı depoları değil CVE'leri sayar.
- **Süreler.** Radar kartları kayan penceredir (şu andan geriye 24, gündemde 48 saat). İstatistik sayfasının dönemi UTC günleriyledir:
  dönemin ilk gününün başından şu ana kadar.
- **Kayıt başlangıcı.** Yükselmeleri Heimdal kaydeder: kaydın başladığı günden öncesi grafikte taralıdır, çünkü o günlerin sayısı
  sıfır değil bilinmiyordur; sayaç kartı dönemin kaç gününün kayıtlı olduğunu yazar. Kayıt, ilk yükselmeyle ya da (daha önceyse) ilk görülen CVE ile başlar. Grafik yükselmenin olduğu günü gösterir (CVE sonradan düşse de); "son 24 saatte" sayıları yalnızca seviyesini koruyanları sayar.
- **Tek kuruma dayanan E3**, *Diğer → Tek kuruma dayanan E3* filtresiyle aynı tanımdır: kaynaklar değil kurumlar sayılır (CISA KEV + CISA SSVC = CISA).
- **Exploit hızı.** İlk sömürü tüm zamanları, ilk public exploit seçilen dönemde yayımlanan CVE'leri kapsar. Kayıttan önceki PoC "0-day" değil
  "CVE kaydından önce" diye yazılır: CVE kaydı çoğu zaman PoC'den günler ya da haftalar sonra yayımlanır; çok eski kayıtlarda numara
  sonradan verilmiştir.

## Exploit hızı ve KEV yama son tarihi

- Kanıt tarihi, Heimdal'ın bulduğu an değil, **kaynağın iddiayı yayımladığı andır**:
  - Kataloglar: KEV `dateAdded`, EUVD `exploitedSince`, VulnCheck KEV `date_added`, Exploit-DB yayın tarihi,
    Project Zero keşif tarihi (bilinmiyorsa yama tarihi), CIRCL bildirim zamanı.
  - RSS/Atom bültenleri ve haberler (Cisco, Fortinet, Palo Alto, Chrome, Ivanti, CERT/CC, JPCERT, CERT-FR, Rapid7,
    haber siteleri): öğenin yayın tarihi. Bülten güncellenirse (sürümü, tarihi veya beslemedeki metni değişirse) yeniden
    okunur; sonradan eklenen sömürü/PoC beyanı Heimdal'ın gördüğü gün sayılır. CISA ICS: CSAF sürüm tarihi.
  - CERT-FR ve JPCERT bülten değişse de beslemesini değiştirmez: son 30 günün bültenleri 6 saatte bir yeniden okunur;
    okunamayanlar sonraki turlarda yeniden denenir ve kaynak o sürece "warn" durumunda kalır.
    CERT-FR'de sonradan eklenen beyan, onu anan (yoksa en son) revizyonun tarihini alır.
  - CISA SSVC: kararın zaman damgası; CNA exploit beyanı: CNA kaydının güncellenme tarihi. Değer yükselirse
    (poc → active) yükselmenin tarihi.
  - MSRC: revizyon notu sömürüden söz ediyorsa ("Exploitation Detected") o revizyon. Yoksa ilk taramada ve hiç okunmamış eski
    belgede açığın ilk yayını; daha önce okunan belgede sonradan beliren beyan Heimdal'ın gördüğü gün; güncel ama ilk kez
    okunan belgede açığın son revizyonu. Her turda
    son 3 ayın belgeleri denetlenir, son 30 günde güncellenmiş diğer aylar sırayla okunur (turda toplam en fazla 6 belge;
    okunamayan belge sona kalır). Microsoft beyanı geri çekerse (`Exploited:No`, başka bir aylık belge de doğrulamıyorsa) MSRC kanıtı silinir ve seviye kalan kanıta göre düşer.
  - Sürekli yeniden okunan bültenler (MSRC; Apple'ın son 45 günü, 25-80 bülten; Android'in son 6 ayı): ilk taramada
    (Apple ve Android'de yükseltmeden sonraki ilk turda da) bültenin yayın tarihi; sonraki turlarda
    yeni beliren sömürü notu Heimdal'ın gördüğü gün (not iki okuma arasında eklenmiştir). Sayfanın "son güncelleme"
    tarihi kullanılmaz: Android Mart bülteni Aralık'ta güncellenmiş görünür ama sömürü notu Mart'tan beri oradadır.
  - Tarih vermeyen kaynaklar (Metasploit, Nuclei, PoC-in-GitHub, Trickest): ilk taramadan sonra gelen kanıtın görüldüğü
    gün; ilk taramadaki tarihsiz kanıtlar sayılmaz. PoC-in-GitHub için exploit hızında deponun oluşturulma tarihi kullanılır.
  - Kaynak tarihi bugünden ileri olamaz (saat dilimi / hatalı besleme).
- Bu tarih "bildirim gönderilsin mi" (30 günden eski kanıtla yükselme bildirilmez), exploit hızı ve "KEV'den önce"
  istatistiğinde kullanılır. Bildirim, zaman çizelgesindeki yükselme anı ve "son 24 saatte yükselen" sayısı ise
  Heimdal'ın yükselmeyi gördüğü andır.
- Detay panelinde "Exploit hızı": ilk kamuya açıklamadan ilk public exploit'e, ilk silahlanmış exploit'e ve ilk sömürüye kaç gün
  geçtiği. Yalnızca açıklamadan önceki **sömürü** "0-day" diye yazılır; CVE kaydından önceki PoC "CVE kaydından N gün önce"dir
  (kayıt çoğu zaman PoC'den sonra yayımlanır). İlk açıklama: CVE kaydının yayını, üretici/CERT bülteni (MSRC,
  Apple, Chrome, Android, Fortinet, Cisco, Palo Alto, Ivanti, CISA ICS), ZDI advisory'si ve Project Zero'nun yama
  tarihinden en erkeni. CVE kaydı çoğu zaman bültenden haftalar-aylar sonra yayımlanır (Chrome CVE-2019-5786: bülten
  Mart, kayıt Haziran); yalnızca kayda göre ölçülse 0-day'ler şişerdi. Sıralama: *exploit hızı*; filtre: *Diğer → Exploit hızı*.
- CISA KEV yama son tarihi (`dueDate`) detayda ve 7 gün içinde dolanlarda satır rozeti olarak gösterilir.
  Hazır görünüm **⏰ Yama tarihi yaklaşan**: son tarihi 14 gün içinde dolan E3'ler; filtre *Diğer → KEV yama son tarihi* (süresi geçmişler dahil).

## Nasıl çalışır sayfası

`http://localhost:8000/nasil.html` (üst bardaki "❓ Nasıl çalışır"): karar akışı, seviye ve güven kuralları, kaynak tablosu (canlı),
tarama döngüsü, gündem ve PoC güven analizi. **Karar inceleyici** bir CVE için seviyenin hangi kanıtlarla, hangi adımlarla
belirlendiğini gösterir; detay panelindeki "Bu karar nasıl verildi?" bağlantısı da buraya gelir. E3'te kanıt kaydı ile bağımsız kurum
sayısını ayrı yazar; geri çekilmiş, CVE Program'da kaydı olmayan, çelişkili ve yalnızca toplayıcı kaynağa dayanan CVE'de uyarır. Kayıt
yüklenemezse nedeni (izlenmiyor, hız sınırı, sunucu ya da ağ hatası) yazar.

Düşük güvenli her kanıtın yanında (inceleyicide, çekmecede ve API'de `low_reason`) nedeni yazar: *haber kaynağı*, *topluluk bildirimi*,
*şüpheli/kaldırılmış PoC deposu* veya *başkasından aktarım* (Rapid7'nin aktardığı haber; ticari/topluluk KEV katalogları ve doğrulanmamış
katalog kayıtları). `/api/vulns/{cve}` yanıtındaki `trending`, gündem filtresiyle aynı ölçüttür.

## Liste ve çekmece

- **Son sütun etkin sıralamanın tarihidir**, tarih yoksa "–" yazar: seviye, son yükselme ve acil sıralamasında *Yükselme* (son yükselmenin
  seviyeleriyle, ör. "E1 → E3"; API'de `last_change`, `old_level`, `new_level`), KEV'de *KEV'e eklenme*, KEV yama tarihinde *Son tarih*,
  exploit hızında *İlk sömürü* (açıklamaya göre gün farkıyla). Yayın, EPSS, CVSS ve gündem sıralamasında *Yayın*.
- Kaynak rozetinin üzerine gelince kaynağın tam adı, kanıt türü ve sayısı yazar. Kesikli rozet düşük güvenlidir (haber, topluluk, aktarım, şüpheli
  PoC). Bütün seviye ve rozetlerin açıklaması tablonun üstündeki "Seviyeler ve rozetler ne anlama geliyor?" bölümündedir.
- 860 px ve altında satırlar karttır: sinyal rozetleri (🌐, ransomware, ⚖, ⚠…) görünür, kaynak rozetleri yalnızca çekmecededir. Üst barda yer
  olmadığı için tarama arızası bant olarak çıkar.
- 1240 px ve altında tarama etiketi yalnızca saati ya da yaşı yazar ("13:55", "10 gün önce", "Taranıyor", "Tarama sorunu"): tamamı ipucunda, arızanın
  ayrıntısı bantta. 1024 px ve altında "⟳ Şimdi tara" yalnızca simgedir.
- "Son tarama" bugün değilse saat yerine yaşı yazar ("10 gün önce") ve noktası sarıdır; son bir saat içindeki tarama gece yarısını geçse de
  eski sayılmaz.
- 860 px ve altında kartın sağında EPSS ve altında CVSS puanı yazar. 600 px ve altında üst menü simge ve altında kısa adıdır. Hazır görünüm
  düğmeleri telefonda ve dokunmatik ekranda 40 px yüksekliğindedir.
- 600 px ve altında hazır görünümler yana kayan tek satırdır; üretici, zaman, KEV, kaynak ve diğer filtreler "Filtrele" düğmesiyle açılır,
  düğmede kaçının etkin olduğu yazar.
- Çekmecede CVSS puanının sürümü yazar. Yüksek güvenli kanıtların ve PoC depolarının ilk 5'i, etkilenen ürünlerin ilk 20'si açık gelir; kalanı tek
  düğmeyle açılır (gizli kalan şüpheli depo varsa sayısı yazar). Üstteki bağlantılar bölümlere götürür.
- Çekmecedeki ‹ › düğmeleri ve ← → tuşları listedeki önceki/sonraki kaydı açar, sayfanın ucunda komşu sayfaya geçer. Geri tuşu yine tek
  seferde listeye döner. Listede olmayan kayıtta (doğrudan bağlantı) düğmeler kapalıdır.
- "Kopyala": CVE numarası, bağlantı ya da kısa özet (seviye, ürün, CVSS/EPSS/KEV, sömürüyü bildiren kurumlar, çelişki uyarısı ve bağlantı).
- Klavye: Enter satırı açar, Esc çekmeceyi ya da açık menüyü kapatır. Liste kendiliğinden yenilenince odak ve açık kaydın vurgusu
  aynı CVE'de kalır. Satırdan metin seçmek çekmeceyi açmaz.

## Filtreler ve hazır görünümler

Varsayılan sıralama **yayın tarihi** (en yeni CVE üstte). Filtreler VE ile birleşir; çok seçimli filtreler (seviye, kaynak) kendi içinde VEYA'dır. Filtre durumu URL'ye yazılır
(link paylaşılabilir, sayfa yenilenince korunur). Son çalışan filtre tarayıcıda da saklanır; adreste ya da saklananda geçersiz veya artık
bulunmayan bir değer varsa yerine varsayılan konur. Tek kayıt bağlantısına (`?cve=…`) saklanan filtreler eklenmez.

Liste yenilenemezse eldeki kayıtlar silinmez, üstünde uyarı çıkar. "Sunucuya ulaşılamıyor" bandı yalnızca ağ hatasında ve 5xx'te görünür;
hız sınırına (429) takılan sayfa sunucunun istediği kadar bekleyip kendiliğinden yeniden dener. Arka plandaki sekme durumu dakikada bir sorar.

- **Seviye çipleri** (E3/E2/E1/E0): seçilen seviyeler gösterilir; her çipte diğer filtrelere göre kayıt sayısı. Alt+tık: yalnızca o seviye.
- **Zaman**: süre + neye uygulandığı: *seviye yükselmesi* (Heimdal'ın gözlemlediği), *CVE yayını*, *KEV'e eklenme* veya *herhangi biri*.
- **Arama**: Kelimeler sırasız aranır; her biri CVE numarası, başlık, üretici, ürün veya açıklamadan en az birinde geçmelidir. Tırnak içi tek
  ifadedir (`"pan os" palo`); ilk 6 kelime kullanılır. Büyük/küçük harf İngilizce ve Türkçe harflerde sayılmaz, `İ`, `I`, `ı` ve `i` aynıdır
  (`MİCROSOFT` = `microsoft`); `ü`/`u` gibi ayrı harfler ve başka alfabelerin (ör. `É`/`é`) büyük/küçük farkı eşleşmez.
  Tam CVE numarası aranınca seviye filtresi uygulanmaz ve CVE Program'da kaydı olmayan da bulunur; seçtiğiniz diğer filtreler geçerlidir.
  Kayıt diğer filtrelere takılıyorsa bu yazılır ve filtreler tek düğmeyle temizlenir. Geri çekilmiş (REJECTED) CVE listede çıkmaz, nedeni yazılır.
- **Vendor**: Aynı üreticinin yazımları birlikte süzülür ("Microsoft" = "Microsoft Corporation", "Cisco" = "Cisco Systems, Inc."). Yalnızca
  şirket türü ekleri ve elle doğrulanmış kısa bir liste birleştirilir (`core/vendors.py`); emin olunmayan yazımlar ayrı kalır.
  Yazılan ad hiçbir kayıtla eşleşmiyorsa filtre uygulanmaz; adında o metin geçen üreticiler önerilir.
- **KEV**: hepsi / KEV'de / KEV'de değil. **Kaynak**: seçilen kaynaklardan en az birinde yüksek güvenli kanıt (haber kaynaklarında düşük güven de sayılır).
- **Diğer**: 🌐 internetten sömürülebilir (aşağıya bakın), SSVC otomatize edilebilir, ransomware, gündemde, PoC güveni.

| Hazır görünüm | Soru |
|---|---|
| 🚨 Acil | Son 7 günde E3'e geçen veya KEV'e eklenenler |
| ⚡ Erken uyarı | Son 30 günde silahlanmış (E2) ama sömürü kanıtı ve KEV kaydı olmayanlar, EPSS'e göre |
| 🆕 Yeni exploitable | Son 7 günde yayınlanmış ve PoC/exploit'i çıkmış (E1+) |
| 🌐 İnternetten sömürülebilir | Dışarıdan, giriş gerektirmeden ve kimse tıklamadan sömürülebilen E2/E3 |
| ⏰ Yama tarihi yaklaşan | CISA KEV yama son tarihi 14 gün içinde dolan E3'ler |
| 🔥 Gündemde / 💀 Ransomware / ⚠ Şüpheli PoC | Seviyeden bağımsız ilgili kesit |

Hazır görünüm seçilince arama ve vendor filtresi korunur. Sayaç kartlarına tıklamak da ilgili görünümü açar; kart, sayısının
tamamını gösterdiği için aramayı ve vendor'ı temizler.

## Çelişkili kanıt, bağımsız kurumlar ve bağlam

Çelişki, bağımsız kurum sayısı, CWE, düzeltildiği sürüm, geçici çözüm, ZDI ve Linux yama durumu **seviyeyi değiştirmez**. CVE kaydından ve
Vulnrichment arşivinden okunan SSVC `active`/`poc` kararı ise kanıttır. Bu özelliklerin bir bölümü VulnRadar projesinden uyarlandı.

- **⚖ Çelişkili kanıt**: Resmî kaynakların (vendor PSIRT, CERT, CVE kaydındaki CNA beyanı) "sömürüden haberdar değiliz" ve
  "sömürü raporları yanlıştı" cümleleri `context` tablosuna kaydedilir. Aşağıdaki iki durumda CVE çelişkili sayılır:
  - CVE E3'tür ve yalanlama ilk aktif sömürü kanıtından **sonra** tarihlidir. Sömürü başlamadan önceki "henüz sömürü yok"
    beyanı yalnızca detayda görünür. CNA beyanı, CNA'nın kayıttaki tarihiyle (yoksa yayın günüyle) saklanır; cümle aynı kaldıkça
    kaydın sonraki güncellemeleri tarihi değiştirmez.
  - CVE E3'tür ve resmî bir düzeltme yayımlanmıştır (tarihine bakılmaz).

  Vendor PSIRT'leri yalnızca kendi ürünleri için konuşur: başka üreticinin CVE'si hakkındaki etki bülteni yalanlama sayılmaz.
  Haber kaynakları, MSRC `Exploited:No` (varsayılan değer) ve CISA ICS'in her bildirimde tekrarlanan kalıp cümlesi
  çelişki üretmez. Liste ve detayda rozet, *Diğer → Çelişkili kanıt* filtresi ve istatistik kartı vardır. Bir E3
  çelişkiye düşerse (yalanlama sonradan gelir ya da yalanlaması olan CVE sonradan E3'e çıkarsa) Telegram'a CVE başına
  bir kez "⚖ Çelişkili kanıt" mesajı gider; Web Push'a gitmez. Mesaj, detay ve istatistik sayfası aynı beyanı öne alır;
  çelişki doğurmayan beyan detayda ayrıca "Resmî beyan" satırındadır.
- **Bağımsız kurumlar**: Kaynaklar değil kurumlar sayılır. CISA KEV, CISA SSVC, CISA ICS ve CIRCL'deki CISA KEV kopyası tek kurumdur
  (CISA). CVE kaydındaki CNA beyanı üreticinin kendi beyanıdır (Cisco bülteniyle aynı kurum). Üretici bülteni ve Rapid7'nin kendi
  gözlemi, metinde CISA veya başka bir üretici anılsa da kendi kurumunun sayılır. ENISA, CISA KEV verisini EUVD'ye aktardığı için CISA
  varken ayrı sayılmaz. CERT'lerin aktardığı üretici beyanı ("Cisco indique que…", "According to Microsoft…") üreticinin sayılır.
  Detayda "N bağımsız kurum: CISA, Microsoft" yazar. Filtre: *Diğer → Tek kuruma dayanan E3*.
- **Toplayıcı kaynaklar**: VulnCheck KEV, CIRCL kataloğu ve Project Zero listesi başka kurumların raporlarını toplar; yalnızca başka kurum
  yoksa sayılırlar. Yalnızca toplayıcıya dayanan E3'ler (`vulns.e3_basis`) listede "yalnız VulnCheck" gibi bir rozetle işaretlenir ve 🚨 Acil
  listesinde (`sort=urgent`) bağımsız doğrulananlardan sonra gelir.
- **CWE**: CVE kaydındaki ilk CWE saklanır (önce CNA, sonra CISA ADP) ve detayda gösterilir. *Diğer → Zafiyet türü* filtresi
  vardır: komut/kod enjeksiyonu, deserialization, dosya yükleme, bellek bozulması, kimlik doğrulama atlatma, yetki yükseltme,
  SQLi, XSS, SSRF, dizin geçişi. Mevcut E1+ kayıtlar ilk açılışta bir kez CVE Program'dan yeniden okunur
  (cvelist kuyruğu, turda 1.500 kayıt; olay üretmez).
- **Okunamayan güncelleme** (`cvelist`): deltaLog'da değiştiği bildirilen bir CVE kaydı okunamazsa (429, zaman aşımı,
  bozuk kayıt) CVE yeniden deneme kuyruğunda tutulur ve sonraki turlarda okunur. Bir turda okunamayan kayıt 20'den ve
  okunanların %10'undan fazlaysa kaynak "uyarı" durumuna geçer.
- **deltaLog boşluğu** (`cvelist`): deltaLog yaklaşık son 30 günü tutar. Heimdal daha uzun kapalı kaldıysa aradaki değişiklikler
  görülmemiştir: izlenen E1+ kayıtlar turda en fazla 1.500'er, sessizce (bildirimsiz) yeniden okunur (54 bin kayıtta ~3 saat). Şimdi
  değişen ve hiç okunmamış CVE'ler önce gelir, yeniden başlatma telafiyi baştan başlatmaz; kaynak telafi bitene kadar "uyarı"da kalır.
  Ayrıca her turda en uzun süredir okunmamış 100 kayıt (bir günden eski) yenilenir: 74 bin CVE'de tam tur ~2,6 gün, günde en fazla
  28.800 küçük istek. Sunucu hız sınırı (429) uyguladıysa sonraki tur bu yenilemeyi atlar.
- **CVE kaydı ve NVD**: CVSS puanı, vektörü ve kaynağı (`vulns.cvss_source`: `cna`, `adp`, `nvd`) hep birlikte değişir. Sıra:
  CNA'nın puanı, sonra CVE kaydındaki ADP (CISA) puanı, ikisi de yoksa NVD. Kayıttan geri çekilen puan silinir ve NVD doldurabilir;
  NVD yalnızca kendi verdiği puanı günceller. Kaynağı bilinmeyen eski puanın üzerine NVD yazmaz; CVE kaydı yeniden
  okununca kayıtta puan varsa o geçer, yoksa eski puan NVD'nin sayılır ve silinmez. Vendor ve ürün çift
  olarak alınır: önce CNA'nın, sonra ADP'nin ikisi de dolu olan ilk girdisi. "n/a", "unknown", "unspecified" gibi yer tutucular boş
  sayılır ve saklanmaz (eskiden saklanmış olanlar ilk açılışta bir kez boşaltılır); daha eksik bir çift, dolu olanın üzerine yazılmaz. Vendor'ı bilinmeyen kaydın çiftini CISA KEV ya da NVD bütün olarak verir.
- **NVD taraması** (`nvd`, 2 saatte bir): İlk tam taramadan sonra son değişenler okunur; turun sayfa sınırına sığmayan ya da yarıda
  kesilen pencere sonraki turda kaldığı sayfadan sürer. Taramadan sonra izlemeye giren ve vendor'ı veya CVSS'i eksik olan CVE'ler tek
  tek sorulur: turun isteklerinin en fazla yarısı (anahtarsız 10, anahtarla 30 CVE), önce E3; cevap alınan CVE 30 gün,
  NVD'nin reddettiği (4xx) ya da cevabı bozuk gelen CVE bir gün yeniden sorulmaz. Art arda üç bağlantı, hız sınırı veya sunucu hatası turu bitirir;
  bitiren sunucu hatasıysa (5xx) o CVE'ler de bir gün bekletilir, sonraki tur diğerleriyle sürer.
- **CISA Vulnrichment arşivi** (`vulnrichment`, haftada bir): cvelist yalnızca deltaLog'da değişen ve başka kaynaktan
  bilinen CVE'lerin kaydını okur; CISA'nın SSVC `poc`/`active` dediği ama başka hiçbir kaynakta geçmeyen eski CVE'ler
  (Aralık 2026'da ~36 bin) böylece hiç girmiyordu. github.com/cisagov/vulnrichment arşivi (~120 MB tar.gz, ~10 sn)
  akış hâlinde taranır; yalnızca Heimdal'da SSVC kararı olmayan CVE'lere karar yazılır ve CVE resmi kayıtla
  doğrulanmak üzere cvelist kuyruğuna alınır. Arşiv bazen resmi kayıttan geridir, bu yüzden mevcut karar asla
  değiştirilmez; resmi kayıtta SSVC hiç yoksa arşivdeki karar korunur, açık bir karar (ör. `none`) varsa o geçerlidir.
  İlk tarama olay üretmez; sonrakilerde eski kararlar "geç bulundu" olur, bildirim gitmez.
- **CVE numarası doğrulaması**: 1999'dan önceki ve gelecek yıldan sonraki numaralar (Telegram/sosyal metinlerdeki
  "CVE-1234-12345", "CVE-2077-00666" gibi) kabul edilmez; eskiden girmiş olanlar günlük bakımda silinir.
- **Düzeltildiği sürüm**: CVE kaydındaki sürüm aralıklarından (`lessThan`, `changes`, etkilenen sürümden sonraki
  `unaffected`) hesaplanır ve detayda sürüm dalıyla gösterilir ("14.1 dalı: 43.56"). Başka bir aralıkta hâlâ etkilenen,
  sürüm olmayan ("publication", URL, commit), ön sürüm (rc, beta) ya da güvenle karşılaştırılamayan değer gösterilmez.
  CVE'nin açıklaması o sürümü hâlâ etkilenen sayıyorsa ("through 2.3.2", "2.3.2 and earlier") ya da aralığın başı sonundan
  büyükse (kayıt kendisiyle çelişiyor) değer yazılmaz;
  `lessThanOrEqual` düzeltmeyi söylemediği için sürüm olarak yazılmaz. Aynı ürün kayıtta ayrı satırlarda çakışan aralıklarla
  farklı sürümlerde düzeliyorsa (platform ya da paket farkı saklanmaz) hiçbiri yazılmaz. Dalları aynı başlangıçla yazılmış kayıtlarda (Apple) yalnızca en
  yüksek dalın düzeltmesi yazılır ve `*` ile belirtilir; eski dallar için üretici bültenine bakın. Satırın boş olması düzeltme
  olmadığı anlamına gelmez; üretici bülteniyle doğrulayın.
- **Geçici çözüm**: Fortinet, Cisco, CISA ICS ve Red Hat CSAF belgelerindeki workaround/mitigation metni detayda gösterilir.
  CISA'nın genel savunma önerileri atlanır.
- **Zero Day Initiative** (yayımlanmış advisory'ler, 60 dk): Advisory bağlantısı detayda gösterilir. "(0Day)" etiketli,
  yani yamasız açıklananlar için "⏳ ZDI 0-day" rozeti ve *Diğer → Yamasız açıklanmış* filtresi vardır.
- **Linux yama durumu** (Red Hat CSAF/VEX; Ubuntu ve Debian için OSV; 60 dk): Yalnızca E2/E3 CVE'ler için çalışır. Turda en
  fazla 400 CVE işlenir, her CVE 7 günde bir yeniden kontrol edilir. Sıra: önce hiç okunmayanlar
  (E3'ler, sonra seviyesi son yükselenler), ardından en uzun süredir okunmayanlar. Durumlar: düzeltildi,
  düzeltildi · düzeltme almayacak sürümler hariç (kalanlar destek dışı ya da dağıtım düzeltmeyeceğini bildirdi), kısmen düzeltildi (bazı
  paket/sürümlerde), yama bekliyor, düzeltilmeyecek, inceleniyor, etkilenmiyor, kayıt yok (404 ya da geri çekilmiş kayıt).
  Çekirdekte ana `linux` paketi belirler; bulut ve donanım türevlerine (`linux-aws`, `linux-hwe` …) yalnızca ana paket kayıtta
  yoksa bakılır. Yalnız Ubuntu Pro abonelerine açık düzeltme, olağan desteği süren sürümde "kısmen" sayılır. Emin olunamayan
  durumda "düzeltildi" yazılmaz. Okunamayan yanıt önceki durumu değiştirmez ve sonraki turlarda yeniden denenir; 20 MB'ı aşan
  belge (hangi dağıtımın olursa olsun) okunmaz, 7 gün sonra yeniden sorulur. Art arda 16 CVE'de yanıt vermeyen dağıtıma o tur bir daha sorulmaz, diğerleri sürer.
  Filtre: *Diğer → Linux dağıtımında yaması bekleyen E3* (yalnızca "yama bekliyor" ve "kısmen düzeltildi").

## Gündem (sosyal medya sinyali)

CIRCL Vulnerability-Lookup'taki `seen` kayıtları (Bluesky, Mastodon, infosec.exchange, Telegram…) ve Hacker News'te
CVE numarası geçen hikâye/yorumlar (`collectors/ycombinator.py`, Algolia HN Search API, anahtarsız) CVE başına
**farklı kişi** olarak sayılır. Otomatik hesaplar sayılmaz: son 30 günde 50 veya daha fazla farklı CVE paylaşan
yazarlar (CVE botları, `lore.kernel.org`, HKCERT gibi yayın siteleri). Ölçümde bahsetmelerin %85'i bu hesaplardan
geliyordu; ham sayımda yeni bir CVE'yi beş bot paylaşınca gündem oluşuyordu. Liste sabit değildir, her hesapta yenilenir.
24 saatte en az 5 farklı kişi ve önceki 7 günün günlük ortalamasının en az 3 katı kişi bahsederse CVE **🔥 Gündemde** işaretlenir
(aynı CVE için 7 günde bir). Gündem, seviyeden bağımsızdır: henüz kanıtı olmayan (E0) bir CVE de gündeme girebilir.

**X (Twitter) ve diğer kapalı platformlar.** X'in okuma API'si ücretli (2026'dan beri gönderi başına), Nitter kapatıldı;
LinkedIn'in ücretsiz arama API'si yok; Reddit yeni API erişimini ve RSS'i 2026 sonunda kapattı. X'teki gündem dolaylı
alınır: Intruder **cvemon**'un saatlik "trending" akışı (`collectors/cvemon.py`) sosyal medyada (Intruder'a göre X dahil)
en çok konuşulan 10 CVE'yi 0–100 "hype" puanıyla verir. Listede 📣 rozeti olur ve CVE 48 saat boyunca
*🔥 Gündemde* sayılır (rozet, filtre ve detay aynı ölçüttür), seviyeyi etkilemez. Intruder hangi platformu hangi ağırlıkla kullandığını açıklamaz.

## PoC güven analizi

GitHub PoC depolarının ~%2'si zararlıdır (El Yadmani ve ark., *Beyond the Surface*; SecurePoC, USENIX WOOT 2025).
İncelenen her depo statik sinyallerle **Güvenilir / Belirsiz / Şüpheli / Kaldırılmış** olarak etiketlenir:

- Güçlü sinyal (tek başına şüpheli): çalıştırılabilir dosya (`.exe .dll .scr .msi .hta .lnk .vbs .apk .docm .iso`), çözülüp
  çalıştırılan gizlenmiş kod, uzun base64 bloğu ve çözücü birlikte, `powershell -enc`, veri sızdırma uç noktaları
  (Discord/Telegram webhook, pastebin, transfer.sh, webhook.site, ngrok; son ikisi README'de sayılmaz), kurulum
  dosyasında (`setup.py`, `install.sh`, `setup.sh`, `requirements.txt`, `package.json`, `Makefile`) `curl | sh`.
- Zayıf sinyal (iki tanesi şüpheli): arşiv veya derlenmiş kitaplık (`.zip .jar .so .bin .pyc .rar .7z`), README'de veya
  kodda `curl | sh`, 30 günden yeni sahip hesabı, 3 günden yeni ve yıldızsız depo, CVE'nin hiç geçmemesi.
- Köklü depolarda (≥100 yıldız, ≥2 yıllık hesap) çalıştırılabilir dosya ve arşiv yalnızca bilgidir. Bilinen kurulum
  adreslerinden (`get.docker.com`, `sh.rustup.rs`, `raw.githubusercontent.com/nvm-sh`, `install.python-poetry.org`,
  `astral.sh`) `curl | sh` işaret sayılmaz; aynı satırda başka bir indirme komutu veya adres de varsa sayılır.
- Depo başına en fazla 12 dosya okunur: önce README, kurulum dosyaları ve adında `cve`, `exploit` veya `poc` geçen kod.
- Güvenilir: ≥20 yıldız, ≥1 yıllık hesap ve hiç sinyal yok.

**Yalnızca doğrudan GitHub deposu bağlantıları incelenir:** PoC-in-GitHub ve Trickest depoları ile CIRCL'in bildirdiği, adı PoC'ye benzeyen
depolar. VulnCheck XDB, Exploit-DB, Packet Storm, gist ve projelerin advisory/issue sayfaları incelenmez; oradaki PoC'ler için güven
etiketi yoktur. Analiz depo başına
3 GitHub API isteği kullanır: **tokensız saatte ~15 depo**, `GITHUB_TOKEN` ile tur başına en fazla 150 depo. Bir tur 60 saniyeyi
aşınca durur (hata sayılmaz), kalan depolar sonraki turlara kalır. 30 günde bir yenilenir.
Turun yarısı kanıtı son 14 günle tarihli yeni depolara (yeni eklenen bir kaynağın ilk taramasında gelen tarihsiz depolar birikimdir), %40'ı birikmiş analiz edilmemiş depolara, %10'u süresi dolanlara ayrılır;
boş kalan pay sıradakine geçer. İlk iki grupta sıra: önce seviyesi yalnızca GitHub PoC depolarına dayanan CVE'ler, sonra
EPSS ve CVSS'i yüksek olanlar; süresi dolanlarda en eski analiz veya deneme önce. Kaynak durumu bekleyen depo sayısını ve yaklaşık
günü yazar. Analiz edilmemiş depolar detayda "henüz güven analizi yapılmadı" uyarısıyla gösterilir.

- **Hata karar değildir.** Ağ hatası, 5xx veya okunamayan dosya önceki kararı ve kanıtın güvenini değiştirmez; depo 6 saat
  sonra yeniden denenir. "Kaldırılmış" yalnızca GitHub depo yok (404) ya da erişimi engellendi dediğinde yazılır. Tamamı
  okunamayan (eksik dosya, 200 KB'tan büyük kod dosyası, GitHub'ın kestiği dosya listesi) veya boş depo güvenilir sayılmaz;
  tam okunamayan depo önceki şüpheli kararından da aklanmaz (karar yalnızca hesabın ve deponun yeniliğine dayanıyorsa aklanır).
  Turda denenen depoların hiçbiri okunamazsa kaynak "uyarı" durumuna geçer. Art arda üç ağ hatası turu bitirir; geçersiz token kaynak durumunda yazılır.
- **Tek adres.** GitHub depo adresleri küçük harfli ve sonunda `/` olmadan saklanır: aynı depo farklı kaynaklardan farklı
  yazımla gelse de tek analizle eşleşir. Karar, depoyu PoC olarak gösteren bütün CVE'lerde görünür.

## Tarayıcı bildirimleri (Web Push)

🔔 **Bildirimler** → eşik seç (E3 / E2+ / E1+) → **Bildirimleri aç**. Bir CVE'nin seviyesi eşiğe
yükseldiğinde bildirim gelir; sekme kapalıyken de (tarayıcı uygulaması arka planda çalışıyor olmalı).
"🔥 Gündemdeki zafiyetler için de bildir" seçilirse gündeme giren CVE'ler de bildirilir.
Bir gönderimde 3'ten fazla olay varsa tek özet bildirim gider (bir taramada genelde en fazla iki gönderim olur: yavaş
kaynaklardan önce ve tur bitince); tıklayınca son 24 saatte yükselenler, özetteki
seviyelerle listelenir. Aktif sömürü (E3) içeren yükselme bildirimi ekranda kalır (sunucu `urgent` ile işaretler).

Panel sunucudaki durumu gösterir. Sayfa açılışında abonelik sunucuya sorulur (`POST /api/push/status`); kayıt silinmişse
tarayıcıdan yeni bir abonelik alınıp kayıtlı eşikle, izin sormadan yeniden yapılır; yarıda kesilen yenileme sonraki
açılışta tamamlanır. Test düğmesinin başarısızlığı 5 tur sayımına girmez. Tarayıcı aboneliği yenilerse (`pushsubscriptionchange`) ya da VAPID anahtarı
değişmişse yeni adres eskisinin yerine geçer (`POST /api/push/renew`), eşik ve gündem tercihi korunur. Abonelik adresi
gizli bilgi sayılır: yalnızca istek gövdesinde gönderilir, günlüğe yazılmaz.
İki sekme aynı anda açıksa yenileme, açma ve kapatma sırayla yapılır (`navigator.locks`; yoksa sırasız). **Kapat** kalıcıdır: tarayıcı
aboneliğin bırakılmasını yenileme diye bildirse de service worker yeniden abone olmaz; araya giren ya da yarıda kesilen bir işlem aboneliği
bıraktıysa sonraki sayfa açılışı kapatmayı tamamlar. **Aç** da kalıcıdır: önceki kapatmanın bilgisi silinemezse "açıldı" denmez, hata gösterilir.

Web Push yalnızca **HTTPS veya localhost** üzerinde çalışır. Sunucuyu ağda paylaşacaksanız önüne
TLS sonlandıran bir ters vekil (Caddy, nginx) koyun ve `HEIMDAL_PUBLIC=1` ile çalıştırın. VAPID anahtarı `data/vapid_private.pem`
dosyasındadır; silinirse mevcut abonelikler geçersizleşir ve her tarayıcı sayfayı bir sonraki açışında yenilenir. Abonelik yalnızca tarayıcıların push servislerine
(FCM, Mozilla, Apple, Windows) kabul edilir; başka adres sunucuyu keyfi hostlara istek atan bir araca çevirirdi.
Aynı nedenle gönderimde yönlendirme izlenmez (başarısız sayılır); anahtarları bozuk abonelik kaydedilmez.

## Yapı

- `collectors/`: kaynak başına bir modül; adları [kaynak tablosundakilere](#kaynaklar-ve-tarama-aralığı) yakındır. `feeds.py` RSS okuyan
  kaynakların hepsini içerir (Fortinet, Cisco, Palo Alto, Ivanti, Chrome, CERT'ler, CISA ICS, haber siteleri), `base.py` ortak
  tarama ve kaydetme kurallarını.
- `core/`:
  - Karar: `exploitability.py` seviye hesabı ve yükselme olayları, `textclass.py` bülten ve haber metninden sömürü beyanı çıkarma,
    `provenance.py` bağımsız kurum sayısı, `exposure.py` 🌐 etiketi, `poctrust.py` PoC deposunun güven kuralları, `trend.py` gündem,
    `fixed_versions.py` düzeltildiği sürüm, `vendors.py` üretici yazımlarını birleştirme, `vendor_search.py` üretici arama ve öneri.
  - Bildirim: `notifier.py` gönderilecek olayların seçimi ve Web Push, `telegram.py` Telegram mesajları ve kuyruğu, `telegram_bot.py` bot
    komutları ve günlük özet, `heartbeat.py` durum mesajı.
  - Altyapı: `scanner.py` tarama motoru, `db.py` veritabanı şeması ve göçler, `http.py` süre ve boyut sınırlı indirme, `settings.py` ayarlar,
    `backup.py` yedek ve geri yükleme, `maintenance.py` günlük bakım ve disk durumu.
- `api/`: `app.py` uygulamayı kurar (güvenlik başlıkları, statik dosyalar), `filters.py` liste filtreleri, `guard.py` hız sınırı ve
  önbellek. Uç noktalar `api/routes/` içindedir:
  - `stats.py`: `/api/config`, `/api/stats`, `/api/stats/series` (arka planda hazırlayan: `api/prepared.py`)
  - `vulns.py`: `/api/vulns`, `/api/vulns/{cve}`, `/api/facets/vendors`, `/api/events`
  - `system.py`: `/api/sources`, `GET /api/scan`, `/api/health`
  - `push.py`: `/api/push/*`
  - `admin.py` (yalnızca yerelde): `/api/settings/*`, `POST /api/scan`
- `scheduler.py`: komut satırı (tek tarama, yedek alma, geri yükleme).
- `web/`: `index.html` radar, `istatistik.html` grafikler, `nasil.html` açıklama; her sayfanın JS ve CSS'i aynı adlı dosyadadır.
  `sw.js` push bildirimlerini gösterir. Bağlantı paylaşılınca çıkan önizlemenin resmi `paylasim.png`'dir; tam adresi `HEIMDAL_PUBLIC_URL`'den
  gelir (Railway'de boşsa Railway alan adından), ikisi de yoksa önizleme resimsiz kalabilir.
- `deploy/vds/`: kendi sunucuna kurulum betikleri ve systemd servisi. `railway.json`: Railway ayarları.
- `tests/`: Python ve arayüz (`tests/js/`) testleri; `.github/workflows/tests.yml` her push'ta ikisini de çalıştırır.
  `tests/test_docs.py` bu dosyadaki tabloları ve terimleri kodla karşılaştırır.

## Kapsam dışı

Envanter ve varlık eşleştirme, SSVC karar ağacı ve aktif doğrulama (hedefe istek atma) şimdilik yok; ertelendi.

## Kendi sunucuna (VDS) kurulum

Ubuntu 26.04 + systemd + Caddy ile kurulum, güncelleme, yedek indirme ve geri yükleme: [deploy/vds/README.md](deploy/vds/README.md).
Güncelleme her zaman depodaki `deploy/vds/setup.sh` ile yapılır; anahtarlar `deploy/vds/set-keys.sh` ile girilir. Heimdal orada
`HEIMDAL_PUBLIC=1` ile, yalnızca `127.0.0.1`'i dinleyerek çalışır.

## Railway'e kurulum

1. Railway'de **New Project → Deploy from GitHub repo** ile bu depoyu seç. Başlatma komutu `railway.json` içinde tanımlı.
2. Servise bir **Volume** ekle ve bağlama yolunu `/data` yap. Veritabanı ve VAPID anahtarı burada saklanır; volume olmazsa her deploy'da veriler ve push abonelikleri sıfırlanır.
3. **Variables** bölümüne ekle:
   - `HEIMDAL_DATA_DIR=/data`
   - İsteğe bağlı API anahtarları: `GITHUB_TOKEN`, `VULNCHECK_API_TOKEN` vb. (arayüzdeki anahtar paneli yalnızca localhost'tan çalışır; sunucuda anahtarlar ortam değişkeniyle verilir)
   - `HEIMDAL_VAPID_SUB=mailto:<adresin>` (push bildirimleri için iletişim adresi)
   - İsteğe bağlı Telegram grubu: `TELEGRAM_BOT_TOKEN` ve `TELEGRAM_CHAT_ID` ([kurulum](#telegram-grubu); diğer ayarlar [tabloda](#ortam-değişkenleri))
4. **Settings → Networking → Generate Domain** ile HTTPS adresi al. Push bildirimleri HTTPS gerektirir.

## 🌐 İnternetten sömürülebilirlik etiketi

Dışarıdaki bir IP'nin internete açık yüzeylere (web, VPN, mail gateway, API) doğrudan istekle sömürebileceği zafiyetler listede, çekmecede, tarayıcı bildiriminde ve Telegram mesajlarında etiketlenir (`core/exposure.py`):

| Etiket | Anlamı |
|---|---|
| 🌐 **İNTERNETTEN SÖMÜRÜLEBİLİR** | CVSS `AV:N`, `UI:N`, `PR:N`: ağ üzerinden, giriş gerektirmez, kimsenin tıklaması gerekmez |
| 🌐🔑 **İNTERNETTEN · HESAP GEREKİR** | Aynısı ama `PR:L`: sıradan bir kullanıcı hesabı yeterli (ör. müşteri hesabı) |

İç ağ/yerel (`AV:A/L/P`), kullanıcı etkileşimi (`UI:R`, v4'te `UI:P/A`, ör. phishing) ve yüksek yetki (`PR:H`) etiket almaz. CVSS vektörü yoksa: Shadowserver honeypot'larında internetten sömürü girişimi gözlendiyse veya CISA SSVC `Automatable: yes` ise 🌐 verilir; honeypot gözlemi vektörden de üstündür. Vektörü olmayan eski kayıtlar NVD tamamlaması ilerledikçe sınıflanır. Filtre: `exposure=open` (giriş gerektirmeyen) veya `exposure=any` (hesap gerekenler dahil); eski `remote_noauth=1` bağlantıları `exposure=open` sayılır.

## Telegram grubu

Seviye yükselmeleri (varsayılan E2 ve üstü) ve gündem olayları bir Telegram grubuna da gönderilebilir. Mesajlarda etkilenen üretici/ürün seviye başlığının hemen altında kalın yazılır (🏢, birden fazla ürün etkileniyorsa "+N ürün"); özet satırları ürünle başlar. Gündemden yalnızca en az PoC'u olan (E1+) veya 🌐 internetten sömürülebilir zafiyetler gider; aynı gönderimde hem yükselen hem gündeme giren CVE tek mesaj alır (🔥 satırıyla). Düşüşler, geri yükselmeler ve eski tarihli kanıtla yükselmeler gönderilmez; 5'ten fazla olay tek özet mesaj olur ve bağlantısı son 24 saatte yükselenleri özetteki seviyelerle açar. Yalnızca toplayıcı kaynağa (ör. VulnCheck KEV) dayanan E3 "⚠️ resmî doğrulama yok", CVE Program'da kaydı olmayan ID "👻 kaydı yok" uyarısıyla gider (push bildiriminde de; push özetinde yer almaz). Telegram o anda yanıt vermezse mesajlar kuyrukta bekler ve 6 saate kadar yeniden denenir; bu sırada bütün kuyruk bekler (429'da Telegram'ın istediği süre kadar). Telegram bir mesajın biçimini reddederse mesaj düz metin olarak bir kez daha denenir, yine reddedilirse silinir ve arkasındakileri bekletmez. Tanınmayan bir rette sıradaki mesaj denenir: o giderse ilki silinir, gitmezse sorun sohbettedir. Grup kimliği veya izin gibi sohbet sorunlarında mesajlar silinmez, aynı 6 saat içinde sorunun düzelmesini bekler; panelden yeni token veya grup kimliği kaydedilince bekleme kalkar ve mesajlar sonraki turda gider. Silinen mesajın ilk satırı ve CVE'leri sunucu günlüğüne yazılır. Verisi bozuk bir olayın ayrıntılı metni hazırlanamazsa yalnızca seviye, CVE ve bağlantı gönderilir, diğer bildirimler etkilenmez; grup süper gruba taşındıysa yeni kimlik sağlık uyarısında yazar.

**Durum mesajı:** Gruba saatte bir sessiz bir "✅ Heimdal aktif" mesajı yazılır (telefon titremez). Sistem kendini yine en geç 15 dakikada bir kontrol eder; sorunlardaki değişiklik saat beklenmeden bildirilir. Yeni bir sorun çıkınca (veritabanı veya tarama motoru arızası, bayat ya da bir gündür hiç çalışmayan kaynak, alınamayan yedek, yapılamayan bakım, az disk) ve sorunların hepsi düzelince sesli mesaj gelir. Süren sorun, bildirilmiş bir tam kesinti sürerken kaynakların tek tek bayatlaması ve sorunların bir kısmının düzelmesi sessiz yazılır; Telegram'ın kendi gönderim hatası yalnızca `/api/health`'te görünür. Gruba ulaşmayan uyarı bildirilmiş sayılmaz, sonraki kontrolde yeniden sesli gönderilir. Veritabanı okunamıyorsa bot ayarları ortam değişkenlerinden alınır. Her açılışta "🔄 başlatıldı" yazılır; süren bir sorun açılıştan sonra bir kez daha sesli bildirilebilir. Durum mesajları kesilirse sunucu durmuş demektir. Aralık `TELEGRAM_HEARTBEAT_MINUTES` ile değişir (0 = kapalı).

**Günlük özet:** Her sabah (Türkiye saati `TELEGRAM_DIGEST_HOUR`, varsayılan 09:00) tek mesaj: son 24 saatte yükselip seviyesini koruyanların sayısı (sonradan düşen CVE güncel seviyesiyle sayılır, başladığı seviyeye dönen sayılmaz), 🌐 internetten sömürülebilir E2+ zafiyetler önde olmak üzere liste, gündemdeki ilk 5 (E1+ veya 🌐) ve toplamlar. Günde bir kez gider; sunucu o saatte kapalıysa en fazla iki saat gecikmeyle gönderilir, daha geç gönderilmez (saat 23 ise bu süre 01:00'de biter; gece yarısından sonra giden özet önceki günün tarihini taşır). `off` kapatır.

**Bot komutları:** Grupta `/cve CVE-2024-3400` (seviye, neden, erişim etiketi, risk; 🔥 Gündemde yalnızca son 48 saatte gündeme girdiyse, yoksa bahseden kişi sayısı), `/vendor fortinet` (üreticinin son 30 günde E2+'ya yükselen zafiyetleri, 🌐 önde, ve toplamlar; üretici adı paneldeki vendor filtresi gibi eşleşir, yani aynı üreticinin farklı yazımları birlikte bulunur. Bu adda üretici yoksa ürün adlarına bakılır ve benzer üreticiler önerilir), `/durum` (sistem durumu + son 24 saat), `/ozet` (günlük özetin şu anki hâli), `/help` (komut listesi). Bot yalnızca `TELEGRAM_CHAT_ID` grubundaki komutlara cevap verir; kimlik bir kanalınsa ya da `@ad` olarak girildiyse komutlar çalışmaz, bildirimler gider. 10 dakikadan eski komutlar (ör. sunucu kapalıyken yazılanlar), başka bota yazılanlar (`/help@BaskaBot`) ve bir dakikada altıdan sonrakiler cevapsız kalır, sonradan da cevaplanmaz. Bot kendi adını Telegram'dan henüz öğrenemediyse grupta adıyla yazılan komutları (`/durum@BotAdı`) cevaplamaz, adsız yazılanlar çalışır. `TELEGRAM_COMMANDS=0` kapatır.

**Tek kopya çalıştır:** Aynı bot token'ı ve grup kimliğiyle ikinci bir Heimdal (ör. yerel deneme) açılırsa bildirimler, durum mesajları ve günlük özet iki kez gelir; bot komutları da çakışır, bir kısmı cevapsız kalabilir. İkinci kopyaya token verme ya da ayrı bir bot ve grup kullan.

Geri çekilmiş (REJECTED) CVE'ler listede, sayılarda, istatistiklerde ve bildirimlerde gösterilmez; doğrudan bağlantıyla açılırsa detayda uyarı görünür.

1. Telegram'da **@BotFather** → `/newbot` ile bot oluştur, verdiği token'ı al.
2. Grup oluştur, botu gruba ekle ve grupta herhangi bir mesaj yaz.
3. Tarayıcıda `https://api.telegram.org/bot<TOKEN>/getUpdates` aç; `"chat":{"id":-100…}` değeri grup kimliğidir.
4. `TELEGRAM_BOT_TOKEN` ve `TELEGRAM_CHAT_ID` değerlerini Railway'de **Variables**'a, VDS'te `deploy/vds/set-keys.sh` ile, yerelde 🔑 paneline gir. Panelde grup kimliğinin **Test et** düğmesi gruba deneme mesajı yollar.
5. İsteğe bağlı: eşik, gündem, durum mesajı aralığı, özet saati, komutlar ve bağlantı adresi [ortam değişkenleri tablosundadır](#ortam-değişkenleri).

## Herkese açık mod

Railway'de (`RAILWAY_ENVIRONMENT` tanımlıyken) açıktır, yalnızca `HEIMDAL_PUBLIC=0` kapatır. Başka yerde kapalıdır, yalnızca
`HEIMDAL_PUBLIC=1` (ya da `true`, `yes`, `on`) açar. Boş veya tanınmayan değer bunu değiştirmez; tanınmayan değer için günlüğe bir uyarı
yazılır. Açıkken:

- API anahtarı yönetimi uç noktaları (`/api/settings…`) hiç tanımlanmaz, arayüzde 🔑 butonu görünmez. Anahtarlar ortam değişkeniyle verilir ve veritabanındaki değerin önüne geçer.
- Elle tarama (`POST /api/scan`) ve "⟳ Şimdi tara" butonu kapalıdır. Otomatik tarama 5 dakikada bir sürer.
- Ham hata metinleri yanıtlarda görünmez ("ayrıntı sunucu günlüğünde"); ayrıntı günlüğe yazılır, sağlık sorunları ayrıca Telegram durum mesajında ayrıntılıdır.
- Push aboneliği sayısı sınırlıdır (`HEIMDAL_MAX_SUBSCRIPTIONS`, varsayılan 2000; kota doluyken de var olan abonelik yenilenebilir) ve test bildirimi abonelik başına dakikada birle sınırlanır.
- İstek gövdesi `/api/` altında 16 KB ile sınırlıdır, aşınca 413 döner (yerelde de geçerli).

`/docs`, `/redoc` ve `/openapi.json` hiçbir modda yoktur. Yönetim özellikleri yerelde açık kalır; Railway'de açmak istersen `HEIMDAL_PUBLIC=0` ver (önerilmez).

İlk açılışta veritabanı boştur; ilk tarama tüm kaynakları çekene kadar (birkaç dakika–saat) liste dolmaya devam eder ve bu ilk turda bildirim gönderilmez.
