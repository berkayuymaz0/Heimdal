# Heimdal genel denetimi: bulgular (28 Aralık 2026)

Bu belge [iyileştirme planının](../plans/2026-12-28-heimdal-genel-iyilestirme.md) dayanağıdır. Dokuz inceleme agent'ı projeyi dokuz parçada, salt okunur inceledi.

**Ölçümlerin sınırı.** "Veri" denilen sayılar yerel veritabanının kopyasındandır: son tarama 17 Aralık 2026, 74.620 CVE, eski şema.
Yayındaki sunucuya bakılmadı. Kopyada NVD, Vulnrichment, Apple, Chrome, Android, CERT-FR, CISA ICS, Rapid7 ve Trickest hiç çalışmamıştı; bunlar canlı kaynaklar ve benzetimle incelendi.
Başlangıçta 457 Python testi geçiyordu.

**Kanıt sütunu.** `K`: ana oturumda ayrıca doğrulandı (çalıştırıldı ya da ilgili kod okundu). `A`: agent yeniden üretti, ayrıca denenmedi. `O`: olası, kod okumasına dayanıyor.

**Önem.** Kritik: yanlış veya kaçan E3, veri kaybı, güvenlik açığı. Yüksek: kullanıcının sık göreceği yanlış bilgi. Orta / Düşük: sınırlı etki.

## A. Veri bütünlüğü ve seviye motoru

| No | Önem | Bulgu | Yer | Kanıt |
|---|---|---|---|---|
| A1 | Kritik | Toplayıcılar ara ara commit ediyor, seviye en sonda hesaplanıyor. Süreç arada ölürse kanıt kalır, seviye hiç hesaplanmaz. Veride **212 CVE** yüksek güvenli PoC kanıtına rağmen E0; benzetimde 700 aktif kanıtın 499'u E0 kaldı. 212 kaydın nedeninin bu olduğu kesin değil, desen uyuyor. | cvelist.py:235-259, circl.py:141-173, vulnrichment.py:80-107 | K |
| A2 | Kritik | Yazma aşamasında hata olursa `rollback` yapılmıyor; sonraki kaynağın commit'i yarım kanıtı kalıcılaştırıyor, seviye hesaplanmıyor. Hata kaynak durumuna da yazılmıyor. Veride kurbanı yok. | base.py:112-148, scanner.py:97-101 | K |
| A3 | Kritik | deltaLog'dan gelen CVE okunamazsa (429, zaman aşımı) imleç yine ilerliyor; güncelleme unutuluyor, durum "ok". | cvelist.py:239-266 | K |
| A4 | Yüksek | Aynı URL'deki düşük güvenli "active" kanıt yüksek güvenle yeniden gelince yükselmiyor (Rapid7 sonradan kendi gözlemini ekleyince). | db.py `add_evidence` | K |
| A5 | Orta | İlk taramada sessizce seviye almış CVE'nin kanıtı kaybolup dönerse sahte "yükseldi" bildirimi gidiyor. | exploitability.py:133 | A |
| A6 | Orta | Aynı turda düşen seviyenin yükselme bildirimi yine gidiyor. | exploitability.py:42, notifier.py `dispatch` | K |
| A7 | Orta | Yarıda kesilen şema göçü tamamlanmıyor (`ALTER` kalıcı, veri doldurma atlanıyor). | db.py `_migrate` | A |
| A8 | Düşük | Çelişki kuralı E3 olmayan CVE için de çalışıyor; kanıt yalanlamadan sonra gelirse olay yazılmıyor. | exploitability.py:80-107 | A |
| A9 | Düşük | Rapid7'nin kendi gözlemi ve CISA'yı anan üretici bülteni yanlış kuruma yazılıyor. | provenance.py:67-73 | K |
| A10 | Düşük | Seviyesi düşen CVE "son yükselme" tarihini koruyor. | exploitability.py:42-58 | A |
| A11 | Düşük | Tek bozuk CVE kaydı cvelist turunu her seferinde durdurur (246.062 kayıtta örneği yok). | cvelist.py:247 | A |

## B. Metin sınıflandırma ve bültenler

| No | Önem | Bulgu | Yer | Kanıt |
|---|---|---|---|---|
| B1 | Kritik | CERT-FR tablosunun **başlık satırı** "aktif sömürü" sayılıyor. Canlı örnek: CERTFR-2026-AVI-1753, CVE-2026-138046 → yanlış E3 ve bildirim. | feeds.py:488-510 | K |
| B2 | Kritik | Olumsuz cümleler "aktif" sayılıyor: "never been exploited", "none of these have been exploited", "unlikely that this has been exploited", "n'est pas activement exploitée". Canlı kaynaktan oluşmuş örnek bulunmadı. | textclass.py `NEGATION` | K |
| B3 | Kritik | Cümlede "could/if/would" geçmesi gerçek sömürü beyanını susturuyor; noktadan sonra boşluk yoksa cümle bölünmüyor. Canlı örnek: Fortinet FG-IR-26-290, CVE-2026-147577. | textclass.py `_SENT`, `HYPOTHETICAL` | K |
| B4 | Kritik | Cisco, Fortinet, Palo Alto: "yalnızca CVE-A ve CVE-B sömürülüyor" cümlesi bültendeki bütün CVE'leri E3 yapıyor. Gerçek bültende 5 CVE'nin 2'si yanlış çıktı; şu an gösterilen kayıt değil. | feeds.py:220, 250, 284 | K |
| B5 | Kritik | Güncellenen bülten yayın tarihi değişmediği için yeniden okunmuyor; sonradan eklenen sömürü notu kaçıyor. Fortinet 18/50, Rapid7 11/20, CERT-FR 6/40 bülten sonradan güncellenmiş. | feeds.py:102 | A |
| B6 | Yüksek | Ivanti: CVE numaraları yalnızca bağlantı adresinde geçiyor, HTML temizlenirken siliniyor. CVE'li 13 yazının 12'si boş dönüyor, durum "ok". | feeds.py:372-394 | A |
| B7 | Yüksek | "exploits for CVE-A and CVE-B exist in the wild" tanınmıyor (Chrome, 12 CVE); "exploitation has been observed", "attackers are actively exploiting" da kaçıyor. | textclass.py `ACTIVE` | K |
| B8 | Orta | Toplu MSRC güncellemesinde ilk 5 belge dışındakiler okunmuyor. | msrc.py `collect` | K |
| B9 | Orta | "cette vulnérabilité / this vulnerability" bildirimin bütün CVE'lerine yazılıyor; 3'ten fazla CVE'li tek konulu uyarıda ise "ces vulnérabilités" hiçbirine yazılmıyor. | textclass.py `classify_per_cve` | A |
| B10 | Orta | Metinde CVE olduğu hâlde toplayıcı hiç CVE çıkaramazsa kaynak "ok" görünüyor. | feeds.py `collect` | A |
| B11 | Orta | BleepingComputer, SecurityWeek, The Record, Help Net Security özetlerinde CVE yok (0/40); fiilen boş çalışıyorlar. | feeds.py `NewsCollector` | A |
| B12 | Düşük | HTML varlıkları çözülmüyor: "hasn&#8217;t been exploited" → aktif. | textclass.py `strip_html` | K |
| B13 | Düşük | Android ilk taraması 24 yerine 12 bülten buluyor (eski adres biçimi). Apple penceresi 25 bülten, yoğun haftada 7 gün. | android.py, apple.py | A |

## C. CVE kaydı ve zenginleştirme

| No | Önem | Bulgu | Yer | Kanıt |
|---|---|---|---|---|
| C1 | Yüksek | **"Düzeltildiği sürüm" yanıltıyor.** Dal bilgisi yok (CVE-2025-5777: "43.56, 58.32"); hâlâ etkilenen sürüm düzeltilmiş görünüyor (CVE-2023-3635: "3.0.0"); sürüm olmayan değer yazılıyor (CVE-2020-0761: "publication"). Satır E3'lerin 1.750'sinde görünüyor. | routes/vulns.py:98-124 | K |
| C2 | Yüksek | CVE kaydı yeniden okununca NVD'den gelen üretici/ürün "n/a" ile siliniyor; puan ile vektör birbirinden kopabiliyor. | cvelist.py:141, db.py `update_vuln` | K |
| C3 | Yüksek | NVD ilk taramasından sonra izlemeye giren eski CVE'lerin üretici ve CVSS'i tamamlanmıyor. | nvd.py:111-152 | A |
| C4 | Orta | Red Hat'in düzeltmeyeceği ürünler "yama bekliyor" sayılıyor (örneklemde 22 kaydın 10'u). | patchstatus.py:70-75 | K |
| C5 | Orta | Ubuntu çekirdek CVE'leri hep "kısmen"; geri çekilmiş OSV kaydı geçerli sayılıyor. | patchstatus.py:83-88 | K |
| C6 | Orta | Silme koruması uyarısı bir tur sonra "ok · değişiklik yok" ile kayboluyor. | base.py `run` | K |
| C7 | Orta | NVD artımlı penceresi sayfa bütçesini aşarsa hiç ilerlemiyor. | nvd.py:134-151 | K |
| C8 | Orta | 30 günden uzun kesintide deltaLog boşluğu sessizce atlanıyor. | cvelist.py:195-217 | A |
| C9 | Düşük | deltaLog her 5 dakikada, EPSS her saat tam indiriliyor; EPSS dosyasının tarihi denetlenmiyor. | cvelist.py:209, epss.py:19 | A |

## D. Exploit, KEV ve PoC kaynakları

| No | Önem | Bulgu | Yer | Kanıt |
|---|---|---|---|---|
| D1 | Yüksek | GitHub hatası "belirsiz" karar sayılıyor: şüpheli depo yeniden yüksek güvene çıkıyor, sahte E1 olayı oluşuyor, depo 30 gün denenmiyor. | poctrust.py:125-137 | K |
| D2 | Yüksek | KEV'den çıkarılan CVE, CIRCL'deki kopya yüzünden E3 kalıyor (CVE-2026-80325, CVE-2026-80326). | circl.py:59-61 | K |
| D3 | Yüksek | "KEV kataloğu: CIRCL" etiketli 1.604 kanıtın 1.554'ü aslında CISA kaydı. | circl.py:22-29 | A |
| D4 | Yüksek | GitHub token'ı yoksa PoC analiz kuyruğu hiç bitmiyor, yeni CVE'ler geride kalıyor. | poctrust.py:48-73 | A |
| D5 | Orta | Hız sınırı dışındaki 403 kuyruğu kilitliyor. | poctrust.py:35-36 | O |
| D6 | Orta | Güven analizi yanlış pozitifleri: tek başına zip/jar veya `curl get.docker.com \| sh` "şüpheli" yapıyor (159 şüphelinin 134'ü tek nedenli). | core/poctrust.py:98-134 | A |
| D7 | Orta | Yanlış negatif: `requirements.txt`, `package.json` hiç okunmuyor; büyük `exploit.py` sırada geri kalıyor. | core/poctrust.py:57-78 | K |
| D8 | Orta | Trickest: "CVE-2019-1510" araması "CVE-2019-15107" deposuna takılıyor (18 yanlış kayıt). | trickest.py:23-25 | K |
| D9 | Orta | poc_trust her turda ~5 sn tam tablo tarıyor ve yazma kilidini tutuyor. | poctrust.py:108-177 | K |
| D10 | Düşük | Çok CVE'li deponun kararı listede yalnızca bir CVE'de görünüyor; sondaki `/` ve harf farkı eşleşmeyi bozuyor. | filters.py:269, vulns.py | K |
| D11 | Düşük | VulnCheck `date_added: null` gelirse kaynak hata verir. | vulncheck.py:41 | O |

## E. Tarama motoru, yedek ve dağıtım

| No | Önem | Bulgu | Yer | Kanıt |
|---|---|---|---|---|
| E1 | Yüksek | Takılan bir kaynak arkasındakileri ve bildirimleri durduruyor; yeniden başlatınca yine aynı kaynakta takılıyor. İndirmenin toplam süre sınırı yok. | http.py:38-56, scanner.py:93-108 | K |
| E2 | Yüksek | Tam ağ kesintisinde sistem kendini sağlıklı sayıyor. | scanner.py:132-136 | K |
| E3 | Yüksek | VDS güncelleme komutu depodaki yeni betiği değil, ilk gün kopyalanan eski `setup.sh`'yi çalıştırıyor. | deploy/vds/README.md:52 | K |
| E4 | Orta | Ağ kesintisinde Linux yama kontrolü tek başına ~65 dk sürebilir (hesap). | patchstatus.py:48-57 | A |
| E5 | Orta | Veritabanı arızasında Telegram uyarısı gitmiyor. | heartbeat.py:85-92 | K |
| E6 | Orta | Yedek alınamadığında veya eskidiğinde uyarı yok. | system.py:81-107 | K |
| E7 | Orta | "before-restore" kopyası WAL'daki son yazıları içermiyor. | backup.py:106-115 | K |
| E8 | Orta | Railway geri yükleme yöntemi her yeniden başlatmada yedeği tekrar yüklüyor. VDS'te geri yükleme hiç anlatılmıyor. | README.md:106 | K |
| E9 | Orta | İndirilen `*.db.gz` yedeği git'e girebilir. | .gitignore | K |
| E10 | Orta | Yedek VAPID anahtarını içermiyor; taşımada push abonelikleri ölür. | backup.py:49-81 | K |
| E11 | Orta | Herkese açık modda veritabanındaki eski ayar ortam değişkenini gizlice eziyor. | settings.py:119-131 | K |
| E12 | Orta | poc_trust token'la ~6 dk sürüyor: bildirimler bekliyor, "5 dakikada bir" ~11 dakika oluyor. | scanner.py:144 | A |
| E13 | Orta | `harden.sh` özel SSH portunda sunucuya erişimi kesebilir. | harden.sh:21-25 | O |
| E14 | Düşük | Yetim yedek geçici dosyaları; `HEIMDAL_BACKUP_KEEP=0` hiç silmiyor; CLI taraması sunucuyla aynı anda çalışabiliyor; `set-keys.sh` belgesiz ve eksik. | çeşitli | K |

## F. Bildirimler

| No | Önem | Bulgu | Yer | Kanıt |
|---|---|---|---|---|
| F1 | Yüksek | Olay "bildirildi" işaretlenip push gönderiliyor, Telegram kuyruğuna en sonda yazılıyor. Arada hata veya kapanma olursa E3 mesajı kalıcı kayboluyor. | notifier.py `dispatch` | K |
| F2 | Yüksek | Aynı sorun sürerken metindeki sayı değiştikçe tekrar sesli uyarı gidiyor (bir kaynak bayatken saatte bir). | heartbeat.py:52-59 | K |
| F3 | Yüksek | 🌐 etiketli E3 push bildirimi ekranda kalmıyor; başlık "E3" ile başlamıyor. E3'lerin %57'si. | sw.js:13 | K |
| F4 | Orta | Özet mesajındaki bağlantı yalnızca E3 listeliyor; E1/E2 yükselmeleri orada yok. | telegram.py:248, notifier.py:150 | K |
| F5 | Orta | `/cve` tek bahsetmeyi "🔥 Gündemde" gösteriyor. | telegram_bot.py:100 | K |
| F6 | Orta | Günlük özet ve `/durum` düşmüş CVE'yi hâlâ aktif sömürü sayıyor; toplamlar arayüzle tutmuyor. | telegram_bot.py:178-245 | K |
| F7 | Orta | `/vendor sap` Facebook'u, `/vendor ios` axios'u getiriyor; `%%` bütün veritabanını döndürüyor. | telegram_bot.py:116-146 | K |
| F8 | Orta | Kuyruk: kalıcı 400 hatası arkadakileri bekletiyor; 429 beklemesi yalnızca ilk mesaja uygulanıyor; gönderim boyunca yazma kilidi tutuluyor. | telegram.py:376-402 | K |
| F9 | Orta | Push aboneliği tek turda 5 hatayla silinebiliyor; arayüz silinmiş aboneliği "açık" gösteriyor. | notifier.py `_record`, index.js | K |
| F10 | Orta | Komut cevabındaki hata "Telegram gönderilemiyor" uyarısı üretiyor. | telegram.py:323-329 | K |
| F11 | Düşük | Eski veya başka bota yazılmış komutlara cevap; komut sınırı yok. | telegram_bot.py:292-353 | A |
| F12 | Düşük | Çelişki mesajı yetkisiz üreticinin beyanını gösterebiliyor. | notifier.py `dispatch` | K |

## G. API ve güvenlik

| No | Önem | Bulgu | Yer | Kanıt |
|---|---|---|---|---|
| G1 | Kritik | **Push adresi denetimi ters bölüyle aşılıyor (SSRF).** `https://evil.example\.push.apple.com/x` kabul ediliyor, istek `evil.example`'a gidiyor. Yönlendirmeler izlendiği için iç ağa da ulaşılabiliyor. Yanıt gövdesi dışarı dönmüyor. | notifier.py:35-45 | K |
| G2 | Kritik | **Tek istek sunucuyu yavaşlatıyor.** `sources` parametresi sınırsız: 400 uydurma ad 7,6 sn, 3.000 ad 61 sn sürdü. Hız sınırı korumuyor. | filters.py:208-214 | K |
| G3 | Yüksek | İstek gövdesinde sınır yok (150 MB kabul edildi); push anahtarları doğrulanmıyor, bozuk türde 500. | push.py, notifier.py:73 | K |
| G4 | Orta | Yanıt önbelleği baytla sınırlı değil; bilinmeyen parametre önbelleği deliyor. | guard.py:57-83 | K |
| G5 | Orta | Yerel modda, varsayılan ayarlı nginx arkasında yönetim uçları dışarı açılabilir. VDS ve Railway etkilenmiyor. | admin.py:27-44 | K |
| G6 | Düşük | Çok büyük `offset` ve çok uzun `q` 500 veriyor; hata metinleri İngilizce; `%` ve `_` kaçırılmıyor. | vulns.py, filters.py | K |
| G7 | Düşük | IPv6'da hız sınırı aşılabiliyor; herkese açık modda ham hata metinleri görünüyor; yerel `/docs` kendi CSP'miz yüzünden çalışmıyor. | guard.py, system.py, app.py | A |

## H. Arayüz, istatistik ve tanımlar

| No | Önem | Bulgu | Yer | Kanıt |
|---|---|---|---|---|
| H1 | Yüksek | Aynı deponun iki yazımı varsa CVE detayı 500 veriyor (CVE-2026-88965). | vulns.py:160-164 | K |
| H2 | Yüksek | Arama kutusu yazarken sondaki boşluğu siliyor: "apache struts" → "apachestruts". | index.js:150, 567 | K |
| H3 | Yüksek | Üretici filtresi tam eşleşme istiyor; "Microsoft" ile "Microsoft Corporation" ayrı. 75 E3 en yaygın yazımla görünmüyor; grafik 434, açılan liste 392. | filters.py:204, stats.py:72 | K |
| H4 | Yüksek | Eski PoC'lar "0-day" diye etiketleniyor (24.834 CVE); çoğunda CVE kaydı sonradan açılmış. | index.js:235, stats.py:52 | K |
| H5 | Yüksek | Karar inceleyici her hatayı "CVE izlenmiyor" diye gösteriyor. | nasil.js:107 | K |
| H6 | Yüksek | İnceleyici kanıt satırlarını "bağımsız kanıt" sayıyor (2.581 E3'te yanlış). | nasil.js:136 | K |
| H7 | Orta | Tam CVE aramasında E0 kayıt "eşleşen kayıt yok" veriyor (20.309 CVE); çok kelimeli arama tek ifade aranıyor. | filters.py:184-203 | K |
| H8 | Orta | Geçersiz URL parametresi arayüzü kilitliyor ve kaydediliyor. | index.js:137-177 | K |
| H9 | Orta | 429 "Sunucuya ulaşılamıyor" gösteriliyor; yenileme hatası eldeki listeyi siliyor. | index.js:292-312, 703 | K |
| H10 | Orta | Mobilde 🌐, ransomware, ⚖, şüpheli PoC rozetleri ve tarama arızası hiç görünmüyor. | index.css:285-288 | A |
| H11 | Orta | "Tek kaynak" iki sayfada iki farklı şey: istatistikte 3.435, radarda 6.003. | stats.py:145 | K |
| H12 | Orta | Yükselme grafiği kayıt başlangıcından öncesini sıfır gösteriyor. | stats.py, istatistik.js | A |
| H13 | Orta | Gündem eşiği arayüzde ~7 kat yanlış: "haftanın 3 katı" yerine "günlük ortalamanın 3 katı". | index.html:53 | K |
| H14 | Orta | Sıralama tarihi satırda yok; kaynak kısaltmaları açıklamasız; "n/a · n/a"; metin seçmek çekmeceyi açıyor. | index.js:254-290, 632 | A |
| H15 | Orta | Kaynak tablosunda "CVE Program" kanıtı 0; 17.405 kanıt hiçbir satırda sayılmıyor. | system.py `sources` | K |
| H16 | Orta | İnceleyici geri çekilmiş, kaydı olmayan ve yalnız VulnCheck'e dayanan CVE'de uyarmıyor; hızlı geçişte yanlış sonuç kalıyor. | nasil.js:104-155 | K |
| H17 | Düşük | "24 saatte yükselen" kartı 78, liste 76; istatistikler geri çekilmişleri sayıyor; çelişki sayısı 200'de kesiliyor. | stats.py:31, 141, 162 | K |
| H18 | Düşük | Erişilebilirlik: `aria-pressed` yok, yenileme odağı düşürüyor, E0 kontrastı 4,12. | index.html/js/css | A |
| H19 | Düşük | README: olmayan CSP hash davranışı, eksik/yanlış kaynak süreleri, eksik ortam değişkenleri; aynı kavrama birden çok ad. | README.md | K |

## Sağlam bulunanlar

- Seviye formülü, 🌐 etiketi (SQL ile Python 74.620 kayıtta aynı) ve hazır görünümlerin süzgeçleri bağımsız hesapla tutuyor.
- XSS: 762 denemede enjeksiyon yok; `javascript:` adresleri etkisiz.
- EUVD, Exploit-DB, Nuclei, PoC-in-GitHub, Hacker News ve cvemon ayrıştırması canlı veriyle uyumlu.
- Herkese açık modda yönetim uçları kapalı; Caddy arkasında istemci adresi sahtelenemiyor.
- Yedek alma, VACUUM, watchdog sonrası yeniden başlama ve manuel/otomatik tarama kilidi doğru.
- Telegram mesajlarında HTML kaçışı ve uzunluk sınırı doğru; aynı olay iki kez bildirilmiyor.
