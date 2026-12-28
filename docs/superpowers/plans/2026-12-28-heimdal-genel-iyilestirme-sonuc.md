# Heimdal genel iyileştirme: sonuç

Plan: `2026-12-28-heimdal-genel-iyilestirme.md` · Dal: `faz1-veri-dogrulugu` · 30 görev, son genel denetim ve toplu düzeltme tamamlandı.
Son koşu: 4.174 test ve 7 Node test dosyası geçti.

## Yayından önce ve sonra yapılacaklar

1. Sunucuda önce yedek alın (`python scheduler.py --backup-now`; eski sürümde bu komut yoksa servisi durdurup veritabanı dosyasını kopyalayın).
2. İlk açılıştan önce `data/heimdal.db` içinde bu dalın erken bir sürümünden kalan işaret olup olmadığına bakın: `recheck:` satırı olmayan `certfr-header:1` ve erken `body-hash:1`. Dal yayımlanmadığı için yalnızca bu bilgisayarda denendiyse olabilir. Canlı `data/` klasörü hiç açılmadı.
3. VDS'de: `setup.sh` ve `harden.sh` gerçek bir Linux sunucuda çalıştırılmadı. `harden.sh`'den önce yalnızca anahtarla SSH girişini ayrı bir pencerede deneyin, açık oturumu kapatmayın; `AllowUsers`/`DenyUsers` satırlarını kendiniz kontrol edin.
4. `caddy validate` burada çalıştırılmadı; `setup.sh` onu dosyayı değiştirmeden önce çalıştırır. Elle düzenlenmiş Caddyfile yenisiyle değiştirilir, eskisi `Caddyfile.onceki` olarak kalır.
5. Railway dışında bir ters vekilin arkasında `HEIMDAL_PUBLIC=1` gerekir. Railway'de korumayı yalnızca `0` kapatır.
6. `railway.json` içindeki `startCommand`'ın paneldeki komutun yerine geçtiği varsayıldı, denenmedi.
7. İlk geri yüklemede servisi elle durdurun.
8. Yükseltmeden sonra Microsoft belgelerinin tamamlanması yaklaşık 30 saat, yama durumlarının yenilenmesi yaklaşık 28 saat sürer.
9. İlk iki turda günlükteki "onarım" satırlarına ve `/api/health`'e bakın; ilk turda toplu bildirim gitmemelidir.
10. Telefonda ve tarayıcıda bildirimleri bir kez açın, "Kapat" deyin, yeniden açın. Gerçek cihazda denenmedi.
11. GitHub'ın istek sınırına takılma uyarısı çıkarsa `refresh_limit` düşürülür (günde en çok 28.800 küçük istek). Gerçek GitHub API'siyle PoC analizi neredeyse hiç denenmedi.
12. NVD anahtarı üretici ve CVSS bilgisinin dolmasını yaklaşık 3 kat hızlandırır.
13. Dosya kilitleri yalnızca macOS'ta denendi.

## Sizin adınıza verilen kararlar

Her satır: karar — neden — yanlışsa bedeli.

### Çalışma biçimi
- Ayrı çalışma klasörü yerine ana klasörde dal açıldı — istenmemişti — bedel yok.
- Commit imzasında, işi yapan modelin adı yazar — doğruluk — bedel yok.
- Görev 21 tek yerine dört commit oldu; deltaLog boşluğundan sonra E0 kayıtları 2,6 günlük yenilemeye kaldı, NVD kesintisinde üç CVE bir gün bekledi — bağlam alanları geç gelebilir, izlenen CVE'nin yükselmesi kaçmaz.

### Kanıt ve seviye
- The Record ve Help Net Security'nin adları arayüzde kaldı — eski kanıtlar ham adla görünmesin — iki fazla satır.
- İlk çalıştırmada alınamayan CVE ikinci turda bildirilebilir — kaçan E3 fazladan mesajdan kötü — yeni kurulumda birkaç fazla mesaj.
- "Onarım" kaynaklı düşüş, sonraki gerçek yükselmeyi susturmaz — onarım yanlış seviyeyi kaldırır — bir tekrar bildirimi.
- Gönderilmeden iptal edilen olaylar ayrı işaretlenir ve tekrar kontrolünde sayılmaz — yoksa gerçek E3 14 gün susardı — nadiren tekrar mesaj.
- İptal, sessiz turlarda da çalışır — yanlış E3 kuyrukta kalmasın — belirlenen bir bedel yok.
- Karar verilemeyen cümlede eski davranış korunur — yanlış E3 telefona uyarı demektir — bazı iddialar bugünkü gibi kaçar.
- JPCERT, "none/neither" ve Fransızca olumsuzluklar ilk düzeltme turuna alındı — aynı hata türü — bedel yok.
- Metin kuralları tek ortak kapıdan geçer, özne listesi kapalıdır — kelime listeleri sürekli geri tepiyordu — listede olmayan özne kaçabilir.
- "have not been reports of…" türü yanlış aktifler de düzeltildi — belge bunu istiyordu — bedel yok.
- Saldırı gözlemcileri kapalı listedir; "confirmed" adı geçen bir gözlemciyi kabul etmez — araştırma firmaları laboratuvarda doğrular — bazı gerçek doğrulamalar kaçabilir.
- Kendi cümleciğindeki gerçek iddia, sonraki "yaygın değil" ifadesiyle silinmez — gerçek iddia kaybolmasın — bedel yok.
- Ürün adıyla başlayan "aktif sömürülüyor ama yaygın değil" cümlesi ertelendi — 513 bin gerçek cümlede yok — böyle bir cümle gelirse iddia kaçar.
- "Eski CVE sömürüldü ama bu açık sömürülmedi" cümlesi düz sınıflandırıcıda aktif kalır; üretici ve CNA metinleri CVE başına okunduğu için etkilenmez — düz sınıflandırıcının kullanıldığı yerde yanlış sonuç.
- "İkisi sömürüldü" deyip numara vermeyen bültende bütün CVE'ler işaretlenir — kaçırmak daha kötü — o nadir bültende yanlış E3.
- CERT-FR'de "Aucune connue" veya boş hücre sayılmaz; "Date inconnue", "Inconnue" ve "ayrıntı yok" aktif kalır — sütun tarih sütunu — nadir yanlış E3.
- Başka CVE'den söz eden cümleler CVE eklemek yerine boşaltılır; sonra kural tersine çevrilip yalnızca iddia yabancı CVE'ye bağlıysa boşaltma yapıldı; ardından karar bütün cümleye, son olarak da cümlecik başına kapalı listeye geçti — her desen turu yeni açık doğuruyordu — önceki sürümde de olan bazı fazla E3'ler.
- Sessizlik CVE değil kayıt başına tutulur — aynı turda gerçek haber yutulmasın — bedel yok.
- Bu dalın erken sürümüyle onarılmış veritabanına yeniden okuma işareti konmaz — dal yayımlanmadı — yalnızca bu bilgisayar (yapılacaklar 2).
- MSRC'de hiç okunmamış ve 30 gündür değişmemiş belgeler atlanır — tüm geçmişi taramamak için — yükseltmeden önceki eski değişiklik okunmaz.
- Bir kaynaktan sessiz gelen E3, başka kaynaktan yeni gelen E3 olayını gizler — olaylar seviyeye bağlı — yalnızca yükseltme okumasında.
- Sessiz kayıtlar yayın tarihini (CERT-FR: düzeltme tarihi) kullanır — görülme günü yanıltıcıydı — hız değerleri birkaç gün erken.
- MSRC sessiz birikimi yayın tarihini korur — aynı neden — sonradan eklenen işarette hız ve "KEV'den önce" erken çıkar.
- CIRCL kataloglarında kayıp katalog başına ölçülür; %20'den çok küçülen katalog kanıtını uyarıyla korur — bozuk liste E3'leri silmesin — gerçekten küçülen katalogda eski E3'ler uyarıya bakılana dek kalır.
- En az kayıt sınırı 5.000 yerine 2.000 — bugünkü listede bir katalog ayrılsa 5.000 hep takılırdı — kısa listeyi yalnızca katalog sınırı yakalar.
- CIRCL geçişinde ayrı işaret yok, eski satırlar işarettir — görülen bedel yok.
- Saklı CNA yalanlama tarihleri yayın gününe çekildi — CNA tarihi hiç saklanmamıştı — gerçek bir geç yalanlama tarihini ve çelişkisini kaybeder (kopyada 5 satır).
- Previdian, SiberKapan ve doğrulanmamış katalog kayıtlarına "başkasından aktarım" denir — en yakın doğru ad — yalnızca etiket.

### PoC güven analizi
- Boş depo "güvenilir" değil "belirsiz" olur — güvenilecek kod yok — boş ama popüler depo rozetini kaybeder.
- Kısmen okunan depo önceki gerçek "şüpheli" kararını korur ve 6 saatte bir denenmez — büyük dosya ekleyerek aklanılmasın — haksız işaretlenen büyük depo şüpheli, CVE'si E0 kalabilir.
- Kural onarımı sonrası yükselme sessizdir — dünyada yeni olay yok — en çok 35 E1 duyurulmaz.
- Korunan şüphe için geçici yaş işareti dışında bir neden gerekir — temiz depo sonsuza dek şüpheli kalmasın — yalnız yaşı yüzünden işaretlenen depo büyük dosyayla aklanabilir.

### CVE bilgisi, sürüm ve yama
- Kaynağı bilinmeyen CVSS puanı korunur ve NVD diye etiketlenir — yalnızca iki kaynak yazıyordu — geri çekilmiş puan NVD yenileyene dek kalır.
- Saklı "n/a" üretici ve ürünler bir kez boşaltıldı — KEV/NVD doldurabilsin — eski satırlarda "n/a" yazısı kaybolur.
- Citrix yapı biçimi yalnızca `patch` türünde ve Citrix/NetScaler adında okunur — yoksa etkilenen sürüm düzeltilmiş görünebilirdi — türsüz kayıtta değer çıkmaz.
- Sürüm mantığı ayrı dosyada (`core/fixed_versions.py`) — bedel: bir dosya.
- Aynı başlangıçlı aralıklarda en yüksek düzeltme notla gösterilir; farklı Windows sürümleri karışan satır atlanır — güvenli taraf — 482 CVE'de eksik ama güvenli değer.
- Citrix Session Recording, WSL2 ve .NET 3.5 değersiz kalır — yanlış değerden iyidir — 3 E3 CVE'de değer yok.
- Yama etiketi "düzeltme almayacak sürümler hariç" oldu — plandaki "destek dışı" yanlıştı — bir etiket.
- Tek belge sınırı 20 MB kaldı — 34 MB yaklaşık 210 MB bellek ister — birkaç büyük Red Hat kaydı "okunamadı" görünür.
- Eski CVE kayıtları turda 100 yenilenir, 429'dan sonra ara verilir — yoksa hiç yeniden okunmazlar — günde en çok 28.800 istek.

### Bildirim
- Sohbetten kaynaklanan 400 hatası kuyruğu silmez, bekletir — yanlış kimlik mesajları silmesin — 6 saatlik süre geçerli.
- Telegram gönderim kilidi süreç başınadır ve en az bir kez teslim edilir — belgelendi — nadir tekrar mesaj.
- Telegram ayarı kaydedilince son hata ve bekletme sıfırlanır — düzeltme hemen denensin — bedel yok.
- Tanınmayan 400, sıradaki mesaj bir kez denenerek ayırt edilir — bozuk mesaj kuyruğu tıkamasın — bir fazla deneme.
- "Yükselenler" net yükselmeyi sayar; aynı pencerede E3→E1→E3 sayılmaz — özet, o gün uyarılan bir CVE'yi atlayabilir.
- Özet bağlantısı gerekince kayıtsız CVE'leri de içerir — bağlantı listeyle aynı olsun — bedel yok.
- Bekleyen yükselme iptal olur ama CVE hâlâ yüksekse yeni seviye duyurulur — E2 kaçmasın — bir fazla E1/E2.
- Sunucu tarayıcı adresini tanımıyorsa yeni abonelik alınır — silinmiş adres sonsuza dek denenmesin — sunucu reddettikçe her açılışta bir yenileme.
- Taramada en çok iki özet mesajı olur — ilk grubu bekletmemek için — bir fazla mesaj.
- Geri yüklemeden sonra bir tur sessizdir, 6 saatten yeni Telegram mesajları tekrar gidebilir — uyarı kaybolmasın — birkaç eski bildirim.

### Motor, sunucu, güvenlik
- Büyük gövdeyi hiç okumayan adres normal yanıt verir — uygulama gövdeyi almaz — bedel yok.
- Planda olmayan `ix_evidence_source` indeksi eklendi — hız hedefi için — 6,4 MB.
- Süre sınırı istek başınadır, kaynak başına yok — plan böyleydi — çok kötü bir sunucu 90 dakikada yeniden başlatmaya yol açabilir.
- Caddyfile her güncellemede yeniden yazılır — plan böyleydi — elle eklenen satır `Caddyfile.onceki`'den kopyalanır.
- Boş `HEIMDAL_PUBLIC` tanımsız sayılır; Railway'de yalnızca `0` kapatır — güvenli yön — "off" yazan `0` yazmalıdır.

### Arayüz
- "CVE kaydından önce" notu yeniden yazıldı — plandaki neden 4.190 kaydın yalnızca 1.616'sını açıklıyordu — bir cümle.
- Son bir saatteki tarama gece yarısından sonra da yeşil kalır — beş dakikalık tarama eski görünmesin — uyarı bir saat geç.
- API'ye `new_level` eklendi — bugünkü seviye yanlış ok gösterebiliyordu — bir fazla alan.

## Açık kalan küçük kusurlar

Hiçbiri birleştirmeye engel görülmedi.

### Metin yorumlama (ileride ilk ele alınacak konu)
- "None of the vulnerabilities were reported as being exploited", "Exploited in the wild: none", "not been ruled out" hâlâ aktif sayılıyor (`main`'de de öyle). İlk bunlar düzeltilmeli.
- Ürün adıyla başlayan ya da başkasına atfedilen "aktif sömürülüyor ama yaygın değil" cümleleri kaçar; düz sınıflandırıcıda "eski CVE sömürüldü, bu açık sömürülmedi" aktif.
- "ethical hacker / DEF CON / CTF", "these Citrix flaws", "attempts were observed to deploy", "since 3rd December", "in Q3 2026", "threat actor exploited this vulnerability in the wild" ve "abused/leveraging/used" ile kurulan bazı cümleler; iki yapay "neither" cümlesi; laboratuvar anlatımları ve "n't" ile yazılan yalanlama.
- "B sömürüldü; bültendeki başka açık sömürülmedi" aktif kalır; bazı yabancı CVE iddiaları kendimizinki sayılabilir.
- CERT-FR'de "Non, elle est exploitée" ve "Non, mais une exploitation active a été constatée depuis…" artık aktif değil; saklı verilerde böyle hücre yok.
- Rapid7'de KEV notuyla aynı cümledeki, CVE adı içermeyen gerçek iddia atlanır (düşük güven).
- `|--|--|` ayırıcıları ve ayırıcıdan önce boş satır olan PoC başlıkları tanınmaz.
- Metin kuralları iki dosyada; ortak sözlüğe taşınmalı, tek seferlik onarımlara ortak yardımcı yazılmalı. `core/db.py` CERT-FR kuralını geç yükler.

### Toplayıcılar
- Eski yalanlama cümlesi küçük bir düzeltme ve yeni CNA tarihi alırsa yanlış çelişki rozeti ve CVE başına bir Telegram mesajı çıkabilir. Toplu düzenlenen kaydın ilk okunuşunda da aynısı olabilir.
- Saklı bir CNA düzeltmesi yayın günüyle görünür; yalanlama cümlesindeki satır sonu yalanlamayı gizler.
- Kalıcı bozuk CVE kayıtları yeniden deneme listesinden düşmez.
- Uzun kesintiden sonra CIRCL'de "geç" ve "seviye" ayrımı sayfa sırasına bağlı olabilir.
- MSRC'de 304 yanıtlı belgeye "yes:" işareti yazılmaz; ilk geçişte olmayan eski kayıt yeniden görünürse bildirilir.
- NVD: 30 günden çok doldurulamayan CVE varsa düşük seviyeler bekler; tam taramada toplam düşünce bir fazla sayfa istenir.
- Sürüm: kendisi yanlış kayıtlar (CVE-2022-46689, CVE-2023-41992, CVE-2021-25329) anlaşılamaz; "up to X inclusive", "X and before", "X & below" tanınmaz; CVE-2026-102489, CVE-2021-25329 ve CVE-2026-104623 belirsizdir.
- PoC analizi: 12'den çok aday dosya "kısmen okundu" sayılmaz; 200 bin karakterden uzun README işaretsiz kesilir; bazı kabuk kalıpları (`curl -o x; sh x`, `iex(iwr)`, `bash <(curl)`, `| sudo bash`, `| sudo -E bash`, `| /bin/sh`, `| tee a | sh`, `| python3`) yakalanmaz; bağlantılı yorumlu tanınmış kurucu satırı, `env A=1 apt install curl` ve bilinen kurucudan sonra ikinci indirme yanlışlıkla şüpheli olabilir; silinip büyük dosyayla dönen depo şüpheden kurtulabilir.

### Motor ve bildirim
- Durum yazımı başarısız olursa geri alma yok; README ara kayıt yapan kaynaklar için biraz fazla söz verir.
- Her sürecin ilk bağlantısı yazma kilidi alır (kabul edildi).
- Kaynakların yaklaşık %90'ının kesildiği durumda 6 saatte 5-10 sesli mesaj gidebilir.
- Web Push'ta toplam süre sınırı yok: paketleri düşen 2.000 abonede adres başına yaklaşık 21 dakika.
- Bağlantıdan vazgeçme süresi isteğin toplam süresini sayar; README dar anlatır. 10 saniyelik sınır TLS el sıkışmasını da kapsar.
- Sessiz E2'li CVE'de iptal edilen E3'ten sonra dönen E2 yeniden bildirilir.
- PoC güven düşüşünden sonra, bekleyen E3 geri çekilirse gerçekten yeni bir PoC'nin E1'i sessiz kalabilir.
- 429 beklemesi, bekleyen bütün satırlar süresi dolunca unutulur (bir erken istek).
- Ayarlar okunamazken ortamdaki bot anahtarı veritabanındaki sohbet kimliğiyle eşleşebilir; yedek bilgisi alanı büyürse anahtar iki kez geçebilir.
- Özet simgesi E2 sayısının yanında geç gelen E3'ü gösterebilir; `/vendor` site bağlantısı içeren aramasıdır; özet bağlantısı 24 saati tıklama anından sayar.
- Bildirim aboneliği: sekme ya da tarayıcı işi yarıda kesilirse veya kilit yoksa "açık" kaybolabilir; yenileme sırasında değiştirilen seviye eski kalabilir; `/renew` yanıtı kaybolup anahtar bir daha değişirse yerel tercih kullanılır. "Kapalı" hiçbir denemede açık kalmadı.
- Telegram yanıtlarında boyut sınırı yok (güvenilen sunucu).

### Yedek ve kurulum
- `--restore-once`, aynı adlı ve aynı boyutta başka bir düz `.db` dosyasını atlar.
- `harden.sh` `AllowUsers`/`DenyUsers`'a bakmaz.
- Veritabanına dışarıdan yazan bir araç üretici anahtarını bir sonraki açılışa dek eski bırakır; `changed` sıralaması 12-20 ms.

### Arayüz
- Satırdaki bir sözcüğe çift tıklamak ilk tıklamada ayrıntıyı açar.
- 320 pikselde sayaç doluyken başlık 7 piksel taşıyordu; toplu düzeltmeden sonra bu genişlik yeniden ölçülmedi.
- "Bu karar nasıl verildi?" bağlantısı ilk açılışta nadiren 18-30 piksel fazla kayar; neden bulunamadı.
- İstatistik serisi öncekinden %20-30 yavaş (yaklaşık 0,3 sn, 60 sn önbellekli); 200 karakterden uzun üretici adı bağlantıda hata verir (en uzunu 89).
- 200 birimde kesme bir emojiyi bölebilir; yazım hatası önerisi yok ("fortnet"); `index.js` uzadı, bildirim bölümü ayrılabilir.
- `api/routes/vulns.py` hata durumunda bağlantıyı kapatmayı garanti etmez.

### Eksik testler
- Kayıt ve durum yazımında veritabanı hatası; yarıda kalan ilk çalıştırmanın sonra sessiz kalması; tek işlem testinin dolu veritabanında çalışması.
- Yeni süre sınırları yapay yük altında denenmedi.
