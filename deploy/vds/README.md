# Heimdal'ı kendi sunucuna (VDS) kurma

Ubuntu 26.04 LTS, Python 3.14, `systemd` servisi ve HTTPS için Caddy. İlk kurulum, güncelleme, yedek ve geri yükleme.
Örneklerdeki `SUNUCU_IP` ve `heimdal.example.com` yerine kendi değerlerini yaz. Betikler sunucudaki depodan (`/opt/heimdal`) çalışır
ve tekrar çalıştırılabilir: anahtarlar, veritabanı ve alan adı korunur.

SSH portun 22 değilse bilgisayarındaki `~/.ssh/config` dosyasına yaz; aşağıdaki komutlar öylece çalışır:

```
Host SUNUCU_IP
    Port 2222
```

## 1. SSH anahtarı ve güvenlik

```bash
ssh-copy-id -i ~/.ssh/heimdal_vds.pub root@SUNUCU_IP
```

**Zorunlu adım:** anahtarla girebildiğini, şifreyi kapatmadan önce dene. Şifre sormadan `anahtar calisiyor` yazmalı; yazmıyorsa devam etme.

```bash
ssh -i ~/.ssh/heimdal_vds -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no root@SUNUCU_IP 'echo anahtar calisiyor'
```

Kodu indir ve güvenlik betiğini çalıştır:

```bash
ssh -i ~/.ssh/heimdal_vds root@SUNUCU_IP 'git clone https://github.com/berkayuymaz0/Heimdal.git /opt/heimdal'
```

```bash
ssh -i ~/.ssh/heimdal_vds root@SUNUCU_IP 'bash /opt/heimdal/deploy/vds/harden.sh'
```

`harden.sh` şifreyle SSH girişini kapatır, yalnızca SSH, 80 ve 443 portlarını açık bırakır, otomatik güvenlik güncellemelerini açar
(yeniden başlatma gerektirirse sunucu Türkiye saatiyle 04:00'te kendini yeniden başlatır) ve
2 GB swap ekler. SSH portunu kendisi bulur (`sshd` ayarı, dinlenen port ve o anki bağlantının portu) ve güvenlik duvarını açmadan önce
izin verir. Port bulunamazsa ya da giriş yapan kullanıcının kesin çalışacak bir anahtarı yoksa (süresi geçmiş, `from=` veya `command=` ile kısıtlı,
`cert-authority` ya da başkasına ait dosyadaki anahtar sayılmaz) hiçbir şeyi değiştirmeden durur ve nedenini yazar.

Bittiğinde bu pencereyi kapatmadan yeni bir pencerede yukarıdaki deneme komutunu yinele. Anahtarı kaybedersen
sağlayıcının konsolundan girmen gerekir.

## 2. Kurulum

Alan adının **A kaydı** sunucuyu göstermeli. Alan adı yoksa `1-2-3-4.sslip.io` (IP'nin tireli hali) geçici olarak çalışır.

```bash
ssh -i ~/.ssh/heimdal_vds root@SUNUCU_IP 'bash /opt/heimdal/deploy/vds/setup.sh heimdal.example.com'
```

Alan adını değiştirmek için aynı komutu yeni adla çalıştır. Push abonelikleri alan adına bağlıdır; ad değişince yeniden abone olunur.

- **Herkese açık mod:** `heimdal.service`, `HEIMDAL_PUBLIC=1` ile çalışır. Ters vekil (Caddy) arkasında bu şarttır: yoksa anahtar yönetimi
  ve elle tarama uçları dışarıya açılabilirdi. `heimdal.env`'e `HEIMDAL_PUBLIC` yazma, servisteki değeri ezer; `setup.sh` bunu denetler ve durur.
- **Caddy ayarı** her çalıştırmada yeniden yazılır. Farklıysa eskisi `/etc/caddy/Caddyfile.onceki` olur; yeni ayar geçersizse eskisi yerinde kalır.
- **Caddy**, kendi deposundan kurulur ve otomatik güncellenir; deponun imza anahtarı `caddy-stable.asc` dosyasıdır
  (parmak izi `65760C51EDEA2017CEA2CA15155B6D79CA56EA34`).
- **HSTS:** tarayıcı siteyi bir kez açtıktan sonra bir yıl boyunca yalnızca HTTPS ile bağlanır; alan adını HTTPS'siz kullanamazsın.
- Bir adım başarısız olursa betik durur ve önceden çalışan Heimdal çalışmayı sürdürür. Güncellemede yeni kod o anda diske inmiştir (bkz. 5. adım).
- Türkçe karakterli alan adının `xn--` ile başlayan biçimini yaz.

## 3. Anahtarlar

`GITHUB_TOKEN`, `VULNCHECK_API_TOKEN`, `NVD_API_KEY`, `TELEGRAM_BOT_TOKEN` ve `TELEGRAM_CHAT_ID` değerlerini sorar. Yazdığın ekranda görünmez,
boş bıraktığın değer değişmez, sonunda Heimdal yeniden başlar (`-t` şart):

```bash
ssh -t -i ~/.ssh/heimdal_vds root@SUNUCU_IP 'bash /opt/heimdal/deploy/vds/set-keys.sh'
```

Değerler `/etc/heimdal/heimdal.env` içindedir (izin 600). Bir değeri silmek veya başka bir ayarı değiştirmek için:

```bash
ssh -t -i ~/.ssh/heimdal_vds root@SUNUCU_IP 'nano /etc/heimdal/heimdal.env && systemctl restart heimdal'
```

Aynı Telegram bot token'ı ve grubuyla iki kopya çalıştırma: bildirimler, durum mesajları ve günlük özet iki kez gelir, bot komutları da çakışır. Önce diğer kopyayı durdur.

## 4. Yedek

Heimdal günde bir yedek alır, ama yedekler sunucunun kendi diskindedir; sunucu giderse onlar da gider. Ara sıra ve **her güncellemeden önce**
bilgisayarına indir. Önce yeni bir yedek al (sunucu çalışırken olur):

```bash
ssh -i ~/.ssh/heimdal_vds root@SUNUCU_IP 'cd /opt/heimdal && sudo -u heimdal env HEIMDAL_DATA_DIR=/var/lib/heimdal .venv/bin/python scheduler.py --backup-now'
```

Son yedeği ve yanındaki Web Push anahtarını `~/heimdal-yedek/` klasörüne indir:

```bash
(umask 077 && mkdir -p ~/heimdal-yedek && ssh -i ~/.ssh/heimdal_vds root@SUNUCU_IP 'cd /var/lib/heimdal/backups && f=$(ls heimdal-*.db.gz | tail -n 1) && [ -n "$f" ] && tar -cf - "${f%.db.gz}".*' | tar -xvf - -C ~/heimdal-yedek)
```

```bash
for f in ~/heimdal-yedek/*.db.gz; do gzip -t "$f" && echo "saglam: $f"; done
```

İnen iki dosya: `heimdal-YYYYMMDD.db.gz` (veritabanı) ve `heimdal-YYYYMMDD.vapid.pem` (Web Push anahtarı; push hiç kullanılmadıysa yoktur).
**İkisi de gizlidir:** `.vapid.pem` ile abonelere senin adına bildirim gönderilebilir, veritabanı da API anahtarı içerebilir. Paylaşma, depoya koyma.

Aralık 2026'dan eski sürüm anahtarı yedeğe koymaz: yalnızca `.db.gz` indiyse anahtarı bir kez elle al (adındaki tarih `.db.gz` ile aynı olsun):

```bash
(umask 077 && ssh -i ~/.ssh/heimdal_vds root@SUNUCU_IP 'cat /var/lib/heimdal/vapid_private.pem' > ~/heimdal-yedek/heimdal-20261228.vapid.pem)
```

## 5. Güncelleme

Önce 4. adımdaki gibi yedek al ve indir. Sonra yeni kodu al ve **depodaki** `setup.sh`'yi çalıştır:

```bash
ssh -i ~/.ssh/heimdal_vds root@SUNUCU_IP 'git -C /opt/heimdal pull --ff-only && bash /opt/heimdal/deploy/vds/setup.sh'
```

Alan adını yazmana gerek yok, `/etc/heimdal/domain`'den okunur. İlk kurulumda `/root/heimdal-deploy` klasörüne kopyalanmış betikler eskidir;
onları kullanma, klasörü silebilirsin.

**Güncelleme servis yeniden başlamadan hata verirse** eski Heimdal çalışmayı sürdürür, ama yeni kod diske inmiştir: çalışan süreç yeni web dosyalarını
sunar ve ilk yeniden başlamada (sunucu yeniden başlayınca da) yeni sürüm açılır. Öyle bırakma: hatayı giderip aynı komutu yeniden çalıştır
ya da eski sürüme dön.

**Eski sürüme dönmek:** `setup.sh` her güncellemeden önce o anda gerçekten çalışan sürümü `/etc/heimdal/geri-donus` dosyasına yazar; komut kaç kez
yinelenirse yinelensin orada güncellemeden önceki sürüm durur. Önce günlüğe bak (7. adım), sonra sunucuda:

```bash
systemctl stop heimdal
git -C /opt/heimdal reset --hard "$(cat /etc/heimdal/geri-donus)"
```

`cat: /etc/heimdal/geri-donus: No such file` derse kayıt yoktur (henüz güncelleme yapılmadı ya da `setup.sh` o an çalışan sürümü
belirleyemeyip uyarı yazdı); `reset` bir şeyi değiştirmeden hata verir. Sürümü kendin seç: sunucudaki kodun geçmişinde en üstteki şu anki sürüm,
altındakiler öncekilerdir. Tarihe bakıp güncellemeden önce çalışanın kodunu yaz:

```bash
git -C /opt/heimdal reflog --date=iso
git -C /opt/heimdal reset --hard SURUM_KODU
```

Veritabanı yeni sürüme göçmüş olabileceği için güncellemeden önceki yedeği de geri yükle:
6. adımın geri yükleme komutundan devam et.

## 6. Geri yükleme

Sunucuya gir (`ssh -i ~/.ssh/heimdal_vds root@SUNUCU_IP`) ve sırayla çalıştır. Önce servisi **mutlaka** durdur: yeni sürüm açık bir
Heimdal'ı fark edip geri yüklemeyi reddeder, ama eski sürüm bu kilidi bilmez ve veritabanı bozulabilir.

```bash
systemctl stop heimdal
ls -l /var/lib/heimdal/backups
```

`heimdal` kullanıcısıyla geri yükle (root ile yazılan dosyayı servis açamaz; tarihi değiştir):

```bash
cd /opt/heimdal && sudo -u heimdal env HEIMDAL_DATA_DIR=/var/lib/heimdal .venv/bin/python scheduler.py --restore /var/lib/heimdal/backups/heimdal-20261228.db.gz
```

Başlat ve sağlık adresini denetle (`"ok":true` yazmalı):

```bash
systemctl start heimdal
curl -fsS --retry 60 --retry-delay 2 --retry-all-errors http://127.0.0.1:8000/api/health
```

Komut hata verirse veritabanı değişmemiştir; servisi yine başlat. Önceki veritabanı `/var/lib/heimdal/heimdal.db.before-restore-<zaman>` olarak
saklanır. Geri yüklemeden sonraki ilk tur bildirim göndermez.

**İndirdiğin yedeği yüklemek (ör. yeni sunucu):** önce 1-3. adımlarla kur, sonra sunucuda servisi durdurup klasörü hazırla:

```bash
systemctl stop heimdal
install -d -m 700 -o heimdal -g heimdal /var/lib/heimdal/backups
```

Bilgisayarından iki dosyayı birlikte gönder:

```bash
scp -i ~/.ssh/heimdal_vds ~/heimdal-yedek/heimdal-20261228.* root@SUNUCU_IP:/var/lib/heimdal/backups/
```

Sunucuda dosyaları `heimdal` kullanıcısına ver, sonra yukarıdaki `--restore` komutundan devam et. Yedekteki Web Push anahtarı yalnızca yerinde anahtar
yoksa konur; yeni sunucunun kendi ürettiği anahtarı bu yüzden kenara al (eski abonelikler ancak yedekteki anahtarla ve aynı alan adıyla çalışır):

```bash
chown heimdal:heimdal /var/lib/heimdal/backups/heimdal-* && chmod 600 /var/lib/heimdal/backups/heimdal-*
[ ! -e /var/lib/heimdal/vapid_private.pem ] || mv /var/lib/heimdal/vapid_private.pem /var/lib/heimdal/vapid_private.pem.yeni-sunucu
```

## 7. Günlükler

```bash
ssh -i ~/.ssh/heimdal_vds root@SUNUCU_IP 'journalctl -u heimdal -n 100 --no-pager'
```
