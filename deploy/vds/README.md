# Heimdal'ı kendi sunucuna (VDS) kurma

Ubuntu 26.04 LTS, Python 3.14, `systemd` servisi ve HTTPS için Caddy. Sıfırdan kurulum içindir.
Örneklerdeki `SUNUCU_IP` ve `heimdal.example.com` yerine kendi değerlerini yaz.

## 1. SSH anahtarı ve güvenlik

```bash
ssh-copy-id -i ~/.ssh/heimdal_vds.pub root@SUNUCU_IP
```

```bash
scp -i ~/.ssh/heimdal_vds -r deploy/vds root@SUNUCU_IP:/root/heimdal-deploy
```

```bash
ssh -i ~/.ssh/heimdal_vds root@SUNUCU_IP 'bash /root/heimdal-deploy/harden.sh'
```

`harden.sh` şifreyle SSH girişini kapatır, yalnızca 22/80/443 portlarını açık bırakır, otomatik güvenlik
güncellemelerini açar ve 2 GB swap ekler. Anahtarı kaybedersen sağlayıcının konsolundan girmen gerekir.

## 2. Kurulum

Alan adının **A kaydı** sunucuyu göstermeli. Alan adı yoksa `1-2-3-4.sslip.io` (IP'nin tireli hali) geçici olarak çalışır.

```bash
ssh -i ~/.ssh/heimdal_vds root@SUNUCU_IP 'git clone https://github.com/berkayuymaz0/Heimdal.git /opt/heimdal'
```

```bash
ssh -i ~/.ssh/heimdal_vds root@SUNUCU_IP 'bash /root/heimdal-deploy/setup.sh heimdal.example.com'
```

Alan adını değiştirmek için aynı komutu yeni adla çalıştır. Push abonelikleri alan adına bağlıdır; ad değişince yeniden abone olunur.

## 3. Anahtarlar

`GITHUB_TOKEN`, `VULNCHECK_API_TOKEN`, `TELEGRAM_*` vb. `/etc/heimdal/heimdal.env` içindedir (izin 600):

```bash
ssh -t -i ~/.ssh/heimdal_vds root@SUNUCU_IP 'nano /etc/heimdal/heimdal.env && systemctl restart heimdal'
```

Aynı Telegram botunu iki kopya kullanamaz; önce diğer kopyayı durdur.

## 4. Bakım

Güncelleme:

```bash
ssh -i ~/.ssh/heimdal_vds root@SUNUCU_IP 'git -C /opt/heimdal pull --ff-only && bash /root/heimdal-deploy/setup.sh'
```

Günlükler:

```bash
ssh -i ~/.ssh/heimdal_vds root@SUNUCU_IP 'journalctl -u heimdal -n 100 --no-pager'
```

Son günlük yedeği bilgisayarına indir (yedekler sunucunun kendi diskindedir; sunucu giderse onlar da gider):

```bash
ssh -i ~/.ssh/heimdal_vds root@SUNUCU_IP 'cat $(ls /var/lib/heimdal/backups/heimdal-*.db.gz | tail -n 1)' > heimdal-son.db.gz
```

```bash
gzip -t heimdal-son.db.gz && echo saglam
```
