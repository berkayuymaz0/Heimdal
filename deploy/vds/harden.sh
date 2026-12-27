#!/usr/bin/env bash
# Sunucu guvenligi: SSH yalnizca anahtarla, guvenlik duvari, otomatik guvenlik guncellemesi, swap.
# ONCE anahtarla giris yapabildigini dogrula; bu betik sifreyle girisi kapatir.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "root ile calistir" >&2; exit 1; }
[ -s /root/.ssh/authorized_keys ] || { echo "Once SSH anahtari ekle" >&2; exit 1; }

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q ufw unattended-upgrades

# 00-: sshd ilk gordugu degeri kullanir, saglayicinin dosyalarindan once okunmali
cat > /etc/ssh/sshd_config.d/00-heimdal.conf <<'C'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
C
sshd -t
systemctl reload ssh

ufw allow 22/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw default deny incoming
ufw --force enable

cat > /etc/apt/apt.conf.d/20auto-upgrades <<'C'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
C

if [ -z "$(swapon --noheadings --show)" ] && [ ! -e /swapfile ]; then
  fallocate -l 2G /swapfile
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi
echo "Tamam."
