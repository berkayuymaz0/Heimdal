#!/usr/bin/env bash
# Sunucu guvenligi: SSH yalnizca anahtarla, guvenlik duvari, otomatik guvenlik guncellemesi, swap. Tekrar calistirmak guvenlidir.
# ONCE anahtarla giris yapabildigini dogrula (README, 1. adim); bu betik sifreyle girisi kapatir.
# Seni disarida birakabilecek her sey en basta denetlenir: sorun varsa hicbir sey degistirilmeden durur.
set -euo pipefail
export LC_ALL=C
umask 022

SSH_CONF=/etc/ssh/sshd_config.d/00-heimdal.conf

die() { echo "HATA: $*" >&2; exit 1; }
nochange() { die "$* Hicbir sey degistirilmedi."; }

[ "$(id -u)" = 0 ] || die "root ile calistir"

# ---- Denetim ----

LOGIN="${SUDO_USER:-$(logname 2>/dev/null || echo root)}"
LOGIN_HOME="$(getent passwd "$LOGIN" | cut -d: -f6)" || true
[ -n "$LOGIN_HOME" ] || nochange "$LOGIN kullanicisinin ev klasoru bulunamadi."
read -r CLIENT _ _ CONNECTED_PORT _ <<< "${SSH_CONNECTION:-} " || true

# SSH soket uzerinden baslatiliyorsa bu gecici klasor olmayabilir; sshd onsuz ayarini gostermez
[ -d /run/sshd ] || mkdir -m 755 /run/sshd

effective() { sshd -T -C "user=$LOGIN,host=${CLIENT:-127.0.0.1},addr=${CLIENT:-127.0.0.1}"; }
SSHD="$(effective)" || nochange "sshd ayari okunamadi (sshd -T)."
option() { awk -v k="$1" '$1 == k { $1 = ""; sub(/^ /, ""); print; exit }' <<< "$SSHD"; }

# sshd'nin ayarindaki, su an dinledigi ve bu baglantinin geldigi portlar (sudo SSH_CONNECTION'i silebilir)
ssh_ports() {
  {
    awk '$1 == "port" { print $2 } $1 == "listenaddress" { n = split($2, a, ":"); if (n > 1) print a[n] }' <<< "$SSHD"
    echo "${CONNECTED_PORT:-}"
    ss -Htlnp 2>/dev/null | awk '/"sshd/ && $4 !~ /^(127\.|\[::1\])/ { n = split($4, a, ":"); print a[n] }' || true
  } | awk '/^[0-9]+$/ && $1 >= 1 && $1 <= 65535 { print $1 + 0 }' | sort -un
}
PORTS="$(ssh_ports)"
[ -n "$PORTS" ] || nochange "SSH portu belirlenemedi; guvenlik duvari seni disarida birakabilirdi."

# Tam giris saglayan gecerli bir anahtar. command= ile kisitli anahtar (bulut goruntulerinde "ubuntu ile gir" yazan) sayilmaz.
has_key() {
  local f
  for f in $(option authorizedkeysfile); do
    [ "$f" != none ] || continue
    f="${f//%h/$LOGIN_HOME}"
    f="${f//%u/$LOGIN}"
    [[ "$f" = /* ]] || f="$LOGIN_HOME/$f"
    [ -s "$f" ] || continue
    grep -vE '^[[:space:]]*(#|$)|command="' "$f" | ssh-keygen -l -f - >/dev/null 2>&1 || continue
    if [ -n "$(find -L "$LOGIN_HOME" "$(dirname "$f")" "$f" -maxdepth 0 \( -perm -020 -o -perm -002 \))" ]; then
      echo "$f ya da klasorune baskalari yazabiliyor, sshd bu anahtari kabul etmez: chmod go-w $LOGIN_HOME $(dirname "$f") $f" >&2
      continue
    fi
    return 0
  done
  return 1
}
[ "$(option pubkeyauthentication)" = yes ] || nochange "sshd anahtarla girise izin vermiyor (PubkeyAuthentication)."
case "$(option authenticationmethods)" in
  any|publickey) ;;
  *) nochange "sshd birden cok giris adimi istiyor (AuthenticationMethods); sifreyi kapatmak girisi engelleyebilir." ;;
esac
has_key || nochange "$LOGIN icin kullanilabilir SSH anahtari yok; once anahtarini ekle (ssh-copy-id)."

# root girisi zaten kapaliysa gevsetme
case "$(option permitrootlogin)" in
  no) ROOT_LOGIN=no ;;
  forced-commands-only) ROOT_LOGIN=forced-commands-only ;;
  *) ROOT_LOGIN=prohibit-password ;;
esac

# ---- Guvenlik duvari: SSH portlari duvar acilmadan ONCE eklenir ----

apt_get() {
  DEBIAN_FRONTEND=noninteractive apt-get -q -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confdef \
    -o Dpkg::Options::=--force-confold "$@"
}
apt_get update
apt_get install -y ufw unattended-upgrades

echo "Acik kalacak SSH portlari:" $PORTS
for port in $PORTS; do
  ufw allow "$port/tcp"
done
ufw allow 80/tcp
ufw allow 443/tcp
ufw default deny incoming
ufw --force enable

# ---- SSH ----

TMP="$(mktemp -d)"
SSH_CHANGING=""
undo_ssh() {
  local code=$?
  trap - EXIT
  if [ -n "$SSH_CHANGING" ]; then
    if [ -f "$TMP/onceki" ]; then cat "$TMP/onceki" > "$SSH_CONF"; else rm -f "$SSH_CONF"; fi
    echo "Eski SSH ayari geri kondu." >&2
  fi
  rm -rf "$TMP"
  exit "$code"
}
trap undo_ssh EXIT
trap 'exit 130' INT TERM HUP

[ ! -f "$SSH_CONF" ] || cp "$SSH_CONF" "$TMP/onceki"
SSH_CHANGING=1
# 00-: sshd ilk gordugu degeri kullanir, saglayicinin dosyalarindan once okunmali
cat > "$SSH_CONF" <<C
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin $ROOT_LOGIN
C
sshd -t || die "Yeni SSH ayari gecersiz."
SSHD="$(effective)" || die "Yeni SSH ayari okunamadi."
[ "$(option passwordauthentication)" = no ] || die "Ayar etkili olmadi: sshd_config, sshd_config.d klasorunu okumuyor."
# Acik oturumlari kesmez. Soketle baslatilan ve su an calismayan sshd yeni ayari zaten acilista okur.
systemctl try-reload-or-restart ssh || die "sshd yeni ayari yukleyemedi."
SSH_CHANGING=""

# ---- Otomatik guncelleme ve swap ----

cat > /etc/apt/apt.conf.d/20auto-upgrades <<'C'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
C

make_swap() {
  if [ ! -e /swapfile ]; then
    rm -f /swapfile.yeni
    { (umask 077 && fallocate -l 2G /swapfile.yeni) && mkswap /swapfile.yeni && mv /swapfile.yeni /swapfile; } ||
      { rm -f /swapfile.yeni; return 1; }
  fi
  swapon /swapfile || return 1
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
}
if [ -z "$(swapon --noheadings --show)" ]; then
  make_swap || echo "UYARI: swap eklenemedi (disk dolu ya da saglayici izin vermiyor); gerisi tamam." >&2
fi
echo "Tamam. Bu oturumu KAPATMADAN yeni bir pencerede anahtarla girebildigini dene."
