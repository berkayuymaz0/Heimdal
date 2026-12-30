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

# SSH soketle baslatiliyorsa (Ubuntu) baglantiyi systemd dinler: port yalnizca ssh.socket'te yazili olabilir, sshd -T 22 der
SOCKET_PORTS=""
if systemctl is-active --quiet ssh.socket; then
  SOCKET_PORTS="$(systemctl show -p Listen ssh.socket | grep -oE '[0-9]+ \(Stream\)' | cut -d' ' -f1)" ||
    nochange "ssh.socket'in dinledigi port okunamadi (systemctl show -p Listen ssh.socket)."
fi

# sshd'nin ayarindaki, su an dinledigi ve bu baglantinin geldigi portlar (sudo SSH_CONNECTION'i silebilir)
ssh_ports() {
  {
    awk '$1 == "port" { print $2 } $1 == "listenaddress" { n = split($2, a, ":"); if (n > 1) print a[n] }' <<< "$SSHD"
    echo "${CONNECTED_PORT:-}"
    printf '%s\n' "$SOCKET_PORTS"
    ss -Htlnp 2>/dev/null | awk '/"sshd/ && $4 !~ /^(127\.|\[::1\])/ { n = split($4, a, ":"); print a[n] }' || true
  } | awk '/^[0-9]+$/ && $1 >= 1 && $1 <= 65535 { print $1 + 0 }' | sort -un
}
PORTS="$(ssh_ports)"
[ -n "$PORTS" ] || nochange "SSH portu belirlenemedi; guvenlik duvari seni disarida birakabilirdi."

# Yalnizca kesin calisacak anahtarlar: suresi gecmis, komutla (bulut goruntulerinde "ubuntu ile gir" yazan) ya da adresle
# kisitli, sertifika ve sshd'nin artik kabul etmedigi turdekiler sayilmaz.
usable_keys() {
  awk -v now="$(date +%Y%m%d%H%M%S)" -v utc="$(date -u +%Y%m%d%H%M%S)" '
    { line = tolower($0) }
    line ~ /^[ \t]*(#|$)/ || line ~ /(command|from)="|cert-authority|ssh-dss/ { next }
    match(line, /expiry-time="[^"]*"/) {
      until = substr(line, RSTART + 13, RLENGTH - 14)
      line = substr(line, RSTART + RLENGTH)
      limit = now
      if (sub(/z$/, "", until)) limit = utc
      if (until !~ /^[0-9]+$/ || (length(until) != 8 && length(until) != 12 && length(until) != 14)) next
      while (length(until) < 14) until = until "0"
      if ((until "") <= (limit "")) next
    }
    line ~ /expiry-time/ { next }
    { print }' "$1"
}

# sshd (StrictModes) dosyayi ve ev klasorune kadarki klasorleri denetler: sahibi kullanici ya da root olmali, baskasi yazamamali
trusted_path() {
  local home path="$1" bad
  home="$(readlink -f "$LOGIN_HOME")"
  while :; do
    bad="$(find "$path" -maxdepth 0 ! -user "$LOGIN" ! -user root)" || return 1
    [ -z "$bad" ] || { echo "$path baska bir kullanicinin, sshd bu anahtari kabul etmez: chown $LOGIN: $path" >&2; return 1; }
    bad="$(find "$path" -maxdepth 0 \( -perm -020 -o -perm -002 \))" || return 1
    [ -z "$bad" ] || { echo "$path icine baskalari yazabiliyor, sshd bu anahtari kabul etmez: chmod go-w $path" >&2; return 1; }
    [ "$path" != "$home" ] && [ "$path" != / ] || return 0
    path="$(dirname "$path")"
  done
}

has_key() {
  local f
  for f in $(option authorizedkeysfile); do
    [ "$f" != none ] || continue
    f="${f//%h/$LOGIN_HOME}"
    f="${f//%u/$LOGIN}"
    [[ "$f" = /* ]] || f="$LOGIN_HOME/$f"
    [ -s "$f" ] || continue
    f="$(readlink -f "$f")"
    usable_keys "$f" | ssh-keygen -l -f - >/dev/null 2>&1 || continue
    runuser -u "$LOGIN" -- test -r "$f" || { echo "$LOGIN $f dosyasini okuyamiyor: chown $LOGIN: $f" >&2; continue; }
    trusted_path "$f" || continue
    return 0
  done
  return 1
}
[ "$(option pubkeyauthentication)" = yes ] || nochange "sshd anahtarla girise izin vermiyor (PubkeyAuthentication)."
case "$(option authenticationmethods)" in
  any|publickey) ;;
  *) nochange "sshd birden cok giris adimi istiyor (AuthenticationMethods); sifreyi kapatmak girisi engelleyebilir." ;;
esac
has_key || nochange "$LOGIN icin kesin calisacak bir SSH anahtari yok; kisitsiz bir anahtar ekle (ssh-copy-id). authorized_keys'te from= ya da command= ile kisitli, suresi gecmis (expiry-time) ve cert-authority satirlari sayilmaz."

# root girisi zaten kapaliysa gevsetme. Ama root ile (konsoldan) calistirildiysa onun anahtari SSH'de ise yaramaz:
# sifreyi kapatmak SSH'ye baska kullaniciyla gireni disarida birakabilir.
case "$(option permitrootlogin)" in
  no) ROOT_LOGIN=no ;;
  forced-commands-only) ROOT_LOGIN=forced-commands-only ;;
  *) ROOT_LOGIN=prohibit-password ;;
esac
[ "$LOGIN" != root ] || [ "$ROOT_LOGIN" = prohibit-password ] ||
  nochange "root SSH ile giremiyor (PermitRootLogin); SSH'ye girdigin kullaniciyla baglanip sudo ile calistir."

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
[ "$(option passwordauthentication)" = no ] && [ "$(option kbdinteractiveauthentication)" = no ] ||
  die "Ayar etkili olmadi; sifreyle giris hala acik (sshd_config, sshd_config.d klasorunu okumuyor ya da bir Match blogu aciyor)."
# Acik oturumlari kesmez. Soketle baslatilan ve su an calismayan sshd yeni ayari zaten acilista okur.
systemctl try-reload-or-restart ssh || die "sshd yeni ayari yukleyemedi."
SSH_CHANGING=""

# Match blogu bu ayarin onune gecer; yukaridaki denetim yalnizca giris yapan kullaniciyi gorur
for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
  [ -f "$f" ] || continue
  if awk '{ line = tolower($0); gsub(/[="]/, " ", line); split(line, w) }
      w[1] == "match" { block = 1 }
      block && w[1] ~ /^(passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication)$/ && w[2] == "yes" { found = 1 }
      END { exit !found }' "$f"; then
    echo "UYARI: $f icindeki bir Match blogu bazi kullanicilara sifreyle girisi acik birakiyor olabilir." >&2
  fi
done

# ---- Otomatik guncelleme ve swap ----

cat > /etc/apt/apt.conf.d/20auto-upgrades <<'C'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
C
# Cekirdek yamasi ancak yeniden baslatinca etkili olur. Saat sunucunun saatiyle yazilir: Turkiye 04:00 = UTC 01:00
REBOOT_AT="$(date -d 'TZ="Europe/Istanbul" 04:00' +%H:%M 2>/dev/null)" || REBOOT_AT=01:00
cat > /etc/apt/apt.conf.d/52heimdal-yeniden-baslat <<C
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "$REBOOT_AT";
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
