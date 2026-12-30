#!/usr/bin/env bash
# Heimdal'i Ubuntu 26.04 (Python 3.14) sunucusuna kurar ve gunceller. Tekrar calistirmak guvenlidir: anahtarlar, veritabani ve
# alan adi korunur. Bir adim basarisiz olursa durur; onceden calisan Heimdal calismayi surdurur.
#   bash /opt/heimdal/deploy/vds/setup.sh heimdal.example.com   ilk kurulum veya alan adi degisikligi
#   bash /opt/heimdal/deploy/vds/setup.sh                       guncelleme (once git pull)
set -euo pipefail
export LC_ALL=C
umask 022

APP=/opt/heimdal
SRC="$APP/deploy/vds"
DOMAIN_FILE=/etc/heimdal/domain
ENV_FILE=/etc/heimdal/heimdal.env
CADDYFILE=/etc/caddy/Caddyfile
UNIT=/etc/systemd/system/heimdal.service
RUNNING_FILE=/etc/heimdal/calisan-surum     # en son saglikli calisan surum
RETURN_FILE=/etc/heimdal/geri-donus         # guncelleme begenilmezse donulecek surum (README, 5. adim)
URL_PENDING=/etc/heimdal/.url-bekliyor      # alan adi yazildi, HEIMDAL_PUBLIC_URL henuz yazilmadi
HEALTH=http://127.0.0.1:8000/api/health

die() { echo "HATA: $*" >&2; exit 1; }

valid_domain() {
  [ "${#1}" -le 253 ] && [[ "$1" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])$ ]]
}

[ "$(id -u)" = 0 ] || die "root ile calistir"
[ -f "$APP/api/app.py" ] || die "Depo $APP altinda olmali"
[ $# -le 1 ] || die "Tek alan adi ver: setup.sh heimdal.example.com"

GIVEN="${1:-}"
if [ -n "$GIVEN" ]; then
  DOMAIN="$(printf '%s' "$GIVEN" | tr 'A-Z' 'a-z')"
  valid_domain "$DOMAIN" || die "Gecersiz alan adi (https:// ve port olmadan yaz; Turkce karakterli adin xn-- ile baslayan bicimini ver): $GIVEN"
else
  [ -s "$DOMAIN_FILE" ] || die "Ilk kurulumda alan adi gerekli: setup.sh heimdal.example.com"
  DOMAIN="$(tr 'A-Z' 'a-z' < "$DOMAIN_FILE")"
  valid_domain "$DOMAIN" || die "$DOMAIN_FILE bozuk; alan adini ver: setup.sh heimdal.example.com"
fi

# EnvironmentFile, heimdal.service'teki degeri ezer. Vekil arkasinda yerel mod yonetim uclarini disariya acardi.
if [ -f "$ENV_FILE" ] && grep -E '^[[:space:]]*HEIMDAL_(PUBLIC|DATA_DIR)[[:space:]]*=' "$ENV_FILE" |
    grep -qvxE 'HEIMDAL_PUBLIC=1|HEIMDAL_DATA_DIR=/var/lib/heimdal'; then
  die "$ENV_FILE icinden HEIMDAL_PUBLIC ve HEIMDAL_DATA_DIR satirlarini sil; bunlari heimdal.service belirler"
fi

TMP="$(mktemp -d)"
WAS_ACTIVE=""
UNIT_CHANGING=""
! systemctl is-active --quiet heimdal || WAS_ACTIVE=1

finish() {
  local code=$?
  trap - EXIT
  if [ "$code" != 0 ]; then
    if [ -n "$UNIT_CHANGING" ] && [ -f "$TMP/unit" ]; then
      install -m 644 "$TMP/unit" "$UNIT"
      systemctl daemon-reload || true
    fi
    if [ -n "$WAS_ACTIVE" ] && ! systemctl is-active --quiet heimdal; then
      systemctl start heimdal || true
    fi
    echo "Kurulum tamamlanmadi (yukaridaki hataya bak)." >&2
  fi
  rm -rf "$TMP"
  exit "$code"
}
trap finish EXIT
trap 'exit 130' INT TERM HUP

apt_get() {   # paketin yeni ayar dosyasi bizimkinin yerine gecmesin; baska bir apt calisiyorsa bekle
  DEBIAN_FRONTEND=noninteractive apt-get -q -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confdef \
    -o Dpkg::Options::=--force-confold "$@"
}

# Ayni klasorde hazirlanip tek adimda yerine konur: yarida kesilirse eski dosya kalir
replace_file() {   # replace_file HEDEF IZIN < icerik
  local new="$1.yeni"
  rm -f "$new"
  (umask 077; cat > "$new")
  chmod "$2" "$new"
  mv -f "$new" "$1"
}

set_public_url() {
  awk -v line="HEIMDAL_PUBLIC_URL=https://$DOMAIN" '
    /^HEIMDAL_PUBLIC_URL=/ { if (!done) print line; done = 1; next }
    { print }
    END { if (!done) print line }' "$ENV_FILE" > "$TMP/env"
  replace_file "$ENV_FILE" 600 < "$TMP/env"
}

# Servis baslarken depoda olan surum. git pull sureci degistirmez: HEAD o ana gore daha yeni olabilir.
version_at_start() {
  local start
  start="$(systemctl show --timestamp=unix --value -p ActiveEnterTimestamp heimdal)"
  start="${start#@}"
  [[ "$start" =~ ^[0-9]+$ ]] || return 1
  git -C "$APP" reflog show --date=unix --format='%H %gd' HEAD |
    awk -v start="$start" '{ gsub(/[^0-9]/, "", $2) } !found && $2 + 0 <= start + 0 { print $1; found = 1 }'
}

# Guncelleme baslamadan, gercekten calisan surumu geri donus icin yazar. Yinelenen ya da basarisiz guncelleme onu degistirmez.
record_return() {
  local head running=""
  [ -f "$DOMAIN_FILE" ] || return 0       # ilk kurulum
  head="$(git -C "$APP" rev-parse HEAD 2>/dev/null)" || head=""
  # Saglikli surec; daha once hic kayit yoksa (eski setup.sh) yanit vermesi yeter
  if [ -n "$WAS_ACTIVE" ] && { curl -fsS --max-time 10 "$HEALTH" || { [ ! -s "$RUNNING_FILE" ] && curl -sS --max-time 10 "$HEALTH"; }; } >/dev/null 2>&1; then
    running="$(version_at_start 2>/dev/null)" || running=""
  fi
  if [ -n "$running" ]; then
    echo "$running" | replace_file "$RUNNING_FILE" 644
  elif [ -s "$RUNNING_FILE" ]; then
    running="$(cat "$RUNNING_FILE")"
  else
    echo "UYARI: calisan surum belirlenemedi; geri donus surumu yazilmadi." >&2
    return 0
  fi
  [ "$running" = "$head" ] || echo "$running" | replace_file "$RETURN_FILE" 644
}

# www kaydi da bu sunucuyu gosteriyorsa ana adrese yonlendirilir. DNS yanit vermezse eldeki karar korunur.
www_redirect() {
  local apex_ip www_ip
  [[ "$DOMAIN" != *.sslip.io ]] || return 1
  apex_ip="$(getent ahostsv4 "$DOMAIN" | awk 'NR==1{print $1}' || true)"
  www_ip="$(getent ahostsv4 "www.$DOMAIN" | awk 'NR==1{print $1}' || true)"
  if [ -n "$apex_ip" ] && [ -n "$www_ip" ]; then
    [ "$apex_ip" = "$www_ip" ]
  else
    [ -f "$CADDYFILE" ] && grep -qxF "www.$DOMAIN {" "$CADDYFILE"
  fi
}

write_caddyfile() {
  # X-Real-IP istemciden geleni EZER: hiz siniri (api/guard.py) bu basliga guvenir
  cat <<CADDY
# setup.sh her calistirmada yeniden yazar; elle yapilan degisiklik Caddyfile.onceki'ne tasinir
$DOMAIN {
	header Strict-Transport-Security "max-age=31536000"
	encode zstd gzip
	request_body {
		max_size 64KB
	}
	reverse_proxy 127.0.0.1:8000 {
		header_up X-Real-IP {remote_host}
	}
}
CADDY
  if www_redirect; then
    printf '\nwww.%s {\n\tredir https://%s{uri} permanent\n}\n' "$DOMAIN" "$DOMAIN"
  fi
}

# Ubuntu deposundaki Caddy eskidir. Imza anahtari depodadir (caddy-stable.asc); apt baska anahtarla imzalanani kabul etmez.
caddy_repo() {
  install -d -m 755 /etc/apt/keyrings /etc/apt/sources.list.d
  replace_file /etc/apt/keyrings/caddy-stable.asc 644 < "$SRC/caddy-stable.asc"
  echo "deb [signed-by=/etc/apt/keyrings/caddy-stable.asc] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main" |
    replace_file /etc/apt/sources.list.d/caddy-stable.list 644
  # Otomatik guncelleme yalnizca Ubuntu'nun guvenlik deposuna bakar; Caddy de eklenir
  echo 'Unattended-Upgrade::Origins-Pattern { "origin=cloudsmith/caddy/stable"; };' |
    replace_file /etc/apt/apt.conf.d/52heimdal-caddy 644
}

update_caddy() {
  write_caddyfile > "$TMP/Caddyfile"
  caddy validate --config "$TMP/Caddyfile" --adapter caddyfile || die "Yeni Caddyfile gecersiz; eskisi yerinde kaldi"
  if [ -f "$CADDYFILE" ]; then
    cp "$CADDYFILE" "$TMP/Caddyfile.eski"
    if ! cmp -s "$TMP/Caddyfile" "$CADDYFILE"; then
      replace_file "$CADDYFILE.onceki" 644 < "$CADDYFILE"
      echo "Caddyfile degisti; eskisi: $CADDYFILE.onceki (elle eklediklerin varsa oradadir)"
    fi
  fi
  replace_file "$CADDYFILE" 644 < "$TMP/Caddyfile"
  systemctl enable caddy
  # reload: yeni ayar yuklenemezse Caddy eskisiyle calismayi surdurur
  systemctl reload-or-restart caddy && return
  if [ -f "$TMP/Caddyfile.eski" ]; then
    replace_file "$CADDYFILE" 644 < "$TMP/Caddyfile.eski"
    systemctl reload-or-restart caddy || true
  fi
  die "Caddy yeni ayarla baslamadi; eskisi geri kondu. Bak: journalctl -u caddy -n 50"
}

record_return

caddy_repo
apt_get update
apt_get install -y python3-venv caddy curl

id heimdal >/dev/null 2>&1 || useradd --system --home-dir /var/lib/heimdal --shell /usr/sbin/nologin heimdal
install -d -m 700 -o heimdal -g heimdal /var/lib/heimdal
install -d -m 700 /etc/heimdal
[ -f "$ENV_FILE" ] || replace_file "$ENV_FILE" 600 < "$SRC/heimdal.env.example"

# pip'i calismayan ortam yarida kalmis bir kurulumdandir: tamamlanir
"$APP/.venv/bin/python" -m pip --version >/dev/null 2>&1 || python3 -m venv "$APP/.venv"
"$APP/.venv/bin/python" -m pip install -q -r "$APP/requirements.txt"
# umask ne olursa olsun heimdal kullanicisi kodu okuyabilsin (yazamaz)
chmod -R a+rX "$APP"

update_caddy
[ -z "$GIVEN" ] || : > "$URL_PENDING"
echo "$DOMAIN" | replace_file "$DOMAIN_FILE" 644
# Isaret duruyorsa onceki calistirma tam burada kesilmistir
if [ -e "$URL_PENDING" ] || ! grep -q '^HEIMDAL_PUBLIC_URL=.' "$ENV_FILE"; then
  set_public_url
  rm -f "$URL_PENDING"
fi

[ ! -f "$UNIT" ] || cp "$UNIT" "$TMP/unit"
UNIT_CHANGING=1
replace_file "$UNIT" 644 < "$SRC/heimdal.service"
systemctl daemon-reload
systemctl enable heimdal
systemctl restart heimdal
UNIT_CHANGING=""    # bundan sonra systemd yeni surumu kendisi yeniden dener

# Guncellemeden sonraki ilk acilis veritabani gocu yuzunden uzun surebilir
deadline=$((SECONDS + 180))
for _ in $(seq 90); do
  [ "$SECONDS" -lt "$deadline" ] || break
  if curl -fsS --max-time 10 "$HEALTH" >/dev/null 2>&1; then
    curl -fsS --max-time 10 http://127.0.0.1:8000/api/config | grep -q '"public":true' ||
      die "Heimdal herkese acik modda degil (HEIMDAL_PUBLIC=1 olmali): systemctl show heimdal -p Environment"
    if head="$(git -C "$APP" rev-parse HEAD 2>/dev/null)"; then
      echo "$head" | replace_file "$RUNNING_FILE" 644
    fi
    echo "Heimdal calisiyor: https://$DOMAIN"
    exit 0
  fi
  sleep 2
done
die "Heimdal 3 dakikada saglikli olmadi. Bak: journalctl -u heimdal -n 50 ve curl $HEALTH"
