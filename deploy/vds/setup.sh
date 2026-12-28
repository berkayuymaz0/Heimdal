#!/usr/bin/env bash
# Heimdal'i Ubuntu 26.04 (Python 3.14) sunucusuna kurar. Tekrar calistirmak guvenlidir.
#   setup.sh heimdal.example.com   ilk kurulum veya alan adi degisikligi
#   setup.sh                       guncelleme (alan adi korunur)
set -euo pipefail

APP=/opt/heimdal
HERE="$(cd "$(dirname "$0")" && pwd)"
DOMAIN="${1:-}"

[ "$(id -u)" = 0 ] || { echo "root ile calistir" >&2; exit 1; }
[ -f "$APP/api/app.py" ] || { echo "Depo $APP altinda olmali" >&2; exit 1; }
if [ -z "$DOMAIN" ] && [ ! -f /etc/heimdal/domain ]; then
  echo "Ilk kurulumda alan adi gerekli: setup.sh heimdal.example.com" >&2; exit 1
fi
if [ -n "$DOMAIN" ] && ! [[ "$DOMAIN" =~ ^[A-Za-z0-9.-]+\.[A-Za-z]+$ ]]; then
  echo "Gecersiz alan adi (https:// olmadan yaz): $DOMAIN" >&2; exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q python3-venv caddy curl

id heimdal >/dev/null 2>&1 || useradd --system --home-dir /var/lib/heimdal --shell /usr/sbin/nologin heimdal
install -d -m 700 -o heimdal -g heimdal /var/lib/heimdal
install -d -m 700 /etc/heimdal
[ -f /etc/heimdal/heimdal.env ] || install -m 600 "$HERE/heimdal.env.example" /etc/heimdal/heimdal.env

[ -x "$APP/.venv/bin/python" ] || python3 -m venv "$APP/.venv"
"$APP/.venv/bin/pip" install -q -r "$APP/requirements.txt"
# umask ne olursa olsun heimdal kullanicisi kodu okuyabilsin (yazamaz)
chmod -R a+rX "$APP"

if [ -n "$DOMAIN" ]; then
  echo "$DOMAIN" > /etc/heimdal/domain
  sed -i "s|^HEIMDAL_PUBLIC_URL=.*|HEIMDAL_PUBLIC_URL=https://$DOMAIN|" /etc/heimdal/heimdal.env
  # X-Real-IP istemciden geleni EZER: hiz siniri (api/guard.py) bu basliga guvenir
  cat > /etc/caddy/Caddyfile <<CADDY
$DOMAIN {
	encode zstd gzip
	request_body {
		max_size 64KB
	}
	reverse_proxy 127.0.0.1:8000 {
		header_up X-Real-IP {remote_host}
	}
}
CADDY
  # www kaydi da bu sunucuyu gosteriyorsa ana adrese yonlendir
  apex_ip="$(getent ahostsv4 "$DOMAIN" | awk 'NR==1{print $1}' || true)"
  www_ip="$(getent ahostsv4 "www.$DOMAIN" | awk 'NR==1{print $1}' || true)"
  if [[ "$DOMAIN" != *.sslip.io ]] && [ -n "$www_ip" ] && [ "$www_ip" = "$apex_ip" ]; then
    printf '\nwww.%s {\n\tredir https://%s{uri} permanent\n}\n' "$DOMAIN" "$DOMAIN" >> /etc/caddy/Caddyfile
  fi
  caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
  systemctl enable caddy
  systemctl restart caddy
fi

install -m 644 "$HERE/heimdal.service" /etc/systemd/system/heimdal.service
systemctl daemon-reload
systemctl enable heimdal
systemctl restart heimdal

for _ in $(seq 30); do
  if curl -fsS http://127.0.0.1:8000/api/health >/dev/null 2>&1; then
    echo "Heimdal calisiyor: https://$(cat /etc/heimdal/domain)"; exit 0
  fi
  sleep 2
done
echo "Heimdal 60 sn icinde saglikli olmadi. Bak: journalctl -u heimdal -n 50" >&2
exit 1
