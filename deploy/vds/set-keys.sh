#!/usr/bin/env bash
# API anahtarlarini gizli girisle /etc/heimdal/heimdal.env'e yazar. Bos birakilan deger degismez.
set -euo pipefail
ENV_FILE="${ENV_FILE:-/etc/heimdal/heimdal.env}"
[ -f "$ENV_FILE" ] || { echo "Yok: $ENV_FILE (once setup.sh)" >&2; exit 1; }
umask 077
echo "Degeri yapistir ve Enter'a bas (ekranda gorunmez). Degistirmemek icin bos birak."
for key in GITHUB_TOKEN VULNCHECK_API_TOKEN TELEGRAM_BOT_TOKEN; do
  read -rsp "$key: " val; echo
  val="${val//[[:space:]]/}"
  [ -n "$val" ] || { echo "  degismedi"; continue; }
  [[ "$val" =~ ^[A-Za-z0-9_:.-]+$ ]] || { echo "  gecersiz karakter, atlandi" >&2; continue; }
  tmp="$(mktemp "$ENV_FILE.XXXXXX")"
  grep -v "^$key=" "$ENV_FILE" > "$tmp" || true
  printf '%s=%s\n' "$key" "$val" >> "$tmp"
  mv "$tmp" "$ENV_FILE"
  echo "  kaydedildi (${#val} karakter)"
done
[ -n "${NO_RESTART:-}" ] || { systemctl restart heimdal; echo "Heimdal yeniden baslatildi."; }
