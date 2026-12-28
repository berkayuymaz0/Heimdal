#!/usr/bin/env bash
# API anahtarlarini gizli girisle /etc/heimdal/heimdal.env'e yazar. Bos birakilan deger degismez.
# Butun yanitlar alindiktan sonra dosya tek adimda degisir: yarida kesilirse (Ctrl-C) hicbir sey degismez.
set -euo pipefail
export LC_ALL=C
umask 077
ENV_FILE="${ENV_FILE:-/etc/heimdal/heimdal.env}"
[ -f "$ENV_FILE" ] || { echo "Yok: $ENV_FILE (once setup.sh)" >&2; exit 1; }
# Uzak ucbirim yoksa yazdiklarini kendi bilgisayarin ekranda gosterirdi
[ -t 0 ] || { echo "Ucbirim gerekli: ssh -t ile baglan" >&2; exit 1; }

NEW=""
TTY_STATE="$(stty -g)"
trap 'stty "$TTY_STATE"; [ -z "$NEW" ] || rm -f "$NEW" "$NEW.2"' EXIT
trap 'echo; echo "Iptal edildi, hicbir sey degismedi." >&2; exit 130' INT TERM HUP
stty -echo          # sorular arasinda da: cok satirli yapistirma gorunmesin

NEW="$(mktemp "$ENV_FILE.XXXXXX")"
cat "$ENV_FILE" > "$NEW"
changed=""

put() {   # put ANAHTAR DEGER
  awk -v k="$1=" 'index($0, k) != 1' "$NEW" > "$NEW.2"
  printf '%s=%s\n' "$1" "$2" >> "$NEW.2"
  mv -f "$NEW.2" "$NEW"
}

echo "Degeri yapistir ve Enter'a bas (ekranda gorunmez). Degistirmemek icin bos birak."
for key in GITHUB_TOKEN VULNCHECK_API_TOKEN NVD_API_KEY TELEGRAM_BOT_TOKEN TELEGRAM_CHAT_ID; do
  pattern='^[A-Za-z0-9_:.-]+$'
  if [ "$key" = TELEGRAM_CHAT_ID ]; then
    pattern='^(-?[0-9]{5,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$'
    echo "(grup kimligi: -1001234567890 gibi eksi ile baslayan sayi ya da @kanaladi)"
  fi
  printf '%s: ' "$key"
  IFS= read -r val || { echo; echo "Giris kesildi, hicbir sey degismedi." >&2; exit 1; }
  echo
  val="${val//[[:space:]]/}"
  [ -n "$val" ] || { echo "  degismedi"; continue; }
  [[ "$val" =~ $pattern ]] || { echo "  gecersiz deger, atlandi" >&2; continue; }
  put "$key" "$val"
  changed=1
  echo "  alindi (${#val} karakter)"
done

if grep -qE "^TELEGRAM_BOT_TOKEN=[\"']?[^\"']" "$NEW" && ! grep -qE "^TELEGRAM_CHAT_ID=[\"']?[^\"']" "$NEW"; then
  warning="UYARI: TELEGRAM_BOT_TOKEN var ama TELEGRAM_CHAT_ID yok; Telegram bildirimi gitmez."
fi
if [ -n "$changed" ]; then
  chmod 600 "$NEW"
  mv -f "$NEW" "$ENV_FILE"
  echo "Degerler kaydedildi."
fi
[ -z "${warning:-}" ] || echo "$warning"
[ -n "$changed" ] || exit 0
[ -n "${NO_RESTART:-}" ] || { systemctl restart heimdal; echo "Heimdal yeniden baslatildi."; }
