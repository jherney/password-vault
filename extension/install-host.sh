#!/usr/bin/env bash
# Registers the pwvault native-messaging host with Chrome/Chromium/Brave/Edge profiles on this user.
# Run it once with the Python that has pykeepass installed:  extension/install-host.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(dirname "$here")"
ext_id="$(cat "$here/.id")"
py="${PYTHON:-$(command -v python3)}"
"$py" -c 'import pykeepass' 2>/dev/null || { echo "error: $py can't import pykeepass; pip install -r requirements.txt or set PYTHON=" >&2; exit 1; }

wrapper="${XDG_DATA_HOME:-$HOME/.local/share}/pwvault/pwvault-host"
mkdir -p "$(dirname "$wrapper")"
printf '#!/bin/sh\nexec "%s" "%s/pwvault_host.py"\n' "$py" "$repo" > "$wrapper"
chmod 700 "$wrapper"

for dir in "$HOME/.config/google-chrome" "$HOME/.config/chromium" "$HOME/.config/BraveSoftware/Brave-Browser" "$HOME/.config/microsoft-edge"; do
  [ -d "$dir" ] || continue
  mkdir -p "$dir/NativeMessagingHosts"
  cat > "$dir/NativeMessagingHosts/com.pwvault.host.json" <<JSON
{
  "name": "com.pwvault.host",
  "description": "pwvault vault access for the browser extension",
  "path": "$wrapper",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://$ext_id/"]
}
JSON
  echo "registered in $dir"
done
echo "Now load $here as an unpacked extension at chrome://extensions (Developer mode)."
