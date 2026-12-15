#!/usr/bin/env bash
# Fetches the pinned Xray release used by the Xray conformance tests
# (TestXray*, run with `make test-xray`) into a cache outside the repository and prints
# the binary path. The archive is verified against a pinned SHA-256.
#
#   tools/fetch-xray.sh            # prints the path; exit 1 when unavailable
#
# Cache: ${MESHVPN_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/meshvpn}/xray-<version>/xray
set -euo pipefail

XRAY_VERSION=v26.11.9
# SHA2-256 of Xray-linux-64.zip from the release's .dgst file (a public
# checksum, not a secret: gitleaks mistakes it for a token).
XRAY_SHA256=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 # gitleaks:allow

cache="${MESHVPN_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/meshvpn}"
dir="$cache/xray-$XRAY_VERSION"
bin="$dir/xray"
if [[ -x "$bin" && -f "$dir/.sha256" && "$(cat "$dir/.sha256")" == "$XRAY_SHA256" ]]; then
  echo "$bin"
  exit 0
fi

mkdir -p "$dir"
tmp="$(mktemp -d "$dir/.fetch.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
url="https://github.com/XTLS/Xray-core/releases/download/$XRAY_VERSION/Xray-linux-64.zip"
ok=0
for i in 1 2 3; do
  if timeout 300 curl -fsSL -o "$tmp/xray.zip" "$url"; then ok=1; break; fi
  echo "fetch-xray: download failed, retry $i" >&2
  sleep $((i * 3))
done
if [[ "$ok" -ne 1 ]]; then
  echo "fetch-xray: cannot download $url (offline?)" >&2
  exit 1
fi
got="$(sha256sum "$tmp/xray.zip" | cut -d' ' -f1)"
if [[ "$got" != "$XRAY_SHA256" ]]; then
  echo "fetch-xray: checksum mismatch: got $got, want $XRAY_SHA256" >&2
  exit 1
fi
(cd "$tmp" && unzip -q -o xray.zip xray)
chmod 0755 "$tmp/xray"
mv -f "$tmp/xray" "$bin"
echo "$XRAY_SHA256" >"$dir/.sha256"
echo "$bin"
