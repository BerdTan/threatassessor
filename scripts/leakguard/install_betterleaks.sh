#!/bin/bash
# Install Betterleaks for the second detector (LG-9, Entry 332). Pinned version, sha256 checked, installed outside the repo.
#   bash scripts/leakguard/install_betterleaks.sh      prints the binary path on success
# Only linux x64 is pinned here (the hash below is from the release's own checksums.txt, v2.0.3, published 2026-12-16).
# To move to a new version: read its checksums.txt, change VERSION and SHA256, then re-run scripts/leakguard/bakeoff.py.
set -euo pipefail
VERSION="2.0.3"
SHA256="08300905d9c526a19712779ba05084a734ed9fdcc633da72a8ec4a708a6ba2ac"
ASSET="betterleaks_${VERSION}_linux_x64.tar.gz"
DEST="${BETTERLEAKS_HOME:-$HOME/.cache/ta/betterleaks}/$VERSION"
if [ -x "$DEST/betterleaks" ]; then echo "$DEST/betterleaks"; exit 0; fi
[ "$(uname -s)-$(uname -m)" = "Linux-x86_64" ] || { echo "only linux x86_64 is pinned; add its hash from checksums.txt first" >&2; exit 2; }
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/$ASSET" "https://github.com/betterleaks/betterleaks/releases/download/v$VERSION/$ASSET"
echo "$SHA256  $tmp/$ASSET" | sha256sum -c - >&2 || { echo "checksum mismatch: refusing to install" >&2; exit 3; }
mkdir -p "$DEST"; tar xzf "$tmp/$ASSET" -C "$DEST" betterleaks
chmod 0755 "$DEST/betterleaks"
echo "$DEST/betterleaks"
