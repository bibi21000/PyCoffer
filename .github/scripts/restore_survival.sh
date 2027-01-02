#!/bin/bash
# Restore a survival key and check every file against its checksum.
# Needs only the bundle (key, decryption key, checksums) and a C compiler.
set -euo pipefail

BUNDLE="${BUNDLE:-/bundle}"
KEY="$BUNDLE/key"
W="$(mktemp -d)"

check() {  # $1 : the restored data directory
    (cd "$1" && sha256sum --check --quiet "$BUNDLE/SHA256SUMS")
    # no missing nor extra file
    test "$(find "$1" -type f | wc -l)" -eq "$(wc -l < "$BUNDLE/SHA256SUMS")"
    echo "OK : $(wc -l < "$BUNDLE/SHA256SUMS") files identical"
}

ldd --version | head -1
(cd "$KEY" && sha256sum --check --quiet MANIFEST.sha256)

echo "--- layer 2 : embedded runtime + pycoffer.pyz"
# PyCoffer creates a .lock next to the coffer : work on a copy, the key is read-only
cp "$KEY/coffers/identity.coffer" "$W/identity.coffer"
cp "$BUNDLE/conf.yml" "$W/conf.yml"
chmod 600 "$W/conf.yml"
sed -i "s|[^ ]*/identity\.coffer|$W/identity.coffer|" "$W/conf.yml"
"$KEY/runtime-linux/bin/python3" -s -B "$KEY/pycoffer.pyz" \
    extract -c "$W/conf.yml" -f identity -p "$W/layer2" --all
check "$W/layer2/data"

echo "--- layer 3 : C extractor compiled on this system"
cc "$KEY"/extractor/*.c -o "$W/extractor"
"$W/extractor" --selftest "$KEY/extractor/vectors"
"$W/extractor" extract "$KEY/coffers/identity.coffer" "$W/layer3" "@$BUNDLE/key.hex" > /dev/null
check "$W/layer3/data"
