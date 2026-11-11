#!/usr/bin/env bash
set -euo pipefail
# Fixed official test dependency. Checksum integrity, not independent signer authenticity.
version=32.1
dest="$HOME/.local/opt/bitcoin"
mkdir -p "$dest"
cd "$dest"
archive="bitcoin-$version-x86_64-linux-gnu.tar.gz"
curl --fail --location --retry 3 --output SHA256SUMS "https://bitcoincore.org/bin/bitcoin-core-$version/SHA256SUMS"
curl --fail --location --retry 3 --output "$archive" "https://bitcoincore.org/bin/bitcoin-core-$version/$archive"
awk -v name="$archive" '$2 == name { print }' SHA256SUMS > selected.sha256
test -s selected.sha256
sha256sum -c selected.sha256
tar -xzf "$archive" --strip-components=1 "bitcoin-$version/bin/bitcoind" "bitcoin-$version/bin/bitcoin-cli"
./bin/bitcoind --version | head -n 2
