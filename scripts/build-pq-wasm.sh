#!/usr/bin/env bash
# Rebuilds packages/sdk/src/btcf_pq.wasm (ML-DSA-65 for the web wallet) from crates/btcf-pq-wasm.
# usage: scripts/build-pq-wasm.sh   (needs the wasm32-unknown-unknown target: rustup target add wasm32-unknown-unknown)
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/dev-env.sh
target="${CARGO_TARGET_DIR:-target}"
cargo build -q --release --target wasm32-unknown-unknown -p btcf-pq-wasm
cp "$target/wasm32-unknown-unknown/release/btcf_pq_wasm.wasm" packages/sdk/src/btcf_pq.wasm
echo "packages/sdk/src/btcf_pq.wasm: $(wc -c < packages/sdk/src/btcf_pq.wasm) bytes"
