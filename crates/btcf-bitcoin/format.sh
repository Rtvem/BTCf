#!/usr/bin/env bash
set -euo pipefail
cd /mnt/c/Users/chen8/work/btcf
. scripts/dev-env.sh
rustup component add rustfmt
cargo fmt --manifest-path crates/btcf-bitcoin/Cargo.toml
