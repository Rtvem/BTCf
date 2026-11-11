#!/usr/bin/env bash
# Source this file inside WSL/Linux before building:  . scripts/dev-env.sh
# The sources live on the Windows drive; build artefacts go to the Linux filesystem (much faster),
# and every agent/terminal shares one target directory so cargo's lock serialises builds
# (this machine has little RAM: never run two heavy compilations at once).
export PATH="$HOME/.cargo/bin:$HOME/.local/share/solana/install/active_release/bin:$HOME/.local/bin:$HOME/.local/opt/bitcoin/bin:$PATH"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/btcf-target}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
export CARGO_INCREMENTAL=0
