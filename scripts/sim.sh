#!/usr/bin/env bash
# Runs the economic simulator: scripts/sim.sh [--<parameter> <value>]... [--csv <file>]
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/dev-env.sh
cargo run --quiet --release -p btcf-sim -- "$@"
