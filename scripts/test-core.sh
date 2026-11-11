#!/usr/bin/env bash
# Builds and tests the workspace crates. The full log goes to .logs/, a digest to stdout.
# usage: scripts/test-core.sh [cargo test arguments, default: -p btcf-core]
set -uo pipefail
cd "$(dirname "$0")/.."
. scripts/dev-env.sh
mkdir -p .logs
log=.logs/test-$(date +%H%M%S).log
if [ $# -eq 0 ]; then set -- -p btcf-core; fi
cargo test "$@" >"$log" 2>&1
status=$?
echo "log: $log (exit $status)"
# Compiler diagnostics, then one line per distinct panic (proptest repeats them while shrinking).
grep -nE -A12 '^(error|warning)' "$log" | cut -c1-240 | head -n 150
grep -E '^test result|^test .* FAILED|Running' "$log" | cut -c1-200
awk '/^---- /{name=$2} /panicked at/{getline msg; getline more; key=name" | "$0" | "msg" "more; sub(/thread .* panicked at /,"",key); if(!(key in seen)){seen[key]=1; print substr(key,1,600)}}' "$log" | head -n 40
exit $status
