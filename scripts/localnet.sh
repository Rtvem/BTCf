#!/usr/bin/env bash
# Local BTCf test network: N validator nodes on 127.0.0.1 (RPC 8899.., P2P 9100..).
# usage: scripts/localnet.sh start [N] | stop | status | reset
# State, test keys and logs live in .localnet/ (git-ignored). Test network only: never mainnet.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/dev-env.sh
dir=.localnet
bin="$CARGO_TARGET_DIR/release"

nodes() { ls -d "$dir"/v* 2>/dev/null | wc -l; }

case "${1:-status}" in
  start)
    n="${2:-4}"
    cargo build -q --release -p btcf-node --bins
    if [ ! -f "$dir/genesis.json" ]; then
      "$bin/btcf-node" genesis --validators "$n" --out "$dir"
    fi
    n=$(nodes)
    for i in $(seq 0 $((n - 1))); do
      if [ -f "$dir/v$i/pid" ] && kill -0 "$(cat "$dir/v$i/pid")" 2>/dev/null; then
        echo "v$i already running (pid $(cat "$dir/v$i/pid"))"; continue
      fi
      peers=()
      for j in $(seq 0 $((n - 1))); do [ "$j" != "$i" ] && peers+=(--peer "127.0.0.1:$((9100 + j))"); done
      web=()
      [ "$i" = 0 ] && [ -d apps/web/dist ] && web=(--web apps/web/dist)
      nohup "$bin/btcf-node" run --dir "$dir/v$i" --genesis "$dir/genesis.json" \
        --p2p "127.0.0.1:$((9100 + i))" --rpc "127.0.0.1:$((8899 + i))" "${peers[@]}" "${web[@]}" \
        >"$dir/v$i/node.log" 2>&1 &
      echo $! >"$dir/v$i/pid"
      echo "v$i pid $! rpc http://127.0.0.1:$((8899 + i))"
    done
    ;;
  stop)
    for p in "$dir"/v*/pid; do
      [ -f "$p" ] || continue
      kill "$(cat "$p")" 2>/dev/null && echo "stopped $(dirname "$p")" || true
      rm -f "$p"
    done
    ;;
  status)
    for p in "$dir"/v*/pid; do
      [ -f "$p" ] || { echo "not running"; exit 0; }
      d=$(dirname "$p"); i=${d##*/v}
      if kill -0 "$(cat "$p")" 2>/dev/null; then
        slot=$(curl -s -X POST -H 'Content-Type: application/json' \
          -d '{"jsonrpc":"2.0","id":1,"method":"getSlot"}' "http://127.0.0.1:$((8899 + i))" || true)
        echo "v$i up: $slot"
      else
        echo "v$i down"
      fi
    done
    ;;
  reset)
    "$0" stop
    rm -rf "$dir"
    echo "removed $dir"
    ;;
  *) echo "usage: $0 start [N] | stop | status | reset"; exit 2 ;;
esac
