#!/usr/bin/env bash
# Local BTCf test network: N validator nodes on 127.0.0.1 (RPC 8899.., P2P 9100..).
# When bitcoind is installed, also starts an isolated regtest node and one bridge per validator.
# usage: scripts/localnet.sh start [N] | stop | status | reset
# State, test keys and logs live in .localnet/ (git-ignored). Test network only: never mainnet.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/dev-env.sh
dir=.localnet
bin="$CARGO_TARGET_DIR/release"
btc_user=btcf-test
btc_port=18443

nodes() { ls -d "$dir"/v* 2>/dev/null | wc -l; }

btc_pass() {
  if [ ! -f "$dir/bitcoind.pass" ]; then
    mkdir -p "$dir"
    od -An -N 16 -tx1 /dev/urandom | tr -d ' \n' >"$dir/bitcoind.pass"
  fi
  cat "$dir/bitcoind.pass"
}

btc() {
  bitcoin-cli -regtest -rpcconnect=127.0.0.1 -rpcport="$btc_port" -rpcuser="$btc_user" -rpcpassword="$(btc_pass)" "$@"
}

start_bitcoind() {
  if ! command -v bitcoind >/dev/null 2>&1 || ! command -v bitcoin-cli >/dev/null 2>&1; then
    echo "bitcoind absent: chain only, no Bitcoin deposits or redemptions"
    return 1
  fi
  mkdir -p "$dir/bitcoind"
  if [ -f "$dir/bitcoind.pid" ] && kill -0 "$(cat "$dir/bitcoind.pid")" 2>/dev/null; then
    echo "bitcoind already running"
  else
    bitcoind -regtest -server=1 -listen=0 -connect=0 -dnsseed=0 -discover=0 -txindex=1 -fallbackfee=0.00002 \
      -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -rpcport="$btc_port" \
      -rpcuser="$btc_user" -rpcpassword="$(btc_pass)" \
      -datadir="$dir/bitcoind" >"$dir/bitcoind.log" 2>&1 &
    echo $! >"$dir/bitcoind.pid"
    echo "bitcoind pid $! regtest 127.0.0.1:$btc_port"
  fi
  local i=0
  until btc getblockcount >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -gt 60 ]; then echo "bitcoind did not answer"; return 1; fi
    sleep 0.5
  done
  # A restart over existing data finds the wallet on disk but not loaded.
  btc createwallet "funding" >/dev/null 2>&1 || btc loadwallet "funding" >/dev/null 2>&1 || true
  local mine
  mine=$(btc -rpcwallet=funding getnewaddress)
  local blocks
  blocks=$(btc getblockcount)
  if [ "$blocks" -lt 101 ]; then
    btc generatetoaddress $((101 - blocks)) "$mine" >/dev/null
  fi
  echo "regtest wallet funding, mining address $mine"
  echo "mint test BTCf: one Bitcoin transaction paying the reserve and naming your BTCf address in OP_RETURN"
  echo "  (btcf mint-info --key FILE prints both; the reserve follows the active validators, ask again before each mint), e.g.:"
  echo "  bitcoin-cli -regtest -rpcconnect=127.0.0.1 -rpcport=$btc_port -rpcuser=$btc_user -rpcpassword=$(btc_pass) -rpcwallet=funding -named send outputs='[{\"<reserve>\":0.5},{\"data\":\"<account-hex>\"}]'"
  echo "then mine 2 blocks before the validators mint"
}

start_nodes() {
  local n i j
  n=$(nodes)
  for i in $(seq 0 $((n - 1))); do
    if [ -f "$dir/v$i/pid" ] && kill -0 "$(cat "$dir/v$i/pid")" 2>/dev/null; then
      echo "v$i already running (pid $(cat "$dir/v$i/pid"))"
      continue
    fi
    local peers=() web=() bridge=()
    for j in $(seq 0 $((n - 1))); do
      [ "$j" != "$i" ] && peers+=(--peer "127.0.0.1:$((9100 + j))")
    done
    [ "$i" = 0 ] && [ -d apps/web/dist ] && web=(--web apps/web/dist)
    [ -f "$dir/bridge.json" ] && bridge=(--bridge "$dir/bridge.json")
    nohup "$bin/btcf-node" run --dir "$dir/v$i" --genesis "$dir/genesis.json" \
      --p2p "127.0.0.1:$((9100 + i))" --rpc "127.0.0.1:$((8899 + i))" \
      "${peers[@]}" "${web[@]}" "${bridge[@]}" \
      >"$dir/v$i/node.log" 2>&1 &
    echo $! >"$dir/v$i/pid"
    echo "v$i pid $! rpc http://127.0.0.1:$((8899 + i))"
  done
}

start_bridges() {
  local n i j pass nodesel peers
  n=$(nodes)
  pass=$(btc_pass)
  for i in $(seq 0 $((n - 1))); do
    if [ -f "$dir/v$i/bridge.pid" ] && kill -0 "$(cat "$dir/v$i/bridge.pid")" 2>/dev/null; then
      echo "bridge v$i already running"
      continue
    fi
    nodesel=()
    peers=()
    nodesel+=(--node "http://127.0.0.1:$((8899 + i))")
    for j in $(seq 0 $((n - 1))); do
      if [ "$j" != "$i" ]; then
        nodesel+=(--node "http://127.0.0.1:$((8899 + j))")
        peers+=(--peer "http://127.0.0.1:$((9200 + j))")
      fi
    done
    nohup "$bin/btcf-bridge" run --dir "$dir/v$i" --config "$dir/bridge.json" \
      "${nodesel[@]}" "${peers[@]}" \
      --bitcoind "http://127.0.0.1:$btc_port" --rpcuser "$btc_user" --rpcpassword "$pass" \
      --listen "127.0.0.1:$((9200 + i))" \
      >"$dir/v$i/bridge.log" 2>&1 &
    echo $! >"$dir/v$i/bridge.pid"
    echo "bridge v$i pid $! http://127.0.0.1:$((9200 + i))"
  done
}

case "${1:-status}" in
  start)
    n="${2:-4}"
    cargo build -q --release -p btcf-node --bins -p btcf-bridge
    if command -v node >/dev/null 2>&1; then node apps/web/build.mjs; else echo "node absent: no web interface"; fi
    if [ ! -f "$dir/genesis.json" ]; then
      "$bin/btcf-node" genesis --validators "$n" --out "$dir"
    fi
    if start_bitcoind; then
      "$bin/btcf-bridge" init --dir "$dir" --network regtest --confirmations 2
    fi
    start_nodes
    if [ -f "$dir/bridge.json" ] && [ -f "$dir/bitcoind.pid" ]; then
      start_bridges
      echo "interface http://127.0.0.1:8899/"
    fi
    ;;
  stop)
    for p in "$dir"/v*/bridge.pid "$dir"/v*/pid "$dir/bitcoind.pid"; do
      [ -f "$p" ] || continue
      kill "$(cat "$p")" 2>/dev/null && echo "stopped $p" || true
      rm -f "$p"
    done
    ;;
  status)
    found=0
    for p in "$dir"/v*/pid; do
      [ -f "$p" ] || continue
      found=1
      d=$(dirname "$p"); i=${d##*/v}
      if kill -0 "$(cat "$p")" 2>/dev/null; then
        slot=$(curl -s -X POST -H 'Content-Type: application/json' \
          -d '{"jsonrpc":"2.0","id":1,"method":"getSlot"}' "http://127.0.0.1:$((8899 + i))" || true)
        echo "v$i up: $slot"
      else
        echo "v$i down"
      fi
    done
    [ "$found" = 1 ] || echo "nodes not running"
    if [ -f "$dir/bitcoind.pid" ] && kill -0 "$(cat "$dir/bitcoind.pid")" 2>/dev/null; then
      echo "bitcoind height $(btc getblockcount 2>/dev/null || echo '?')"
    else
      echo "bitcoind down"
    fi
    ;;
  reset)
    "$0" stop
    rm -rf "$dir"
    echo "removed $dir"
    ;;
  *) echo "usage: $0 start [N] | stop | status | reset"; exit 2 ;;
esac
