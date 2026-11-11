#!/usr/bin/env bash
# The user's own Bitcoin wallet on the localnet's regtest node (scripts/localnet.sh start).
# usage: scripts/btc-regtest.sh mint RESERVE ACCOUNT_HEX BTC | mine N | address | received ADDRESS | cli ARGS...
# A mint is ONE Bitcoin transaction: an output paying the reserve and an OP_RETURN naming the BTCf account.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/dev-env.sh
dir=.localnet
[ -f "$dir/bitcoind.pass" ] || { echo "no localnet bitcoind (scripts/localnet.sh start)" >&2; exit 1; }
btc() {
  bitcoin-cli -regtest -rpcconnect=127.0.0.1 -rpcport=18443 -rpcuser=btcf-test -rpcpassword="$(cat "$dir/bitcoind.pass")" -rpcwallet=funding "$@"
}
case "${1:-}" in
  mint) btc -named send outputs="[{\"$2\":$4},{\"data\":\"$3\"}]" | sed -n 's/.*"txid": "\([0-9a-f]*\)".*/\1/p' ;;
  mine) btc generatetoaddress "$2" "$(btc getnewaddress)" >/dev/null && btc getblockcount ;;
  address) btc getnewaddress "" bech32 ;;
  received) btc getreceivedbyaddress "$2" 0 ;;
  cli) shift; btc "$@" ;;
  *) sed -n '2,4p' "$0"; exit 2 ;;
esac
