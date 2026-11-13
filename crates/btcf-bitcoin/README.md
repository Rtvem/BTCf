# btcf-bitcoin

Research prototype, Rust 2021, regtest/Signet only. It neither uses nor loads a real wallet.

```sh
cd /mnt/c/Users/chen8/work/btcf
. scripts/dev-env.sh
bash crates/btcf-bitcoin/install-bitcoin.sh
cargo test --manifest-path crates/btcf-bitcoin/Cargo.toml
```

The integration test starts an isolated bitcoind, creates a temporary funding wallet,
mines a regtest chain, and kills/waits for its own child on failure. If `bitcoind` is
absent it prints SKIP; set `BITCOIND` to select an installed binary explicitly.
The installer checks the archive against official SHA256SUMS fetched over HTTPS;
it does not claim to verify independently trusted GPG signers.

## Public API

- `Federation::new`, `leaf`, `script_pubkey`, `reserve_script_pubkey`, `deposit_script`,
  `deposit_address`, `reserve_address`: distinct compressed keys (distinct x coordinates),
  canonical byte ordering, 1 <= m <= n <= `MAX_KEYS` (100). Outputs are P2TR with the
  BIP 341 NUMS internal key (no key path) and one tapscript leaf
  `<recipient32> OP_DROP <x1> OP_CHECKSIG <x2> OP_CHECKSIGADD … <m> OP_NUMEQUAL`.
- `rpc::ChainSource` abstracts height, block hash, block and transaction reads.
  `BitcoinRpc::new` checks the chain and only permits loopback HTTP. `transaction`
  uses getrawtransaction (enable txindex or provide a suitable ChainSource).
- `watcher::{WatchConfig,DepositWatcher,Deposit,Event}`: `open`, `poll`, `deposits`,
  `journal`. Register exact P2TR scriptPubKeys and recipient IDs before scanning.
  The observer tracks mined outputs, not mempool transactions; it fully replays
  the best chain on every poll, validates hash linkage and rechecks the final tip.
  Confirmed means >= N confirmations, including the inclusion block. Orphaned
  outputs disappear; a formerly reported orphan triggers `ReorgAlert`, even if
  the same tx is included in another block. Keep processing on hold after an alert
  until the application reconciles its monetary ledger.
- `withdrawal::{ReserveUtxo,Withdrawal,build_withdrawal_psbt,
  verify_withdrawal_psbt,sign_partial,combine,finalize}`: independently trusted,
  confirmed unspent UTXOs and an authenticated authorized redemption are required
  by **every** signer. The crate cannot authenticate a native-chain redemption by itself.
  Selection is ascending OutPoint order; payout output first, optional reserve
  change second, Schnorr `SIGHASH_DEFAULT` script-path signatures only (exactly m
  in the witness, empty items for the other keys). The exact fee is chosen by the
  caller, bounded by max_fee, and must cover 1 sat/vB of the exact weight
  (`spend_weight`); a spend over 400 000 WU is refused. Dust change fails instead
  of silently altering the ledger debit.
  No input reservation across simultaneous withdrawals is provided: caller must
  serialize/select available UTXOs. Coinbase maturity is also caller policy.
- `BitcoinRpc::proof_of_reserves`: anchored scantxoutset result, sorted UTXOs and
  checked integer total. Pass **all** current/legacy recipient and reserve scripts,
  otherwise it is only a partial proof. `matches(reserve_total)` compares exactly.

## Persistence contract and specification questions

Use a dedicated JSON path on the WSL **Linux filesystem**, a single writer, and
Rust >= 1.89 (standard file locks). A kernel-released advisory lock excludes a
second observer. Write temporary file, fsync, rename, fsync parent directory;
only then replace in-memory state and return events. An incomplete temp file is
overwritten at the next commit. Malformed primary state fails closed. Version and
configuration changes require an explicit migration, never an implicit reset.

Events are emitted at most once per (txid,vout), including after restart or
reinclusion. This is **not exactly-once delivery**: a crash after the durable commit
and before the caller receives the return can lose delivery. Reconcile the durable
append-only `journal()` against on-chain receipt IDs; do not blindly re-attest
historic entries, and recheck best-chain membership/confirmations before acting.
A distributed transactional acknowledgement/receipt protocol is outside SPEC §8.
The JSON journal, tombstones and full-chain rescans grow without bound: this is a
correctness-first regtest implementation, not a production indexer.

SPEC §7 gives federation attestation quorum q, but does not equate q with Bitcoin m;
the caller configures m separately. Key rotation/legacy script inventory, fee-rate
estimation, fee bumping, dust policy and redemption authentication are unspecified.
This implementation rejects unsupported/nonstandard payout scripts and dust,
uses a fixed caller-specified absolute fee, and keeps nSequence final.

Temporary standalone `[workspace]` in this manifest must be removed by the
integrator when adding this crate to the root workspace.

## Architecture clarification from the user (2026-11-10)

BTCf is intended to have its own independent blockchain inspired by Solana, not
a token deployed on Solana. This supersedes the earlier architecture assumption
in SPEC v0.1; the integrator owns the specification update. This adapter has no
Solana dependency: recipient is an opaque 32-byte native-chain beneficiary ID.
The native-chain ledger must authenticate redemption authorizations and deduplicate
deposit receipts. The Bitcoin custody/test-network interfaces remain unchanged.
