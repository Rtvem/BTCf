# Validation and integration handoff

Status: implementation tested successfully on Bitcoin Core 32.1 regtest. Twelve tests passed, zero failed, zero ignored. The independent blockchain itself is outside this crate.

Executed in WSL Ubuntu, after sourcing `scripts/dev-env.sh`:

- `cargo check --manifest-path crates/btcf-bitcoin/Cargo.toml`: PASS, `Finished dev profile ... in 44m 15s`, no crate diagnostics.
- `bash crates/btcf-bitcoin/install-bitcoin.sh`: PASS, official Bitcoin Core 32.1 archive downloaded to `~/.local/opt/bitcoin`; `bitcoin-32.1-x86_64-linux-gnu.tar.gz: OK` against official SHA256SUMS; daemon reports v32.1.0. No independent GPG signer verification claimed.
- `rustup component add rustfmt`, final `cargo fmt --manifest-path crates/btcf-bitcoin/Cargo.toml`, and `cargo fmt --manifest-path crates/btcf-bitcoin/Cargo.toml -- --check`: PASS, exit 0, after all source changes.
- `cargo test --manifest-path crates/btcf-bitcoin/Cargo.toml -- --nocapture`: PASS (exit 0). Build 30m19s; real regtest integration 1 passed / 0 failed / 0 ignored in 7.08s; unit/property binary 11 passed / 0 failed / 0 ignored in 41.94s, including 64 generated reorg sequences. Doc tests: 0 tests, no errors. The subprocess crash helper is included in the unit count. The full log is `test-output.txt`. An initial waiting test run was stopped and restarted with the repository's default three-job limit.
- Independent Node `crypto.createECDH('secp256k1')` reference derivation confirms the frozen script bytes for keys `[1;32]`, `[2;32]`, `[3;32]`, threshold 2, recipient `[7;32]`. Frozen Bech32 address vectors are in `tests/vectors.json`, confirmed by the passing Rust vector tests.

## Integrator actions

Remove the crate's temporary empty `[workspace]` before adding it to the root workspace. No root manifest or other agent's files were changed, and no git operations were performed.

Laurent clarified that BTCf is a separate blockchain inspired by Solana, with a native currency, rather than a token deployed on Solana. The integrator owns the corresponding SPEC/architecture changes. This crate does not depend on Solana: the recipient is an opaque 32-byte beneficiary identifier.

Review the README public API and persistence contract. At-most-once event emission across process restarts is implemented with a durable journal; exactly-once external delivery is not promised. Reconcile the journal against native-chain receipt IDs after interruption, checking current chain finality before any attestation. Bitcoin multisig m remains separately configurable from federation attestation quorum q. Inventory all legacy/current beneficiary scripts for a complete reserve scan. Callers must independently authenticate redemptions, verify confirmed unspent UTXOs and serialize UTXO spending across concurrent withdrawals.

The real node test completed deposit → three confirmations → watcher restart → invalidateblock alert → reconsiderblock without duplicate → 2-of-3 signed withdrawal broadcast and mined → reserve proof 100000 sats before / 40000 sats after a 60000-sat redemption (59000 paid + 1000 mining fee).

Proptest emitted a non-failing warning that its default SourceParallel failure-persistence path could not find lib.rs/main.rs for this integration-test layout. All 64 cases passed; no failing seed was generated or silently discarded.
