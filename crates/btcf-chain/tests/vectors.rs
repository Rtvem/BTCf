//! Differential test: replays every `reference/vectors/*.json` file (format `btcf-vectors/2`, written
//! by the independent Python model) through the bank and the engine, and requires the same result,
//! the same error and the same complete state after every step, bit for bit.
//!
//! `BTCF_VECTORS_DIR` points the test at another generated set, e.g. the full one kept outside the
//! repository: `python reference/gen_vectors.py --sequences 26 --out /tmp/btcf-vectors`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use btcf_chain::{Bank, Error, OutPoint};
use btcf_core::Params;
use serde_json::{json, Map, Value};

fn vectors_dir() -> PathBuf {
    match std::env::var_os("BTCF_VECTORS_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../reference/vectors"),
    }
}

fn s<T: ToString>(x: T) -> Value {
    Value::String(x.to_string())
}

fn int<T: std::str::FromStr>(v: &Value) -> T {
    v.as_str().and_then(|x| x.parse().ok()).unwrap_or_else(|| panic!("not an encoded integer: {v}"))
}

fn ids(v: &Value) -> Vec<u64> {
    v.as_array().expect("array").iter().map(int).collect()
}

fn map<K: ToString, V>(m: impl IntoIterator<Item = (K, V)>, f: impl Fn(V) -> Value) -> Value {
    Value::Object(m.into_iter().map(|(k, v)| (k.to_string(), f(v))).collect::<Map<_, _>>())
}

/// The bank's complete state in the vectors' encoding (SPEC §3 fields, derived values, registries).
fn state(b: &Bank) -> Value {
    let l = b.ledger();
    json!({
        "reserve_total": s(l.reserve_total),
        "reserve_committed": s(l.reserve_committed),
        "supply": s(l.supply),
        "pool_assets": s(l.pool_assets),
        "pool_shares": s(l.pool_shares),
        "unvested_rewards": s(l.unvested_rewards),
        "vest_last_ts": s(l.vest_last_ts),
        "vest_end_ts": s(l.vest_end_ts),
        "unbonding_total": s(l.unbonding_total),
        "validator_unclaimed": s(l.validator_unclaimed),
        "epoch": s(l.epoch),
        "epoch_start_ts": s(l.epoch_start_ts),
        "acc_supply_seconds": s(l.acc_supply_seconds),
        "last_accrual_ts": s(l.last_accrual_ts),
        "reserve_free": s(l.reserve_free().unwrap()),
        "pending": s(l.pending_emission().unwrap()),
        "supply_eff": s(l.supply as u128 + l.pending_emission().unwrap() as u128),
        "liquid": s(l.liquid().unwrap()),
        "validator_points": map(b.validators().clone(), s),
        "validator_balances": map(b.validator_balances().clone(), s),
        "redeems": map(b.redeems().clone(), s),
        "tickets": map(b.tickets().clone(), |t| json!([s(t.assets), s(t.unlock_ts)])),
        "next_redeem_id": s(b.next_redeem_id()),
        "next_ticket_id": s(b.next_ticket_id()),
    })
}

/// Error names of the vectors. The Python model is finer-grained than the engine on three names.
fn error_name(op: &str, e: Error) -> String {
    use btcf_core::Error as E;
    match e {
        Error::Engine(E::ZeroAmount) if op == "deposit" || op == "refund_redeem" => "ZeroMint".into(),
        Error::Engine(E::ZeroAmount) if op == "stake" => "ZeroShares".into(),
        Error::Engine(E::EpochNotOver) => "EpochNotEnded".into(),
        Error::Engine(e) => format!("{e:?}"),
        e => format!("{e:?}"),
    }
}

/// Applies one encoded operation. Deposits get a unique outpoint derived from their position.
fn apply(b: &mut Bank, op: &Value, outpoint: OutPoint) -> Result<Value, Error> {
    let now: i64 = int(&op["now"]);
    let att = || ids(&op["attesters"]);
    Ok(match op["op"].as_str().unwrap() {
        "deposit" => {
            let r = b.deposit(now, outpoint, int(&op["sats"]), &att())?;
            json!({ "minted": s(r.minted), "fee": s(r.fee_sats) })
        }
        "request_redeem" => {
            let (id, r) = b.request_redeem(now, int(&op["amount"]), int(&op["min_sats_out"]))?;
            json!({ "id": s(id), "payout": s(r.payout_sats), "fee": s(r.fee_sats) })
        }
        "refund_redeem" => {
            let (minted, payout) = b.refund_redeem(now, int(&op["id"]), &att())?;
            json!({ "minted": s(minted), "payout": s(payout) })
        }
        "stake" => json!({ "shares": s(b.stake(now, int(&op["amount"]), 0)?) }),
        "request_unstake" => {
            let (id, r) = b.request_unstake(now, int(&op["shares"]), 0)?;
            json!({ "id": s(id), "amount": s(r.assets), "unlock": s(r.unlock_ts), "burned": s(r.burned) })
        }
        "accrue" => {
            b.touch(now)?;
            json!({})
        }
        "settle_redeem" => json!({ "payout": s(b.settle_redeem(int(&op["id"]), &att())?) }),
        "claim_unstake" => json!({ "amount": s(b.claim_unstake(now, int(&op["id"]))?) }),
        "claim_validator" => json!({ "amount": s(b.claim_validator(int(&op["validator"]))?) }),
        "write_down_reserve" => {
            b.write_down_reserve(int(&op["sats"]), &att())?;
            json!({})
        }
        "write_up_reserve" => {
            b.write_up_reserve(int(&op["sats"]), &att())?;
            json!({})
        }
        "set_validators" => {
            b.set_validators(&ids(&op["validators"]), &att())?;
            json!({})
        }
        "advance_epoch" => {
            let o = b.advance_epoch(now)?;
            json!({
                "pending": s(o.report.pending),
                "emission": s(o.report.emission),
                "validator_paid": s(o.report.validator_minted),
                "staker_emitted": s(o.report.staker_minted),
                "points": map(o.points, s),
                "payouts": map(o.payouts, s),
            })
        }
        other => panic!("unknown operation {other}"),
    })
}

fn params(config: &Value) -> Params {
    Params {
        mint_fee_bps: int(&config["mint_fee_bps"]),
        redeem_fee_bps: int(&config["redeem_fee_bps"]),
        min_deposit_sats: int(&config["min_deposit_sats"]),
        min_redeem_sats: int(&config["min_redeem_sats"]),
        min_stake: int(&config["min_stake"]),
        unbonding_seconds: int(&config["unbonding_seconds"]),
    }
}

fn check_constants(c: &Value) {
    use btcf_core::*;
    let want = [
        ("RATE_DEN", RATE_DEN as u128),
        ("MONTHLY_RATE_NUM", MONTHLY_RATE_NUM as u128),
        ("EPOCH_SECONDS", EPOCH_SECONDS as u128),
        ("VALIDATOR_SHARE_BPS", VALIDATOR_SHARE_BPS as u128),
        ("BPS_DEN", BPS_DEN as u128),
        ("VIRTUAL_SHARES", VIRTUAL_SHARES as u128),
        ("VIRTUAL_ASSETS", VIRTUAL_ASSETS as u128),
        ("MAX_VALIDATORS", MAX_VALIDATORS as u128),
        ("MIN_SUPPLY", MIN_SUPPLY as u128),
        ("MAX_RESERVE_SATS", MAX_RESERVE_SATS as u128),
        ("MAX_SUPPLY", MAX_SUPPLY as u128),
    ];
    for (name, value) in want {
        assert_eq!(int::<u128>(&c[name]), value, "constant {name}");
    }
}

/// First differing path between two JSON values, for a readable failure.
fn first_diff(a: &Value, b: &Value, path: &str) -> Option<String> {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let keys: std::collections::BTreeSet<_> = x.keys().chain(y.keys()).collect();
            keys.into_iter().find_map(|k| match (x.get(k), y.get(k)) {
                (Some(u), Some(v)) => first_diff(u, v, &format!("{path}.{k}")),
                (u, v) => Some(format!("{path}.{k}: rust {u:?} vs python {v:?}")),
            })
        }
        _ if a == b => None,
        _ => Some(format!("{path}: rust {a} vs python {b}")),
    }
}

#[test]
fn rust_matches_the_python_reference_bit_for_bit() {
    let mut files: Vec<_> = std::fs::read_dir(vectors_dir())
        .expect("reference/vectors is missing")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json") && !p.ends_with("MANIFEST.json"))
        .collect();
    files.sort();
    assert_eq!(files.len(), 10, "expected the 10 profiles of reference/vectors");

    let mut totals: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    for path in files {
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(doc["format"], "btcf-vectors/2");
        assert_eq!(doc["spec"], "0.3");
        check_constants(&doc["constants"]);
        let profile = doc["profile"].as_str().unwrap().to_string();
        let total = totals.entry(profile.clone()).or_default();

        for (si, seq) in doc["sequences"].as_array().unwrap().iter().enumerate() {
            let name = seq["name"].as_str().unwrap();
            let mut bank =
                Bank::new(int(&seq["genesis_ts"]), params(&seq["config"]), &ids(&seq["validators"]))
                    .unwrap_or_else(|e| panic!("{name}: genesis rejected: {e:?}"));
            if let Some(d) = first_diff(&state(&bank), &seq["initial_state"], "initial_state") {
                panic!("{name}: {d}");
            }
            total.0 += 1;
            for (i, step) in seq["steps"].as_array().unwrap().iter().enumerate() {
                let op = &step["op"];
                let kind = op["op"].as_str().unwrap();
                let mut txid = [0u8; 32];
                txid[..8].copy_from_slice(&(si as u64).to_le_bytes());
                txid[8..16].copy_from_slice(&(i as u64).to_le_bytes());
                let before = bank.clone();
                let ctx = || format!("{name} step {i} ({kind}) {op}");
                match apply(&mut bank, op, OutPoint { txid, vout: 0 }) {
                    Ok(ok) => {
                        if let Some(e) = step.get("error") {
                            panic!("{}: python fails with {e}, rust succeeds with {ok}", ctx());
                        }
                        if let Some(d) = first_diff(&ok, &step["ok"], "ok") {
                            panic!("{}: {d}", ctx());
                        }
                        if let Some(d) = first_diff(&state(&bank), &step["state"], "state") {
                            panic!("{}: {d}", ctx());
                        }
                        bank.check_invariants()
                            .unwrap_or_else(|e| panic!("{}: invariants broken: {e:?}", ctx()));
                        total.1 += 1;
                    }
                    Err(e) => {
                        assert_eq!(bank, before, "{}: state modified by a failed operation", ctx());
                        let got = error_name(kind, e);
                        let want = step.get("error").and_then(Value::as_str);
                        if want != Some(got.as_str()) {
                            panic!("{}: python {:?}, rust error {got}", ctx(), step.get("ok").map(|_| "ok").or(want));
                        }
                        total.2 += 1;
                    }
                }
            }
        }
    }
    for (profile, (seqs, ok, err)) in &totals {
        println!("{profile:>15}: {seqs} sequences, {ok} ok steps, {err} error steps");
    }
    let steps: usize = totals.values().map(|t| t.1 + t.2).sum();
    println!("total: {steps} steps replayed, all identical");
}
