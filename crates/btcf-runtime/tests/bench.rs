//! Cost of the runtime per block as the state grows: what limits a validator's throughput once
//! signatures are verified (in parallel, elsewhere).
//! `cargo test --release -p btcf-runtime --test bench -- --ignored --nocapture`

use std::time::Instant;

use btcf_core::UNIT;
use btcf_runtime::instruction as ix;
use btcf_runtime::*;

const T0: i64 = 1_800_000_000;
const BLOCK: usize = 2_000;

fn ctx(slot: u64, producer: Pubkey) -> BlockContext {
    BlockContext { slot, timestamp: T0 + slot as i64, producer }
}

/// A runtime with `n` funded accounts (deposits attested by the only validator).
fn state(n: usize) -> (Runtime, Keypair, Vec<Keypair>) {
    let v = Keypair::new_from_array([1; 32]);
    let genesis = Genesis {
        genesis_ts: T0,
        params: GenesisParams { min_deposit_sats: 1_000, min_redeem_sats: 1_000, min_stake: 1, ..Default::default() },
        validators: vec![v.pubkey()],
        fee_per_signature: 1_000,
        pq_keys: Vec::new(),
        bitcoin_keys: Vec::new(),
    };
    let mut rt = Runtime::new(&genesis).unwrap();
    let users: Vec<Keypair> = (0..n).map(|i| {
        let mut seed = [7u8; 32];
        seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
        Keypair::new_from_array(seed)
    }).collect();
    let mut slot = 0;
    for block in users.chunks(BLOCK) {
        slot += 1;
        let c = ctx(slot, v.pubkey());
        rt.begin_block(&c);
        for chunk in block.chunks(40) {
            let ixs: Vec<_> = chunk.iter().map(|u| ix::deposit(&u.pubkey(), u.pubkey().to_bytes(), 0, UNIT, &[v.pubkey()])).collect();
            let tx = Transaction::new_signed_with_payer(&ixs, Some(&v.pubkey()), &[&v], rt.latest_blockhash());
            rt.process_verified(&c, &tx).unwrap().status.unwrap();
        }
        let h = rt.commit_hash();
        rt.seal(&c, h);
    }
    (rt, v, users)
}

#[test]
#[ignore = "benchmark"]
fn runtime_cost_per_block() {
    for n in [1_000, 10_000, 100_000] {
        let t = Instant::now();
        let (mut rt, v, users) = state(n);
        let built = t.elapsed();
        let mut slot = rt.slot();
        // Fill the recent-signature window as a busy chain would: 150 blocks of BLOCK transfers.
        let mut per_tx = Vec::new();
        let mut hash_t = Vec::new();
        let mut clone_t = Vec::new();
        for round in 0..20u64 {
            slot += 1;
            let c = ctx(slot, v.pubkey());
            let bh = rt.latest_blockhash();
            let txs: Vec<Transaction> = (0..BLOCK).map(|i| {
                let from = &users[(i * 7 + round as usize * 13) % n];
                let to = users[(i * 11 + 5) % n].pubkey();
                Transaction::new_signed_with_payer(&[ix::transfer(&from.pubkey(), &to, 1 + i as u64 + round * BLOCK as u64)], Some(&from.pubkey()), &[from], bh)
            }).collect();
            let t = Instant::now();
            let copy = rt.clone();
            clone_t.push(t.elapsed());
            drop(copy);
            rt.begin_block(&c);
            let t = Instant::now();
            for tx in &txs {
                rt.process_verified(&c, tx).unwrap();
            }
            per_tx.push(t.elapsed() / BLOCK as u32);
            let t = Instant::now();
            let h = rt.commit_hash();
            hash_t.push(t.elapsed());
            rt.seal(&c, h);
        }
        let med = |v: &mut Vec<std::time::Duration>| { v.sort(); v[v.len() / 2] };
        eprintln!(
            "{n:>7} accounts (built in {built:?}): execute {:?}/tx, state hash {:?}/block, clone {:?}/block, snapshot {} bytes",
            med(&mut per_tx), med(&mut hash_t), med(&mut clone_t), rt.snapshot().len()
        );
    }
}
