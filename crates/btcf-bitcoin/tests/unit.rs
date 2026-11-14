mod common;
use bitcoin::hashes::Hash;
use btcf_bitcoin::{bitcoin::*, rpc::ChainSource, watcher::*, withdrawal::*, *};
use proptest::prelude::*;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
};
struct Chain(RefCell<Vec<Block>>);
impl Chain {
    fn new() -> Self {
        Self(RefCell::new(vec![
            bitcoin::blockdata::constants::genesis_block(Network::Regtest),
        ]))
    }
    fn push(&self, txs: Vec<Transaction>) {
        let mut blocks = self.0.borrow_mut();
        let prev = blocks.last().unwrap();
        let mut header = prev.header;
        header.prev_blockhash = prev.block_hash();
        header.nonce = blocks.len() as u32;
        header.time += 1;
        let mut block = Block {
            header,
            txdata: txs,
        };
        if let Some(root) = block.compute_merkle_root() {
            block.header.merkle_root = root;
        }
        blocks.push(block);
    }
}
impl ChainSource for Chain {
    fn height(&self) -> Result<u64> {
        Ok(self.0.borrow().len() as u64 - 1)
    }
    fn block_hash(&self, h: u64) -> Result<BlockHash> {
        Ok(self.0.borrow()[h as usize].block_hash())
    }
    fn block(&self, h: BlockHash) -> Result<Block> {
        Ok(self
            .0
            .borrow()
            .iter()
            .find(|b| b.block_hash() == h)
            .unwrap()
            .clone())
    }
    fn transaction(&self, t: Txid) -> Result<Transaction> {
        Ok(self
            .0
            .borrow()
            .iter()
            .flat_map(|b| &b.txdata)
            .find(|x| x.compute_txid() == t)
            .unwrap()
            .clone())
    }
}
fn config() -> WatchConfig {
    let (f, _) = common::keys();
    WatchConfig {
        confirmations: 3,
        minimum_sats: 10_000,
        scripts: BTreeMap::from([(f.script_pubkey([7; 32]).unwrap(), [7; 32])]),
        start_height: 0,
    }
}
#[test]
fn fixed_script_vector() {
    let (f, _) = common::keys();
    let script = f.leaf([7; 32]).unwrap();
    assert_eq!(script.to_hex_string(),concat!("20", "0707070707070707070707070707070707070707070707070707070707070707", "75", "20", "4d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766", "ac", "20", "531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe337", "ba", "20", "1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f", "ba", "52", "9c"));
    let mut reversed = f.keys.clone();
    reversed.reverse();
    assert_eq!(script, deposit_script([7; 32], 2, &reversed).unwrap());
    assert!(deposit_address(Network::Bitcoin, [7; 32], 2, &f.keys).is_err());
    assert!(Federation::new(2, vec![f.keys[0], f.keys[0]]).is_err());
    println!(
        "deposit address {}",
        deposit_address(Network::Regtest, [7; 32], 2, &f.keys).unwrap()
    );
    println!(
        "reserve address {}",
        reserve_address(Network::Regtest, 2, &f.keys).unwrap()
    );
}
#[test]
fn watcher_restart_reorg_and_corruption() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    let cfg = config();
    let chain = Chain::new();
    chain.push(vec![common::tx(
        cfg.scripts.keys().next().unwrap().clone(),
        10_000,
        1,
    )]);
    let mut w = DepositWatcher::open(&path, cfg.clone()).unwrap();
    assert!(DepositWatcher::open(&path, cfg.clone()).is_err());
    assert!(w.poll(&chain).unwrap().is_empty());
    chain.push(vec![]);
    chain.push(vec![]);
    assert!(matches!(
        &w.poll(&chain).unwrap()[..],
        [Event::Confirmed(_)]
    ));
    drop(w);
    std::fs::write(path.with_extension("tmp"), b"interrupted temporary file").unwrap();
    let mut w = DepositWatcher::open(&path, cfg.clone()).unwrap();
    assert!(w.poll(&chain).unwrap().is_empty());
    chain.0.borrow_mut().truncate(1);
    assert!(matches!(
        &w.poll(&chain).unwrap()[..],
        [Event::ReorgAlert(_)]
    ));
    assert!(w.deposits().next().is_none());
    assert!(w.poll(&chain).unwrap().is_empty());
    drop(w);
    std::fs::write(&path, b"broken").unwrap();
    assert!(DepositWatcher::open(&path, cfg).is_err());
}
#[test]
fn the_watcher_reads_from_its_start_height_and_only_new_blocks() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = WatchConfig { start_height: 3, ..config() };
    let script = cfg.scripts.keys().next().unwrap().clone();
    let chain = Chain::new();
    chain.push(vec![common::tx(script.clone(), 20_000, 1)]); // height 1: before the start
    chain.push(vec![]);
    let mut w = DepositWatcher::open(dir.path().join("w.json"), cfg).unwrap();
    assert!(w.poll(&chain).unwrap().is_empty(), "the chain has not reached the start height");
    chain.push(vec![]);
    chain.push(vec![common::tx(script, 30_000, 2)]); // height 4
    assert!(w.poll(&chain).unwrap().is_empty());
    let seen: Vec<u64> = w.deposits().map(|d| d.sats).collect();
    assert_eq!(seen, vec![30_000], "only blocks from the start height are read");
    chain.push(vec![]);
    chain.push(vec![]);
    let events = w.poll(&chain).unwrap();
    assert!(matches!(&events[..], [Event::Confirmed(d)] if d.sats == 30_000 && d.height == 4));
    let d = w.deposits().next().unwrap().outpoint;
    assert_eq!(w.status(d), Some(DepositStatus::Confirmed { confirmations: 3 }));
    // A reorganisation below the deposit, above the start: it is read again from the fork.
    chain.0.borrow_mut().truncate(4);
    assert!(matches!(&w.poll(&chain).unwrap()[..], [Event::ReorgAlert(_)]));
    assert!(w.deposits().next().is_none());
}

#[test]
fn psbt_authorization_and_signatures() {
    let (f, keys) = common::keys();
    let u = vec![ReserveUtxo {
        outpoint: OutPoint {
            txid: Txid::from_byte_array([4; 32]),
            vout: 0,
        },
        txout: TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: f.script_pubkey([9; 32]).unwrap(),
        },
        recipient: [9; 32],
    }];
    let w = Withdrawal {
        payout_sats: 30_000,
        fee_sats: 1_000,
        max_fee_sats: 1_000,
        fee_rate: 0,
        destination: f.reserve_script_pubkey().unwrap(),
        memo: vec![],
    };
    let original = build_withdrawal_psbt(&f, &u, &w).unwrap();
    let mut a = original.clone();
    let mut b = original.clone();
    sign_partial(&mut a, &f, &u, &w, &keys[0]).unwrap();
    assert!(finalize(&a, &f, &u, &w).is_err());
    sign_partial(&mut b, &f, &u, &w, &keys[1]).unwrap();
    let combined = combine(&[a.clone(), b], &f, &u, &w).unwrap();
    let tx = finalize(&combined, &f, &u, &w).unwrap();
    assert_eq!(tx.output[0].value.to_sat(), 29_000);
    assert_eq!(tx.output[1].value.to_sat(), 20_000);
    assert_eq!(tx.input[0].witness.len(), 5, "3 key slots, the leaf, the control block");
    for kind in 0..6 {
        let mut bad = a.clone();
        match kind {
            0 => bad.unsigned_tx.output[0].value = Amount::from_sat(1),
            1 => bad.inputs[0].sighash_type = Some(sighash::TapSighashType::None.into()),
            2 => bad.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(90_000),
            3 => bad.inputs.clear(),
            4 => bad.inputs[0].final_script_witness = Some(Witness::new()),
            _ => bad.unsigned_tx.input[0].sequence = Sequence::ZERO,
        };
        assert!(verify_withdrawal_psbt(&bad, &f, &u, &w).is_err());
    }
    assert!(build_withdrawal_psbt(&f, &[u[0].clone(), u[0].clone()], &w).is_err());
    let mut expensive = w;
    expensive.fee_sats += 1;
    assert!(build_withdrawal_psbt(&f, &u, &expensive).is_err());
}
#[test]
fn losing_depth_alerts_even_without_removing_inclusion_block() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config();
    let chain = Chain::new();
    chain.push(vec![common::tx(
        cfg.scripts.keys().next().unwrap().clone(),
        10_000,
        17,
    )]);
    chain.push(vec![]);
    chain.push(vec![]);
    let mut watcher = DepositWatcher::open(dir.path().join("state.json"), cfg).unwrap();
    let deposit = match &watcher.poll(&chain).unwrap()[0] {
        Event::Confirmed(d) => d.clone(),
        _ => panic!(),
    };
    assert_eq!(
        watcher.status(deposit.outpoint),
        Some(DepositStatus::Confirmed { confirmations: 3 })
    );
    chain.0.borrow_mut().truncate(2);
    assert!(matches!(
        watcher.poll(&chain).unwrap().as_slice(),
        [Event::ReorgAlert(_)]
    ));
    assert_eq!(
        watcher.status(deposit.outpoint),
        Some(DepositStatus::Seen { confirmations: 1 })
    );
}
#[test]
fn decimal_amounts() {
    assert_eq!(rpc::btc_to_sats("1.00000001").unwrap(), 100_000_001);
    for bad in ["-1", "0.000000001", "1e-8", "18446744073709551615"] {
        assert!(rpc::btc_to_sats(bad).is_err());
    }
}
#[test]
fn watcher_crash_worker() {
    if let Some(path) = std::env::var_os("BTCF_CRASH_STATE") {
        let cfg = config();
        let chain = Chain::new();
        chain.push(vec![common::tx(
            cfg.scripts.keys().next().unwrap().clone(),
            10_000,
            42,
        )]);
        chain.push(vec![]);
        chain.push(vec![]);
        let mut watcher = DepositWatcher::open(path, cfg).unwrap();
        assert_eq!(watcher.poll(&chain).unwrap().len(), 1);
        // Exit immediately without Rust destructors, like a killed process.
        std::process::exit(37);
    }
}
#[test]
fn watcher_survives_process_exit_without_destructors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "watcher_crash_worker"])
        .env("BTCF_CRASH_STATE", &path)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(37));
    let cfg = config();
    let chain = Chain::new();
    chain.push(vec![common::tx(
        cfg.scripts.keys().next().unwrap().clone(),
        10_000,
        42,
    )]);
    chain.push(vec![]);
    chain.push(vec![]);
    let mut watcher = DepositWatcher::open(&path, cfg).unwrap();
    assert!(watcher.poll(&chain).unwrap().is_empty());
    assert_eq!(watcher.journal().len(), 1);
}
proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]
    #[test]
    fn random_reorgs_never_duplicate_or_confirm_early(actions in prop::collection::vec((0u8..4,any::<u16>()),1..70)) {
        let d=tempfile::tempdir().unwrap();let path=d.path().join("state.json");let cfg=config();let chain=Chain::new();let mut reported=BTreeSet::new();
        for (op,nonce) in actions {
            if op==0 {let len=chain.0.borrow().len();if len>1 {chain.0.borrow_mut().truncate(1+(nonce as usize%(len-1)));}}
            else {chain.push(vec![common::tx(cfg.scripts.keys().next().unwrap().clone(),if op==1 {9_999}else{10_000},nonce as u32)]);}
            // Reopen on every step, exercising durable tombstones across reorg/reinclusion.
            let mut watcher=DepositWatcher::open(&path,cfg.clone()).unwrap();
            for event in watcher.poll(&chain).unwrap() {if let Event::Confirmed(deposit)=event {
                prop_assert!(reported.insert(deposit.outpoint));prop_assert!(chain.height().unwrap()-deposit.height+1>=cfg.confirmations);
                prop_assert_eq!(chain.block_hash(deposit.height).unwrap(),deposit.block);
            }}
        }
    }
}

#[test]
fn unknown_scripts_and_small_deposits_are_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config();
    let chain = Chain::new();
    chain.push(vec![
        common::tx(ScriptBuf::new(), 50_000, 1),
        common::tx(cfg.scripts.keys().next().unwrap().clone(), 9_999, 2),
    ]);
    chain.push(vec![]);
    chain.push(vec![]);
    let mut watcher = DepositWatcher::open(dir.path().join("state.json"), cfg).unwrap();
    assert!(watcher.poll(&chain).unwrap().is_empty());
    assert_eq!(watcher.deposits().count(), 0);
}

#[test]
fn a_mint_transaction_pays_the_reserve_and_names_an_existing_account() {
    let (fed, _) = common::keys();
    let reserve = fed.reserve_script_pubkey().unwrap();
    let account = [9u8; 32];
    let note = bitcoin::script::Builder::new()
        .push_opcode(bitcoin::opcodes::all::OP_RETURN)
        .push_slice(account)
        .into_script();
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![],
        output: vec![
            TxOut { value: Amount::from_sat(50_000_000), script_pubkey: reserve.clone() },
            TxOut { value: Amount::from_sat(0), script_pubkey: note },
        ],
    };
    let mint = parse_mint_message(&tx, &reserve).unwrap();
    assert_eq!(mint, MintMessage { vout: 0, sats: 50_000_000, recipient: account });

    let mut paid_elsewhere = tx.clone();
    paid_elsewhere.output[0].script_pubkey = fed.script_pubkey(account).unwrap();
    assert!(parse_mint_message(&paid_elsewhere, &reserve).is_none());

    let mut unnamed = tx.clone();
    unnamed.output.pop();
    assert!(parse_mint_message(&unnamed, &reserve).is_none());
}

#[test]
fn frozen_address_vectors() {
    let (fed, _) = common::keys();
    let vectors: serde_json::Value = serde_json::from_str(include_str!("vectors.json")).unwrap();
    assert_eq!(
        fed.leaf([7; 32]).unwrap().to_hex_string(),
        vectors["script"].as_str().unwrap()
    );
    assert_eq!(
        deposit_address(Network::Regtest, [7; 32], 2, &fed.keys)
            .unwrap()
            .to_string(),
        vectors["regtestDepositAddress"].as_str().unwrap()
    );
    assert_eq!(
        reserve_address(Network::Regtest, 2, &fed.keys)
            .unwrap()
            .to_string(),
        vectors["regtestReserveAddress"].as_str().unwrap()
    );
}

#[test]
fn multiple_inputs_are_selected_and_signed_deterministically() {
    let (f, keys) = common::keys();
    let mut utxos: Vec<_> = (1..=3)
        .map(|n| ReserveUtxo {
            outpoint: OutPoint {
                txid: Txid::from_byte_array([n; 32]),
                vout: 0,
            },
            txout: TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: f.script_pubkey([n; 32]).unwrap(),
            },
            recipient: [n; 32],
        })
        .collect();
    let w = Withdrawal {
        payout_sats: 80_000,
        fee_sats: 1_000,
        max_fee_sats: 1_000,
        fee_rate: 0,
        destination: f.reserve_script_pubkey().unwrap(),
        memo: vec![],
    };
    let expected = build_withdrawal_psbt(&f, &utxos, &w).unwrap();
    utxos.reverse();
    let mut p = build_withdrawal_psbt(&f, &utxos, &w).unwrap();
    assert_eq!(p, expected);
    assert_eq!(p.inputs.len(), 2);
    sign_partial(&mut p, &f, &utxos, &w, &keys[0]).unwrap();
    sign_partial(&mut p, &f, &utxos, &w, &keys[1]).unwrap();
    let tx = finalize(&p, &f, &utxos, &w).unwrap();
    assert!(tx.input.iter().all(|i| i.witness.len() == 5));
}

#[test]
fn a_redemption_payment_carries_its_memo_and_keeps_its_first_input() {
    let (f, _) = common::keys();
    let utxo = |n: u8, sats: u64| ReserveUtxo {
        outpoint: OutPoint { txid: Txid::from_byte_array([n; 32]), vout: 0 },
        txout: TxOut { value: Amount::from_sat(sats), script_pubkey: f.script_pubkey([n; 32]).unwrap() },
        recipient: [n; 32],
    };
    let utxos = vec![utxo(1, 20_000), utxo(2, 90_000), utxo(3, 50_000)];
    let memo = [&b"btcf-redeem"[..], &7u64.to_be_bytes()].concat();
    let w = Withdrawal {
        payout_sats: 40_000,
        fee_sats: 1_000,
        max_fee_sats: 40_000,
        fee_rate: 0,
        destination: f.reserve_script_pubkey().unwrap(),
        memo: memo.clone(),
    };
    let p = build_withdrawal_psbt(&f, &utxos, &w).unwrap();
    let inputs = |p: &psbt::Psbt| p.unsigned_tx.input.iter().map(|i| i.previous_output).collect::<Vec<_>>();
    assert_eq!(inputs(&p), vec![utxos[1].outpoint], "largest first: one input");
    let out = &p.unsigned_tx.output;
    assert_eq!(out.len(), 3, "payout, memo, change");
    assert!(out[1].script_pubkey.is_op_return() && out[1].value == Amount::ZERO);
    assert!(out[1].script_pubkey.as_bytes().ends_with(&memo));
    assert_eq!(out[2].value.to_sat(), 50_000);
    // Rebuilt around an earlier version's input: a co-signer accepts it.
    let from = build_withdrawal_psbt_from(&f, &utxos, &w, utxos[0].outpoint).unwrap();
    assert_eq!(inputs(&from), vec![utxos[0].outpoint, utxos[1].outpoint]);
    verify_withdrawal_psbt(&from, &f, &utxos, &w).unwrap();
    let unknown = OutPoint { txid: Txid::from_byte_array([9; 32]), vout: 0 };
    assert!(build_withdrawal_psbt_from(&f, &utxos, &w, unknown).is_err());
    // Change above dust but below the fee of spending it is never made: one more input instead.
    let costly = Withdrawal { payout_sats: 89_000, max_fee_sats: 89_000, fee_rate: 10, ..w.clone() };
    assert!(input_fee(&f, 10).unwrap() > 1_000);
    let p = build_withdrawal_psbt(&f, &utxos, &costly).unwrap();
    assert_eq!(inputs(&p), vec![utxos[1].outpoint, utxos[2].outpoint]);
    assert_eq!(p.unsigned_tx.output[2].value.to_sat(), 51_000);
    let short = Withdrawal { payout_sats: 159_000, ..costly };
    assert!(build_withdrawal_psbt(&f, &utxos, &short).is_err(), "1 000 sats of change not worth spending, nothing left to add");
}

#[test]
fn the_fee_follows_the_weight_and_the_input_count_is_bounded() {
    let secp = secp256k1::Secp256k1::new();
    let keys: Vec<_> = (1..=100u8).map(|i| secp256k1::SecretKey::from_slice(&[i; 32]).unwrap()).collect();
    let public = keys.iter().map(|k| PublicKey::new(secp256k1::PublicKey::from_secret_key(&secp, k))).collect();
    let f = Federation::new(67, public).unwrap();
    assert_eq!(fee_for(4_001, 1_000, 2), 2_002, "2 sats per started vbyte");
    assert_eq!(fee_for(400, 1_000, 2), 1_000, "never below the minimum");
    let k = max_inputs(&f, 2).unwrap();
    let out = |n| vec![TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::from_bytes(vec![0; 34]) }; n];
    assert!(spend_weight(&f, k, &out(2)).unwrap() <= MAX_STANDARD_WEIGHT);
    assert!(spend_weight(&f, k + 1, &out(2)).unwrap() > MAX_STANDARD_WEIGHT);
    assert!((40..60).contains(&k), "a 67-of-100 multisig spends {k} outputs per standard transaction");
    let utxos: Vec<_> = (0..=k as u32)
        .map(|n| ReserveUtxo {
            outpoint: OutPoint { txid: Txid::from_byte_array([1; 32]), vout: n },
            txout: TxOut { value: Amount::from_sat(100_000), script_pubkey: f.reserve_script_pubkey().unwrap() },
            recipient: [0; 32],
        })
        .collect();
    let mut w = Withdrawal {
        payout_sats: 150_000,
        fee_sats: 1_000,
        max_fee_sats: 150_000,
        fee_rate: 2,
        destination: f.reserve_script_pubkey().unwrap(),
        memo: vec![],
    };
    let p = build_withdrawal_psbt(&f, &utxos, &w).unwrap();
    let weight = spend_weight(&f, 2, &p.unsigned_tx.output).unwrap();
    let paid = p.unsigned_tx.output[0].value.to_sat();
    assert_eq!(150_000 - paid, weight.div_ceil(4) * 2, "the payout bears the fee of its weight, not the fixed minimum");
    w.max_fee_sats = 1_000;
    assert!(build_withdrawal_psbt(&f, &utxos, &w).is_err(), "a fee over the maximum is refused");
    w.max_fee_sats = u64::MAX;
    w.payout_sats = 100_000 * (k as u64 + 1);
    assert!(build_withdrawal_psbt(&f, &utxos, &w).is_err(), "one input too many for a standard transaction");
    w.payout_sats = 100_000 * k as u64;
    assert_eq!(build_withdrawal_psbt(&f, &utxos[..k], &w).unwrap().inputs.len(), k);
}