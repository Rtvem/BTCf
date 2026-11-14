mod common;
use btcf_bitcoin::{
    bitcoin::*,
    rpc::{BitcoinRpc, ChainSource},
    watcher::*,
    withdrawal::*,
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
struct Node(Child);
impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn val_string(v: serde_json::Value) -> String {
    v.as_str().unwrap().to_owned()
}
#[test]
fn real_regtest_deposit_reorg_multisig_withdrawal_restart() {
    let binary = std::env::var("BITCOIND").unwrap_or_else(|_| "bitcoind".into());
    match Command::new(&binary).arg("--version").output() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("SKIP: bitcoind is absent");
            return;
        }
        Ok(o) if o.status.success() => {}
        other => panic!("bitcoind unavailable: {other:?}"),
    }
    let dir = tempfile::tempdir().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let mut node = Node(
        Command::new(binary)
            .args([
                "-regtest",
                "-server=1",
                "-listen=0",
                "-connect=0",
                "-dnsseed=0",
                "-discover=0",
                "-txindex=1",
                "-fallbackfee=0.00002",
                "-rpcuser=btcf-test",
                "-rpcpassword=ephemeral-test-only",
            ])
            .arg(format!("-datadir={}", dir.path().display()))
            .arg(format!("-rpcport={port}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let url = format!("http://127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(30);
    let rpc = loop {
        if let Ok(rpc) = BitcoinRpc::new(&url, "btcf-test", "ephemeral-test-only") {
            break rpc;
        }
        assert!(
            node.0.try_wait().unwrap().is_none(),
            "bitcoind exited: {}",
            std::fs::read_to_string(dir.path().join("regtest/debug.log")).unwrap_or_default()
        );
        assert!(Instant::now() < deadline, "bitcoind startup timeout");
        thread::sleep(Duration::from_millis(100));
    };
    rpc.call("createwallet", json!(["funding"])).unwrap();
    let wallet = BitcoinRpc::new(
        &format!("{url}/wallet/funding"),
        "btcf-test",
        "ephemeral-test-only",
    )
    .unwrap();
    let mining = val_string(wallet.call("getnewaddress", json!([])).unwrap());
    rpc.call("generatetoaddress", json!([101, mining])).unwrap();
    let (fed, keys) = common::keys();
    let recipient = [7; 32];
    let script = fed.script_pubkey(recipient).unwrap();
    let address = btcf_bitcoin::deposit_address(Network::Regtest, recipient, 2, &fed.keys).unwrap();
    let txid: Txid = val_string(
        wallet
            .call("sendtoaddress", json!([address.to_string(), 0.001]))
            .unwrap(),
    )
    .parse()
    .unwrap();
    let blocks = rpc.call("generatetoaddress", json!([3, mining])).unwrap();
    let cfg = WatchConfig {
        confirmations: 3,
        minimum_sats: 10_000,
        scripts: BTreeMap::from([(script.clone(), recipient)]),
        start_height: 0,
    };
    let state = dir.path().join("watcher.json");
    let mut watcher = DepositWatcher::open(&state, cfg.clone()).unwrap();
    let events = watcher.poll(&rpc).unwrap();
    assert!(matches!(events.as_slice(), [Event::Confirmed(_)]));
    let deposit = match &events[0] {
        Event::Confirmed(d) => d.clone(),
        _ => unreachable!(),
    };
    assert_eq!(deposit.outpoint.txid, txid);
    drop(watcher);
    let mut watcher = DepositWatcher::open(&state, cfg.clone()).unwrap();
    assert!(watcher.poll(&rpc).unwrap().is_empty());
    let invalid = blocks[0].as_str().unwrap();
    rpc.call("invalidateblock", json!([invalid])).unwrap();
    assert!(matches!(
        watcher.poll(&rpc).unwrap().as_slice(),
        [Event::ReorgAlert(_)]
    ));
    rpc.call("reconsiderblock", json!([invalid])).unwrap();
    assert!(watcher.poll(&rpc).unwrap().is_empty());
    let proof = rpc
        .proof_of_reserves(&[script.clone(), fed.reserve_script_pubkey().unwrap()])
        .unwrap();
    assert!(proof.matches(100_000));
    let tx = rpc.transaction(txid).unwrap();
    let utxos = vec![ReserveUtxo {
        outpoint: deposit.outpoint,
        txout: tx.output[deposit.outpoint.vout as usize].clone(),
        recipient,
    }];
    let destination = val_string(wallet.call("getnewaddress", json!([])).unwrap())
        .parse::<Address<_>>()
        .unwrap()
        .require_network(Network::Regtest)
        .unwrap()
        .script_pubkey();
    let w = Withdrawal {
        payout_sats: 60_000,
        fee_sats: 1_000,
        max_fee_sats: 1_000,
        fee_rate: 0,
        destination,
        // As a redemption carries it: Bitcoin Core relays and mines it.
        memo: [&b"btcf-redeem"[..], &7u64.to_be_bytes()].concat(),
    };
    let mut a = build_withdrawal_psbt(&fed, &utxos, &w).unwrap();
    let mut b = a.clone();
    sign_partial(&mut a, &fed, &utxos, &w, &keys[0]).unwrap();
    sign_partial(&mut b, &fed, &utxos, &w, &keys[1]).unwrap();
    let final_tx = finalize(
        &combine(&[a, b], &fed, &utxos, &w).unwrap(),
        &fed,
        &utxos,
        &w,
    )
    .unwrap();
    let sent = rpc.broadcast(&final_tx).unwrap();
    rpc.call("generatetoaddress", json!([1, mining])).unwrap();
    assert_eq!(rpc.transaction(sent).unwrap(), final_tx);
    let proof = rpc
        .proof_of_reserves(&[script.clone(), fed.reserve_script_pubkey().unwrap()])
        .unwrap();
    assert!(proof.matches(40_000));
    hundred_validators(&rpc, &wallet, &mining);
    rpc.call("stop", json!([])).unwrap();
    assert!(node.0.wait().unwrap().success());
}

/// The reserve of a 100-validator set: two deposits spent together with 67 Schnorr signatures,
/// accepted and mined by a real Bitcoin node.
fn hundred_validators(rpc: &BitcoinRpc, wallet: &BitcoinRpc, mining: &str) {
    let secp = secp256k1::Secp256k1::new();
    let keys: Vec<_> = (1..=100u8).map(|i| secp256k1::SecretKey::from_slice(&[i; 32]).unwrap()).collect();
    let public: Vec<_> = keys.iter().map(|k| PublicKey::new(secp256k1::PublicKey::from_secret_key(&secp, k))).collect();
    let fed = btcf_bitcoin::Federation::new(67, public).unwrap();
    let reserve = fed.reserve_script_pubkey().unwrap();
    let address = btcf_bitcoin::reserve_address(Network::Regtest, 67, &fed.keys).unwrap();
    let mut utxos = vec![];
    for _ in 0..2 {
        let txid: Txid = val_string(wallet.call("sendtoaddress", json!([address.to_string(), 0.01])).unwrap()).parse().unwrap();
        let tx = rpc.transaction(txid).unwrap();
        let vout = tx.output.iter().position(|o| o.script_pubkey == reserve).unwrap();
        utxos.push(ReserveUtxo { outpoint: OutPoint { txid, vout: vout as u32 }, txout: tx.output[vout].clone(), recipient: [0; 32] });
    }
    rpc.call("generatetoaddress", json!([1, mining])).unwrap();
    let destination = val_string(wallet.call("getnewaddress", json!([])).unwrap())
        .parse::<Address<_>>()
        .unwrap()
        .require_network(Network::Regtest)
        .unwrap()
        .script_pubkey();
    let w = Withdrawal { payout_sats: 1_500_000, fee_sats: 5_000, max_fee_sats: 5_000, fee_rate: 0, destination, memo: vec![] };
    let unsigned = build_withdrawal_psbt(&fed, &utxos, &w).unwrap();
    assert_eq!(unsigned.inputs.len(), 2);
    let mut parts = vec![];
    for k in keys.iter().rev().take(67) {
        let mut p = unsigned.clone();
        sign_partial(&mut p, &fed, &utxos, &w, k).unwrap();
        parts.push(p);
    }
    let short = combine(&parts[..66], &fed, &utxos, &w).unwrap();
    assert!(finalize(&short, &fed, &utxos, &w).is_err(), "66 of 100 is not enough");
    let tx = finalize(&combine(&parts, &fed, &utxos, &w).unwrap(), &fed, &utxos, &w).unwrap();
    let outputs = tx.output.clone();
    assert_eq!(tx.weight().to_wu(), spend_weight(&fed, 2, &outputs).unwrap(), "the weight estimate is exact");
    let accepted = rpc.call("testmempoolaccept", json!([[bitcoin::consensus::encode::serialize_hex(&tx)]])).unwrap();
    assert_eq!(accepted[0]["allowed"], true, "{accepted}");
    let sent = rpc.broadcast(&tx).unwrap();
    rpc.call("generatetoaddress", json!([1, mining])).unwrap();
    assert_eq!(rpc.transaction(sent).unwrap(), tx);
    let proof = rpc.proof_of_reserves(&[reserve]).unwrap();
    assert!(proof.matches(2_000_000 - 1_500_000), "the change is back at the reserve");
    eprintln!("100 validators: {} WU, {} signatures per input", tx.weight().to_wu(), 67);
}