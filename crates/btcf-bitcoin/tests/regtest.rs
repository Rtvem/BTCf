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
    let script = fed.script(recipient).unwrap();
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
        scripts: BTreeMap::from([(script.to_p2wsh(), recipient)]),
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
        .proof_of_reserves(&[script.to_p2wsh(), fed.reserve_script().unwrap().to_p2wsh()])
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
        destination,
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
        .proof_of_reserves(&[script.to_p2wsh(), fed.reserve_script().unwrap().to_p2wsh()])
        .unwrap();
    assert!(proof.matches(40_000));
    rpc.call("stop", json!([])).unwrap();
    assert!(node.0.wait().unwrap().success());
}
