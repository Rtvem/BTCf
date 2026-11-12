//! End to end on a real Bitcoin regtest node and four BTCf validators (nodes + bridges):
//! test BTC deposited to a user's federation address → independently attested by the bridges →
//! BTCf minted → transfer and staking → redemption → the coordinator gathers 3 of 4 multisig
//! signatures and pays on Bitcoin → payment attested → redemption settled → the Bitcoin reserve
//! equals the chain's books. Skipped (with a message) when `bitcoind` is not installed.

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use btcf_bitcoin::rpc::{btc_to_sats, BitcoinRpc};
use btcf_bridge::Bridge;
use btcf_core::UNIT;
use btcf_node::bridge::BridgeConfig;
use btcf_node::client::RpcClient;
use btcf_node::consensus::Timeouts;
use btcf_node::node::{Config, Handle, Node};
use btcf_runtime::instruction as ix;
use btcf_runtime::pq::PqKeypair;
use btcf_runtime::{Genesis, GenesisParams, Keypair, Signer, Transaction};
use serde_json::{json, Value};

const USER: &str = "btcf-test";
const PASS: &str = "ephemeral-test-only";

struct Bitcoind(Child, PathBuf);

impl Drop for Bitcoind {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn start_bitcoind(dir: &PathBuf) -> Option<(Bitcoind, String)> {
    let binary = std::env::var("BITCOIND").unwrap_or_else(|_| "bitcoind".into());
    if Command::new(&binary).arg("--version").output().is_err() {
        eprintln!("SKIP: bitcoind is absent");
        return None;
    }
    std::fs::create_dir_all(dir).unwrap();
    let port = free_port();
    let child = Command::new(binary)
        .args(["-regtest", "-server=1", "-listen=0", "-connect=0", "-dnsseed=0", "-discover=0", "-txindex=1", "-fallbackfee=0.00002"])
        .arg(format!("-rpcuser={USER}"))
        .arg(format!("-rpcpassword={PASS}"))
        .arg(format!("-datadir={}", dir.display()))
        .arg(format!("-rpcport={port}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    Some((Bitcoind(child, dir.clone()), format!("http://127.0.0.1:{port}")))
}

fn wait_for<T>(what: &str, secs: u64, mut f: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(x) = f() {
            return x;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn bitcoin_regtest_deposit_mint_transfer_stake_redeem_settle() {
    let base = std::env::temp_dir().join(format!("btcf-e2e-{}-{}", std::process::id(), btcf_node::chain::wall_ms()));
    let Some((_bitcoind, url)) = start_bitcoind(&base.join("bitcoind")) else { return };
    let rpc = wait_for("bitcoind", 60, || BitcoinRpc::new(&url, USER, PASS).ok());
    rpc.call("createwallet", json!(["funding"])).unwrap();
    let wallet = BitcoinRpc::new(&format!("{url}/wallet/funding"), USER, PASS).unwrap();
    let mining = wallet.call("getnewaddress", json!([])).unwrap().as_str().unwrap().to_owned();
    rpc.call("generatetoaddress", json!([101, mining])).unwrap();

    // Federation: 4 validators, identities (ed25519 + ML-DSA-65, both registered at genesis) +
    // Bitcoin keys, bridge.json (3-of-4, 2 confirmations). Votes, blocks and the bridges'
    // attestations all carry both signatures.
    let net = base.join("localnet");
    let keys: Vec<Keypair> = (0..4).map(|_| Keypair::new()).collect();
    let pq: Vec<PqKeypair> = (0..4).map(|_| PqKeypair::generate()).collect();
    for (i, k) in keys.iter().enumerate() {
        let path = net.join(format!("v{i}/identity.json"));
        btcf_node::keyfile::write(&path, k).unwrap();
        btcf_node::keyfile::write_pq(&path, &pq[i]).unwrap();
    }
    let genesis = Genesis {
        genesis_ts: btcf_node::chain::wall_secs() - 5,
        params: GenesisParams { min_deposit_sats: 10_000, min_redeem_sats: 10_000, ..Default::default() },
        validators: keys.iter().map(|k| k.pubkey()).collect(),
        fee_per_signature: 1_000,
        pq_keys: keys.iter().zip(&pq).map(|(k, q)| (k.pubkey(), q.public_key().to_vec())).collect(),
    };
    std::fs::write(net.join("genesis.json"), serde_json::to_vec(&genesis).unwrap()).unwrap();
    let cfg: BridgeConfig = btcf_bridge::init(&net, "regtest", 2, 10_000, 1_000).unwrap();
    assert_eq!(cfg.threshold, 3);

    // Four nodes.
    let p2p: Vec<TcpListener> = (0..4).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    let addrs: Vec<_> = p2p.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut handles: Vec<Handle> = Vec::new();
    for (i, l) in p2p.into_iter().enumerate() {
        handles.push(
            Node::spawn(Config {
                genesis: genesis.clone(),
                key: btcf_node::keyfile::read_identity(&net.join(format!("v{i}/identity.json"))).unwrap(),
                data_dir: Some(net.join(format!("v{i}/data"))),
                p2p: l,
                peers: addrs.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, a)| *a).collect(),
                rpc: Some(TcpListener::bind("127.0.0.1:0").unwrap()),
                web_dir: None,
                timeouts: Timeouts { propose: (800, 200), prevote: (300, 100), precommit: (300, 100), rebroadcast: 500 },
                block_ms: 100,
                // As deployed: blocks only for transactions, an empty one at most every minute.
                idle_block_ms: Some(60_000),
                bridge: Some(cfg.clone()),
            })
            .unwrap(),
        );
    }
    let node = |i: usize| RpcClient::from_addr(handles[i].rpc_addr.unwrap());

    // Four bridges, each with its own keys, talking to each other for co-signing.
    let listeners: Vec<TcpListener> = (0..4).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    let burls: Vec<String> = listeners.iter().map(|l| format!("http://{}", l.local_addr().unwrap())).collect();
    let stop = Arc::new(AtomicBool::new(false));
    let down: Vec<Arc<AtomicBool>> = (0..4).map(|_| Arc::new(AtomicBool::new(false))).collect();
    let mut threads = Vec::new();
    for (i, l) in listeners.into_iter().enumerate() {
        let down = down[i].clone();
        let nodes = std::iter::once(i).chain((0..4).filter(|j| *j != i)).map(&node).collect();
        let peers = burls.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, u)| RpcClient::new(u).unwrap()).collect();
        let btc = BitcoinRpc::new(&url, USER, PASS).unwrap();
        let mut b = Bridge::new(cfg.clone(), &net.join(format!("v{i}")), btc, nodes, peers).unwrap();
        b.serve(l).unwrap();
        let stop = stop.clone();
        threads.push(thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) && !down.load(Ordering::Relaxed) {
                b.step();
                b.log.clear();
                thread::sleep(Duration::from_millis(300));
            }
        }));
    }

    // 1. Alice already has an account. Her Bitcoin transaction pays the reserve (collateral)
    //    and names that account in an OP_RETURN output of the same transaction.
    let alice = Keypair::new_from_array([0xa1; 32]);
    let bob = Keypair::new_from_array([0xb0; 32]);
    let reserve = cfg.reserve_address().unwrap();
    assert!(reserve.starts_with("bcrt1"), "regtest reserve address: {reserve}");
    send_mint(&wallet, &reserve, &alice.pubkey().to_bytes(), "0.5");
    rpc.call("generatetoaddress", json!([1, mining])).unwrap();
    thread::sleep(Duration::from_secs(2));
    assert_eq!(node(0).balance(&alice.pubkey()).unwrap()["btcf"], 0, "1 confirmation of 2: not credited yet");
    rpc.call("generatetoaddress", json!([1, mining])).unwrap();
    let minted = wait_for("the deposit to be credited", 60, || {
        let b = node(2).balance(&alice.pubkey()).ok()?["btcf"].as_u64()?;
        (b > 0).then_some(b)
    });
    assert_eq!(minted, UNIT / 2, "0.5 BTC -> 0.5 BTCf at parity (no mint fee configured)");
    let ledger = node(3).call("btcf_getLedger", json!([])).unwrap();
    assert_eq!(ledger["reserveTotal"], 50_000_000);

    // 2. Use the money on the BTCf chain: transfer (fee in BTCf) and staking.
    let send = |ixs: &[solana_instruction::Instruction], signers: &[&Keypair]| {
        let c = node(0);
        let tx = Transaction::new_signed_with_payer(ixs, Some(&signers[0].pubkey()), signers, c.latest_blockhash().unwrap());
        let sig = c.send(&tx).unwrap();
        c.wait(&sig, Duration::from_secs(30)).unwrap().0.unwrap();
    };
    send(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), UNIT / 10)], &[&alice]);
    send(&[ix::stake(&alice.pubkey(), UNIT / 10, 0)], &[&alice]);
    assert!(node(1).balance(&alice.pubkey()).unwrap()["sbtcf"].as_u64().unwrap() > 0);

    // 3. Redeem 0.2 BTCf to a Bitcoin address of the user's wallet.
    let payout_addr = wallet.call("getnewaddress", json!([])).unwrap().as_str().unwrap().to_owned();
    let info = wallet.call("getaddressinfo", json!([payout_addr])).unwrap();
    let script = hex(info["scriptPubKey"].as_str().unwrap());
    send(&[ix::request_redeem(&alice.pubkey(), UNIT / 5, 0, script)], &[&alice]);
    let redeem = node(0).call("btcf_getRedeems", json!([])).unwrap()[0].clone();
    let payout = redeem["payoutSats"].as_u64().unwrap();
    assert_eq!(node(0).call("btcf_getLedger", json!([])).unwrap()["reserveCommitted"], payout);

    // The coordinator pays once 3 of 4 bridges have co-signed; keep mining until it is settled.
    wait_for("the redemption to be paid and settled", 120, || {
        rpc.call("generatetoaddress", json!([1, mining])).unwrap();
        thread::sleep(Duration::from_millis(500));
        node(2).call("btcf_getRedeems", json!([])).ok()?.as_array()?.is_empty().then_some(())
    });
    let received = wallet.call("getreceivedbyaddress", json!([payout_addr, 1])).unwrap();
    assert_eq!(btc_to_sats(&received.to_string()).unwrap(), payout - cfg.withdrawal_fee_sats, "user received the payout minus the Bitcoin fee");

    // 4. Books: the reserve on Bitcoin equals the chain's, nothing committed, invariants hold.
    let ledger = node(1).call("btcf_getLedger", json!([])).unwrap();
    assert_eq!(ledger["reserveCommitted"], 0);
    assert_eq!(ledger["reserveTotal"], 50_000_000 - payout);
    let status = wait_for("a reserve check", 30, || {
        let v = RpcClient::new(&burls[2]).unwrap().call("bridge_status", json!([])).ok()?;
        let r = v["state"]["reserve"].clone();
        (r["ledger_sats"] == ledger["reserveTotal"]).then_some(r)
    });
    assert_eq!(status["bitcoin_sats"], status["ledger_sats"], "Bitcoin reserve == BTCf books: {status}");
    assert_eq!(status["bitcoin_sats"], 50_000_000 - payout);
    eprintln!("reserve check: {status}");

    // 5. A validator's bridge fails, then a burst of withdrawals: the 3 remaining signers still
    //    reach the 3-of-4 threshold and pay every redemption, one Bitcoin transaction each.
    down[3].store(true, Ordering::Relaxed);
    thread::sleep(Duration::from_secs(1));
    let before = node(0).call("btcf_getLedger", json!([])).unwrap()["reserveTotal"].as_u64().unwrap();
    let burst: Vec<String> = (0..6).map(|_| wallet.call("getnewaddress", json!([])).unwrap().as_str().unwrap().to_owned()).collect();
    let c = node(1);
    let blockhash = c.latest_blockhash().unwrap();
    let mut sigs = Vec::new();
    for (k, addr) in burst.iter().enumerate() {
        let script = hex(wallet.call("getaddressinfo", json!([addr])).unwrap()["scriptPubKey"].as_str().unwrap());
        // Distinct amounts make distinct transactions under the same blockhash.
        let amount = UNIT / 100 + k as u64;
        let tx = Transaction::new_signed_with_payer(&[ix::request_redeem(&alice.pubkey(), amount, 0, script)], Some(&alice.pubkey()), &[&alice], blockhash);
        sigs.push(c.send(&tx).unwrap());
    }
    for sig in &sigs {
        c.wait(sig, Duration::from_secs(30)).unwrap().0.unwrap();
    }
    let pending = node(0).call("btcf_getRedeems", json!([])).unwrap();
    assert_eq!(pending.as_array().unwrap().len(), 6, "six redemptions queued at once");
    let owed: u64 = pending.as_array().unwrap().iter().map(|r| r["payoutSats"].as_u64().unwrap()).sum();
    wait_for("the burst to be paid with one bridge down", 300, || {
        rpc.call("generatetoaddress", json!([1, mining])).unwrap();
        thread::sleep(Duration::from_millis(500));
        node(2).call("btcf_getRedeems", json!([])).ok()?.as_array()?.is_empty().then_some(())
    });
    for (addr, r) in burst.iter().zip(pending.as_array().unwrap()) {
        let got = btc_to_sats(&wallet.call("getreceivedbyaddress", json!([addr, 1])).unwrap().to_string()).unwrap();
        assert_eq!(got, r["payoutSats"].as_u64().unwrap() - cfg.withdrawal_fee_sats, "redemption {} paid to its own address", r["id"]);
    }
    let ledger = node(1).call("btcf_getLedger", json!([])).unwrap();
    assert_eq!(ledger["reserveCommitted"], 0);
    assert_eq!(ledger["reserveTotal"].as_u64().unwrap(), before - owed);
    let status = wait_for("a reserve check after the burst", 60, || {
        let v = RpcClient::new(&burls[1]).unwrap().call("bridge_status", json!([])).ok()?;
        let r = v["state"]["reserve"].clone();
        (r["ledger_sats"] == ledger["reserveTotal"]).then_some(r)
    });
    assert_eq!(status["bitcoin_sats"], status["ledger_sats"], "after the burst, Bitcoin reserve == books: {status}");
    eprintln!("after 6 withdrawals with one bridge down: {status}");

    // Every node agrees.
    let tip = node(0).slot().unwrap();
    wait_for("all nodes at the tip", 30, || (0..4).all(|i| node(i).slot().unwrap_or(0) >= tip).then_some(()));
    let hashes: Vec<Value> = (0..4).map(|i| node(i).call("getBlock", json!([tip])).unwrap()["stateHash"].clone()).collect();
    assert!(hashes.iter().all(|h| *h == hashes[0]));

    stop.store(true, Ordering::Relaxed);
    for t in threads {
        let _ = t.join();
    }
    for h in handles {
        h.stop();
    }
    let _ = std::fs::remove_dir_all(&net);
}

fn send_mint(wallet: &BitcoinRpc, reserve: &str, account: &[u8; 32], amount: &str) {
    let data: String = account.iter().map(|b| format!("{b:02x}")).collect();
    let raw = wallet
        .call("createrawtransaction", json!([[], {reserve: amount, "data": data}]))
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned();
    let funded = wallet.call("fundrawtransaction", json!([raw])).unwrap();
    let signed = wallet.call("signrawtransactionwithwallet", json!([funded["hex"].as_str().unwrap()])).unwrap();
    assert!(signed["complete"].as_bool().unwrap_or(false), "could not sign the mint transaction: {signed}");
    wallet.call("sendrawtransaction", json!([signed["hex"].as_str().unwrap()])).unwrap();
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
