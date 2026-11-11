//! Four validator nodes on real TCP sockets, driven through their JSON-RPC: deposits attested by
//! the federation, transfers paid in BTCf (with a sponsor), staking, redemption, settlement; a
//! validator is stopped and the chain keeps finalizing; it restarts from its block log and
//! catches up; every node ends with the same blocks and the same state.

use std::net::TcpListener;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use btcf_core::UNIT;
use btcf_node::client::RpcClient;
use btcf_node::consensus::Timeouts;
use btcf_node::node::{Config, Handle, Node};
use btcf_runtime::instruction as ix;
use btcf_runtime::{Genesis, GenesisParams, Keypair, Pubkey, Signer, Transaction};
use serde_json::{json, Value};

const FEE: u64 = 1_000;

struct Net {
    genesis: Genesis,
    keys: Vec<Keypair>,
    p2p: Vec<std::net::SocketAddr>,
    rpc: Vec<std::net::SocketAddr>,
    dirs: Vec<PathBuf>,
    handles: Vec<Option<Handle>>,
}

fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

impl Net {
    fn start(n: usize) -> Self {
        let keys: Vec<Keypair> = (0..n).map(|i| Keypair::new_from_array([40 + i as u8; 32])).collect();
        let genesis = Genesis {
            genesis_ts: btcf_node::chain::wall_secs() - 5,
            params: GenesisParams { min_deposit_sats: 1_000, min_redeem_sats: 1_000, ..Default::default() },
            validators: keys.iter().map(|k| k.pubkey()).collect(),
            fee_per_signature: FEE,
        };
        let base = std::env::temp_dir().join(format!("btcf-net-{}-{}", std::process::id(), btcf_node::chain::wall_ms()));
        let p2p_l: Vec<TcpListener> = (0..n).map(|_| listener()).collect();
        let rpc_l: Vec<TcpListener> = (0..n).map(|_| listener()).collect();
        let p2p: Vec<_> = p2p_l.iter().map(|l| l.local_addr().unwrap()).collect();
        let rpc: Vec<_> = rpc_l.iter().map(|l| l.local_addr().unwrap()).collect();
        let dirs: Vec<PathBuf> = (0..n).map(|i| base.join(format!("v{i}"))).collect();
        let mut net = Net { genesis, keys, p2p, rpc, dirs, handles: Vec::new() };
        for (i, (p, r)) in p2p_l.into_iter().zip(rpc_l).enumerate() {
            let h = net.spawn(i, p, r);
            net.handles.push(Some(h));
        }
        net
    }

    fn spawn(&self, i: usize, p2p: TcpListener, rpc: TcpListener) -> Handle {
        Node::spawn(Config {
            genesis: self.genesis.clone(),
            key: self.keys[i].insecure_clone(),
            data_dir: Some(self.dirs[i].clone()),
            p2p,
            peers: self.p2p.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, a)| *a).collect(),
            rpc: Some(rpc),
            web_dir: None,
            timeouts: Timeouts { propose: (800, 200), prevote: (300, 100), precommit: (300, 100), rebroadcast: 500 },
            block_ms: 100,
            bridge: None,
        })
        .unwrap()
    }

    fn client(&self, i: usize) -> RpcClient {
        RpcClient::from_addr(self.rpc[i])
    }

    fn quorum(&self) -> Vec<Keypair> {
        self.keys.iter().take(3).map(|k| k.insecure_clone()).collect()
    }

    /// Signs and sends `ixs` through node `via`, then waits for finalization on that node.
    fn run(&self, via: usize, ixs: &[solana_instruction::Instruction], signers: &[&Keypair]) -> Result<(), String> {
        let c = self.client(via);
        let tx = Transaction::new_signed_with_payer(ixs, Some(&signers[0].pubkey()), signers, c.latest_blockhash()?);
        let sig = c.send(&tx)?;
        let (outcome, took) = c.wait(&sig, Duration::from_secs(30))?;
        eprintln!("tx {sig} finalized in {took:?}: {outcome:?}");
        outcome
    }

    fn deposit(&self, to: &Pubkey, sats: u64, n: u8) {
        let q = self.quorum();
        let keys: Vec<Pubkey> = q.iter().map(|k| k.pubkey()).collect();
        let refs: Vec<&Keypair> = q.iter().collect();
        self.run(0, &[ix::deposit(to, [n; 32], 0, sats, &keys)], &refs).unwrap();
    }

    fn account(&self, via: usize, key: &Pubkey) -> (u64, u64) {
        let v = self.client(via).balance(key).unwrap();
        (v["btcf"].as_u64().unwrap(), v["sbtcf"].as_u64().unwrap())
    }

    fn wait_slot(&self, i: usize, slot: u64) {
        let start = Instant::now();
        while self.client(i).slot().unwrap_or(0) < slot {
            assert!(start.elapsed() < Duration::from_secs(60), "node {i} stuck below slot {slot}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn block(&self, i: usize, slot: u64) -> Value {
        self.client(i).call("getBlock", json!([slot])).unwrap()
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        for h in self.handles.iter_mut().filter_map(Option::take) {
            h.stop();
        }
        if let Some(base) = self.dirs.first().and_then(|d| d.parent()) {
            let _ = std::fs::remove_dir_all(base);
        }
    }
}

#[test]
fn four_validators_over_tcp_end_to_end() {
    let net = Net::start(4);
    let alice = Keypair::new_from_array([1; 32]);
    let bob = Keypair::new_from_array([2; 32]);
    let sponsor = Keypair::new_from_array([3; 32]);

    // Blocks are produced and finalized even when empty.
    net.wait_slot(0, 3);

    // Deposits: attested by 3 of the 4 validators, fee-exempt.
    net.deposit(&alice.pubkey(), UNIT, 1);
    net.deposit(&sponsor.pubkey(), UNIT / 100, 2);
    let (a, _) = net.account(1, &alice.pubkey());
    assert!(a > 0 && a <= UNIT, "alice holds {a} fsat");

    // A duplicate deposit of the same outpoint is refused.
    let q = net.quorum();
    let keys: Vec<Pubkey> = q.iter().map(|k| k.pubkey()).collect();
    let refs: Vec<&Keypair> = q.iter().collect();
    assert!(net.run(0, &[ix::deposit(&alice.pubkey(), [1; 32], 0, UNIT, &keys)], &refs).is_err());

    // A transfer paid by alice (one signature), then one from bob whose fee a sponsor pays.
    net.run(1, &[ix::transfer(&alice.pubkey(), &bob.pubkey(), UNIT / 4)], &[&alice]).unwrap();
    let (a2, _) = net.account(2, &alice.pubkey());
    assert_eq!(a2, a - UNIT / 4 - FEE, "alice paid the amount and one signature fee in BTCf");
    net.run(2, &[ix::transfer(&bob.pubkey(), &alice.pubkey(), 1_000)], &[&sponsor, &bob]).unwrap();
    assert_eq!(net.account(3, &bob.pubkey()).0, UNIT / 4 - 1_000, "the sponsor paid bob's fee");

    // An account without BTCf cannot pay: the transaction is refused before inclusion.
    let carol = Keypair::new_from_array([4; 32]);
    let c = net.client(0);
    let tx = Transaction::new_signed_with_payer(
        &[ix::transfer(&carol.pubkey(), &bob.pubkey(), 1)],
        Some(&carol.pubkey()),
        &[&carol],
        c.latest_blockhash().unwrap(),
    );
    assert!(c.send(&tx).unwrap_err().contains("InsufficientFundsForFee"));

    // Staking: BTCf in, sBTCf out.
    net.run(3, &[ix::stake(&alice.pubkey(), UNIT / 4, 0)], &[&alice]).unwrap();
    let (_, shares) = net.account(0, &alice.pubkey());
    assert!(shares > 0);
    net.run(0, &[ix::request_unstake(&alice.pubkey(), shares / 2, 0)], &[&alice]).unwrap();
    let tickets = net.client(1).call("btcf_getTickets", json!([alice.pubkey().to_string()])).unwrap();
    assert_eq!(tickets.as_array().unwrap().len(), 1);

    // Redemption to a Bitcoin script, then settlement by the federation.
    net.run(1, &[ix::request_redeem(&bob.pubkey(), UNIT / 10, 0, vec![0x51, 0x20].into_iter().chain([7u8; 32]).collect())], &[&bob])
        .unwrap();
    let redeems = net.client(2).call("btcf_getRedeems", json!([])).unwrap();
    let id = redeems[0]["id"].as_u64().unwrap();
    net.run(2, &[ix::settle_redeem(id, [9; 32], &keys)], &refs).unwrap();
    assert!(net.client(3).call("btcf_getRedeems", json!([])).unwrap().as_array().unwrap().is_empty());

    // Fees went to the block producers (validators), not burned: their claimable balance grew.
    let vals = net.client(0).call("btcf_getValidators", json!([])).unwrap();
    let unclaimed: u64 = vals.as_array().unwrap().iter().map(|v| v["unclaimed"].as_u64().unwrap()).sum();
    assert!(unclaimed >= 4 * FEE, "validators collected {unclaimed} fsat");

    let ledger = net.client(0).call("btcf_getLedger", json!([])).unwrap();
    eprintln!("ledger: {ledger}");
    assert_eq!(ledger["reserveCommitted"], 0);

    // Stop validator 3: 3 of 4 remain, which is a quorum; the chain keeps finalizing.
    let mut net = net;
    let h3 = net.handles[3].take().unwrap();
    h3.stop();
    let s = net.client(0).slot().unwrap();
    net.run(0, &[ix::transfer(&alice.pubkey(), &bob.pubkey(), 5_000)], &[&alice]).unwrap();
    net.wait_slot(0, s + 5);

    // Restart it from its block log: it replays, then syncs the blocks it missed.
    let p2p = TcpListener::bind(net.p2p[3]).expect("the stopped node released its P2P port");
    let rpc = TcpListener::bind(net.rpc[3]).expect("the stopped node released its RPC port");
    net.handles[3] = Some(net.spawn(3, p2p, rpc));
    let target = net.client(0).slot().unwrap();
    net.wait_slot(3, target);

    // Same blocks, same state on every node.
    let check = target.min(net.client(3).slot().unwrap());
    for h in [1, check / 2, check] {
        let b0 = net.block(0, h);
        for i in 1..4 {
            let bi = net.block(i, h);
            assert_eq!(b0["blockhash"], bi["blockhash"], "block {h} differs on node {i}");
            assert_eq!(b0["stateHash"], bi["stateHash"]);
        }
    }
    let producers: std::collections::BTreeSet<String> =
        (1..=check).map(|h| net.block(0, h)["producer"].as_str().unwrap().to_owned()).collect();
    assert!(producers.len() >= 3, "blocks were produced by {producers:?}");
    let net_info = net.client(0).call("btcf_getNetwork", json!([])).unwrap();
    eprintln!("network: {net_info}");
}
