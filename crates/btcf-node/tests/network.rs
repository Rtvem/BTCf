//! Four validator nodes on real TCP sockets, driven through their JSON-RPC: deposits attested by
//! the federation, transfers paid in BTCf (with a sponsor), staking, redemption, settlement; a
//! validator is stopped and the chain keeps finalizing; it restarts from its block log and
//! catches up; every node ends with the same blocks and the same state.

use std::net::TcpListener;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use btcf_core::UNIT;
use btcf_node::chain::{Storage, CHECKPOINT};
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
    idle_block_ms: Option<u64>,
    /// Storage of each validator (default unless a test changes it before they start).
    storage: Vec<Storage>,
}

fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

impl Net {
    fn start(n: usize, idle_block_ms: Option<u64>) -> Self {
        Self::start_with(vec![Storage::default(); n], idle_block_ms)
    }

    fn start_with(storage: Vec<Storage>, idle_block_ms: Option<u64>) -> Self {
        let n = storage.len();
        let keys: Vec<Keypair> = (0..n).map(|i| Keypair::new_from_array([40 + i as u8; 32])).collect();
        let genesis = Genesis {
            genesis_ts: btcf_node::chain::wall_secs() - 5,
            params: GenesisParams { min_deposit_sats: 1_000, min_redeem_sats: 1_000, ..Default::default() },
            validators: keys.iter().map(|k| k.pubkey()).collect(),
            fee_per_signature: FEE,
            pq_keys: Vec::new(),
            bitcoin_keys: Vec::new(),
        };
        // Tests run in parallel in one process: a counter keeps their block logs apart.
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n_net = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("btcf-net-{}-{}-{n_net}", std::process::id(), btcf_node::chain::wall_ms()));
        let p2p_l: Vec<TcpListener> = (0..n).map(|_| listener()).collect();
        let rpc_l: Vec<TcpListener> = (0..n).map(|_| listener()).collect();
        let p2p: Vec<_> = p2p_l.iter().map(|l| l.local_addr().unwrap()).collect();
        let rpc: Vec<_> = rpc_l.iter().map(|l| l.local_addr().unwrap()).collect();
        let dirs: Vec<PathBuf> = (0..n).map(|i| base.join(format!("v{i}"))).collect();
        let mut net = Net { genesis, keys, p2p, rpc, dirs, handles: Vec::new(), idle_block_ms, storage };
        for (i, (p, r)) in p2p_l.into_iter().zip(rpc_l).enumerate() {
            let h = net.spawn(i, p, r);
            net.handles.push(Some(h));
        }
        net
    }

    fn spawn(&self, i: usize, p2p: TcpListener, rpc: TcpListener) -> Handle {
        self.spawn_node(&self.keys[i], self.dirs[i].clone(), p2p, rpc, self.storage[i], None)
    }

    fn spawn_node(&self, key: &Keypair, dir: PathBuf, p2p: TcpListener, rpc: TcpListener, storage: Storage, trust: Option<(u64, btcf_runtime::Hash)>) -> Handle {
        let me = p2p.local_addr().unwrap();
        Node::spawn(Config {
            genesis: self.genesis.clone(),
            key: key.insecure_clone().into(),
            data_dir: Some(dir),
            p2p,
            peers: self.p2p.iter().filter(|a| **a != me).copied().collect(),
            rpc: Some(rpc),
            web_dir: None,
            timeouts: Timeouts { propose: (800, 200), prevote: (300, 100), precommit: (300, 100), rebroadcast: 500 },
            block_ms: 100,
            idle_block_ms: self.idle_block_ms,
            bridge: None,
            storage,
            trust,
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
    // A block every 100 ms, even empty (idle_block_ms: None).
    let net = Net::start(4, None);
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
    let sigs = net.client(3).call("getSignaturesForAddress", json!([bob.pubkey().to_string()])).unwrap();
    let last = net.client(3).call("getTransaction", json!([sigs[0]["signature"]])).unwrap();
    assert_eq!(last["transaction"]["signatures"].as_array().unwrap().len(), 2, "sponsor and bob signed: {last}");
    assert!(last["transaction"]["accounts"].as_array().unwrap().contains(&json!(bob.pubkey().to_string())));
    assert_eq!((last["meta"]["fee"].as_u64(), last["meta"]["err"].is_null()), (Some(2 * FEE), true), "{last}");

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
    net.wait_slot(0, s + 2 * CHECKPOINT + 5);

    // Restart it from its block log: it replays, then syncs the blocks it missed, over several
    // checkpoints (most of them come without a certificate).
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
    // Certificates are kept at checkpoints only (and for the last block).
    assert!(net.block(3, CHECKPOINT)["commitSignatures"].as_u64().is_some_and(|n| n >= 3));
    assert!(net.block(3, CHECKPOINT + 1)["commitSignatures"].is_null());
    let producers: std::collections::BTreeSet<String> =
        (1..=check).map(|h| net.block(0, h)["producer"].as_str().unwrap().to_owned()).collect();
    assert!(producers.len() >= 3, "blocks were produced by {producers:?}");
    let net_info = net.client(0).call("btcf_getNetwork", json!([])).unwrap();
    eprintln!("network: {net_info}");
}

#[test]
fn an_idle_chain_does_not_grow() {
    // Blocks only for transactions; the empty-block heartbeat (an hour) never fires during the test.
    let net = Net::start(4, Some(3_600_000));
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(net.client(0).slot().unwrap(), 0, "no transaction, no block");

    let alice = Keypair::new_from_array([1; 32]);
    let bob = Keypair::new_from_array([2; 32]);
    net.deposit(&alice.pubkey(), UNIT, 1);
    net.run(2, &[ix::transfer(&alice.pubkey(), &bob.pubkey(), 1_000)], &[&alice]).unwrap();
    let busy = net.client(2).slot().unwrap();
    assert!(busy >= 2, "two transactions, {busy} blocks");
    for i in 0..4 {
        net.wait_slot(i, busy);
    }

    std::thread::sleep(Duration::from_secs(2));
    for i in 0..4 {
        assert_eq!(net.client(i).slot().unwrap(), busy, "node {i}: no new block once the mempool is empty");
    }
    assert_eq!(net.account(3, &bob.pubkey()).0, 1_000);
}

#[test]
fn mempool_leftovers_get_a_block_or_a_reason() {
    // The heartbeat (an hour) never fires: every block here is triggered by a transaction.
    let net = Net::start(4, Some(3_600_000));
    let alice = Keypair::new_from_array([1; 32]);
    let bob = Keypair::new_from_array([2; 32]);
    let carol = Keypair::new_from_array([3; 32]);
    net.deposit(&alice.pubkey(), UNIT, 1);
    net.deposit(&carol.pubkey(), UNIT, 2);

    // The first spends all of alice's balance, leaving nothing for the second's fee: both pass
    // preflight against the finalized state, the second can then never be included. A third
    // arrives while the block is under way.
    let (all, _) = net.account(0, &alice.pubkey());
    let c = net.client(0);
    let hash = c.latest_blockhash().unwrap();
    let spend = |amount| Transaction::new_signed_with_payer(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), amount)], Some(&alice.pubkey()), &[&alice], hash);
    let first = c.send(&spend(all - FEE)).unwrap();
    let second = c.send(&spend(1)).unwrap();
    std::thread::sleep(Duration::from_millis(30));
    let late = Transaction::new_signed_with_payer(&[ix::transfer(&carol.pubkey(), &bob.pubkey(), 1_000)], Some(&carol.pubkey()), &[&carol], hash);
    let late = net.client(1).send(&late).unwrap();

    let wait = Duration::from_secs(20);
    assert_eq!(c.wait(&first, wait).unwrap().0, Ok(()));
    let (outcome, took) = c.wait(&second, wait).unwrap();
    assert_eq!(outcome, Err("InsufficientFundsForFee".into()), "the second spend is dropped with its reason");
    eprintln!("the dropped spend was reported after {took:?}");
    let (outcome, took) = net.client(1).wait(&late, wait).unwrap();
    assert_eq!(outcome, Ok(()), "the late transfer gets its own block, not the heartbeat ({took:?})");
    assert_eq!(net.account(2, &bob.pubkey()).0, all - FEE + 1_000);
    assert_eq!(net.client(0).call("btcf_getNetwork", json!([])).unwrap()["mempool"], 0);
}

#[test]
fn a_validator_missing_transactions_of_a_compact_proposal_gets_them_from_the_proposer() {
    let net = Net::start(4, None);
    let alice = Keypair::new_from_array([1; 32]);
    let bob = Keypair::new_from_array([2; 32]);
    net.deposit(&alice.pubkey(), UNIT, 1);
    // Straight into node 2's mempool, without the relay: the other validators first see it in
    // node 2's compact proposal, and have to ask for it.
    let hash = net.client(2).latest_blockhash().unwrap();
    let tx = Transaction::new_signed_with_payer(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), 5_000)], Some(&alice.pubkey()), &[&alice], hash);
    let sig = net.handles[2].as_ref().unwrap().inspect(move |n| n.chain.submit(tx, false)).unwrap().unwrap();
    let (outcome, took) = net.client(0).wait(&sig, Duration::from_secs(30)).unwrap();
    assert_eq!(outcome, Ok(()));
    eprintln!("included after {took:?}");
    let slot = net.client(0).slot().unwrap();
    for i in 0..4 {
        net.wait_slot(i, slot);
        assert_eq!(net.account(i, &bob.pubkey()).0, 5_000, "node {i}");
    }
}

fn env_or(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// Throughput on local nodes (one machine): pre-signed transfers sent in parallel to every RPC
/// server, in JSON-RPC batches, timed until the last one is finalized.
/// `cargo test --release -p btcf-node --test network throughput -- --ignored --nocapture`
/// (`BTCF_VALIDATORS`, `BTCF_SENDERS`, `BTCF_PER_SENDER`, `BTCF_BATCH`: 4, 32, 500, 250; a batch of 1
/// sends one HTTP request per transaction).
#[test]
#[ignore = "benchmark"]
fn throughput() {
    let validators = env_or("BTCF_VALIDATORS", 4);
    let senders_n = env_or("BTCF_SENDERS", 32);
    let per_sender = env_or("BTCF_PER_SENDER", 500) as u64;
    let batch = env_or("BTCF_BATCH", 250).max(1);
    let net = Net::start(validators, Some(60_000));
    let senders: Vec<Keypair> = (0..senders_n).map(|i| Keypair::new_from_array([100 + i as u8; 32])).collect();
    for (i, s) in senders.iter().enumerate() {
        net.deposit(&s.pubkey(), UNIT, 10 + i as u8);
    }
    let bob = Keypair::new_from_array([2; 32]).pubkey();
    let blockhash = net.client(0).latest_blockhash().unwrap();
    let mut txs = Vec::new();
    for s in &senders {
        for i in 0..per_sender {
            txs.push(Transaction::new_signed_with_payer(&[ix::transfer(&s.pubkey(), &bob, 1 + i)], Some(&s.pubkey()), &[s], blockhash));
        }
    }
    let total = txs.len();
    let expected: u64 = senders_n as u64 * (1..=per_sender).sum::<u64>();
    let slot0 = net.client(0).slot().unwrap();
    let t0 = Instant::now();
    // Two client threads per node, each sending its share in batches.
    let lanes = 2 * validators;
    let chunks: Vec<Vec<Transaction>> = (0..lanes).map(|k| txs.iter().skip(k).step_by(lanes).cloned().collect()).collect();
    let threads: Vec<_> = chunks
        .into_iter()
        .enumerate()
        .map(|(k, chunk)| {
            let addr = net.rpc[k % validators];
            std::thread::spawn(move || {
                let c = RpcClient::from_addr(addr);
                if batch == 1 {
                    return chunk.iter().filter(|tx| c.send(tx).is_err()).count();
                }
                chunk.chunks(batch).map(|b| c.send_batch(b, false).map_or(b.len(), |r| r.iter().filter(|r| r.is_err()).count())).sum()
            })
        })
        .collect();
    let refused: usize = threads.into_iter().map(|t| t.join().unwrap()).sum();
    let sent = t0.elapsed();
    loop {
        if net.account(0, &bob).0 == expected {
            break;
        }
        assert!(t0.elapsed() < Duration::from_secs(600), "not all transfers finalized");
        std::thread::sleep(Duration::from_millis(20));
    }
    let done = t0.elapsed();
    let blocks = net.client(0).slot().unwrap() - slot0;
    eprintln!(
        "throughput: {validators} validators, {total} transfers in batches of {batch} ({refused} refused), accepted in {sent:?} ({:.0} tx/s), all final in {done:?} ({:.0} tx/s), {blocks} blocks",
        total as f64 / sent.as_secs_f64(),
        total as f64 / done.as_secs_f64()
    );
    assert_eq!(refused, 0);
}

#[test]
fn a_pruning_validator_keeps_up_and_a_fresh_node_starts_from_a_trusted_snapshot() {
    // Snapshots every 32 blocks (instead of 1024) to keep the test short; validator 0 prunes.
    let every = 32;
    let mut storage = vec![Storage { every, ..Storage::default() }; 4];
    storage[0].prune = true;
    let net = Net::start_with(storage, None);
    net.wait_slot(0, 2 * every + 4);
    let network = net.client(0).call("btcf_getNetwork", json!([])).unwrap();
    assert!(network["firstBlock"].as_u64().unwrap() > every, "{network}");
    assert!(net.block(0, 3).is_null(), "pruned");
    assert!(!net.block(1, 3).is_null(), "kept by the others");

    // The trusted anchor: the hash of a snapshot height, read from a node one trusts.
    // The latest snapshot height: nodes keep the last two snapshots, so it stays available a while.
    let anchor = net.client(1).slot().unwrap() / every * every;
    let hash: btcf_runtime::Hash = net.block(1, anchor)["blockhash"].as_str().unwrap().parse().unwrap();
    let observer = Keypair::new_from_array([99; 32]);
    let dir = net.dirs[0].parent().unwrap().join("observer");
    let rpc = listener();
    let rpc_addr = rpc.local_addr().unwrap();
    let h = net.spawn_node(&observer, dir, listener(), rpc, Storage { every, ..Storage::default() }, Some((anchor, hash)));
    let client = RpcClient::from_addr(rpc_addr);
    let start = Instant::now();
    let target = net.client(1).slot().unwrap() + 2;
    while client.slot().unwrap_or(0) < target {
        assert!(start.elapsed() < Duration::from_secs(60), "the observer is stuck at {:?}", client.slot());
        std::thread::sleep(Duration::from_millis(50));
    }
    let mine = client.call("getBlock", json!([target])).unwrap();
    assert_eq!(mine["blockhash"], net.block(1, target)["blockhash"]);
    assert_eq!(mine["stateHash"], net.block(1, target)["stateHash"]);
    let observed = client.call("btcf_getNetwork", json!([])).unwrap();
    assert_eq!(observed["snapshotBase"].as_u64().unwrap() % every, 0);
    assert!(client.call("getBlock", json!([1])).unwrap().is_null(), "it never had the blocks before the snapshot");
    h.stop();
}