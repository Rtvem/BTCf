//! Thousands of random signed transactions, valid and invalid, in random order: the accounting
//! invariants hold after every one, rejected transactions leave the state untouched, and two
//! runtimes fed the same blocks reach the same state hash.

use btcf_core::UNIT;
use btcf_runtime::instruction as ix;
use btcf_runtime::*;
use proptest::prelude::*;
use solana_instruction::Instruction;

const T0: i64 = 1_800_000_000;
const USERS: usize = 6;

#[derive(Debug, Clone)]
enum Op {
    Deposit { user: usize, sats: u64 },
    Transfer { from: usize, to: usize, pct: u64, sponsor: Option<usize> },
    Stake { user: usize, pct: u64 },
    Unstake { user: usize, pct: u64 },
    ClaimTicket { user: usize, pick: usize },
    Redeem { user: usize, pct: u64 },
    Settle { pick: usize },
    Refund { pick: usize },
    ClaimValidator { v: usize },
    Advance,
    WriteDown { permille: u64 },
    Wait { secs: i64 },
    Forged { user: usize },
    Replay,
}

fn op() -> impl Strategy<Value = Op> {
    let u = 0..USERS;
    prop_oneof![
        3 => (u.clone(), 1_000u64..5 * UNIT).prop_map(|(user, sats)| Op::Deposit { user, sats }),
        4 => (u.clone(), u.clone(), 0u64..=100, proptest::option::of(0..USERS))
            .prop_map(|(from, to, pct, sponsor)| Op::Transfer { from, to, pct, sponsor }),
        3 => (u.clone(), 0u64..=100).prop_map(|(user, pct)| Op::Stake { user, pct }),
        2 => (u.clone(), 0u64..=100).prop_map(|(user, pct)| Op::Unstake { user, pct }),
        2 => (u.clone(), 0usize..8).prop_map(|(user, pick)| Op::ClaimTicket { user, pick }),
        2 => (u.clone(), 0u64..=100).prop_map(|(user, pct)| Op::Redeem { user, pct }),
        2 => (0usize..8).prop_map(|pick| Op::Settle { pick }),
        1 => (0usize..8).prop_map(|pick| Op::Refund { pick }),
        1 => (0usize..4).prop_map(|v| Op::ClaimValidator { v }),
        2 => Just(Op::Advance),
        1 => (0u64..50).prop_map(|permille| Op::WriteDown { permille }),
        3 => (0i64..20 * 86_400).prop_map(|secs| Op::Wait { secs }),
        1 => u.prop_map(|user| Op::Forged { user }),
        1 => Just(Op::Replay),
    ]
}

struct Sim {
    rt: Runtime,
    validators: Vec<Keypair>,
    users: Vec<Keypair>,
    slot: u64,
    now: i64,
    nonce: u64,
    last: Option<Transaction>,
    blocks: Vec<(BlockContext, Vec<Transaction>, Hash)>,
    included: usize,
    genesis: Genesis,
    /// What sealing the last block overwrote.
    unseal: Unseal,
}

impl Sim {
    fn new() -> Self {
        let validators: Vec<Keypair> = (0..4).map(|i| Keypair::new_from_array([i + 1; 32])).collect();
        let users = (0..USERS).map(|i| Keypair::new_from_array([100 + i as u8; 32])).collect();
        let genesis = Genesis {
            genesis_ts: T0,
            params: GenesisParams { min_deposit_sats: 1_000, min_redeem_sats: 1_000, min_stake: 1, ..Default::default() },
            validators: validators.iter().map(|k| k.pubkey()).collect(),
            fee_per_signature: 3,
            pq_keys: Vec::new(),
            bitcoin_keys: Vec::new(),
        };
        Self {
            rt: Runtime::new(&genesis).unwrap(),
            genesis,
            unseal: Unseal::default(),
            validators,
            users,
            slot: 0,
            now: T0,
            nonce: 0,
            last: None,
            blocks: Vec::new(),
            included: 0,
        }
    }

    fn pk(&self, u: usize) -> Pubkey {
        self.users[u].pubkey()
    }

    fn quorum(&self) -> Vec<Keypair> {
        self.validators.iter().take(3).map(|k| k.insecure_clone()).collect()
    }

    /// Signs against the latest blockhash. Two identical transactions in the same block window are
    /// legitimately rejected as replays; the nonce only makes deposit outpoints unique.
    fn signed(&mut self, ixs: &[Instruction], signers: &[&Keypair]) -> Transaction {
        self.nonce += 1;
        Transaction::new_signed_with_payer(ixs, Some(&signers[0].pubkey()), signers, self.rt.latest_blockhash())
    }

    fn submit(&mut self, tx: Transaction) {
        let ctx = BlockContext {
            slot: self.slot + 1,
            timestamp: self.now,
            producer: self.validators[(self.slot % 4) as usize].pubkey(),
        };
        self.rt.begin_block(&ctx);
        let before = self.rt.clone();
        let included = match self.rt.process(&ctx, &tx) {
            Ok(_) => true,
            Err(_) => {
                assert_eq!(self.rt, before, "a rejected transaction changed the state");
                false
            }
        };
        self.included += included as usize;
        self.rt.check_invariants().unwrap();
        self.slot += 1;
        let hash = self.rt.state_hash();
        self.unseal = self.rt.seal(&ctx, hash);
        self.blocks.push((ctx, if included { vec![tx.clone()] } else { vec![] }, hash));
        self.last = Some(tx);
    }

    fn apply(&mut self, op: &Op) {
        let fee = 3;
        match *op {
            Op::Deposit { user, sats } => {
                let q = self.quorum();
                let keys: Vec<Pubkey> = q.iter().map(|k| k.pubkey()).collect();
                let mut txid = [0u8; 32];
                txid[..8].copy_from_slice(&self.nonce.to_le_bytes());
                let to = self.pk(user);
                let refs: Vec<&Keypair> = q.iter().collect();
                let tx = self.signed(&[ix::deposit(&to, txid, 0, sats, &keys)], &refs);
                self.submit(tx);
            }
            Op::Transfer { from, to, pct, sponsor } => {
                let bal = self.rt.account(&self.pk(from)).btcf.saturating_sub(2 * fee);
                let ixs = [ix::transfer(&self.pk(from), &self.pk(to), bal * pct / 100)];
                let (f, s) = (self.users[from].insecure_clone(), sponsor.map(|s| self.users[s].insecure_clone()));
                let tx = match &s {
                    Some(s) if s.pubkey() != f.pubkey() => self.signed(&ixs, &[s, &f]),
                    _ => self.signed(&ixs, &[&f]),
                };
                self.submit(tx);
            }
            Op::Stake { user, pct } => {
                let bal = self.rt.account(&self.pk(user)).btcf.saturating_sub(fee);
                let k = self.users[user].insecure_clone();
                let tx = self.signed(&[ix::stake(&k.pubkey(), bal * pct / 100, 0)], &[&k]);
                self.submit(tx);
            }
            Op::Unstake { user, pct } => {
                let sh = self.rt.account(&self.pk(user)).sbtcf;
                let k = self.users[user].insecure_clone();
                let tx = self.signed(&[ix::request_unstake(&k.pubkey(), (sh * pct / 100).max(1), 0)], &[&k]);
                self.submit(tx);
            }
            Op::ClaimTicket { user, pick } => {
                let tickets: Vec<u64> = self.rt.ticket_owners().keys().copied().collect();
                let t = tickets.get(pick % tickets.len().max(1)).copied().unwrap_or(0);
                let k = self.users[user].insecure_clone();
                let tx = self.signed(&[ix::claim_unstake(&k.pubkey(), t)], &[&k]);
                self.submit(tx);
            }
            Op::Redeem { user, pct } => {
                let bal = self.rt.account(&self.pk(user)).btcf.saturating_sub(fee);
                let k = self.users[user].insecure_clone();
                let tx = self.signed(&[ix::request_redeem(&k.pubkey(), bal * pct / 100, 0, vec![0x51])], &[&k]);
                self.submit(tx);
            }
            Op::Settle { pick } | Op::Refund { pick } => {
                let ids: Vec<(u64, Pubkey)> = self.rt.redeems().iter().map(|(i, r)| (*i, r.owner)).collect();
                let Some(&(id, owner)) = ids.get(pick % ids.len().max(1)) else { return };
                let q = self.quorum();
                let keys: Vec<Pubkey> = q.iter().map(|k| k.pubkey()).collect();
                let refs: Vec<&Keypair> = q.iter().collect();
                let i = if matches!(op, Op::Settle { .. }) {
                    ix::settle_redeem(id, [7; 32], &keys)
                } else {
                    ix::refund_redeem(&owner, id, &keys)
                };
                let tx = self.signed(&[i], &refs);
                self.submit(tx);
            }
            Op::ClaimValidator { v } => {
                let k = self.validators[v].insecure_clone();
                let tx = self.signed(&[ix::claim_validator_rewards(&k.pubkey())], &[&k]);
                self.submit(tx);
            }
            Op::Advance => {
                let k = self.users[0].insecure_clone();
                let tx = self.signed(&[ix::advance_epoch()], &[&k]);
                self.submit(tx);
            }
            Op::WriteDown { permille } => {
                let free = self.rt.bank().ledger().reserve_free().unwrap();
                let q = self.quorum();
                let keys: Vec<Pubkey> = q.iter().map(|k| k.pubkey()).collect();
                let refs: Vec<&Keypair> = q.iter().collect();
                let tx = self.signed(&[ix::write_down_reserve(free * permille / 1000, &keys)], &refs);
                self.submit(tx);
            }
            // The next block closes every epoch that ended meanwhile.
            Op::Wait { secs } => self.now += secs,
            Op::Forged { user } => {
                let k = self.users[user].insecure_clone();
                let other = self.pk((user + 1) % USERS);
                let mut tx = self.signed(&[ix::transfer(&k.pubkey(), &other, 1)], &[&k]);
                tx.signatures[0] = Signature::from([0x55; 64]);
                self.submit(tx);
            }
            Op::Replay => {
                if let Some(tx) = self.last.clone() {
                    self.submit(tx);
                }
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    #[test]
    fn random_transactions_keep_the_books_and_replay_deterministically(ops in prop::collection::vec(op(), 150..300)) {
        let mut sim = Sim::new();
        for op in &ops {
            sim.apply(op);
        }
        // Replaying the produced blocks on a fresh runtime reaches the same states.
        let genesis_rt = Sim::new().rt;
        let mut replica = genesis_rt;
        for (ctx, txs, hash) in &sim.blocks {
            replica.begin_block(ctx);
            for tx in txs {
                replica.process(ctx, tx).expect("an included transaction must replay");
            }
            replica.seal(ctx, *hash);
        }
        prop_assert_eq!(replica.state_hash(), sim.rt.state_hash());
    }
}

#[test]
fn a_long_soak_of_ten_thousand_operations() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;
    let mut runner = TestRunner::deterministic();
    let mut sim = Sim::new();
    for _ in 0..10_000 {
        let op = op().new_tree(&mut runner).unwrap().current();
        sim.apply(&op);
    }
    assert!(sim.included > 2_000, "only {} transactions were included", sim.included);
    let l = sim.rt.bank().ledger();
    println!("soak: {} included, epoch {}, supply {}, reserve {}", sim.included, l.epoch, l.supply, l.reserve_total);
}

#[test]
fn a_snapshot_restores_the_state_and_its_block_commitment() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;
    let mut runner = TestRunner::deterministic();
    let mut sim = Sim::new();
    for _ in 0..1_500 {
        let op = op().new_tree(&mut runner).unwrap().current();
        sim.apply(&op);
    }
    let (ctx, _, block_hash) = sim.blocks.last().cloned().unwrap();
    let bytes = sim.rt.snapshot();
    let back = Runtime::from_snapshot(&sim.genesis, &bytes).unwrap();
    assert_eq!(back, sim.rt);
    // The block's hash here is its pre-seal state hash: unsealing gives that state back exactly.
    let pre = back.unsealed(&block_hash, &sim.unseal).unwrap();
    assert_eq!(pre.state_hash(), block_hash);
    let mut again = pre.clone();
    assert_eq!(again.seal(&ctx, block_hash), sim.unseal);
    assert_eq!(again, sim.rt);
    assert!(back.unsealed(&block_hash, &Unseal::default()).is_none_or(|rt| rt.state_hash() != block_hash));
    assert!(back.unsealed(&Hash::new_from_array([9; 32]), &sim.unseal).is_none(), "sealed with another block");

    // Another chain, and any altered byte: refused, or a different state.
    let other = Genesis { fee_per_signature: 4, ..sim.genesis.clone() };
    assert_eq!(Runtime::from_snapshot(&other, &bytes), Err(SnapshotError::OtherChain));
    let mut changed = 0;
    for i in (4..bytes.len()).step_by(bytes.len() / 400 + 1) {
        let mut bad = bytes.clone();
        bad[i] ^= 0x10;
        if let Ok(rt) = Runtime::from_snapshot(&sim.genesis, &bad) {
            if rt.unsealed(&block_hash, &sim.unseal).map(|r| r.state_hash()) == Some(block_hash) {
                let (a, b) = (format!("{:#?}", sim.rt), format!("{rt:#?}"));
                let diff: Vec<_> = a.lines().zip(b.lines()).enumerate().filter(|(_, (x, y))| x != y).take(3).collect();
                let ctx: Vec<_> = diff.first().map(|(n, _)| a.lines().skip(n.saturating_sub(12)).take(13).collect()).unwrap_or_default();
                panic!("byte {i}: same state hash; differs at {diff:?}\n{}", ctx.join("\n"));
            }
            changed += 1;
        }
    }
    println!("snapshot: {} bytes, {changed} single-byte alterations decoded and were caught by the hash", bytes.len());
}