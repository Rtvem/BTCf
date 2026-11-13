//! Consensus on a simulated network: random delays, message loss before a global stabilisation time,
//! partitions, a crashed validator and an equivocating validator. Honest validators never decide
//! different blocks at one height (safety) and keep deciding once the network is stable (liveness).

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap};
use std::sync::Arc;

use btcf_node::consensus::{App, Consensus, Output, Timeout, Timeouts};
use btcf_node::types::{Block, BlockHeader, Certificate, Identity, Message, PqKeys, Proposal, Vote};
use btcf_runtime::pq::PqKeypair;
use btcf_runtime::{Hash, Keypair, Pubkey};

const CHAIN: Hash = Hash::new_from_array([9; 32]);

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

struct TestApp {
    me: Pubkey,
    chain: Vec<Block>,
    certs: Vec<Certificate>,
    last_sync: u64,
}

impl TestApp {
    fn tip(&self) -> Hash {
        self.chain.last().map_or(Hash::default(), Block::hash)
    }
}

impl App for TestApp {
    fn build(&mut self, height: u64) -> Block {
        Block {
            header: BlockHeader {
                height,
                parent: self.tip(),
                timestamp: height as i64,
                producer: self.me,
                tx_root: Block::tx_root(&[]),
                state_hash: Hash::default(),
            },
            txs: vec![],
        }
    }

    fn validate(&mut self, height: u64, block: &Block) -> bool {
        block.header.height == height && block.header.parent == self.tip() && block.txs.is_empty()
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Behaviour {
    Honest,
    Crashed,
    /// Sends conflicting votes and proposals to the two halves of the network.
    Equivocating,
}

enum Event {
    Deliver { from: usize, to: usize, msg: Message },
    Timeout { node: usize, timeout: Timeout, height: u64, round: u32 },
}

struct Net {
    /// Identities: ed25519, plus ML-DSA-65 in hybrid runs.
    ids: Vec<Identity>,
    validators: Vec<Pubkey>,
    pq: PqKeys,
    nodes: Vec<Consensus>,
    apps: Vec<TestApp>,
    behaviour: Vec<Behaviour>,
    queue: BinaryHeap<Reverse<(u64, u64, usize)>>,
    events: Vec<Option<Event>>,
    now: u64,
    rng: Rng,
    /// Before this time messages may be lost; partitions only apply before it too.
    gst: u64,
    loss_pct: u64,
    max_delay: u64,
    partition: Option<Vec<usize>>,
}

impl Net {
    /// `hybrid`: the validators also sign with ML-DSA-65 (slower: the simulations are bound by
    /// signature costs, so only some runs use it).
    fn new(n: usize, seed: u64, behaviour: Vec<Behaviour>, hybrid: bool) -> Self {
        let ids: Vec<Identity> = (0..n)
            .map(|i| Identity::new(Keypair::new_from_array([i as u8 + 1; 32]), hybrid.then(|| PqKeypair::from_seed([i as u8 + 101; 32]))))
            .collect();
        let pq: PqKeys = ids.iter().filter_map(|id| Some((id.pubkey(), id.pq.as_ref()?.public_key()[..].into()))).collect();
        let mut validators: Vec<Pubkey> = ids.iter().map(|k| k.pubkey()).collect();
        validators.sort();
        let timeouts = Timeouts { propose: (300, 100), prevote: (100, 50), precommit: (100, 50), rebroadcast: 400 };
        let nodes = ids.iter().map(|k| Consensus::new(CHAIN, k.duplicate(), validators.clone(), pq.clone(), 1, timeouts)).collect();
        let apps = ids.iter().map(|k| TestApp { me: k.pubkey(), chain: vec![], certs: vec![], last_sync: 0 }).collect();
        Self {
            ids,
            validators,
            pq,
            nodes,
            apps,
            behaviour,
            queue: BinaryHeap::new(),
            events: Vec::new(),
            now: 0,
            rng: Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
            gst: 0,
            loss_pct: 0,
            max_delay: 50,
            partition: None,
        }
    }

    fn push(&mut self, at: u64, ev: Event) {
        let id = self.events.len();
        self.events.push(Some(ev));
        self.queue.push(Reverse((at, id as u64, id)));
    }

    fn reachable(&mut self, from: usize, to: usize) -> bool {
        if self.now >= self.gst {
            return true;
        }
        if let Some(side) = &self.partition {
            if side.contains(&from) != side.contains(&to) {
                return false;
            }
        }
        self.rng.below(100) >= self.loss_pct
    }

    fn send(&mut self, from: usize, to: usize, msg: Message) {
        if to == from || !self.reachable(from, to) {
            return;
        }
        let delay = 1 + self.rng.below(self.max_delay);
        self.push(self.now + delay, Event::Deliver { from, to, msg });
    }

    fn broadcast(&mut self, from: usize, msg: Message) {
        if self.behaviour[from] == Behaviour::Equivocating {
            return self.equivocate(from, msg);
        }
        for to in 0..self.nodes.len() {
            self.send(from, to, msg.clone());
        }
    }

    fn equivocate(&mut self, from: usize, msg: Message) {
        let key = self.ids[from].duplicate();
        let other = match &msg {
            Message::Vote(v) => {
                let fake = match v.block {
                    Some(_) => None,
                    None => Some(Hash::new_from_array([self.rng.below(250) as u8; 32])),
                };
                Message::Vote(Vote::new(&key, v.chain, v.kind, v.height, v.round, fake))
            }
            Message::Proposal(p) => {
                let mut block = (*p.block).clone();
                block.header.timestamp += 1_000;
                Message::Proposal(Box::new(Proposal::new(&key, p.chain, p.height, p.round, p.valid_round, block)))
            }
            m => m.clone(),
        };
        for to in 0..self.nodes.len() {
            let m = if to % 2 == 0 { other.clone() } else { msg.clone() };
            self.send(from, to, m);
        }
    }

    fn handle(&mut self, node: usize, outs: Vec<Output>) {
        for o in outs {
            match o {
                Output::Broadcast(m) => self.broadcast(node, m),
                Output::Schedule { timeout, height, round, after_ms } => {
                    self.push(self.now + after_ms, Event::Timeout { node, timeout, height, round })
                }
                Output::Decide { block, certificate } => {
                    assert!(certificate.verify(&CHAIN, &self.validators, &self.pq), "invalid certificate");
                    assert_eq!(certificate.block, block.hash());
                    self.commit(node, Arc::unwrap_or_clone(block), certificate);
                }
            }
        }
    }

    fn commit(&mut self, node: usize, block: Block, cert: Certificate) {
        self.apps[node].chain.push(block);
        self.apps[node].certs.push(cert);
        let height = self.apps[node].chain.len() as u64 + 1;
        let vals = self.validators.clone();
        let outs = self.nodes[node].next_height(height, vals, self.pq.clone(), &mut self.apps[node]);
        self.handle(node, outs);
    }

    /// Catch-up: a committed block with a valid certificate for the node's next height.
    fn on_committed(&mut self, node: usize, block: Block, cert: Certificate) {
        let height = self.apps[node].chain.len() as u64 + 1;
        if block.header.height == height
            && cert.block == block.hash()
            && cert.verify(&CHAIN, &self.validators, &self.pq)
            && self.apps[node].validate(height, &block)
        {
            self.commit(node, block, cert);
        }
    }

    fn start(&mut self) {
        for i in 0..self.nodes.len() {
            if self.behaviour[i] != Behaviour::Crashed {
                let outs = self.nodes[i].start(&mut self.apps[i]);
                self.handle(i, outs);
            }
        }
    }

    fn run_until(&mut self, end: u64) {
        while let Some(&Reverse((at, _, id))) = self.queue.peek() {
            if at > end {
                break;
            }
            self.queue.pop();
            self.now = at;
            let ev = self.events[id].take().unwrap();
            let node = match &ev {
                Event::Deliver { to, .. } => *to,
                Event::Timeout { node, .. } => *node,
            };
            if self.behaviour[node] == Behaviour::Crashed {
                continue;
            }
            let outs = match ev {
                Event::Deliver { msg: Message::Committed(b, c), .. } => {
                    if let Some(c) = c {
                        self.on_committed(node, *b, c);
                    }
                    continue;
                }
                Event::Deliver { from, msg: Message::SyncRequest { from: h }, .. } => {
                    let app = &self.apps[node];
                    let replies: Vec<Message> = (h.max(1)..=app.chain.len() as u64)
                        .take(10)
                        .map(|h| Message::Committed(Box::new(app.chain[h as usize - 1].clone()), Some(app.certs[h as usize - 1].clone())))
                        .collect();
                    for m in replies {
                        self.send(node, from, m);
                    }
                    continue;
                }
                Event::Deliver { from, msg, .. } if Self::height_of(&msg) > self.nodes[node].height() => {
                    // The sender is ahead: ask it for the committed blocks this node lacks.
                    if self.now >= self.apps[node].last_sync + 200 {
                        self.apps[node].last_sync = self.now;
                        let h = self.apps[node].chain.len() as u64 + 1;
                        self.send(node, from, Message::SyncRequest { from: h });
                    }
                    self.nodes[node].on_message(msg, &mut self.apps[node])
                }
                Event::Deliver { msg, .. } => self.nodes[node].on_message(msg, &mut self.apps[node]),
                Event::Timeout { timeout, height, round, .. } => {
                    self.nodes[node].on_timeout(timeout, height, round, &mut self.apps[node])
                }
            };
            self.handle(node, outs);
        }
        self.now = end;
    }

    fn height_of(m: &Message) -> u64 {
        match m {
            Message::Proposal(p) => p.height,
            Message::Vote(v) => v.height,
            _ => 0,
        }
    }

    fn honest(&self) -> Vec<usize> {
        (0..self.nodes.len()).filter(|i| self.behaviour[*i] == Behaviour::Honest).collect()
    }

    /// Safety: the honest chains are prefixes of one another.
    fn assert_agreement(&self) {
        let honest = self.honest();
        for &a in &honest {
            for &b in &honest {
                let (ca, cb) = (&self.apps[a].chain, &self.apps[b].chain);
                for h in 0..ca.len().min(cb.len()) {
                    assert_eq!(ca[h].hash(), cb[h].hash(), "nodes {a} and {b} decided different blocks at height {}", h + 1);
                }
            }
        }
    }

    fn min_height(&self) -> usize {
        self.honest().iter().map(|&i| self.apps[i].chain.len()).min().unwrap()
    }
}

fn all(n: usize, b: Behaviour) -> Vec<Behaviour> {
    vec![b; n]
}

#[test]
fn four_honest_validators_decide_the_same_chain() {
    for seed in 1..=10 {
        let mut net = Net::new(4, seed, all(4, Behaviour::Honest), seed == 1);
        net.start();
        net.run_until(30_000);
        net.assert_agreement();
        assert!(net.min_height() >= 50, "seed {seed}: only {} blocks", net.min_height());
        // Every validator gets to propose.
        let producers: BTreeSet<Pubkey> = net.apps[0].chain.iter().map(|b| b.header.producer).collect();
        assert_eq!(producers.len(), 4);
    }
}

#[test]
fn one_crashed_validator_out_of_four_does_not_stop_the_chain() {
    for seed in 1..=10 {
        let mut b = all(4, Behaviour::Honest);
        b[(seed % 4) as usize] = Behaviour::Crashed;
        let mut net = Net::new(4, seed, b, false);
        net.start();
        net.run_until(60_000);
        net.assert_agreement();
        assert!(net.min_height() >= 20, "seed {seed}: only {} blocks", net.min_height());
    }
}

#[test]
fn two_crashed_validators_out_of_four_halt_without_forking() {
    let mut b = all(4, Behaviour::Honest);
    b[0] = Behaviour::Crashed;
    b[1] = Behaviour::Crashed;
    let mut net = Net::new(4, 7, b, false);
    net.start();
    net.run_until(30_000);
    net.assert_agreement();
    assert_eq!(net.min_height(), 0, "no quorum, no block");
}

#[test]
fn an_equivocating_validator_cannot_fork_the_chain() {
    for seed in 1..=10 {
        for n in [4usize, 7] {
            let mut b = all(n, Behaviour::Honest);
            b[(seed as usize) % n] = Behaviour::Equivocating;
            if n == 7 {
                b[(seed as usize + 3) % n] = Behaviour::Equivocating;
            }
            // Hybrid in some runs: equivocation with post-quantum signatures too.
            let mut net = Net::new(n, seed, b, seed <= 2);
            net.max_delay = 120;
            net.start();
            net.run_until(60_000);
            net.assert_agreement();
            assert!(net.min_height() >= 10, "seed {seed} n {n}: only {} blocks", net.min_height());
        }
    }
}

#[test]
fn lossy_network_and_partition_then_recovery() {
    for seed in 1..=10 {
        let mut net = Net::new(4, seed, all(4, Behaviour::Honest), false);
        net.gst = 20_000;
        net.loss_pct = 40;
        net.max_delay = 400;
        net.partition = Some(vec![0, 1]);
        net.start();
        net.run_until(20_000);
        net.assert_agreement();
        // A 2–2 split has no quorum on either side.
        assert_eq!(net.min_height(), 0);
        let before = net.apps.iter().map(|a| a.chain.len()).max().unwrap();
        assert_eq!(before, 0);
        net.run_until(80_000);
        net.assert_agreement();
        assert!(net.min_height() >= 10, "seed {seed}: only {} blocks after healing", net.min_height());
    }
}

#[test]
fn messages_lost_at_random_without_partition() {
    for seed in 1..=10 {
        let mut net = Net::new(7, seed, all(7, Behaviour::Honest), false);
        net.gst = 30_000;
        net.loss_pct = 30;
        net.max_delay = 300;
        net.start();
        net.run_until(90_000);
        net.assert_agreement();
        assert!(net.min_height() >= 20, "seed {seed}: only {} blocks", net.min_height());
    }
}

#[test]
fn a_hundred_validators_decide_with_a_third_of_them_crashed() {
    // n = 100, quorum 67: the chain survives 33 crashed validators and stops at 34.
    for (crashed, live) in [(33usize, true), (34, false)] {
        let mut b = all(100, Behaviour::Honest);
        for i in 0..crashed {
            b[i * 100 / crashed] = Behaviour::Crashed;
        }
        let mut net = Net::new(100, 5, b, false);
        net.start();
        net.run_until(if live { 15_000 } else { 5_000 });
        net.assert_agreement();
        if live {
            assert!(net.min_height() >= 5, "only {} blocks", net.min_height());
        } else {
            assert_eq!(net.min_height(), 0, "no quorum, no block");
        }
    }
}

/// About 20 minutes: 100 nodes simulated in one thread, ML-DSA on every vote. Measured:
/// 228 723 bytes for 67 hybrid precommits.
#[test]
#[ignore]
fn a_hundred_hybrid_validators_certify_blocks() {
    // Every vote also carries ML-DSA-65: the certificate holds 67 of them.
    let mut net = Net::new(100, 9, all(100, Behaviour::Honest), true);
    net.start();
    net.run_until(3_000);
    net.assert_agreement();
    assert!(net.min_height() >= 2, "only {} blocks", net.min_height());
    let cert = net.apps[0].certs.last().unwrap();
    assert!(cert.votes.len() >= 67);
    let bytes = bincode::serialize(cert).unwrap().len();
    eprintln!("certificate of {} hybrid precommits: {bytes} bytes", cert.votes.len());
    assert!(bytes < 400_000);
}