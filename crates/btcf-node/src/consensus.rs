//! Tendermint-style BFT consensus among the BTCf federation (Buchman, Kwon, Milosevic 2018,
//! "The latest gossip on BFT consensus", Algorithm 1), with equal-weight validators.
//!
//! Safety: with `n` validators and quorum `q = floor(2n/3)+1` (SPEC §7), two quorums share at least
//! one honest validator as long as fewer than `n − 2(n−q)`… concretely fewer than `q − (n − q)`
//! validators are Byzantine (f < n/3), so two different blocks can never both be decided at one height.
//! Liveness: after GST, rounds time out with growing delays until an honest proposer's block is
//! decided, provided at least `q` validators are honest and connected.
//!
//! The state machine is pure: inputs are messages and expired timeouts, outputs are messages to
//! broadcast, timeouts to schedule and decisions. It knows nothing about sockets or clocks.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use btcf_runtime::{Hash, Pubkey};

use crate::types::{Block, Certificate, Identity, Message, PqKeys, Precommit, Proposal, Vote, VoteKind};

/// What consensus needs from the application.
pub trait App {
    /// A new block for `height`, built on the last decided block (this validator proposes).
    fn build(&mut self, height: u64) -> Block;
    /// Whether `block` is a valid next block at `height` (parent, producer, time, execution).
    fn validate(&mut self, height: u64, block: &Block) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Step {
    Propose,
    Prevote,
    Precommit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Timeout {
    Propose,
    Prevote,
    Precommit,
    /// Periodic re-sending of this validator's own messages for the height: the network may lose
    /// messages, and Tendermint's liveness assumes they eventually arrive.
    Rebroadcast,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    Broadcast(Message),
    Schedule { timeout: Timeout, height: u64, round: u32, after_ms: u64 },
    /// The block is shared with the proposals it came in: nothing copies its transactions.
    Decide { block: Arc<Block>, certificate: Certificate },
}

/// Timeout durations: `base + round × increment`, in milliseconds.
#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    pub propose: (u64, u64),
    pub prevote: (u64, u64),
    pub precommit: (u64, u64),
    pub rebroadcast: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self { propose: (1_500, 500), prevote: (500, 250), precommit: (500, 250), rebroadcast: 1_000 }
    }
}

/// Messages kept for a future height at most (bounded memory under spam).
const MAX_BUFFERED: usize = 10_000;

pub struct Consensus {
    chain: Hash,
    key: Identity,
    timeouts: Timeouts,
    validators: Vec<Pubkey>,
    /// The validators' registered ML-DSA keys: their votes must carry both signatures.
    pq_keys: PqKeys,
    height: u64,
    round: u32,
    step: Step,
    locked: Option<(u32, Arc<Block>)>,
    valid: Option<(u32, Arc<Block>)>,
    decided: bool,
    proposals: BTreeMap<u32, Proposal>,
    /// `(round, kind)` → validator → voted block (None = nil), with the signature.
    votes: HashMap<(u32, VoteKind), BTreeMap<Pubkey, Vote>>,
    validity: HashMap<Hash, bool>,
    /// Rules that fire only "for the first time" in a round.
    fired: BTreeSet<(u32, u8)>,
    future: Vec<Message>,
    /// This validator's own proposals and votes at the current height, for re-sending.
    own: Vec<Message>,
}

impl Consensus {
    /// Starts at `height` with the validator set in force for it (sorted, deduplicated by the caller)
    /// and the post-quantum keys registered on chain.
    pub fn new(chain: Hash, key: Identity, validators: Vec<Pubkey>, pq_keys: PqKeys, height: u64, timeouts: Timeouts) -> Self {
        Self {
            chain,
            key,
            timeouts,
            validators,
            pq_keys,
            height,
            round: 0,
            step: Step::Propose,
            locked: None,
            valid: None,
            decided: false,
            proposals: BTreeMap::new(),
            votes: HashMap::new(),
            validity: HashMap::new(),
            fired: BTreeSet::new(),
            future: Vec::new(),
            own: Vec::new(),
        }
    }

    /// At rest after `decided_height`: nothing runs until [`Consensus::next_height`]; messages for
    /// the following height are buffered meanwhile (the node starts a height only when there is work).
    pub fn idle(chain: Hash, key: Identity, validators: Vec<Pubkey>, pq_keys: PqKeys, decided_height: u64, timeouts: Timeouts) -> Self {
        let mut c = Self::new(chain, key, validators, pq_keys, decided_height, timeouts);
        c.decided = true;
        c
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn round(&self) -> u32 {
        self.round
    }

    pub fn step(&self) -> Step {
        self.step
    }

    pub fn validators(&self) -> &[Pubkey] {
        &self.validators
    }

    pub fn is_validator(&self) -> bool {
        self.validators.contains(&self.key.pubkey())
    }

    fn quorum(&self) -> usize {
        2 * self.validators.len() / 3 + 1
    }

    /// `f + 1`: enough messages that at least one comes from an honest validator.
    fn honest_witness(&self) -> usize {
        self.validators.len() - self.quorum() + 1
    }

    pub fn proposer(&self, height: u64, round: u32) -> Pubkey {
        let n = self.validators.len() as u64;
        self.validators[((height + round as u64) % n) as usize]
    }

    /// Begins round 0 of the current height.
    pub fn start(&mut self, app: &mut dyn App) -> Vec<Output> {
        let mut out = Vec::new();
        if self.validators.is_empty() {
            return out;
        }
        self.start_round(0, app, &mut out);
        out.push(Output::Schedule { timeout: Timeout::Rebroadcast, height: self.height, round: 0, after_ms: self.timeouts.rebroadcast });
        self.check(app, &mut out);
        out
    }

    /// Moves to `height` (after a decision has been applied) with its validator set, replays the
    /// messages buffered for it and starts round 0.
    pub fn next_height(&mut self, height: u64, validators: Vec<Pubkey>, pq_keys: PqKeys, app: &mut dyn App) -> Vec<Output> {
        let buffered = std::mem::take(&mut self.future);
        *self = Self::new(self.chain, self.key.duplicate(), validators, pq_keys, height, self.timeouts);
        let mut out = self.start(app);
        for m in buffered {
            out.extend(self.on_message(m, app));
        }
        out
    }

    pub fn on_message(&mut self, msg: Message, app: &mut dyn App) -> Vec<Output> {
        let mut out = Vec::new();
        let (height, ok) = match &msg {
            Message::Proposal(p) => (p.height, p.chain == self.chain),
            Message::Vote(v) => (v.height, v.chain == self.chain),
            _ => return out,
        };
        if !ok || height < self.height || self.validators.is_empty() {
            return out;
        }
        if height > self.height {
            // Only the next height is buffered; a node further behind catches up by sync.
            if height == self.height + 1 && self.future.len() < MAX_BUFFERED && !self.future.contains(&msg) {
                self.future.push(msg);
            }
            return out;
        }
        let stored = match msg {
            Message::Proposal(p) => {
                let ok = p.proposer == self.proposer(p.height, p.round) && !self.proposals.contains_key(&p.round) && p.verify(&self.pq_keys);
                if ok {
                    self.proposals.insert(p.round, *p);
                }
                ok
            }
            Message::Vote(v) => {
                let seen = self.votes.get(&(v.round, v.kind)).is_some_and(|m| m.contains_key(&v.validator));
                let ok = !seen && self.validators.contains(&v.validator) && v.verify(&self.pq_keys);
                if ok {
                    self.votes.entry((v.round, v.kind)).or_default().insert(v.validator, v);
                }
                ok
            }
            _ => false,
        };
        if stored {
            self.check(app, &mut out);
        }
        out
    }

    pub fn on_timeout(&mut self, timeout: Timeout, height: u64, round: u32, app: &mut dyn App) -> Vec<Output> {
        let mut out = Vec::new();
        if timeout == Timeout::Rebroadcast && height == self.height && !self.decided {
            // A proposal a quorum prevoted for has reached the validators who can decide it (a late
            // one gets the block by sync): only the votes are worth re-sending, not the block.
            let q = self.quorum();
            let resend = self.own.iter().filter(|m| match m {
                Message::Proposal(p) => self.count(p.round, VoteKind::Prevote, Some(Some(p.block.hash()))) < q,
                _ => true,
            });
            out.extend(resend.cloned().map(Output::Broadcast));
            out.push(Output::Schedule { timeout, height, round, after_ms: self.timeouts.rebroadcast });
            return out;
        }
        if height != self.height || round != self.round || self.decided {
            return out;
        }
        match timeout {
            Timeout::Propose if self.step == Step::Propose => self.vote(VoteKind::Prevote, None, &mut out),
            Timeout::Prevote if self.step == Step::Prevote => self.vote(VoteKind::Precommit, None, &mut out),
            Timeout::Precommit => self.start_round(round + 1, app, &mut out),
            _ => {}
        }
        self.check(app, &mut out);
        out
    }

    // ---------------------------------------------------------------- internals

    fn start_round(&mut self, round: u32, app: &mut dyn App, out: &mut Vec<Output>) {
        self.round = round;
        self.step = Step::Propose;
        if self.proposer(self.height, round) == self.key.pubkey() {
            let (valid_round, block) = match &self.valid {
                Some((r, b)) => (Some(*r), b.clone()),
                None => (None, Arc::new(app.build(self.height))),
            };
            let p = Proposal::new(&self.key, self.chain, self.height, round, valid_round, block);
            self.proposals.insert(round, p.clone());
            let m = Message::Proposal(Box::new(p));
            self.own.push(m.clone());
            out.push(Output::Broadcast(m));
        }
        let (base, inc) = self.timeouts.propose;
        out.push(Output::Schedule {
            timeout: Timeout::Propose,
            height: self.height,
            round,
            after_ms: base + inc * round as u64,
        });
    }

    fn vote(&mut self, kind: VoteKind, block: Option<Hash>, out: &mut Vec<Output>) {
        self.step = match kind {
            VoteKind::Prevote => Step::Prevote,
            VoteKind::Precommit => Step::Precommit,
        };
        if !self.is_validator() {
            return;
        }
        let v = Vote::new(&self.key, self.chain, kind, self.height, self.round, block);
        self.votes.entry((self.round, kind)).or_default().insert(v.validator, v.clone());
        self.own.push(Message::Vote(v.clone()));
        out.push(Output::Broadcast(Message::Vote(v)));
    }

    fn count(&self, round: u32, kind: VoteKind, block: Option<Option<Hash>>) -> usize {
        self.votes.get(&(round, kind)).map_or(0, |m| match block {
            None => m.len(),
            Some(b) => m.values().filter(|v| v.block == b).count(),
        })
    }

    fn is_valid(&mut self, block: &Block, app: &mut dyn App) -> bool {
        let h = block.hash();
        if let Some(v) = self.validity.get(&h) {
            return *v;
        }
        let v = app.validate(self.height, block);
        self.validity.insert(h, v);
        v
    }

    fn first_time(&mut self, round: u32, rule: u8) -> bool {
        self.fired.insert((round, rule))
    }

    fn schedule(&self, timeout: Timeout, out: &mut Vec<Output>) {
        let (base, inc) = match timeout {
            Timeout::Propose => self.timeouts.propose,
            Timeout::Prevote => self.timeouts.prevote,
            Timeout::Precommit => self.timeouts.precommit,
            Timeout::Rebroadcast => (self.timeouts.rebroadcast, 0),
        };
        out.push(Output::Schedule { timeout, height: self.height, round: self.round, after_ms: base + inc * self.round as u64 });
    }

    /// Re-evaluates the rules until none fires. Every rule either changes the step or round, decides,
    /// or is guarded by "for the first time", so the loop terminates.
    fn check(&mut self, app: &mut dyn App, out: &mut Vec<Output>) {
        while !self.decided && self.check_once(app, out) {}
    }

    /// Applies the first rule whose condition holds; returns whether one fired.
    fn check_once(&mut self, app: &mut dyn App, out: &mut Vec<Output>) -> bool {
        let q = self.quorum();

        // Decision, in any round: a proposal and a quorum of precommits for its block.
        let rounds: Vec<u32> = self.proposals.keys().copied().collect();
        for r in rounds {
            let block = self.proposals[&r].block.clone();
            let id = block.hash();
            if self.count(r, VoteKind::Precommit, Some(Some(id))) >= q && self.is_valid(&block, app) {
                let votes = self.votes[&(r, VoteKind::Precommit)]
                    .values()
                    .filter(|v| v.block == Some(id))
                    .map(|v| Precommit { validator: v.validator, signature: v.signature, pq_signature: v.pq_signature.clone() })
                    .collect();
                self.decided = true;
                // Nothing at this height is needed any more (re-sending stops once decided), and
                // the block, held only by the decision, goes to the chain without a copy.
                self.proposals.clear();
                self.own.clear();
                self.locked = None;
                self.valid = None;
                let certificate = Certificate { height: self.height, round: r, block: id, votes };
                out.push(Output::Decide { block, certificate });
                return true;
            }
        }

        // Round skip: f+1 validators already in a later round.
        let mut later: BTreeMap<u32, BTreeSet<Pubkey>> = BTreeMap::new();
        for ((r, _), m) in &self.votes {
            if *r > self.round {
                later.entry(*r).or_default().extend(m.keys().copied());
            }
        }
        for (r, p) in &self.proposals {
            if *r > self.round {
                later.entry(*r).or_default().insert(p.proposer);
            }
        }
        if let Some((&r, _)) = later.iter().rev().find(|(_, who)| who.len() >= self.honest_witness()) {
            self.start_round(r, app, out);
            return true;
        }

        let r = self.round;
        let proposal = self.proposals.get(&r).cloned();

        if self.step == Step::Propose {
            if let Some(p) = &proposal {
                let id = p.block.hash();
                match p.valid_round {
                    None => {
                        let ok = self.is_valid(&p.block, app)
                            && self.locked.as_ref().is_none_or(|(_, b)| b.hash() == id);
                        self.vote(VoteKind::Prevote, ok.then_some(id), out);
                        return true;
                    }
                    Some(vr) if vr < r && self.count(vr, VoteKind::Prevote, Some(Some(id))) >= q => {
                        let ok = self.is_valid(&p.block, app)
                            && self.locked.as_ref().is_none_or(|(lr, b)| *lr <= vr || b.hash() == id);
                        self.vote(VoteKind::Prevote, ok.then_some(id), out);
                        return true;
                    }
                    _ => {}
                }
            }
        }

        if self.step == Step::Prevote && self.count(r, VoteKind::Prevote, None) >= q && self.first_time(r, 1) {
            self.schedule(Timeout::Prevote, out);
            return true;
        }

        if self.step >= Step::Prevote {
            if let Some(p) = &proposal {
                let id = p.block.hash();
                if self.count(r, VoteKind::Prevote, Some(Some(id))) >= q
                    && self.is_valid(&p.block, app)
                    && self.first_time(r, 2)
                {
                    if self.step == Step::Prevote {
                        self.locked = Some((r, p.block.clone()));
                        self.vote(VoteKind::Precommit, Some(id), out);
                    }
                    self.valid = Some((r, p.block.clone()));
                    return true;
                }
            }
        }

        if self.step == Step::Prevote && self.count(r, VoteKind::Prevote, Some(None)) >= q {
            self.vote(VoteKind::Precommit, None, out);
            return true;
        }

        if self.count(r, VoteKind::Precommit, None) >= q && self.first_time(r, 3) {
            self.schedule(Timeout::Precommit, out);
            return true;
        }
        false
    }
}
