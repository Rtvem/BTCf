//! The node: one core thread owns the chain and the consensus state machine and reacts to network
//! messages, RPC requests and timers. Networking and HTTP run on their own threads and only talk
//! to the core through its event channel, so all state changes are sequential and deterministic.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, VecDeque};
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use btcf_runtime::{Genesis, Hash, Pubkey, Signature, Transaction, TxError};

use crate::chain::{wall_secs, Chain, ChainError, Clock, Storage, CHECKPOINT, MAX_BLOCK_TXS};
use crate::consensus::{Consensus, Output, Timeout, Timeouts};
use crate::net::{encode, ConnId, NetEvent, Network, PeerSender};
use crate::types::{Block, CompactProposal, Identity, Message, Proposal};

/// Size of a snapshot part on the wire (frames are capped at 16 MB).
const SNAPSHOT_PART: usize = 4 << 20;
/// Parts of a snapshot, at most (2 GB).
const MAX_SNAPSHOT_PARTS: u32 = 512;

pub struct Config {
    pub genesis: Genesis,
    /// The node's identity (ed25519, and ML-DSA once registered); it votes and proposes if it is in
    /// the validator set.
    pub key: Identity,
    /// Where blocks are persisted; `None` keeps everything in memory.
    pub data_dir: Option<PathBuf>,
    pub p2p: TcpListener,
    pub peers: Vec<SocketAddr>,
    pub rpc: Option<TcpListener>,
    /// Static files served on `GET` by the RPC server (the web app), if any.
    pub web_dir: Option<PathBuf>,
    pub timeouts: Timeouts,
    /// Pause after a block is finalized before the next height starts (Tendermint's commit timeout).
    pub block_ms: u64,
    /// `Some(ms)`: a height starts only for new transactions (or when a peer started it), with an
    /// empty block at most every `ms` as a heartbeat: an idle chain does not grow. `None`: a block
    /// every `block_ms`, empty or not.
    pub idle_block_ms: Option<u64>,
    /// Bitcoin side, for `btcf_getDepositAddress` / `btcf_getReserve`.
    pub bridge: Option<crate::bridge::BridgeConfig>,
    /// Snapshots and pruning of the history on disk.
    pub storage: Storage,
    /// A fresh node starts from a peer's snapshot of this block (height, hash), obtained from a
    /// source it trusts, instead of replaying the chain from genesis.
    pub trust: Option<(u64, Hash)>,
}

pub enum Event {
    Net(NetEvent),
    /// A JSON-RPC request parsed by an HTTP worker, with the transactions it sends already
    /// decoded and their signatures checked there ([`crate::rpc::prepare`]).
    Rpc { request: serde_json::Value, sent: crate::rpc::Prepared, reply: Sender<String> },
    /// Transactions relayed by a peer, their signatures checked on the connection's thread.
    PeerTxs(Vec<Transaction>),
    /// Runs a closure on the core thread (tests, embedding).
    Inspect(Box<dyn FnOnce(&mut Node) + Send>),
    Stop,
}

pub struct Handle {
    pub events: Sender<Event>,
    pub p2p_addr: SocketAddr,
    pub rpc_addr: Option<SocketAddr>,
    join: Option<JoinHandle<()>>,
}

impl Handle {
    /// Runs `f` on the core thread and returns its result.
    pub fn inspect<R: Send + 'static>(&self, f: impl FnOnce(&mut Node) -> R + Send + 'static) -> Option<R> {
        let (tx, rx) = mpsc::channel();
        self.events.send(Event::Inspect(Box::new(move |n| { let _ = tx.send(f(n)); }))).ok()?;
        rx.recv_timeout(Duration::from_secs(30)).ok()
    }

    pub fn stop(mut self) {
        let _ = self.events.send(Event::Stop);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        let _ = self.events.send(Event::Stop);
    }
}

enum Timer {
    Consensus(Timeout, u64, u32),
    NextHeight,
}

/// A compact proposal being rebuilt: the transactions found so far, by position.
struct PendingCompact {
    conn: ConnId,
    hash: Hash,
    proposal: CompactProposal,
    txs: Vec<Option<Transaction>>,
    /// The missing transactions were asked from `conn`.
    asked: bool,
    /// The rebuilt block missed its `tx_root` once: every transaction was asked again from `conn`.
    refetched: bool,
}

/// Compact proposals being rebuilt, and full blocks kept to answer [`Message::GetBlockTxs`].
const RECENT_PROPOSALS: usize = 16;

pub struct Node {
    pub chain: Chain,
    pub consensus: Consensus,
    pub bridge: Option<crate::bridge::NodeBridge>,
    key: Identity,
    peers: BTreeMap<ConnId, PeerSender>,
    peer_heights: HashMap<ConnId, u64>,
    timers: BinaryHeap<Reverse<(Instant, u64)>>,
    timer_kinds: HashMap<u64, Timer>,
    seq: u64,
    last_sync: Option<Instant>,
    block_ms: u64,
    idle_block_ms: Option<u64>,
    last_decided: Instant,
    /// A `NextHeight` check is scheduled (at most one at a time).
    poll_pending: bool,
    height_started: Instant,
    /// Milliseconds from the start of a height to its finalization, for the last blocks.
    pub finality_ms: VecDeque<u64>,
    network: Option<Network>,
    trust: Option<(u64, Hash)>,
    /// Parts of the trusted snapshot received so far.
    snapshot_parts: Vec<Option<Vec<u8>>>,
    /// Transactions accepted from clients, relayed to the peers in one message per event.
    outbox: Vec<Transaction>,
    /// `BTCF_TRACE` set: one line per finalized block on stderr.
    trace: bool,
    pending_compact: Vec<PendingCompact>,
    /// Compact proposals already rebuilt (their rebroadcasts are ignored).
    rebuilt: VecDeque<(u64, u32, Hash)>,
    /// A compact proposal names transactions not in the mempool: the relayed transactions queued
    /// behind consensus messages are admitted first, then the rest is asked from the sender.
    want_txs: bool,
    /// Full blocks this node proposed or rebuilt, for peers missing some of their transactions.
    recent_blocks: VecDeque<(Hash, Arc<Block>)>,
}

impl Node {
    pub fn new(genesis: Genesis, key: Identity, data_dir: Option<PathBuf>, storage: Storage, timeouts: Timeouts, block_ms: u64, clock: Clock) -> Result<Self, ChainError> {
        let me = key.pubkey();
        let chain = match &data_dir {
            Some(dir) => Chain::open_with(genesis, me, clock, dir, storage)?,
            None => Chain::new(genesis, me, clock)?,
        };
        // At rest after the last finalized block: the first height starts like any other (`advance`).
        let consensus = Consensus::idle(chain.chain_id(), key.duplicate(), chain.validators(), chain.pq_keys(), chain.height(), timeouts);
        Ok(Self {
            chain,
            consensus,
            bridge: None,
            key,
            peers: BTreeMap::new(),
            peer_heights: HashMap::new(),
            timers: BinaryHeap::new(),
            timer_kinds: HashMap::new(),
            seq: 0,
            last_sync: None,
            block_ms,
            idle_block_ms: None,
            last_decided: Instant::now(),
            poll_pending: false,
            height_started: Instant::now(),
            finality_ms: VecDeque::new(),
            network: None,
            trust: None,
            snapshot_parts: Vec::new(),
            outbox: Vec::new(),
            trace: std::env::var_os("BTCF_TRACE").is_some(),
            pending_compact: Vec::new(),
            rebuilt: VecDeque::new(),
            want_txs: false,
            recent_blocks: VecDeque::new(),
        })
    }

    /// Starts the node's threads: P2P, RPC (if configured) and the core loop.
    pub fn spawn(cfg: Config) -> Result<Handle, ChainError> {
        let registry = cfg.data_dir.as_ref().map(|d| d.join("deposit-recipients.json"));
        let mut node = Node::new(cfg.genesis, cfg.key, cfg.data_dir, cfg.storage, cfg.timeouts, cfg.block_ms, Box::new(wall_secs))?;
        node.trust = cfg.trust;
        node.bridge = cfg.bridge.map(|b| crate::bridge::NodeBridge::new(b, registry));
        node.idle_block_ms = cfg.idle_block_ms;
        let (tx, rx) = mpsc::channel::<Event>();
        let p2p_addr = cfg.p2p.local_addr()?;
        let sink_tx = tx.clone();
        let checked = node.chain.checked.clone();
        let sink_checked = checked.clone();
        // Relayed transactions are checked here, on each connection's thread, not on the core.
        let sink: crate::net::Sink = Arc::new(move |e| match e {
            NetEvent::Message { msg: Message::Tx(tx), .. } => sink_tx.send(Event::PeerTxs(crate::rpc::verified(vec![*tx], &sink_checked))).is_ok(),
            NetEvent::Message { msg: Message::Txs(txs), .. } => sink_tx.send(Event::PeerTxs(crate::rpc::verified(txs, &sink_checked))).is_ok(),
            e => sink_tx.send(Event::Net(e)).is_ok(),
        });
        node.network = Some(Network::start(cfg.p2p, cfg.peers, sink));
        let rpc = match cfg.rpc {
            Some(l) => Some(crate::rpc::serve(l, tx.clone(), cfg.web_dir, checked)?),
            None => None,
        };
        let rpc_addr = rpc.as_ref().map(|r| r.addr);
        let join = thread::Builder::new()
            .name("core".into())
            .spawn(move || {
                node.poll();
                // Incoming transactions (clients' and peers') wait behind consensus and sync
                // messages: a flood of them must not delay the votes that empty the mempool.
                let mut backlog: VecDeque<Event> = VecDeque::new();
                loop {
                    let fresh = if backlog.is_empty() {
                        let wait = node.timers.peek().map_or(Duration::from_secs(3600), |Reverse((t, _))| {
                            t.saturating_duration_since(Instant::now())
                        });
                        match rx.recv_timeout(wait) {
                            Ok(ev) => Some(ev),
                            Err(RecvTimeoutError::Timeout) => None,
                            Err(RecvTimeoutError::Disconnected) => break,
                        }
                    } else {
                        match rx.try_recv() {
                            Ok(ev) => Some(ev),
                            Err(mpsc::TryRecvError::Empty) => None,
                            Err(mpsc::TryRecvError::Disconnected) => break,
                        }
                    };
                    match fresh {
                        Some(Event::Stop) => break,
                        Some(ev @ (Event::Rpc { .. } | Event::PeerTxs(_))) => backlog.push_back(ev),
                        Some(ev) => {
                            node.on_event(ev);
                            if node.want_txs {
                                let (txs, rest): (VecDeque<Event>, VecDeque<Event>) =
                                    backlog.drain(..).partition(|e| matches!(e, Event::PeerTxs(_)));
                                backlog = rest;
                                for e in txs {
                                    node.on_event(e);
                                }
                                node.complete_compact(true);
                            }
                        }
                        // Nothing else waiting: the oldest queued transactions.
                        None => {
                            if let Some(ev) = backlog.pop_front() {
                                node.on_event(ev);
                            }
                        }
                    }
                    node.fire_timers();
                    node.flush_outbox();
                }
                if let Some(r) = rpc {
                    r.stop();
                }
                if let Some(n) = &node.network {
                    n.stop();
                }
            })
            .map_err(ChainError::Io)?;
        Ok(Handle { events: tx, p2p_addr, rpc_addr, join: Some(join) })
    }

    pub fn pubkey(&self) -> Pubkey {
        self.key.pubkey()
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    fn on_event(&mut self, ev: Event) {
        match ev {
            Event::Net(NetEvent::Connected { conn, out, .. }) => {
                let hello = Message::Hello { node: self.key.pubkey(), chain: self.chain.chain_id(), height: self.chain.height() };
                out.send(encode(&hello));
                self.peers.insert(conn, out);
            }
            Event::Net(NetEvent::Disconnected { conn }) => {
                self.peers.remove(&conn);
                self.peer_heights.remove(&conn);
            }
            Event::Net(NetEvent::Message { conn, msg }) => self.on_message(conn, msg),
            Event::Rpc { request, sent, reply } => {
                let resp = crate::rpc::handle_parsed(self, request, sent);
                let _ = reply.send(resp);
            }
            Event::PeerTxs(txs) => {
                let mut new = false;
                for tx in txs {
                    new |= self.chain.admit(tx, false, true).is_ok();
                }
                if new {
                    self.on_new_tx();
                }
                if !self.pending_compact.is_empty() {
                    self.complete_compact(false);
                }
            }
            Event::Inspect(f) => f(self),
            Event::Stop => {}
        }
        self.flush_outbox();
    }

    fn flush_outbox(&mut self) {
        if !self.outbox.is_empty() {
            let txs = std::mem::take(&mut self.outbox);
            self.broadcast(&Message::Txs(txs));
        }
    }

    fn send_to(&mut self, conn: ConnId, msg: &Message) {
        if let Some(p) = self.peers.get(&conn) {
            if !p.send(encode(msg)) {
                self.peers.remove(&conn);
            }
        }
    }

    pub fn broadcast(&mut self, msg: &Message) {
        let frame = encode(msg);
        self.peers.retain(|_, p| p.send(frame.clone()));
    }

    /// Accepts a transaction from a client and relays it to the peers.
    pub fn submit(&mut self, tx: Transaction, preflight: bool) -> Result<btcf_runtime::Signature, TxError> {
        self.submit_checked(tx, preflight, false)
    }

    /// [`Node::submit`]; `verified`: its ed25519 signatures were checked already. The relay leaves
    /// with the other transactions accepted during the same event.
    pub fn submit_checked(&mut self, tx: Transaction, preflight: bool, verified: bool) -> Result<btcf_runtime::Signature, TxError> {
        let sig = self.chain.admit(tx.clone(), preflight, verified)?;
        self.outbox.push(tx);
        self.on_new_tx();
        Ok(sig)
    }

    fn note_peer_height(&mut self, conn: ConnId, committed: u64) {
        let h = self.peer_heights.entry(conn).or_insert(0);
        *h = (*h).max(committed);
        if committed > self.chain.height() {
            match self.trust {
                // A fresh node anchored on a trusted block takes the state at that block from a peer.
                Some((h, _)) if self.chain.height() == 0 && committed >= h => self.request_snapshot(conn, h),
                _ => self.request_sync(conn, false),
            }
        }
    }

    fn request_sync(&mut self, conn: ConnId, force: bool) {
        let now = Instant::now();
        if !force && self.last_sync.is_some_and(|t| now.duration_since(t) < Duration::from_millis(300)) {
            return;
        }
        self.last_sync = Some(now);
        let from = self.chain.height() + 1;
        self.send_to(conn, &Message::SyncRequest { from });
    }

    fn request_snapshot(&mut self, conn: ConnId, height: u64) {
        let now = Instant::now();
        if self.last_sync.is_some_and(|t| now.duration_since(t) < Duration::from_secs(1)) {
            return;
        }
        self.last_sync = Some(now);
        self.snapshot_parts.clear();
        self.send_to(conn, &Message::SnapshotRequest { height });
    }

    fn on_snapshot_part(&mut self, conn: ConnId, height: u64, index: u32, total: u32, bytes: Vec<u8>) {
        let Some((h, trusted)) = self.trust else { return };
        if height != h || self.chain.height() != 0 || total == 0 || index >= total || total > MAX_SNAPSHOT_PARTS {
            return;
        }
        if self.snapshot_parts.len() != total as usize {
            self.snapshot_parts = vec![None; total as usize];
        }
        self.snapshot_parts[index as usize] = Some(bytes);
        if self.snapshot_parts.iter().any(Option::is_none) {
            return;
        }
        let whole: Vec<u8> = std::mem::take(&mut self.snapshot_parts).into_iter().flatten().flatten().collect();
        match self.chain.install_snapshot(&whole, trusted) {
            Ok(()) => {
                eprintln!("started from the snapshot of block {h} ({} bytes)", whole.len());
                self.request_sync(conn, true);
            }
            Err(e) => eprintln!("snapshot from peer {conn} refused: {e}"),
        }
    }

    fn on_message(&mut self, conn: ConnId, msg: Message) {
        match msg {
            Message::Hello { chain, height, .. } => {
                if chain != self.chain.chain_id() {
                    self.peers.remove(&conn);
                    return;
                }
                self.note_peer_height(conn, height);
            }
            Message::Tx(tx) => {
                if self.chain.submit(*tx, false).is_ok() {
                    self.on_new_tx();
                }
            }
            Message::Txs(txs) => {
                let mut new = false;
                for tx in txs {
                    new |= self.chain.submit(tx, false).is_ok();
                }
                if new {
                    self.on_new_tx();
                }
            }
            Message::SyncRequest { from } => {
                // A batch ends at a checkpoint (or the last block), whose certificate certifies it.
                let to = self.chain.height().min(from.div_ceil(CHECKPOINT).max(1).saturating_mul(CHECKPOINT));
                for h in from.max(1)..=to {
                    // Below the first kept block (pruned), the peer needs a snapshot instead.
                    let Some((b, c)) = self.chain.block(h) else { break };
                    self.send_to(conn, &Message::Committed(Box::new(b), c));
                }
            }
            Message::SnapshotRequest { height } => {
                if let Some(bytes) = self.chain.snapshot_bytes(height) {
                    let total = bytes.len().div_ceil(SNAPSHOT_PART) as u32;
                    for (index, part) in bytes.chunks(SNAPSHOT_PART).enumerate() {
                        self.send_to(conn, &Message::SnapshotPart { height, index: index as u32, total, bytes: part.to_vec() });
                    }
                }
            }
            Message::SnapshotPart { height, index, total, bytes } => self.on_snapshot_part(conn, height, index, total, bytes),
            Message::CompactProposal(c) => self.on_compact(conn, *c),
            Message::GetBlockTxs { block, indices } => {
                if let Some((_, b)) = self.recent_blocks.iter().find(|(h, _)| *h == block) {
                    if indices.len() <= b.txs.len() && indices.windows(2).all(|w| w[0] < w[1]) {
                        let txs = indices.iter().filter_map(|&i| b.txs.get(i as usize).map(|tx| (i, tx.clone()))).collect();
                        let b = Message::BlockTxs { block, txs };
                        self.send_to(conn, &b);
                    }
                }
            }
            Message::BlockTxs { block, txs } => {
                if let Some(p) = self.pending_compact.iter_mut().find(|p| p.hash == block && p.conn == conn && p.asked) {
                    let candidates: Vec<(usize, Transaction)> = txs
                        .into_iter()
                        .filter_map(|(i, tx)| {
                            let i = i as usize;
                            (i < p.txs.len() && p.txs[i].is_none() && tx.signatures.first() == Some(&p.proposal.ids[i])).then_some((i, tx))
                        })
                        .collect();
                    let refs: Vec<&Transaction> = candidates.iter().map(|(_, tx)| tx).collect();
                    let valid = self.chain.checked.verify_each(&refs);
                    for ((i, tx), ok) in candidates.into_iter().zip(valid) {
                        if ok {
                            p.txs[i] = Some(tx);
                        }
                    }
                    self.complete_compact(false);
                }
            }
            Message::Committed(block, cert) => {
                let h = block.header.height;
                self.note_peer_height(conn, h);
                match self.chain.apply_synced(*block, cert) {
                    Ok(true) => {
                        self.advance(false);
                        let known = self.peer_heights.get(&conn).copied().unwrap_or(0);
                        if self.chain.height() % CHECKPOINT == 0 && known > self.chain.height() {
                            self.request_sync(conn, true);
                        }
                    }
                    Ok(false) => {}
                    Err(e) => eprintln!("sync: block {h} from peer {conn} refused: {e}"),
                }
            }
            m @ (Message::Proposal(_) | Message::Vote(_)) => self.on_consensus(conn, m),
        }
    }

    /// A compact proposal: rebuilt from the mempool if possible, otherwise kept until the missing
    /// transactions arrive (relayed, or asked from the sender).
    fn on_compact(&mut self, conn: ConnId, c: CompactProposal) {
        // The next height, or the one after (consensus buffers it while finishing the current one).
        let next = self.chain.height() + 1;
        if c.chain != self.chain.chain_id() || !(next..=next + 1).contains(&c.height) || c.ids.len() > MAX_BLOCK_TXS {
            return;
        }
        let hash = c.block_hash();
        let key = (c.height, c.round, hash);
        if self.rebuilt.contains(&key)
            || self.pending_compact.iter().any(|p| (p.proposal.height, p.proposal.round, p.hash) == key)
        {
            return;
        }
        // Only the expected proposer's signed proposal for this (height, round) is worth a mempool
        // scan. One height ahead the validator set may still change: a validator is enough.
        let validators = self.chain.validators();
        if validators.is_empty() {
            return;
        }
        let expected = validators[((c.height + c.round as u64) % validators.len() as u64) as usize];
        let proposer_ok = match c.height == next {
            true => c.proposer == expected,
            false => validators.contains(&c.proposer),
        };
        if !proposer_ok || !c.verify(&self.chain.pq_keys()) {
            return;
        }
        if let Some((_, block)) = self.recent_blocks.iter().find(|(h, _)| *h == hash) {
            if block.header == c.header
                && block.txs.len() == c.ids.len()
                && block.txs.iter().zip(&c.ids).all(|(tx, id)| tx.signatures.first() == Some(id))
            {
                let full = Proposal {
                    chain: c.chain,
                    height: c.height,
                    round: c.round,
                    valid_round: c.valid_round,
                    block: block.clone(),
                    proposer: c.proposer,
                    signature: c.signature,
                    pq_signature: c.pq_signature,
                };
                self.rebuilt.push_back(key);
                if self.rebuilt.len() > RECENT_PROPOSALS {
                    self.rebuilt.pop_front();
                }
                self.on_consensus(conn, Message::Proposal(Box::new(full)));
                return;
            }
        }
        let txs = self.chain.mempool_lookup(&c.ids);
        if self.pending_compact.len() >= RECENT_PROPOSALS {
            self.pending_compact.remove(0);
        }
        self.pending_compact.push(PendingCompact { conn, hash, proposal: c, txs, asked: false, refetched: false });
        self.complete_compact(false);
    }

    /// Hands every complete compact proposal to consensus. Incomplete ones look in the mempool
    /// again; with `ask`, their missing transactions are asked from the sender (once).
    fn complete_compact(&mut self, ask: bool) {
        self.want_txs = false;
        let height = self.chain.height();
        self.pending_compact.retain(|p| p.proposal.height > height);
        let mut ready = Vec::new();
        let mut asks = Vec::new();
        let mut i = 0;
        while i < self.pending_compact.len() {
            let p = &mut self.pending_compact[i];
            let missing: Vec<usize> = (0..p.txs.len()).filter(|&j| p.txs[j].is_none()).collect();
            // A refetched proposal takes its transactions from the sender only.
            if !missing.is_empty() && !p.refetched {
                let ids: Vec<Signature> = missing.iter().map(|&j| p.proposal.ids[j]).collect();
                for (&j, tx) in missing.iter().zip(self.chain.mempool_lookup(&ids)) {
                    p.txs[j] = tx;
                }
            }
            let left: Vec<u32> = (0..p.txs.len()).filter(|&j| p.txs[j].is_none()).map(|j| j as u32).collect();
            if left.is_empty() {
                ready.push(self.pending_compact.remove(i));
                continue;
            }
            if ask && !p.asked {
                p.asked = true;
                asks.push((p.conn, Message::GetBlockTxs { block: p.hash, indices: left }));
            } else if !ask {
                self.want_txs = true;
            }
            i += 1;
        }
        for (conn, m) in asks {
            self.send_to(conn, &m);
        }
        for mut p in ready {
            let txs: Vec<Transaction> = p.txs.iter().filter_map(|t| t.clone()).collect();
            match p.proposal.rebuild(txs) {
                Some(full) => {
                    self.remember_block(p.hash, full.block.clone());
                    self.rebuilt.push_back((p.proposal.height, p.proposal.round, p.hash));
                    if self.rebuilt.len() > RECENT_PROPOSALS {
                        self.rebuilt.pop_front();
                    }
                    self.on_consensus(p.conn, Message::Proposal(Box::new(full)));
                }
                None => {
                    eprintln!("compact proposal {} from peer {}: transactions do not match its header", p.hash, p.conn);
                    // A local copy may carry other co-signer signatures than the proposed one: ask
                    // the sender for every transaction, once. A second mismatch drops the proposal.
                    if !p.refetched && self.pending_compact.len() < RECENT_PROPOSALS {
                        p.txs = vec![None; p.proposal.ids.len()];
                        p.asked = true;
                        p.refetched = true;
                        let m = Message::GetBlockTxs { block: p.hash, indices: (0..p.txs.len() as u32).collect() };
                        self.send_to(p.conn, &m);
                        self.pending_compact.push(p);
                    }
                }
            }
        }
    }

    fn remember_block(&mut self, hash: Hash, block: Arc<Block>) {
        if !self.recent_blocks.iter().any(|(h, _)| *h == hash) {
            self.recent_blocks.push_back((hash, block));
            if self.recent_blocks.len() > RECENT_PROPOSALS {
                self.recent_blocks.pop_front();
            }
        }
    }

    /// A proposal or a vote.
    fn on_consensus(&mut self, conn: ConnId, m: Message) {
        let h = match &m {
            Message::Proposal(p) => p.height,
            Message::Vote(v) => v.height,
            _ => return,
        };
        // A message at height h means its sender has finalized h - 1.
        self.note_peer_height(conn, h.saturating_sub(1));
        let outs = self.consensus.on_message(m, &mut self.chain);
        self.handle_outputs(outs);
        // A peer already runs the next height: join it even with nothing to propose.
        if h == self.chain.height() + 1 {
            self.advance(true);
        }
    }

    /// Whether the next height should start: always without an idle policy; otherwise for new
    /// transactions, or as a heartbeat once `idle_block_ms` passed without a block.
    fn has_work(&self) -> bool {
        match self.idle_block_ms {
            None => true,
            Some(ms) => self.chain.has_new_work() || self.last_decided.elapsed() >= Duration::from_millis(ms),
        }
    }

    /// Starts the height after the last finalized block if consensus is at rest and there is work
    /// (or `force`: a peer already started it).
    fn advance(&mut self, force: bool) {
        if self.consensus.height() > self.chain.height() || !(force || self.has_work()) {
            return;
        }
        self.height_started = Instant::now();
        let outs = self.consensus.next_height(self.chain.height() + 1, self.chain.validators(), self.chain.pq_keys(), &mut self.chain);
        self.handle_outputs(outs);
    }

    /// Periodic check while at rest (one pending at a time).
    fn poll(&mut self) {
        self.advance(false);
        if !self.poll_pending && self.consensus.height() <= self.chain.height() {
            self.poll_pending = true;
            self.schedule(Duration::from_millis(self.block_ms), Timer::NextHeight);
        }
    }

    /// A transaction entered the mempool: start a height now if at rest, after the commit pause.
    fn on_new_tx(&mut self) {
        if self.last_decided.elapsed() >= Duration::from_millis(self.block_ms) {
            self.advance(false);
        }
    }

    fn schedule(&mut self, after: Duration, t: Timer) {
        self.seq += 1;
        self.timers.push(Reverse((Instant::now() + after, self.seq)));
        self.timer_kinds.insert(self.seq, t);
    }

    fn fire_timers(&mut self) {
        while let Some(&Reverse((at, id))) = self.timers.peek() {
            if at > Instant::now() {
                break;
            }
            self.timers.pop();
            match self.timer_kinds.remove(&id) {
                Some(Timer::Consensus(t, h, r)) => {
                    let outs = self.consensus.on_timeout(t, h, r, &mut self.chain);
                    self.handle_outputs(outs);
                }
                Some(Timer::NextHeight) => {
                    self.poll_pending = false;
                    self.poll();
                }
                None => {}
            }
        }
    }

    fn handle_outputs(&mut self, outs: Vec<Output>) {
        for o in outs {
            match o {
                Output::Broadcast(Message::Proposal(p)) => {
                    // The peers have the transactions from the relay (sent first, on the same
                    // connections): the proposal goes without them.
                    self.flush_outbox();
                    let hash = p.block.hash();
                    self.remember_block(hash, p.block.clone());
                    let compact = Message::CompactProposal(Box::new(p.compact()));
                    if self.trace {
                        eprintln!(
                            "[{}] proposal {} round {}: {} txs, {} bytes sent instead of {}",
                            &self.key.pubkey().to_string()[..4],
                            p.height,
                            p.round,
                            p.block.txs.len(),
                            encode(&compact).len(),
                            encode(&Message::Proposal(p.clone())).len()
                        );
                    }
                    self.broadcast(&compact);
                }
                Output::Broadcast(m) => self.broadcast(&m),
                Output::Schedule { timeout, height, round, after_ms } => {
                    self.schedule(Duration::from_millis(after_ms), Timer::Consensus(timeout, height, round))
                }
                Output::Decide { block, certificate } => {
                    let h = block.header.height;
                    let (n, t) = (block.txs.len(), Instant::now());
                    match self.chain.apply_finalized(Arc::unwrap_or_clone(block), certificate) {
                        Ok(()) => {
                            if self.trace {
                                eprintln!(
                                    "[{}] block {h}: {n} txs, round {}, height took {:?}, applied in {:?}, {:?} since the previous, mempool {}",
                                    &self.key.pubkey().to_string()[..4],
                                    self.consensus.round(),
                                    self.height_started.elapsed(),
                                    t.elapsed(),
                                    self.last_decided.elapsed(),
                                    self.chain.mempool_len()
                                );
                            }
                            self.finality_ms.push_back(self.height_started.elapsed().as_millis() as u64);
                            if self.finality_ms.len() > 100 {
                                self.finality_ms.pop_front();
                            }
                        }
                        Err(e) => eprintln!("decided block {h} could not be applied: {e}"),
                    }
                    self.last_decided = Instant::now();
                    if !self.poll_pending {
                        self.poll_pending = true;
                        self.schedule(Duration::from_millis(self.block_ms), Timer::NextHeight);
                    }
                }
            }
        }
    }

    pub fn chain_id(&self) -> Hash {
        self.chain.chain_id()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::Receiver;

    use btcf_runtime::{GenesisParams, Keypair, Signer};
    use solana_instruction::Instruction;

    use super::*;
    use crate::types::BlockHeader;

    fn test_node() -> (Node, Vec<Keypair>, Receiver<Arc<Vec<u8>>>, Receiver<Arc<Vec<u8>>>) {
        let keys: Vec<Keypair> = (0..4).map(|i| Keypair::new_from_array([40 + i as u8; 32])).collect();
        let genesis = Genesis {
            genesis_ts: 1_700_000_000,
            params: GenesisParams { min_deposit_sats: 1_000, min_redeem_sats: 1_000, ..Default::default() },
            validators: keys.iter().map(|k| k.pubkey()).collect(),
            fee_per_signature: 1_000,
            pq_keys: Vec::new(),
            bitcoin_keys: Vec::new(),
        };
        let mut node = Node::new(
            genesis,
            keys[0].insecure_clone().into(),
            None,
            Storage::default(),
            Timeouts::default(),
            100,
            Box::new(|| 1_700_000_005),
        )
        .unwrap();
        let (s1, rx1) = PeerSender::for_test();
        let (s2, rx2) = PeerSender::for_test();
        node.peers.insert(1, s1);
        node.peers.insert(2, s2);
        (node, keys, rx1, rx2)
    }

    fn sample_tx(tag: u8) -> Transaction {
        let payer = Keypair::new_from_array([10 + tag; 32]);
        let ix = Instruction::new_with_bytes(Pubkey::new_from_array([99; 32]), &[tag], vec![]);
        Transaction::new_signed_with_payer(&[ix], Some(&payer.pubkey()), &[&payer], Hash::default())
    }

    fn proposer_for(node: &Node, keys: &[Keypair], height: u64, round: u32) -> Identity {
        let vs = node.chain.validators();
        let pk = vs[((height + round as u64) % vs.len() as u64) as usize];
        Identity::from(keys.iter().find(|k| k.pubkey() == pk).unwrap().insecure_clone())
    }

    fn decode(frame: Arc<Vec<u8>>) -> Message {
        bincode::deserialize(&frame[4..]).unwrap()
    }

    #[test]
    fn get_block_txs_refuses_oversized_or_unsorted_indices() {
        let (mut node, keys, rx1, _rx2) = test_node();
        let tx0 = sample_tx(0);
        let tx1 = sample_tx(1);
        let txs = vec![tx0.clone(), tx1.clone()];
        let block = Arc::new(Block {
            header: BlockHeader {
                height: 1,
                parent: Hash::default(),
                timestamp: 1_700_000_005,
                producer: keys[0].pubkey(),
                tx_root: Block::tx_root(&txs),
                state_hash: Hash::default(),
            },
            txs,
        });
        let hash = block.hash();
        node.remember_block(hash, block);

        node.on_message(1, Message::GetBlockTxs { block: hash, indices: vec![1, 0] });
        assert!(rx1.try_recv().is_err(), "unsorted indices must be ignored");

        node.on_message(1, Message::GetBlockTxs { block: hash, indices: vec![0, 0] });
        assert!(rx1.try_recv().is_err(), "duplicate indices must be ignored");

        node.on_message(1, Message::GetBlockTxs { block: hash, indices: vec![0, 1, 2] });
        assert!(rx1.try_recv().is_err(), "oversized index list must be ignored");

        node.on_message(1, Message::GetBlockTxs { block: hash, indices: vec![0, 1] });
        assert_eq!(decode(rx1.try_recv().unwrap()), Message::BlockTxs { block: hash, txs: vec![(0, tx0), (1, tx1)] });
    }

    #[test]
    fn on_compact_checks_chain_height_proposer_and_reuses_rebuilt_block_across_rounds() {
        let (mut node, keys, rx1, rx2) = test_node();
        let p0 = proposer_for(&node, &keys, 1, 0);
        let p1 = proposer_for(&node, &keys, 1, 1);
        let tx0 = sample_tx(0);
        let block = Block {
            header: BlockHeader {
                height: 1,
                parent: Hash::default(),
                timestamp: 1_700_000_005,
                producer: p0.pubkey(),
                tx_root: Block::tx_root(std::slice::from_ref(&tx0)),
                state_hash: Hash::default(),
            },
            txs: vec![tx0.clone()],
        };
        let hash = block.hash();

        let wrong_chain = Proposal::new(&p0, Hash::new_from_array([99; 32]), 1, 0, None, block.clone()).compact();
        node.on_compact(1, wrong_chain);
        assert!(node.pending_compact.is_empty() && node.rebuilt.is_empty());

        let wrong_height = Proposal::new(&p0, node.chain_id(), 3, 0, None, block.clone()).compact();
        node.on_compact(1, wrong_height);
        assert!(node.pending_compact.is_empty() && node.rebuilt.is_empty());

        let ahead = Proposal::new(&p0, node.chain_id(), 2, 0, None, block.clone()).compact();
        node.on_compact(1, ahead);
        assert_eq!(node.pending_compact.len(), 1, "one height ahead is kept for consensus' buffer");
        node.pending_compact.clear();

        let wrong_proposer = Proposal::new(&p1, node.chain_id(), 1, 0, None, block.clone()).compact();
        node.on_compact(1, wrong_proposer);
        assert!(node.pending_compact.is_empty() && node.rebuilt.is_empty());

        // Round 0 proposal from the expected proposer is rebuilt via BlockTxs.
        let r0 = Proposal::new(&p0, node.chain_id(), 1, 0, None, block.clone()).compact();
        node.on_compact(1, r0);
        assert_eq!(node.pending_compact.len(), 1);
        node.complete_compact(true);
        while rx1.try_recv().is_ok() {}
        while rx2.try_recv().is_ok() {}
        node.on_message(1, Message::BlockTxs { block: hash, txs: vec![(0, tx0)] });
        assert!(node.pending_compact.is_empty());
        assert!(node.rebuilt.contains(&(1, 0, hash)));

        // Re-proposing the same locked block at round 1 must reuse `recent_blocks` without re-asking.
        while rx2.try_recv().is_ok() {}
        let r1 = Proposal::new(&p1, node.chain_id(), 1, 1, Some(0), block).compact();
        node.on_compact(2, r1);
        assert!(node.pending_compact.is_empty());
        assert!(node.rebuilt.contains(&(1, 1, hash)));
        while let Ok(frame) = rx2.try_recv() {
            assert!(!matches!(decode(frame), Message::GetBlockTxs { .. }), "must reuse recent_blocks instead of asking");
        }
    }

    #[test]
    fn block_txs_checks_sender_and_signatures_and_keeps_pending_compact_on_rebuild_mismatch() {
        let (mut node, keys, rx1, _rx2) = test_node();
        let p0 = proposer_for(&node, &keys, 1, 0);
        let p1 = proposer_for(&node, &keys, 1, 1);
        let tx0 = sample_tx(0);
        let tx1 = sample_tx(1);
        let block = Block {
            header: BlockHeader {
                height: 1,
                parent: Hash::default(),
                timestamp: 1_700_000_005,
                producer: p0.pubkey(),
                tx_root: Block::tx_root(std::slice::from_ref(&tx0)),
                state_hash: Hash::default(),
            },
            txs: vec![tx0.clone()],
        };
        let hash = block.hash();

        node.on_compact(1, Proposal::new(&p0, node.chain_id(), 1, 0, None, block).compact());
        assert_eq!(node.pending_compact.len(), 1);

        // Ignored before GetBlockTxs has been asked from conn 1.
        node.on_message(1, Message::BlockTxs { block: hash, txs: vec![(0, tx0.clone())] });
        assert!(node.pending_compact[0].txs[0].is_none());

        node.complete_compact(true);
        assert!(node.pending_compact[0].asked);
        assert!(matches!(decode(rx1.try_recv().unwrap()), Message::GetBlockTxs { .. }));

        // Ignored when arriving from a different connection.
        node.on_message(2, Message::BlockTxs { block: hash, txs: vec![(0, tx0.clone())] });
        assert!(node.pending_compact[0].txs[0].is_none());

        // Rejected when the ed25519 signature is invalid even if signatures[0] matches ids[0].
        let mut forged_sig_tx = tx1.clone();
        forged_sig_tx.signatures[0] = tx0.signatures[0];
        node.on_message(1, Message::BlockTxs { block: hash, txs: vec![(0, forged_sig_tx)] });
        assert!(node.pending_compact[0].txs[0].is_none());

        // Accepted when valid from conn 1.
        node.on_message(1, Message::BlockTxs { block: hash, txs: vec![(0, tx0)] });
        assert!(node.pending_compact.is_empty());
        assert!(node.rebuilt.contains(&(1, 0, hash)));

        // A tx_root mismatch asks the sender for every transaction once, then drops the proposal.
        let bad_block = Block {
            header: BlockHeader {
                height: 1,
                parent: Hash::default(),
                timestamp: 1_700_000_005,
                producer: p1.pubkey(),
                tx_root: Hash::new_from_array([77; 32]),
                state_hash: Hash::default(),
            },
            txs: vec![tx1.clone()],
        };
        let bad_hash = bad_block.hash();
        node.on_compact(1, Proposal::new(&p1, node.chain_id(), 1, 1, None, bad_block).compact());
        node.complete_compact(true);
        while rx1.try_recv().is_ok() {}
        node.on_message(1, Message::BlockTxs { block: bad_hash, txs: vec![(0, tx1.clone())] });
        assert_eq!(node.pending_compact.len(), 1);
        assert_eq!(node.pending_compact[0].hash, bad_hash);
        assert!(node.pending_compact[0].asked && node.pending_compact[0].refetched);
        assert!(node.pending_compact[0].txs[0].is_none());
        assert_eq!(decode(rx1.try_recv().unwrap()), Message::GetBlockTxs { block: bad_hash, indices: vec![0] });
        // The mempool is not used for a refetched proposal; the second mismatch drops it.
        node.complete_compact(false);
        assert!(node.pending_compact[0].txs[0].is_none());
        node.on_message(1, Message::BlockTxs { block: bad_hash, txs: vec![(0, tx1)] });
        assert!(node.pending_compact.is_empty());
        assert!(!node.rebuilt.iter().any(|(_, _, h)| *h == bad_hash));
    }
}
