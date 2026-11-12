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

use btcf_runtime::{Genesis, Hash, Pubkey, Transaction, TxError};

use crate::chain::{wall_secs, Chain, ChainError, Clock, Storage, CHECKPOINT};
use crate::consensus::{Consensus, Output, Timeout, Timeouts};
use crate::net::{encode, ConnId, NetEvent, Network, PeerSender};
use crate::types::{Identity, Message};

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
    Rpc { body: String, reply: Sender<String> },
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
        let sink: crate::net::Sink = Arc::new(move |e| sink_tx.send(Event::Net(e)).is_ok());
        node.network = Some(Network::start(cfg.p2p, cfg.peers, sink));
        let rpc = match cfg.rpc {
            Some(l) => Some(crate::rpc::serve(l, tx.clone(), cfg.web_dir)?),
            None => None,
        };
        let rpc_addr = rpc.as_ref().map(|r| r.addr);
        let join = thread::Builder::new()
            .name("core".into())
            .spawn(move || {
                node.poll();
                loop {
                    let wait = node.timers.peek().map_or(Duration::from_secs(3600), |Reverse((t, _))| {
                        t.saturating_duration_since(Instant::now())
                    });
                    match rx.recv_timeout(wait) {
                        Ok(Event::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                        Ok(ev) => node.on_event(ev),
                        Err(RecvTimeoutError::Timeout) => {}
                    }
                    node.fire_timers();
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
            Event::Rpc { body, reply } => {
                let resp = crate::rpc::handle(self, &body);
                let _ = reply.send(resp);
            }
            Event::Inspect(f) => f(self),
            Event::Stop => {}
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
        let sig = self.chain.submit(tx.clone(), preflight)?;
        self.broadcast(&Message::Tx(Box::new(tx)));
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
            m @ (Message::Proposal(_) | Message::Vote(_)) => {
                let h = match &m {
                    Message::Proposal(p) => p.height,
                    Message::Vote(v) => v.height,
                    _ => unreachable!(),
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
                Output::Broadcast(m) => self.broadcast(&m),
                Output::Schedule { timeout, height, round, after_ms } => {
                    self.schedule(Duration::from_millis(after_ms), Timer::Consensus(timeout, height, round))
                }
                Output::Decide { block, certificate } => {
                    let h = block.header.height;
                    match self.chain.apply_finalized(block, certificate) {
                        Ok(()) => {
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
