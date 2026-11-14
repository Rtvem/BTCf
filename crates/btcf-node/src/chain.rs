//! The replicated application behind consensus: the runtime state after the last finalized block,
//! the finalized blocks, the mempool and the append-only block log.
//!
//! A certified block makes all its ancestors final through the parent hashes, so a commit
//! certificate (about 10 KB with ML-DSA) is kept only at checkpoints, where the validator set
//! changes, and for the last block: an idle chain grows by a header per block instead.
//!
//! Like Kaspa's pruning point, the state itself is saved every [`SNAPSHOT_EVERY`] blocks: a node
//! restarts from its last snapshot and replays only the blocks after it, may drop the older blocks
//! (`--prune`), and a new node can start from a peer's snapshot anchored on a block hash it trusts.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use btcf_runtime::{BlockContext, Genesis, Hash, Pubkey, Receipt, Runtime, Signature, Transaction, TxError, Unseal};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::consensus::App;
use crate::types::{Block, BlockHeader, Certificate, PqKeys};

/// Transactions per block, at most.
pub const MAX_BLOCK_TXS: usize = 8_000;
/// Encoded transactions per block, at most: a proposal must fit in a frame ([`crate::net::MAX_FRAME`]).
pub const MAX_BLOCK_BYTES: u64 = 8 << 20;
/// Transactions waiting in the mempool, at most.
pub const MAX_MEMPOOL: usize = 100_000;
/// How far in the future (seconds) a block timestamp may be, by the validator's own clock.
pub const MAX_CLOCK_DRIFT: i64 = 10;
/// Size of a block-log record, at most (bytes).
const MAX_RECORD: usize = 64 << 20;
/// Dropped transactions remembered for their status, at most.
const MAX_DROPPED: usize = 10_000;
/// Signatures to verify in a block from which the work is split across threads.
const PARALLEL_VERIFY_FROM: usize = 64;
/// Every this many blocks a certificate is kept; sync batches end there.
pub const CHECKPOINT: u64 = 32;
/// Every this many blocks (a multiple of [`CHECKPOINT`]) the state is saved.
pub const SNAPSHOT_EVERY: u64 = 1_024;
/// Snapshots kept on disk: the newest, and the one before for a peer anchored on it.
const SNAPSHOTS_KEPT: usize = 2;

/// The state after block `header` (sealed), with what sealing overwrote: unsealed, it must hash to
/// `header.state_hash`, which binds the whole state to the block's hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub header: BlockHeader,
    pub unseal: Unseal,
    /// [`Runtime::snapshot`] bytes.
    pub state: Vec<u8>,
}

impl Snapshot {
    /// Encoded with a SHA-256 checksum, as stored and sent.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = bincode::serialize(self).expect("in-memory encoding cannot fail");
        let sum = Sha256::digest(&bytes);
        bytes.extend_from_slice(&sum);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (body, sum) = bytes.split_at_checked(bytes.len().checked_sub(32)?)?;
        (Sha256::digest(body).as_slice() == sum).then(|| bincode::deserialize(body).ok()).flatten()
    }

    fn block_hash(&self) -> Hash {
        Block { header: self.header.clone(), txs: Vec::new() }.hash()
    }

    /// The state, checked against the block: it hashes, unsealed, to the header's state hash.
    fn restore(&self, genesis: &Genesis) -> Result<Runtime, &'static str> {
        let rt = Runtime::from_snapshot(genesis, &self.state).map_err(|_| "unreadable or inconsistent state")?;
        let hash = self.block_hash();
        let pre = rt.unsealed(&hash, &self.unseal).ok_or("not the state after this block")?;
        if rt.slot() != self.header.height || pre.state_hash() != self.header.state_hash {
            return Err("state hash mismatch");
        }
        let mut again = pre;
        again.seal(&BlockContext { slot: self.header.height, timestamp: self.header.timestamp, producer: self.header.producer }, hash);
        if again != rt {
            return Err("not the state after this block");
        }
        Ok(rt)
    }
}

/// How a node keeps its history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Storage {
    /// Restart from the last snapshot (otherwise replay everything: the full transaction index).
    pub snapshots: bool,
    /// Drop the blocks older than the last snapshot.
    pub prune: bool,
    /// Blocks between snapshots. All the nodes of a network must agree on it: a fresh node asks
    /// its peers for the snapshot of a given height.
    pub every: u64,
}

impl Default for Storage {
    fn default() -> Self {
        Self { snapshots: true, prune: false, every: SNAPSHOT_EVERY }
    }
}

/// A mempool transaction: when it arrived, a digest of its bytes (whose signatures were verified),
/// its encoded byte length, and the transaction itself for O(1) compact-proposal lookup.
struct Pending {
    received_ms: u64,
    digest: [u8; 32],
    size: u64,
    tx: Transaction,
}

fn digest_and_size(tx: &Transaction) -> ([u8; 32], u64) {
    let raw = bincode::serialize(tx).expect("a transaction always encodes");
    (Sha256::digest(&raw).into(), raw.len() as u64)
}

fn digest(tx: &Transaction) -> [u8; 32] {
    digest_and_size(tx).0
}

/// Transactions (by digest of their bytes) whose ed25519 signatures this node has checked,
/// shared by its threads: one relayed by a peer and then proposed is not checked twice.
#[derive(Default)]
pub struct Checked(Mutex<(HashSet<[u8; 32]>, VecDeque<[u8; 32]>)>);

/// Digests remembered, at most (the oldest are forgotten first).
const CHECKED_KEPT: usize = 400_000;

impl Checked {
    fn contains(&self, d: &[u8; 32]) -> bool {
        self.0.lock().is_ok_and(|g| g.0.contains(d))
    }

    fn insert(&self, ds: impl IntoIterator<Item = [u8; 32]>) {
        if let Ok(mut g) = self.0.lock() {
            let (set, order) = &mut *g;
            for d in ds {
                if set.insert(d) {
                    order.push_back(d);
                }
            }
            while order.len() > CHECKED_KEPT {
                if let Some(old) = order.pop_front() {
                    set.remove(&old);
                }
            }
        }
    }

    /// [`verify_each`], skipping and remembering what this node checked already.
    pub fn verify_each(&self, txs: &[&Transaction]) -> Vec<bool> {
        let digests: Vec<[u8; 32]> = txs.iter().map(|tx| digest(tx)).collect();
        let todo: Vec<usize> = (0..txs.len()).filter(|&i| !self.contains(&digests[i])).collect();
        let valid = verify_each(&todo.iter().map(|&i| txs[i]).collect::<Vec<_>>());
        let mut out = vec![true; txs.len()];
        for (&i, ok) in todo.iter().zip(&valid) {
            out[i] = *ok;
        }
        self.insert(todo.iter().zip(valid).filter(|(_, ok)| *ok).map(|(&i, _)| digests[i]));
        out
    }
}

fn validators_of(rt: &Runtime) -> Vec<Pubkey> {
    rt.bank().validators().keys().copied().collect()
}

fn pq_keys_of(rt: &Runtime) -> PqKeys {
    let validators = rt.bank().validators();
    rt.pq_keys().iter().filter(|(k, _)| validators.contains_key(k)).map(|(k, v)| (*k, v.clone())).collect()
}

pub fn wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

pub fn wall_secs() -> i64 {
    (wall_ms() / 1000) as i64
}

/// Whether the ed25519 signatures of each transaction are valid, checked in parallel from
/// [`PARALLEL_VERIFY_FROM`] transactions on.
pub fn verify_each(txs: &[&Transaction]) -> Vec<bool> {
    // A panic counts as an invalid signature, on the caller's share as on a helper's.
    let check = |part: &[&Transaction]| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| part.iter().map(|tx| tx.verify().is_ok()).collect::<Vec<_>>())).unwrap_or_else(|_| vec![false; part.len()])
    };
    if txs.len() < PARALLEL_VERIFY_FROM {
        return check(txs);
    }
    let helpers = Helpers::take(MAX_VERIFY_THREADS - 1);
    std::thread::scope(|s| {
        let mut parts = txs.chunks(txs.len().div_ceil(helpers.0 + 1));
        let mine = parts.next().unwrap_or_default();
        let spawned: Vec<_> = parts.map(|part| (part.len(), s.spawn(move || check(part)))).collect();
        let mut valid = check(mine);
        for (n, p) in spawned {
            valid.extend(p.join().unwrap_or_else(|_| vec![false; n]));
        }
        valid
    })
}

/// Threads verifying one batch at most, its caller included.
const MAX_VERIFY_THREADS: usize = 8;

/// Helper threads verifying signatures across the whole process, at most one fewer than its cores:
/// the RPC workers and connection readers of a busy node (or of several in one process) each
/// verify their own share and borrow what is left, rather than each spawning a thread per core and
/// starving the consensus thread.
static HELPERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct Helpers(usize);

impl Helpers {
    fn take(want: usize) -> Self {
        use std::sync::atomic::Ordering::SeqCst;
        static CORES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        let max = CORES.get_or_init(|| std::thread::available_parallelism().map_or(1, |n| n.get())).saturating_sub(1);
        let mut n = HELPERS.load(SeqCst);
        loop {
            let got = want.min(max.saturating_sub(n));
            match HELPERS.compare_exchange_weak(n, n + got, SeqCst, SeqCst) {
                Ok(_) => return Self(got),
                Err(now) => n = now,
            }
        }
    }
}

impl Drop for Helpers {
    fn drop(&mut self) {
        HELPERS.fetch_sub(self.0, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A finalized transaction, for the RPC; the transaction itself stays in its block
/// ([`Chain::transaction`]).
#[derive(Debug, Clone)]
pub struct TxRecord {
    pub slot: u64,
    /// Position in the block.
    pub index: u32,
    pub block_time: i64,
    pub receipt: Receipt,
    /// When this node first received the transaction (Unix ms), if it went through its mempool.
    pub received_ms: Option<u64>,
    /// When this node applied the block that finalized it (Unix ms).
    pub finalized_ms: u64,
}

#[derive(Debug)]
pub enum ChainError {
    Io(io::Error),
    /// The data directory belongs to another chain.
    GenesisMismatch,
    /// A stored or received block does not verify.
    InvalidBlock(u64, &'static str),
    Genesis(TxError),
}

impl std::fmt::Display for ChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChainError::Io(e) => write!(f, "i/o: {e}"),
            ChainError::GenesisMismatch => write!(f, "the data directory holds another chain"),
            ChainError::InvalidBlock(h, why) => write!(f, "invalid block {h}: {why}"),
            ChainError::Genesis(e) => write!(f, "invalid genesis: {e:?}"),
        }
    }
}

impl std::error::Error for ChainError {}

impl From<io::Error> for ChainError {
    fn from(e: io::Error) -> Self {
        ChainError::Io(e)
    }
}

pub type Clock = Box<dyn Fn() -> i64 + Send>;

pub struct Chain {
    genesis: Genesis,
    chain_id: Hash,
    runtime: Runtime,
    /// Height of the snapshot the state started from (0: genesis); `blocks` holds the ones after.
    base: u64,
    base_hash: Hash,
    /// Log offsets of the older blocks still on disk, from height `archive_from` up to `base`.
    archive: Vec<u64>,
    archive_from: u64,
    /// Finalized blocks after `base`, with their certificate where one is kept (see the module documentation).
    blocks: Vec<(Block, Option<Certificate>)>,
    /// Log offset of each of `blocks` (persisted chains).
    offsets: Vec<u64>,
    /// While replaying the log: the offset of the record being applied.
    replaying: Option<u64>,
    /// What sealing the last block overwrote, for its snapshot.
    unseal: Unseal,
    /// Certificate of the last block when it is not kept with it.
    tip_cert: Option<Certificate>,
    /// Blocks received while catching up without a certificate, waiting for a certified descendant.
    unproven: Vec<Block>,
    txs: HashMap<Signature, TxRecord>,
    by_address: HashMap<Pubkey, Vec<Signature>>,
    mempool: VecDeque<Transaction>,
    pending: HashMap<Signature, Pending>,
    /// Blocks already executed at the next height (proposals), by hash.
    executed: HashMap<Hash, Executed>,
    /// Valid mempool transactions left out of the last two finalized blocks: they had their chance
    /// and alone do not justify a new block (see [`Chain::has_new_work`]).
    stale: HashSet<Signature>,
    /// Valid mempool transactions left out of the last finalized block.
    left_out: HashSet<Signature>,
    /// Transactions dropped from the mempool without inclusion, with the reason (bounded, oldest
    /// forgotten first), so that a client waiting on one learns why instead of timing out.
    dropped: HashMap<Signature, TxError>,
    dropped_order: VecDeque<Signature>,
    /// The last block was full: what is left in the mempool still needs blocks.
    last_full: bool,
    me: Pubkey,
    clock: Clock,
    log: Option<File>,
    log_len: u64,
    dir: Option<PathBuf>,
    storage: Storage,
    /// Shared with the node's network and HTTP threads, which check signatures before the core.
    pub checked: Arc<Checked>,
}

/// A block executed on top of the chain: the sealed state, the receipts, what sealing overwrote.
type Executed = (Runtime, Vec<Receipt>, Unseal);

impl Chain {
    /// A chain in memory only.
    pub fn new(genesis: Genesis, me: Pubkey, clock: Clock) -> Result<Self, ChainError> {
        let runtime = Runtime::new(&genesis).map_err(ChainError::Genesis)?;
        let chain_id = genesis.hash();
        Ok(Self {
            chain_id,
            genesis,
            runtime,
            base: 0,
            base_hash: chain_id,
            archive: Vec::new(),
            archive_from: 1,
            blocks: Vec::new(),
            offsets: Vec::new(),
            replaying: None,
            unseal: Unseal::default(),
            tip_cert: None,
            unproven: Vec::new(),
            txs: HashMap::new(),
            by_address: HashMap::new(),
            mempool: VecDeque::new(),
            pending: HashMap::new(),
            executed: HashMap::new(),
            stale: HashSet::new(),
            left_out: HashSet::new(),
            dropped: HashMap::new(),
            dropped_order: VecDeque::new(),
            last_full: false,
            me,
            clock,
            log: None,
            log_len: 0,
            dir: None,
            storage: Storage::default(),
            checked: Arc::default(),
        })
    }

    /// [`Chain::open_with`] the default storage: snapshots, no pruning.
    pub fn open(genesis: Genesis, me: Pubkey, clock: Clock, dir: &Path) -> Result<Self, ChainError> {
        Self::open_with(genesis, me, clock, dir, Storage::default())
    }

    /// A chain persisted in `dir` (`genesis.json`, `chain.log`, `tip.cert`, `snapshots/`): it starts
    /// from the newest valid snapshot (unless `storage.snapshots` is off), then the stored blocks
    /// after it are verified and replayed; an incomplete last record (crash while writing) is
    /// truncated. A v0.2 `blocks.log` (a certificate per block) is rewritten in the current
    /// format, then removed.
    pub fn open_with(genesis: Genesis, me: Pubkey, clock: Clock, dir: &Path, storage: Storage) -> Result<Self, ChainError> {
        std::fs::create_dir_all(dir)?;
        let gpath = dir.join("genesis.json");
        if gpath.exists() {
            let stored: Genesis = serde_json::from_slice(&std::fs::read(&gpath)?).map_err(io::Error::other)?;
            if stored != genesis {
                return Err(ChainError::GenesisMismatch);
            }
        } else {
            std::fs::write(&gpath, serde_json::to_vec_pretty(&genesis).map_err(io::Error::other)?)?;
        }
        let mut chain = Self::new(genesis, me, clock)?;
        chain.storage = storage;
        chain.dir = Some(dir.to_path_buf());
        let path = Self::log_path(dir);
        let old = dir.join("blocks.log");
        if old.exists() {
            // An interrupted migration left a partial new log: start it over.
            chain.log = Some(File::create(&path)?);
            chain.replay(&old, false)?;
            std::fs::remove_file(&old)?;
            return Ok(chain);
        }
        if storage.snapshots {
            chain.load_snapshot(dir);
        }
        let good = if path.exists() { chain.replay(&path, true)? } else { 0 };
        let log = OpenOptions::new().create(true).append(true).open(&path)?;
        log.set_len(good)?;
        chain.log = Some(log);
        chain.log_len = good;
        // The last block's certificate, unless the log keeps it (best effort: written after it).
        if chain.blocks.last().is_some_and(|(_, c)| c.is_none()) {
            let tip = std::fs::read(Self::tip_cert_path(dir)).ok().and_then(|b| bincode::deserialize::<Certificate>(&b).ok());
            // Not a checkpoint nor a set change: the validators that certified it are the current ones.
            chain.tip_cert = tip.filter(|c| c.height == chain.height() && c.block == chain.tip_hash() && chain.signed(c));
        }
        Ok(chain)
    }

    /// Starts from the newest snapshot in `dir` that verifies; leaves the chain at genesis if none does.
    fn load_snapshot(&mut self, dir: &Path) {
        for (height, path) in Self::snapshot_files(dir).into_iter().rev() {
            let snap = std::fs::read(&path).ok().and_then(|b| Snapshot::decode(&b));
            match snap.ok_or("unreadable file").and_then(|s| s.restore(&self.genesis).map(|rt| (s, rt))) {
                Ok((snap, rt)) => {
                    self.start_from(&snap, rt);
                    return;
                }
                Err(why) => eprintln!("snapshot {height} ignored: {why}"),
            }
        }
    }

    fn start_from(&mut self, snap: &Snapshot, rt: Runtime) {
        self.base = snap.header.height;
        self.base_hash = snap.block_hash();
        self.archive_from = self.base + 1;
        self.unseal = snap.unseal.clone();
        self.runtime = rt;
    }

    /// The snapshots in `dir`, by height.
    fn snapshot_files(dir: &Path) -> Vec<(u64, PathBuf)> {
        let mut found: Vec<(u64, PathBuf)> = std::fs::read_dir(dir.join("snapshots"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                Some((name.strip_suffix(".snap")?.parse().ok()?, e.path()))
            })
            .collect();
        found.sort();
        found
    }

    /// Replays a block log, `current` format or v0.2; returns the length of its complete records.
    /// Blocks up to the snapshot's height are not executed, only located.
    fn replay(&mut self, path: &Path, current: bool) -> Result<u64, ChainError> {
        // Record by record: the log does not have to fit in memory.
        let mut file = io::BufReader::new(File::open(path)?);
        let mut record = Vec::new();
        let mut at = 0u64;
        loop {
            let mut len = [0u8; 4];
            if file.read_exact(&mut len).is_err() {
                break;
            }
            let len = u32::from_le_bytes(len) as usize;
            if len > MAX_RECORD || len < 8 {
                break;
            }
            record.resize(len, 0);
            if file.read_exact(&mut record).is_err() {
                break;
            }
            // A record starts with its block's height (the first field of the header).
            let height = u64::from_le_bytes(record[..8].try_into().expect("8 bytes"));
            if height <= self.base {
                if self.archive.is_empty() {
                    self.archive_from = height;
                }
                if height == self.archive_from + self.archive.len() as u64 {
                    self.archive.push(at);
                }
                at += 4 + len as u64;
                continue;
            }
            if self.archive_from + self.archive.len() as u64 != self.base + 1 {
                // Blocks missing below the snapshot: none is served from the log.
                self.archive.clear();
                self.archive_from = self.base + 1;
            }
            let decoded = if current {
                bincode::deserialize::<(Block, Option<Certificate>)>(&record)
            } else {
                bincode::deserialize::<(Block, Certificate)>(&record).map(|(b, c)| (b, Some(c)))
            };
            let (block, cert) = decoded.map_err(|_| ChainError::InvalidBlock(self.height() + 1, "undecodable record"))?;
            self.replaying = Some(at);
            let applied = match cert {
                Some(cert) => self.apply_finalized(block, cert),
                // Written by this node once a certificate of it or of a descendant was checked.
                None => {
                    let h = block.header.height;
                    self.execute(&block).map_err(|why| ChainError::InvalidBlock(h, why)).and_then(|(rt, receipts, unseal)| self.commit(block, None, rt, receipts, unseal))
                }
            };
            self.replaying = None;
            applied?;
            at += 4 + len as u64;
        }
        if self.archive_from + self.archive.len() as u64 != self.base + 1 {
            self.archive.clear();
            self.archive_from = self.base + 1;
        }
        Ok(at)
    }
    pub fn log_path(dir: &Path) -> PathBuf {
        dir.join("chain.log")
    }

    fn tip_cert_path(dir: &Path) -> PathBuf {
        dir.join("tip.cert")
    }

    // ---------------------------------------------------------------- read access

    pub fn genesis(&self) -> &Genesis {
        &self.genesis
    }

    /// Identifies the chain: the genesis hash. Votes and certificates are bound to it.
    pub fn chain_id(&self) -> Hash {
        self.chain_id
    }

    pub fn runtime(&self) -> &Runtime {
        &self.runtime
    }

    /// Height of the last finalized block (0 = genesis only).
    pub fn height(&self) -> u64 {
        self.base + self.blocks.len() as u64
    }

    pub fn tip_hash(&self) -> Hash {
        self.blocks.last().map_or(self.base_hash, |(b, _)| b.hash())
    }

    /// Height of the snapshot the state was last rebased on (0: none). The blocks up to it are read
    /// from disk, if still there, and their transactions were not indexed by this run.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// Lowest height whose block this node can serve.
    pub fn first_block(&self) -> u64 {
        if self.archive.is_empty() { self.base + 1 } else { self.archive_from }
    }

    /// A finalized block, with its certificate if one is kept (always for the last block, except
    /// after a restart that lost it). Older blocks are read back from the log; pruned ones are gone.
    pub fn block(&self, height: u64) -> Option<(Block, Option<Certificate>)> {
        let tip = if height == self.height() { self.tip_cert.clone() } else { None };
        if height > self.base {
            let (block, cert) = self.blocks.get((height - self.base - 1) as usize)?;
            return Some((block.clone(), cert.clone().or(tip)));
        }
        let at = *self.archive.get(height.checked_sub(self.archive_from)? as usize)?;
        let (block, cert) = self.read_record(at).ok()?;
        (block.header.height == height).then_some((block, cert.or(tip)))
    }

    fn read_record(&self, at: u64) -> io::Result<(Block, Option<Certificate>)> {
        let dir = self.dir.as_ref().ok_or_else(|| io::Error::other("no log"))?;
        let mut file = File::open(Self::log_path(dir))?;
        file.seek(SeekFrom::Start(at))?;
        let mut len = [0u8; 4];
        file.read_exact(&mut len)?;
        let len = u32::from_le_bytes(len) as usize;
        if len > MAX_RECORD {
            return Err(io::Error::other("record too large"));
        }
        let mut record = vec![0u8; len];
        file.read_exact(&mut record)?;
        bincode::deserialize(&record).map_err(io::Error::other)
    }

    pub fn tx(&self, sig: &Signature) -> Option<&TxRecord> {
        self.txs.get(sig)
    }

    pub fn transaction(&self, record: &TxRecord) -> Option<Transaction> {
        if record.slot > self.base {
            let (block, _) = self.blocks.get((record.slot - self.base - 1) as usize)?;
            return block.txs.get(record.index as usize).cloned();
        }
        self.block(record.slot)?.0.txs.into_iter().nth(record.index as usize)
    }

    /// Signatures of the finalized transactions that reference `key`, oldest first.
    pub fn signatures_for(&self, key: &Pubkey) -> &[Signature] {
        self.by_address.get(key).map_or(&[], Vec::as_slice)
    }

    pub fn is_pending(&self, sig: &Signature) -> bool {
        self.pending.contains_key(sig)
    }

    /// Why a transaction was dropped from the mempool without inclusion, if it was.
    pub fn dropped(&self, sig: &Signature) -> Option<&TxError> {
        self.dropped.get(sig)
    }

    pub fn mempool_len(&self) -> usize {
        self.mempool.len()
    }

    /// Whether a block is needed: the mempool holds a valid transaction that has not yet been left
    /// out of two blocks in a row, or the last block was full. One that arrived after the proposal
    /// was built gets the next block at once; one left out twice (the proposers lack it) waits for a
    /// block something else triggers, so it cannot make empty blocks forever.
    pub fn has_new_work(&self) -> bool {
        self.last_full || self.mempool.iter().any(|tx| !self.stale.contains(&tx.signatures[0]))
    }

    /// The validator set for the next block (sorted).
    pub fn validators(&self) -> Vec<Pubkey> {
        validators_of(&self.runtime)
    }

    /// The ML-DSA keys of that validator set: a validator that has one must sign its votes with it too.
    pub fn pq_keys(&self) -> PqKeys {
        pq_keys_of(&self.runtime)
    }

    /// Whether `cert` holds a quorum of the current validators (those who certify the next block).
    fn signed(&self, cert: &Certificate) -> bool {
        cert.verify(&self.chain_id, &self.validators(), &self.pq_keys())
    }

    /// Whether the validators who certify the block after `rt` differ from the current ones.
    fn changes_signers(&self, rt: &Runtime) -> bool {
        validators_of(rt) != self.validators() || pq_keys_of(rt) != self.pq_keys()
    }

    pub fn now(&self) -> i64 {
        (self.clock)()
    }

    // ---------------------------------------------------------------- mempool

    /// Accepts a transaction into the mempool. With `preflight`, it is first executed against the
    /// finalized state and refused if it would be rejected there.
    pub fn submit(&mut self, tx: Transaction, preflight: bool) -> Result<Signature, TxError> {
        self.admit(tx, preflight, false)
    }

    /// [`Chain::submit`] of a transaction whose ed25519 signatures the caller verified (on
    /// another thread, see [`verify_each`]) when `verified`.
    pub fn admit(&mut self, tx: Transaction, preflight: bool, verified: bool) -> Result<Signature, TxError> {
        let sig = *tx.signatures.first().ok_or(TxError::Malformed)?;
        if self.txs.contains_key(&sig) {
            return Err(TxError::AlreadyProcessed);
        }
        if self.pending.contains_key(&sig) {
            return Ok(sig);
        }
        if self.mempool.len() >= MAX_MEMPOOL {
            return Err(TxError::Bank("MempoolFull".into()));
        }
        if preflight {
            let ctx = self.next_context(self.next_producer());
            if verified {
                self.runtime.simulate_verified(&ctx, &tx)?;
            } else {
                self.runtime.simulate(&ctx, &tx)?;
            }
        } else if !verified && tx.verify().is_err() {
            return Err(TxError::InvalidSignature);
        } else if !self.runtime.is_recent_blockhash(&tx.message.recent_blockhash) {
            return Err(TxError::BlockhashNotFound);
        }
        // Its ed25519 signatures are verified: blocks carrying these very bytes skip that.
        let (digest, size) = digest_and_size(&tx);
        self.pending.insert(sig, Pending { received_ms: wall_ms(), digest, size, tx: tx.clone() });
        self.dropped.remove(&sig);
        self.mempool.push_back(tx);
        Ok(sig)
    }

    /// Mempool transactions by first signature, for rebuilding a compact proposal; `None` where
    /// this node does not have it.
    pub fn mempool_lookup(&self, ids: &[Signature]) -> Vec<Option<Transaction>> {
        ids.iter().map(|id| self.pending.get(id).map(|p| p.tx.clone())).collect()
    }

    fn record_dropped(&mut self, sig: Signature, why: TxError) {
        if self.dropped.insert(sig, why).is_none() {
            self.dropped_order.push_back(sig);
        }
        while self.dropped_order.len() > MAX_DROPPED {
            if let Some(old) = self.dropped_order.pop_front() {
                self.dropped.remove(&old);
            }
        }
    }

    fn next_producer(&self) -> Pubkey {
        if self.runtime.bank().validators().contains_key(&self.me) {
            self.me
        } else {
            self.validators().first().copied().unwrap_or(self.me)
        }
    }

    fn next_context(&self, producer: Pubkey) -> BlockContext {
        BlockContext { slot: self.height() + 1, timestamp: self.now().max(self.runtime.timestamp()), producer }
    }

    // ---------------------------------------------------------------- blocks

    /// Whether this node already verified the ed25519 signatures of exactly these bytes (mempool).
    fn admitted(&self, tx: &Transaction) -> bool {
        tx.signatures.first().and_then(|s| self.pending.get(s)).is_some_and(|p| p.digest == digest(tx))
    }

    /// Verifies the ed25519 signatures of the transactions not [`Chain::admitted`], in parallel.
    fn verify_unseen(&self, txs: &[Transaction]) -> bool {
        let unseen: Vec<&Transaction> = txs.iter().filter(|tx| !self.admitted(tx)).collect();
        self.checked.verify_each(&unseen).into_iter().all(|ok| ok)
    }

    fn execute(&self, block: &Block) -> Result<Executed, &'static str> {
        let h = &block.header;
        if h.height != self.height() + 1 {
            return Err("wrong height");
        }
        if h.parent != self.tip_hash() {
            return Err("wrong parent");
        }
        if !self.runtime.bank().validators().contains_key(&h.producer) {
            return Err("producer is not a validator");
        }
        if h.timestamp < self.runtime.timestamp() {
            return Err("timestamp goes backwards");
        }
        if block.txs.len() > MAX_BLOCK_TXS {
            return Err("too many transactions");
        }
        if block.txs.iter().map(|tx| bincode::serialized_size(tx).unwrap_or(u64::MAX)).fold(0u64, u64::saturating_add) > MAX_BLOCK_BYTES {
            return Err("too many bytes");
        }
        if h.tx_root != Block::tx_root(&block.txs) {
            return Err("transaction root mismatch");
        }
        if !self.verify_unseen(&block.txs) {
            return Err("contains an invalid signature");
        }
        let ctx = BlockContext { slot: h.height, timestamp: h.timestamp, producer: h.producer };
        let mut rt = self.runtime.clone();
        rt.begin_block(&ctx);
        let mut receipts = Vec::with_capacity(block.txs.len());
        for tx in &block.txs {
            receipts.push(rt.process_verified(&ctx, tx).map_err(|_| "contains a rejected transaction")?);
        }
        if rt.commit_hash() != h.state_hash {
            return Err("state hash mismatch");
        }
        let unseal = rt.seal(&ctx, block.hash());
        Ok((rt, receipts, unseal))
    }

    /// Applies a finalized block: checks its certificate against the current validator set,
    /// executes it (unless it was already executed as a proposal) and persists it.
    pub fn apply_finalized(&mut self, block: Block, cert: Certificate) -> Result<(), ChainError> {
        let height = self.height() + 1;
        let id = block.hash();
        if block.header.height != height || cert.height != height || cert.block != id || !self.signed(&cert) {
            return Err(ChainError::InvalidBlock(height, "invalid commit certificate"));
        }
        let (rt, receipts, unseal) = match self.executed.remove(&id) {
            Some(x) => x,
            None => self.execute(&block).map_err(|why| ChainError::InvalidBlock(height, why))?,
        };
        self.unproven.clear();
        self.commit(block, Some(cert), rt, receipts, unseal)
    }

    /// Appends an executed block whose finality was checked (its certificate, or a descendant's).
    fn commit(&mut self, block: Block, cert: Option<Certificate>, rt: Runtime, receipts: Vec<Receipt>, unseal: Unseal) -> Result<(), ChainError> {
        let height = block.header.height;
        let keep = height % CHECKPOINT == 0 || self.changes_signers(&rt);
        let (kept, tip) = if keep { (cert, None) } else { (None, cert) };
        // Migrating a v0.2 log writes the new one while reading the old: the offset is the new one's.
        let offset = if self.log.is_some() { self.log_len } else { self.replaying.unwrap_or(0) };
        if let Some(log) = &mut self.log {
            let bytes = bincode::serialize(&(&block, &kept)).map_err(io::Error::other)?;
            log.write_all(&(bytes.len() as u32).to_le_bytes())?;
            log.write_all(&bytes)?;
            log.sync_data()?;
            self.log_len += 4 + bytes.len() as u64;
        }
        if let (Some(dir), Some(cert)) = (&self.dir, &tip) {
            // Best effort: without it, a restart serves this block uncertified until the next one.
            let tmp = dir.join("tip.cert.tmp");
            if bincode::serialize(cert).ok().is_some_and(|b| std::fs::write(&tmp, b).is_ok()) {
                let _ = std::fs::rename(&tmp, Self::tip_cert_path(dir));
            }
        }
        self.tip_cert = tip;
        self.runtime = rt;
        self.executed.clear();
        let finalized_ms = wall_ms();
        let included: HashSet<Signature> = receipts.iter().map(|r| r.signature).collect();
        for (index, (tx, receipt)) in block.txs.iter().zip(receipts).enumerate() {
            let sig = receipt.signature;
            for key in &tx.message.account_keys {
                self.by_address.entry(*key).or_default().push(sig);
            }
            let received_ms = self.pending.remove(&sig).map(|p| p.received_ms);
            let record = TxRecord {
                slot: height,
                index: index as u32,
                block_time: block.header.timestamp,
                receipt,
                received_ms,
                finalized_ms,
            };
            self.txs.insert(sig, record);
        }
        self.blocks.push((block, kept));
        self.offsets.push(offset);
        self.unseal = unseal;
        self.last_full = self.blocks.last().is_some_and(|(b, _)| b.txs.len() >= MAX_BLOCK_TXS);
        self.prune_mempool(&included);
        if self.storage.every > 0 && height % self.storage.every == 0 && self.dir.is_some() {
            self.snapshot_tip()?;
        }
        Ok(())
    }

    /// Saves the state after the last block (a multiple of `Storage::every`), then moves the blocks
    /// up to it out of memory: they stay readable in the log, unless `prune` drops them.
    fn snapshot_tip(&mut self) -> Result<(), ChainError> {
        let Some(dir) = self.dir.clone() else { return Ok(()) };
        let height = self.height();
        let files = Self::snapshot_files(&dir);
        // Replaying an old log passes heights already saved: no need to write them again.
        if files.last().is_none_or(|(h, _)| *h < height) {
            let Some((block, _)) = self.blocks.last() else { return Ok(()) };
            let snap = Snapshot { header: block.header.clone(), unseal: self.unseal.clone(), state: self.runtime.snapshot() };
            let sdir = dir.join("snapshots");
            std::fs::create_dir_all(&sdir)?;
            let tmp = sdir.join("next.tmp");
            let mut f = File::create(&tmp)?;
            f.write_all(&snap.encode())?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, sdir.join(format!("{height:012}.snap")))?;
            for (_, old) in Self::snapshot_files(&dir).iter().rev().skip(SNAPSHOTS_KEPT) {
                let _ = std::fs::remove_file(old);
            }
        }
        if !self.blocks.is_empty() && self.log.is_some() || self.replaying.is_some() {
            // Rebase: blocks up to here are read back from the log when asked for.
            if self.archive_from + self.archive.len() as u64 != self.base + 1 {
                self.archive.clear();
                self.archive_from = self.base + 1;
            }
            self.archive.append(&mut self.offsets);
            self.base_hash = self.tip_hash();
            self.base = height;
            self.blocks.clear();
        }
        if self.storage.prune && self.replaying.is_none() {
            if let Some(log) = &mut self.log {
                // The snapshot is on disk: everything before it goes.
                log.set_len(0)?;
                log.sync_all()?;
                self.log_len = 0;
                self.archive.clear();
                self.archive_from = height + 1;
                for (_, old) in Self::snapshot_files(&dir).iter().rev().skip(1) {
                    let _ = std::fs::remove_file(old);
                }
                self.txs.retain(|_, r| r.slot > height);
                let txs = &self.txs;
                self.by_address.retain(|_, sigs| {
                    sigs.retain(|s| txs.contains_key(s));
                    !sigs.is_empty()
                });
            }
        }
        Ok(())
    }

    /// Drops from the mempool what was included, what has expired and what the new state would
    /// reject, executing the rest in order as the next block would (skipped while the mempool holds
    /// more than a block: those blocks come anyway and skip what fails).
    fn prune_mempool(&mut self, included: &HashSet<Signature>) {
        if self.mempool.is_empty() {
            self.stale.clear();
            self.left_out.clear();
            return;
        }
        let ctx = self.next_context(self.next_producer());
        let mut rt = (self.mempool.len() <= MAX_BLOCK_TXS).then(|| {
            let mut rt = self.runtime.clone();
            rt.begin_block(&ctx);
            rt
        });
        let mut left = VecDeque::with_capacity(self.mempool.len());
        let mut dropped = Vec::new();
        for tx in std::mem::take(&mut self.mempool) {
            let sig = tx.signatures[0];
            if included.contains(&sig) {
                continue;
            }
            let verdict = if !self.runtime.is_recent_blockhash(&tx.message.recent_blockhash) {
                Err(TxError::BlockhashNotFound)
            } else {
                rt.as_mut().map_or(Ok(()), |rt| rt.process_verified(&ctx, &tx).map(|_| ()))
            };
            match verdict {
                Ok(()) => left.push_back(tx),
                Err(why) => dropped.push((sig, why)),
            }
        }
        for (sig, why) in dropped {
            self.pending.remove(&sig);
            self.record_dropped(sig, why);
        }
        let now_left: HashSet<Signature> = left.iter().map(|tx| tx.signatures[0]).collect();
        self.stale = now_left.intersection(&self.left_out).copied().collect();
        self.left_out = now_left;
        self.mempool = left;
    }

    /// The encoded snapshot of `height` this node keeps, if any, to send to a peer.
    pub fn snapshot_bytes(&self, height: u64) -> Option<Vec<u8>> {
        let dir = self.dir.as_ref()?;
        std::fs::read(dir.join("snapshots").join(format!("{height:012}.snap"))).ok()
    }

    /// Starts a fresh chain from a peer's snapshot of the block whose hash is `trusted` (obtained
    /// out of band, as for any checkpoint sync): the state must hash, unsealed, to that block's
    /// state hash. The blocks after it then sync as usual, certified by the validators it holds.
    pub fn install_snapshot(&mut self, bytes: &[u8], trusted: Hash) -> Result<(), ChainError> {
        let snap = Snapshot::decode(bytes).ok_or(ChainError::InvalidBlock(0, "unreadable snapshot"))?;
        let h = snap.header.height;
        if self.height() != 0 {
            return Err(ChainError::InvalidBlock(h, "the chain already has blocks"));
        }
        if snap.block_hash() != trusted {
            return Err(ChainError::InvalidBlock(h, "not the trusted block"));
        }
        let rt = snap.restore(&self.genesis).map_err(|why| ChainError::InvalidBlock(h, why))?;
        if let Some(dir) = &self.dir {
            let sdir = dir.join("snapshots");
            std::fs::create_dir_all(&sdir)?;
            let tmp = sdir.join("next.tmp");
            std::fs::write(&tmp, bytes)?;
            std::fs::rename(&tmp, sdir.join(format!("{h:012}.snap")))?;
        }
        self.start_from(&snap, rt);
        self.unproven.clear();
        self.executed.clear();
        self.prune_mempool(&HashSet::new());
        Ok(())
    }

    /// A finalized block received from a peer while catching up, with its certificate if the peer
    /// keeps one. A block without one waits for a certified descendant (at the latest the next
    /// checkpoint), which certifies it through the parent hashes; they are then executed in order,
    /// and refused if the validator set changes before the certified block (such a change keeps
    /// its certificate). `Ok(true)`: the chain advanced.
    pub fn apply_synced(&mut self, block: Block, cert: Option<Certificate>) -> Result<bool, ChainError> {
        let h = block.header.height;
        let Some(at) = h.checked_sub(self.height() + 1).map(|i| i as usize) else {
            return Ok(false); // already final
        };
        if at > self.unproven.len() || (cert.is_none() && self.unproven.get(at).is_some_and(|b| b.hash() == block.hash())) {
            return Ok(false); // a gap, or already waiting
        }
        // A different block at a waiting height replaces it and what followed it.
        self.unproven.truncate(at);
        let parent = self.unproven.last().map_or_else(|| self.tip_hash(), Block::hash);
        if block.header.parent != parent {
            self.unproven.clear();
            return Err(ChainError::InvalidBlock(h, "wrong parent"));
        }
        let Some(cert) = cert else {
            if h % CHECKPOINT == 0 {
                self.unproven.clear();
                return Err(ChainError::InvalidBlock(h, "checkpoint without its certificate"));
            }
            self.unproven.push(block);
            return Ok(false);
        };
        let waiting = std::mem::take(&mut self.unproven);
        if cert.height != h || cert.block != block.hash() || !self.signed(&cert) {
            return Err(ChainError::InvalidBlock(h, "invalid commit certificate"));
        }
        for b in waiting {
            let bh = b.header.height;
            let (rt, receipts, unseal) = self.execute(&b).map_err(|why| ChainError::InvalidBlock(bh, why))?;
            if self.changes_signers(&rt) {
                return Err(ChainError::InvalidBlock(bh, "validator set changes without a certificate"));
            }
            self.commit(b, None, rt, receipts, unseal)?;
        }
        let (rt, receipts, unseal) = self.execute(&block).map_err(|why| ChainError::InvalidBlock(h, why))?;
        self.commit(block, Some(cert), rt, receipts, unseal)?;
        Ok(true)
    }
}

impl App for Chain {
    fn build(&mut self, height: u64) -> Block {
        debug_assert_eq!(height, self.height() + 1);
        let ctx = self.next_context(self.me);
        let mut rt = self.runtime.clone();
        rt.begin_block(&ctx);
        let mut txs = Vec::new();
        let mut receipts = Vec::new();
        let mut bytes = 0;
        for tx in &self.mempool {
            if txs.len() == MAX_BLOCK_TXS {
                break;
            }
            let size = tx.signatures.first().and_then(|s| self.pending.get(s)).map_or_else(
                || bincode::serialized_size(tx).unwrap_or(u64::MAX),
                |p| p.size,
            );
            if bytes + size > MAX_BLOCK_BYTES {
                continue;
            }
            // Mempool transactions had their ed25519 signatures verified on admission.
            if let Ok(r) = rt.process_verified(&ctx, tx) {
                txs.push(tx.clone());
                receipts.push(r);
                bytes += size;
            }
        }
        let header = BlockHeader {
            height,
            parent: self.tip_hash(),
            timestamp: ctx.timestamp,
            producer: self.me,
            tx_root: Block::tx_root(&txs),
            state_hash: rt.commit_hash(),
        };
        let block = Block { header, txs };
        let unseal = rt.seal(&ctx, block.hash());
        self.executed.insert(block.hash(), (rt, receipts, unseal));
        block
    }

    fn validate(&mut self, height: u64, block: &Block) -> bool {
        if height != self.height() + 1 || block.header.timestamp > self.now() + MAX_CLOCK_DRIFT {
            return false;
        }
        let id = block.hash();
        if self.executed.contains_key(&id) {
            return true;
        }
        match self.execute(block) {
            Ok(x) => {
                self.executed.insert(id, x);
                true
            }
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use btcf_runtime::instruction as ix;
    use btcf_runtime::{Keypair, Signer};

    #[test]
    fn a_checked_transaction_does_not_vouch_for_a_forged_copy() {
        let (alice, bob) = (Keypair::new(), Keypair::new());
        let good = Transaction::new_signed_with_payer(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), 5)], Some(&alice.pubkey()), &[&alice], Hash::default());
        let mut forged = good.clone();
        let mut sig: [u8; 64] = forged.signatures[0].into();
        sig[0] ^= 1;
        forged.signatures[0] = sig.into();
        let checked = Checked::default();
        assert_eq!(checked.verify_each(&[&good, &forged]), [true, false]);
        assert_eq!(checked.verify_each(&[&forged, &good]), [false, true], "a failure is not remembered as a success");
    }

    #[test]
    fn mempool_lookup_returns_admitted_transactions_and_drops_committed() {
        let v = Keypair::new_from_array([1; 32]);
        let genesis = Genesis {
            genesis_ts: 995,
            params: Default::default(),
            validators: vec![v.pubkey()],
            fee_per_signature: 5,
            pq_keys: Vec::new(),
            bitcoin_keys: Vec::new(),
        };
        let mut chain = Chain::new(genesis, v.pubkey(), Box::new(|| 1_000)).unwrap();
        let (alice, bob) = (Keypair::new_from_array([2; 32]), Keypair::new_from_array([3; 32]));
        let bh = chain.tip_hash();
        let tx1 = Transaction::new_signed_with_payer(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), 5)], Some(&alice.pubkey()), &[&alice], bh);
        let tx2 = Transaction::new_signed_with_payer(&[ix::transfer(&bob.pubkey(), &alice.pubkey(), 7)], Some(&bob.pubkey()), &[&bob], bh);
        let sig1 = chain.admit(tx1.clone(), false, false).unwrap();
        let sig2 = chain.admit(tx2.clone(), false, false).unwrap();
        let missing = Signature::from([99u8; 64]);
        assert_eq!(chain.mempool_lookup(&[sig2, missing, sig1]), vec![Some(tx2), None, Some(tx1)]);
    }
}
