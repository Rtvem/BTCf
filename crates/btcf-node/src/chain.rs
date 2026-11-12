//! The replicated application behind consensus: the runtime state after the last finalized block,
//! the finalized blocks, the mempool and the append-only block log.
//!
//! A certified block makes all its ancestors final through the parent hashes, so a commit
//! certificate (about 10 KB with ML-DSA) is kept only at checkpoints, where the validator set
//! changes, and for the last block: an idle chain grows by a header per block instead.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use btcf_runtime::{BlockContext, Genesis, Hash, Pubkey, Receipt, Runtime, Signature, Transaction, TxError};
use sha2::{Digest, Sha256};

use crate::consensus::App;
use crate::types::{Block, BlockHeader, Certificate, PqKeys};

/// Transactions per block, at most.
pub const MAX_BLOCK_TXS: usize = 2_000;
/// Transactions waiting in the mempool, at most.
pub const MAX_MEMPOOL: usize = 20_000;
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

/// A mempool transaction: when it arrived, and a digest of its bytes (whose signatures were verified).
struct Pending {
    received_ms: u64,
    digest: [u8; 32],
}

fn digest(tx: &Transaction) -> [u8; 32] {
    Sha256::digest(bincode::serialize(tx).expect("a transaction always encodes")).into()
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
    /// Finalized blocks, with their certificate where one is kept (see the module documentation).
    blocks: Vec<(Block, Option<Certificate>)>,
    /// Certificate of the last block when it is not kept with it.
    tip_cert: Option<Certificate>,
    /// Blocks received while catching up without a certificate, waiting for a certified descendant.
    unproven: Vec<Block>,
    txs: HashMap<Signature, TxRecord>,
    by_address: HashMap<Pubkey, Vec<Signature>>,
    mempool: VecDeque<Transaction>,
    pending: HashMap<Signature, Pending>,
    /// Blocks already executed at the next height (proposals), by hash.
    executed: HashMap<Hash, (Runtime, Vec<Receipt>)>,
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
    dir: Option<PathBuf>,
}

impl Chain {
    /// A chain in memory only.
    pub fn new(genesis: Genesis, me: Pubkey, clock: Clock) -> Result<Self, ChainError> {
        let runtime = Runtime::new(&genesis).map_err(ChainError::Genesis)?;
        Ok(Self {
            chain_id: genesis.hash(),
            genesis,
            runtime,
            blocks: Vec::new(),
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
            dir: None,
        })
    }

    /// A chain persisted in `dir` (`genesis.json`, `chain.log`, `tip.cert`): stored blocks are
    /// verified and replayed; an incomplete last record (crash while writing) is truncated. A v0.2
    /// `blocks.log` (a certificate per block) is rewritten in the current format, then removed.
    pub fn open(genesis: Genesis, me: Pubkey, clock: Clock, dir: &Path) -> Result<Self, ChainError> {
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
        let path = Self::log_path(dir);
        let old = dir.join("blocks.log");
        if old.exists() {
            // An interrupted migration left a partial new log: start it over.
            chain.log = Some(File::create(&path)?);
            chain.dir = Some(dir.to_path_buf());
            chain.replay(&old, false)?;
            std::fs::remove_file(&old)?;
            return Ok(chain);
        }
        let good = if path.exists() { chain.replay(&path, true)? } else { 0 };
        let log = OpenOptions::new().create(true).append(true).open(&path)?;
        log.set_len(good)?;
        chain.log = Some(log);
        chain.dir = Some(dir.to_path_buf());
        // The last block's certificate, unless the log keeps it (best effort: written after it).
        if chain.blocks.last().is_some_and(|(_, c)| c.is_none()) {
            let tip = std::fs::read(Self::tip_cert_path(dir)).ok().and_then(|b| bincode::deserialize::<Certificate>(&b).ok());
            // Not a checkpoint nor a set change: the validators that certified it are the current ones.
            chain.tip_cert = tip.filter(|c| c.height == chain.height() && c.block == chain.tip_hash() && chain.signed(c));
        }
        Ok(chain)
    }

    /// Replays a block log, `current` format or v0.2; returns the length of its complete records.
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
            if len > MAX_RECORD {
                break;
            }
            record.resize(len, 0);
            if file.read_exact(&mut record).is_err() {
                break;
            }
            let decoded = if current {
                bincode::deserialize::<(Block, Option<Certificate>)>(&record)
            } else {
                bincode::deserialize::<(Block, Certificate)>(&record).map(|(b, c)| (b, Some(c)))
            };
            let (block, cert) = decoded.map_err(|_| ChainError::InvalidBlock(self.height() + 1, "undecodable record"))?;
            match cert {
                Some(cert) => self.apply_finalized(block, cert)?,
                // Written by this node once a certificate of it or of a descendant was checked.
                None => {
                    let h = block.header.height;
                    let (rt, receipts) = self.execute(&block).map_err(|why| ChainError::InvalidBlock(h, why))?;
                    self.commit(block, None, rt, receipts)?;
                }
            }
            at += 4 + len as u64;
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
        self.blocks.len() as u64
    }

    pub fn tip_hash(&self) -> Hash {
        self.blocks.last().map_or(self.chain_id, |(b, _)| b.hash())
    }

    /// A finalized block, with its certificate if one is kept (always for the last block, except
    /// after a restart that lost it).
    pub fn block(&self, height: u64) -> Option<(&Block, Option<&Certificate>)> {
        let (block, cert) = self.blocks.get(height.checked_sub(1)? as usize)?;
        let tip = if height == self.height() { self.tip_cert.as_ref() } else { None };
        Some((block, cert.as_ref().or(tip)))
    }

    pub fn tx(&self, sig: &Signature) -> Option<&TxRecord> {
        self.txs.get(sig)
    }

    pub fn transaction(&self, record: &TxRecord) -> &Transaction {
        &self.blocks[record.slot as usize - 1].0.txs[record.index as usize]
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
            self.runtime.simulate(&ctx, &tx)?;
        } else if tx.verify().is_err() {
            return Err(TxError::InvalidSignature);
        } else if !self.runtime.is_recent_blockhash(&tx.message.recent_blockhash) {
            return Err(TxError::BlockhashNotFound);
        }
        // Its ed25519 signatures are verified: blocks carrying these very bytes skip that.
        self.pending.insert(sig, Pending { received_ms: wall_ms(), digest: digest(&tx) });
        self.dropped.remove(&sig);
        self.mempool.push_back(tx);
        Ok(sig)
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
        if unseen.len() < PARALLEL_VERIFY_FROM {
            return unseen.iter().all(|tx| tx.verify().is_ok());
        }
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).clamp(1, 8);
        std::thread::scope(|s| {
            let parts: Vec<_> = unseen
                .chunks(unseen.len().div_ceil(threads))
                .map(|part| s.spawn(move || part.iter().all(|tx| tx.verify().is_ok())))
                .collect();
            parts.into_iter().all(|p| p.join().unwrap_or(false))
        })
    }

    fn execute(&self, block: &Block) -> Result<(Runtime, Vec<Receipt>), &'static str> {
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
        if rt.state_hash() != h.state_hash {
            return Err("state hash mismatch");
        }
        rt.seal(&ctx, block.hash());
        Ok((rt, receipts))
    }

    /// Applies a finalized block: checks its certificate against the current validator set,
    /// executes it (unless it was already executed as a proposal) and persists it.
    pub fn apply_finalized(&mut self, block: Block, cert: Certificate) -> Result<(), ChainError> {
        let height = self.height() + 1;
        let id = block.hash();
        if block.header.height != height || cert.height != height || cert.block != id || !self.signed(&cert) {
            return Err(ChainError::InvalidBlock(height, "invalid commit certificate"));
        }
        let (rt, receipts) = match self.executed.remove(&id) {
            Some(x) => x,
            None => self.execute(&block).map_err(|why| ChainError::InvalidBlock(height, why))?,
        };
        self.unproven.clear();
        self.commit(block, Some(cert), rt, receipts)
    }

    /// Appends an executed block whose finality was checked (its certificate, or a descendant's).
    fn commit(&mut self, block: Block, cert: Option<Certificate>, rt: Runtime, receipts: Vec<Receipt>) -> Result<(), ChainError> {
        let height = block.header.height;
        let keep = height % CHECKPOINT == 0 || self.changes_signers(&rt);
        let (kept, tip) = if keep { (cert, None) } else { (None, cert) };
        if let Some(log) = &mut self.log {
            let bytes = bincode::serialize(&(&block, &kept)).map_err(io::Error::other)?;
            log.write_all(&(bytes.len() as u32).to_le_bytes())?;
            log.write_all(&bytes)?;
            log.sync_data()?;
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
        self.last_full = self.blocks.last().is_some_and(|(b, _)| b.txs.len() >= MAX_BLOCK_TXS);
        self.prune_mempool(&included);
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
            let (rt, receipts) = self.execute(&b).map_err(|why| ChainError::InvalidBlock(bh, why))?;
            if self.changes_signers(&rt) {
                return Err(ChainError::InvalidBlock(bh, "validator set changes without a certificate"));
            }
            self.commit(b, None, rt, receipts)?;
        }
        let (rt, receipts) = self.execute(&block).map_err(|why| ChainError::InvalidBlock(h, why))?;
        self.commit(block, Some(cert), rt, receipts)?;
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
        for tx in &self.mempool {
            if txs.len() == MAX_BLOCK_TXS {
                break;
            }
            // Mempool transactions had their ed25519 signatures verified on admission.
            if let Ok(r) = rt.process_verified(&ctx, tx) {
                txs.push(tx.clone());
                receipts.push(r);
            }
        }
        let header = BlockHeader {
            height,
            parent: self.tip_hash(),
            timestamp: ctx.timestamp,
            producer: self.me,
            tx_root: Block::tx_root(&txs),
            state_hash: rt.state_hash(),
        };
        let block = Block { header, txs };
        rt.seal(&ctx, block.hash());
        self.executed.insert(block.hash(), (rt, receipts));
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
