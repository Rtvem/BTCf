//! Single-writer observer. Store on a Linux filesystem with durable rename/fsync.
use crate::rpc::ChainSource;
use crate::{err, Result};
use bitcoin::{BlockHash, OutPoint, ScriptBuf};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WatchConfig {
    pub confirmations: u64,
    pub minimum_sats: u64,
    pub scripts: BTreeMap<ScriptBuf, [u8; 32]>,
    /// First Bitcoin block read (on Signet, a height just before the federation's genesis).
    #[serde(default)]
    pub start_height: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Deposit {
    pub outpoint: OutPoint,
    pub recipient: [u8; 32],
    pub sats: u64,
    pub height: u64,
    pub block: BlockHash,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Event {
    Confirmed(Deposit),
    ReorgAlert(Deposit),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DepositStatus {
    Seen { confirmations: u64 },
    Confirmed { confirmations: u64 },
}
#[derive(Clone, Serialize, Deserialize, PartialEq)]
struct State {
    version: u32,
    config: WatchConfig,
    hashes: Vec<BlockHash>,
    seen: BTreeMap<String, Deposit>,
    reported: BTreeSet<String>,
    alerted: BTreeSet<String>,
    journal: Vec<Event>,
}
pub struct DepositWatcher {
    path: PathBuf,
    state: State,
    _lock: File,
}
impl DepositWatcher {
    pub fn open(path: impl AsRef<Path>, config: WatchConfig) -> Result<Self> {
        if config.confirmations == 0 || config.minimum_sats == 0 || config.scripts.is_empty() {
            return Err(err("invalid watcher configuration"));
        }
        let path = path.as_ref().to_owned();
        if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(p)?;
        }
        // flock is released by the kernel even after SIGKILL; stale lockfiles are harmless.
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path.with_extension("lock"))?;
        lock.try_lock()?;
        let state = if path.exists() {
            let s: State = serde_json::from_reader(File::open(&path)?)?;
            if s.version != 1 || s.config != config {
                return Err(err("watcher version/config mismatch"));
            }
            s
        } else {
            State {
                version: 1,
                config,
                hashes: vec![],
                seen: BTreeMap::new(),
                reported: BTreeSet::new(),
                alerted: BTreeSet::new(),
                journal: vec![],
            }
        };
        Ok(Self {
            path,
            state,
            _lock: lock,
        })
    }
    pub fn deposits(&self) -> impl Iterator<Item = &Deposit> {
        self.state.seen.values()
    }
    pub fn status(&self, outpoint: OutPoint) -> Option<DepositStatus> {
        let deposit = self.state.seen.get(&outpoint.to_string())?;
        let confirmations = self.state.config.start_height + self.state.hashes.len() as u64 - deposit.height;
        Some(if confirmations >= self.state.config.confirmations {
            DepositStatus::Confirmed { confirmations }
        } else {
            DepositStatus::Seen { confirmations }
        })
    }
    /// Durable audit journal includes committed events lost at the return-to-caller boundary.
    pub fn journal(&self) -> &[Event] {
        &self.state.journal
    }
    /// Atomic state commit precedes returning events: at-most-once emission, not exactly-once delivery.
    /// Reconcile journal with on-chain receipt IDs after a crash; never blindly attest a replay.
    pub fn poll(&mut self, chain: &impl ChainSource) -> Result<Vec<Event>> {
        let height = chain.height()?;
        let start = self.state.config.start_height;
        if height < start {
            return Ok(vec![]);
        }
        let tip = chain.block_hash(height)?;
        let mut next = self.state.clone();
        // `hashes[i]` is block `start + i`. Only the blocks above the last one still on the node's
        // best chain are read: one hash comparison per poll when nothing was reorganised.
        let mut keep = next.hashes.len().min((height - start) as usize + 1);
        while keep > 0 && chain.block_hash(start + keep as u64 - 1)? != next.hashes[keep - 1] {
            keep -= 1;
        }
        let mut hashes = next.hashes[..keep].to_vec();
        let mut seen: BTreeMap<String, Deposit> = next
            .seen
            .iter()
            .filter(|(_, d)| d.height < start + keep as u64)
            .map(|(k, d)| (k.clone(), d.clone()))
            .collect();
        for h in start + keep as u64..=height {
            let hash = chain.block_hash(h)?;
            let block = chain.block(hash)?;
            if block.block_hash() != hash
                || (h > start && block.header.prev_blockhash != hashes[(h - start - 1) as usize])
            {
                return Err(err("inconsistent chain snapshot"));
            }
            hashes.push(hash);
            for tx in &block.txdata {
                let txid = tx.compute_txid();
                // Every reserve script (recipient all zeros): during a rotation, the old and the new one.
                for reserve in next.config.scripts.iter().filter(|(_, recipient)| **recipient == [0u8; 32]) {
                    if let Some(mint) = crate::parse_mint_message(tx, reserve.0) {
                        if mint.sats >= next.config.minimum_sats {
                            let outpoint = OutPoint { txid, vout: mint.vout };
                            seen.insert(
                                outpoint.to_string(),
                                Deposit {
                                    outpoint,
                                    recipient: mint.recipient,
                                    sats: mint.sats,
                                    height: h,
                                    block: hash,
                                },
                            );
                        }
                    }
                }
                for (vout, out) in tx.output.iter().enumerate() {
                    if let Some(recipient) = next.config.scripts.get(&out.script_pubkey) {
                        if *recipient == [0u8; 32] || out.value.to_sat() < next.config.minimum_sats {
                            continue;
                        }
                        let outpoint = OutPoint { txid, vout: u32::try_from(vout)? };
                        seen.insert(
                            outpoint.to_string(),
                            Deposit {
                                outpoint,
                                recipient: *recipient,
                                sats: out.value.to_sat(),
                                height: h,
                                block: hash,
                            },
                        );
                    }
                }
            }
        }
        if chain.height()? != height || chain.block_hash(height)? != tip {
            return Err(err("chain changed during scan; retry"));
        }
        let mut events = vec![];
        for (id, old) in &next.seen {
            let lost_finality = seen
                .get(id)
                .map(|d| d.block != old.block || height - d.height + 1 < next.config.confirmations)
                .unwrap_or(true);
            if next.reported.contains(id) && lost_finality && next.alerted.insert(id.clone()) {
                events.push(Event::ReorgAlert(old.clone()));
            }
        }
        for (id, d) in &seen {
            if height - d.height + 1 >= next.config.confirmations
                && next.reported.insert(id.clone())
            {
                events.push(Event::Confirmed(d.clone()));
            }
        }
        next.hashes = hashes;
        next.seen = seen;
        next.journal.extend(events.clone());
        // No new block: nothing to write (an fsync per poll is costly on some filesystems).
        if next == self.state {
            return Ok(events);
        }
        self.save(&next)?;
        self.state = next;
        Ok(events)
    }
    fn save(&self, state: &State) -> Result<()> {
        let temp = self.path.with_extension("tmp");
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temp)?;
        f.write_all(&serde_json::to_vec(state)?)?;
        f.sync_all()?;
        fs::rename(&temp, &self.path)?;
        File::open(
            self.path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?
        .sync_all()?;
        Ok(())
    }
}
