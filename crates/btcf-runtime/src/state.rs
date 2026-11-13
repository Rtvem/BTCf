//! The two parts of the state that grow with use, stored so that copying the state and hashing
//! it cost what a block changes, not what the chain holds.
//!
//! - [`Accounts`]: 4 096 buckets by the first 12 bits of the address, each shared until written
//!   (a copy of the state shares them all), each in 16 parts whose digests are kept until written.
//! - [`Recent`]: the recent block hashes with the signatures processed under each, the entries
//!   shared and digested the same way.
//!
//! Addresses can be chosen to fill one bucket. That only takes away the saving: such a bucket is
//! copied and hashed once per block, as the whole map was before.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use solana_hash::Hash;
use solana_pubkey::Pubkey;
use solana_signature::Signature;

use crate::Account;

/// Shared buckets: a copy of the state costs one pointer per bucket.
const BUCKETS: usize = 1 << 12;
/// Digested parts of a bucket: a write costs hashing one part (1/65 536 of the accounts).
const PARTS: usize = 16;

type Digest32 = [u8; 32];

/// Bucket and part of an address: its first 12 bits, then the next 4.
fn place(key: &Pubkey) -> (usize, usize) {
    let b = key.as_ref();
    let v = (b[0] as usize) << 8 | b[1] as usize;
    (v / PARTS, v % PARTS)
}

fn digest_of<'a>(parts: impl Iterator<Item = &'a Digest32>) -> Digest32 {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

#[derive(Clone)]
struct Bucket {
    map: BTreeMap<Pubkey, Account>,
    /// Digest of each part's accounts, valid unless the part is dirty.
    parts: [Digest32; PARTS],
}

impl Bucket {
    fn part_digest(&self, bucket: usize, part: usize) -> Digest32 {
        let prefix = ((bucket * PARTS + part) as u16).to_be_bytes();
        let (mut lo, mut hi) = ([0u8; 32], [0xffu8; 32]);
        lo[..2].copy_from_slice(&prefix);
        hi[..2].copy_from_slice(&prefix);
        let mut h = Sha256::new();
        for (k, a) in self.map.range(Pubkey::new_from_array(lo)..=Pubkey::new_from_array(hi)) {
            h.update(k.as_ref());
            h.update(a.btcf.to_le_bytes());
            h.update(a.sbtcf.to_le_bytes());
        }
        h.finalize().into()
    }

    fn digest(&self) -> Digest32 {
        digest_of(self.parts.iter())
    }
}

/// Balances of every account holding something.
#[derive(Clone)]
pub struct Accounts {
    buckets: Vec<Arc<Bucket>>,
    /// Digest of every bucket, valid unless one of its parts is dirty.
    digests: Arc<Vec<Digest32>>,
    /// Parts (bucket * PARTS + part) written since the digests were last brought up to date.
    dirty: BTreeSet<u16>,
    len: usize,
}

impl Default for Accounts {
    fn default() -> Self {
        let none: Digest32 = Sha256::digest(b"").into();
        let empty = Arc::new(Bucket { map: BTreeMap::new(), parts: [none; PARTS] });
        let d = empty.digest();
        Self { buckets: vec![empty; BUCKETS], digests: Arc::new(vec![d; BUCKETS]), dirty: BTreeSet::new(), len: 0 }
    }
}

impl Accounts {
    /// A stand-in holding nothing, allocated for nothing, while the real map is set aside
    /// (`Runtime::light_copy`). Not to be used otherwise.
    pub(crate) fn placeholder() -> Self {
        Self { buckets: Vec::new(), digests: Arc::default(), dirty: BTreeSet::new(), len: 0 }
    }

    pub fn get(&self, key: &Pubkey) -> Option<&Account> {
        self.buckets[place(key).0].map.get(key)
    }

    pub fn contains_key(&self, key: &Pubkey) -> bool {
        self.get(key).is_some()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// In address order.
    pub fn iter(&self) -> impl Iterator<Item = (&Pubkey, &Account)> {
        self.buckets.iter().flat_map(|b| b.map.iter())
    }

    pub fn values(&self) -> impl Iterator<Item = &Account> {
        self.iter().map(|(_, a)| a)
    }

    pub(crate) fn insert(&mut self, key: Pubkey, a: Account) -> Option<Account> {
        let (b, p) = place(&key);
        self.dirty.insert((b * PARTS + p) as u16);
        let prev = Arc::make_mut(&mut self.buckets[b]).map.insert(key, a);
        self.len += prev.is_none() as usize;
        prev
    }

    pub(crate) fn remove(&mut self, key: &Pubkey) -> Option<Account> {
        let (b, p) = place(key);
        if !self.buckets[b].map.contains_key(key) {
            return None;
        }
        self.dirty.insert((b * PARTS + p) as u16);
        self.len -= 1;
        Arc::make_mut(&mut self.buckets[b]).map.remove(key)
    }

    fn from_map(map: BTreeMap<Pubkey, Account>) -> Self {
        let mut out = Self::default();
        for (k, a) in map {
            out.insert(k, a);
        }
        out.fold();
        out
    }

    /// The dirty parts, by bucket.
    fn dirty_buckets(&self) -> BTreeMap<usize, Vec<usize>> {
        let mut by: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for &d in &self.dirty {
            by.entry(d as usize / PARTS).or_default().push(d as usize % PARTS);
        }
        by
    }

    /// Commitment to every balance (what [`Accounts::fold`] would return), without updating the
    /// kept digests.
    pub fn root(&self) -> Digest32 {
        let mut digests: Vec<Digest32> = self.digests.to_vec();
        for (b, parts) in self.dirty_buckets() {
            let mut bucket = self.buckets[b].parts;
            for p in parts {
                bucket[p] = self.buckets[b].part_digest(b, p);
            }
            digests[b] = digest_of(bucket.iter());
        }
        digest_of(digests.iter())
    }

    /// The same commitment, keeping the new digests: only the parts written since are hashed again.
    pub fn fold(&mut self) -> Digest32 {
        if !self.dirty.is_empty() {
            let dirty = self.dirty_buckets();
            let digests = Arc::make_mut(&mut self.digests);
            for (b, parts) in dirty {
                // Usually owned already: it was written since the last fold.
                let bucket = Arc::make_mut(&mut self.buckets[b]);
                for p in parts {
                    bucket.parts[p] = bucket.part_digest(b, p);
                }
                digests[b] = bucket.digest();
            }
            self.dirty.clear();
        }
        digest_of(self.digests.iter())
    }
}

/// Contents only: the digests are derived from them.
impl PartialEq for Accounts {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.iter().eq(other.iter())
    }
}

impl Eq for Accounts {}

impl fmt::Debug for Accounts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

/// Encoded as the address-ordered map it is (the bytes of a `BTreeMap`).
impl Serialize for Accounts {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut m = s.serialize_map(Some(self.len))?;
        for (k, a) in self.iter() {
            m.serialize_entry(k, a)?;
        }
        m.end()
    }
}

impl<'de> Deserialize<'de> for Accounts {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self::from_map(BTreeMap::deserialize(d)?))
    }
}

/// The recent block hashes, oldest first, with the signatures processed under each. A
/// transaction names its block hash, so its signature can only be under that one.
#[derive(Clone)]
pub struct Recent {
    entries: VecDeque<(Hash, Arc<Vec<Signature>>)>,
    /// The same signatures as sets, for the replay check.
    sets: VecDeque<Arc<HashSet<Signature>>>,
    /// Digest of every entry's signatures, `None` once written to.
    digests: VecDeque<Option<Digest32>>,
}

fn sigs_digest(sigs: &[Signature]) -> Digest32 {
    let mut h = Sha256::new();
    for s in sigs {
        h.update(s.as_ref());
    }
    h.finalize().into()
}

impl Recent {
    pub fn new(first: Hash) -> Self {
        Self::from_entries(VecDeque::from([(first, Arc::new(Vec::new()))])).expect("one empty entry")
    }

    /// `None` if an entry lists a signature twice.
    fn from_entries(entries: VecDeque<(Hash, Arc<Vec<Signature>>)>) -> Option<Self> {
        let sets: VecDeque<Arc<HashSet<Signature>>> = entries.iter().map(|(_, s)| Arc::new(s.iter().copied().collect())).collect();
        if entries.iter().zip(&sets).any(|((_, s), set)| s.len() != set.len()) {
            return None;
        }
        let digests = entries.iter().map(|_| None).collect();
        Some(Self { entries, sets, digests })
    }

    pub(crate) fn placeholder() -> Self {
        Self { entries: VecDeque::new(), sets: VecDeque::new(), digests: VecDeque::new() }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn latest(&self) -> Hash {
        self.entries.back().expect("never empty").0
    }

    pub fn position(&self, hash: &Hash) -> Option<usize> {
        self.entries.iter().position(|(h, _)| h == hash)
    }

    pub fn is_processed(&self, at: usize, sig: &Signature) -> bool {
        self.sets[at].contains(sig)
    }

    pub(crate) fn record(&mut self, at: usize, sig: Signature) {
        Arc::make_mut(&mut self.entries[at].1).push(sig);
        Arc::make_mut(&mut self.sets[at]).insert(sig);
        self.digests[at] = None;
    }

    /// Adds the newest block hash and drops the oldest beyond `max`, returned oldest first.
    pub(crate) fn push(&mut self, hash: Hash, max: usize) -> Vec<(Hash, Vec<Signature>)> {
        self.entries.push_back((hash, Arc::new(Vec::new())));
        self.sets.push_back(Arc::default());
        self.digests.push_back(None);
        let mut dropped = Vec::new();
        while self.entries.len() > max {
            let (h, sigs) = self.entries.pop_front().expect("longer than max");
            self.sets.pop_front();
            self.digests.pop_front();
            dropped.push((h, Arc::unwrap_or_clone(sigs)));
        }
        dropped
    }

    /// Undoes [`Recent::push`] of `hash` that dropped `dropped`; `None` if it was not the last,
    /// or if signatures were processed under it since.
    pub(crate) fn unpush(&self, hash: &Hash, dropped: &[(Hash, Vec<Signature>)]) -> Option<Self> {
        let mut entries = self.entries.clone();
        let (last, sigs) = entries.pop_back()?;
        if last != *hash || !sigs.is_empty() {
            return None;
        }
        for (h, sigs) in dropped.iter().rev() {
            entries.push_front((*h, Arc::new(sigs.clone())));
        }
        Self::from_entries(entries)
    }

    /// Commitment to every entry, using the kept digests where valid.
    pub fn root(&self) -> Digest32 {
        let mut h = Sha256::new();
        for ((hash, sigs), d) in self.entries.iter().zip(&self.digests) {
            h.update(hash.as_ref());
            h.update((sigs.len() as u64).to_le_bytes());
            h.update(d.unwrap_or_else(|| sigs_digest(sigs)));
        }
        h.update((self.entries.len() as u64).to_le_bytes());
        h.finalize().into()
    }

    /// The same, keeping the digests of the entries written since.
    pub fn fold(&mut self) -> Digest32 {
        for ((_, sigs), d) in self.entries.iter().zip(self.digests.iter_mut()) {
            if d.is_none() {
                *d = Some(sigs_digest(sigs));
            }
        }
        self.root()
    }
}

impl PartialEq for Recent {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

impl Eq for Recent {}

impl fmt::Debug for Recent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.entries.iter()).finish()
    }
}

/// Encoded as the list of `(block hash, signatures)` it is.
impl Serialize for Recent {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.entries.serialize(s)
    }
}

impl<'de> Deserialize<'de> for Recent {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let entries = VecDeque::<(Hash, Arc<Vec<Signature>>)>::deserialize(d)?;
        Self::from_entries(entries).ok_or_else(|| serde::de::Error::custom("a signature listed twice under one block hash"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b0: u8, b1: u8, rest: u8) -> Pubkey {
        let mut k = [rest; 32];
        k[0] = b0;
        k[1] = b1;
        Pubkey::new_from_array(k)
    }

    #[test]
    fn the_kept_digests_give_the_hash_of_the_contents() {
        let mut a = Accounts::default();
        let empty = a.root();
        assert_eq!(a.fold(), empty);
        for i in 0..2_000u32 {
            let b = i.to_le_bytes();
            a.insert(key(b[0], b[1], b[2]), Account { btcf: i as u64 + 1, sbtcf: 0 });
        }
        let full = a.root();
        assert_eq!(a.fold(), full);
        assert_ne!(full, empty);
        let copy = a.clone();
        a.insert(key(7, 200, 9), Account { btcf: 5, sbtcf: 5 });
        assert_ne!(a.root(), full);
        a.remove(&key(7, 200, 9));
        assert_eq!(a.root(), full, "written then restored: the same commitment");
        assert_eq!(a, copy);
        // Rebuilt from its encoding: the same map, the same bytes, the same commitment.
        let bytes = bincode::serialize(&a).unwrap();
        let back: Accounts = bincode::deserialize(&bytes).unwrap();
        assert_eq!(back, a);
        assert_eq!(back.root(), full);
        let as_map: BTreeMap<Pubkey, Account> = a.iter().map(|(k, v)| (*k, *v)).collect();
        assert_eq!(bincode::serialize(&as_map).unwrap(), bytes);
        assert_eq!(a.len(), 2_000);
    }

    #[test]
    fn recent_signatures_are_checked_under_their_block_hash() {
        let h = |b| Hash::new_from_array([b; 32]);
        let s = |b| Signature::from([b; 64]);
        let mut r = Recent::new(h(0));
        r.record(0, s(1));
        let before = r.root();
        assert_eq!(r.fold(), before);
        let copy = r.clone();
        r.record(0, s(2));
        assert!(r.is_processed(0, &s(2)) && !copy.is_processed(0, &s(2)), "a copy does not see later writes");
        let dropped = r.push(h(1), 1);
        assert_eq!(dropped, vec![(h(0), vec![s(1), s(2)])]);
        assert_eq!(r.latest(), h(1));
        let back = r.unpush(&h(1), &dropped).unwrap();
        assert!(back.is_processed(0, &s(1)));
        assert!(r.unpush(&h(9), &dropped).is_none());
        let bytes = bincode::serialize(&back).unwrap();
        let twice = bincode::serialize(&VecDeque::from([(h(0), vec![s(1), s(1)])])).unwrap();
        assert!(bincode::deserialize::<Recent>(&twice).is_err());
        assert_eq!(bincode::deserialize::<Recent>(&bytes).unwrap(), back);
    }
}
