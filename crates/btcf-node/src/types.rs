//! Blocks, votes, proposals and commit certificates, with their signatures: ed25519, plus ML-DSA-65
//! (FIPS 204) for every validator that has registered a post-quantum key — hybrid, so forging a
//! vote needs to break both schemes.

use std::collections::BTreeMap;
use std::sync::Arc;

use btcf_runtime::pq::{self, PqKeypair};
use btcf_runtime::{Hash, Keypair, Pubkey, Signature, Signer, Transaction};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Registered ML-DSA-65 public keys, by account (the runtime's `pq_keys`).
pub type PqKeys = BTreeMap<Pubkey, Arc<[u8]>>;

/// FIPS 204 context of consensus signatures, distinct from the transactions' one.
const CONSENSUS_CONTEXT: &[u8] = b"btcf-consensus-mldsa65-v1";

/// A validator's signing keys: ed25519 and, once it has one, its ML-DSA-65 key.
pub struct Identity {
    pub key: Keypair,
    pub pq: Option<Arc<PqKeypair>>,
}

impl Identity {
    pub fn new(key: Keypair, pq: Option<PqKeypair>) -> Self {
        Self { key, pq: pq.map(Arc::new) }
    }

    pub fn pubkey(&self) -> Pubkey {
        self.key.pubkey()
    }

    pub fn duplicate(&self) -> Self {
        Self { key: self.key.insecure_clone(), pq: self.pq.clone() }
    }

    fn sign(&self, msg: &[u8]) -> (Signature, Vec<u8>) {
        (self.key.sign_message(msg), self.pq.as_ref().map_or_else(Vec::new, |k| k.sign_in(CONSENSUS_CONTEXT, msg)))
    }
}

impl From<Keypair> for Identity {
    fn from(key: Keypair) -> Self {
        Self { key, pq: None }
    }
}

/// Both signatures of `who` over `msg`: ed25519 always, ML-DSA if `who` has a registered key.
fn hybrid_ok(who: &Pubkey, msg: &[u8], signature: &Signature, pq_signature: &[u8], pq_keys: &PqKeys) -> bool {
    signature.verify(who.as_ref(), msg) && pq_keys.get(who).is_none_or(|k| pq::verify_in(CONSENSUS_CONTEXT, k, msg, pq_signature))
}

fn sha256(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    Hash::new_from_array(h.finalize().into())
}

fn encode<T: Serialize>(x: &T) -> Vec<u8> {
    bincode::serialize(x).expect("in-memory encoding cannot fail")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    /// Height of the block: 1 for the first block after genesis.
    pub height: u64,
    pub parent: Hash,
    /// Unix seconds, non-decreasing along the chain.
    pub timestamp: i64,
    /// Validator that assembled the block; it receives the network fees.
    pub producer: Pubkey,
    /// Hash of the ordered transaction list.
    pub tx_root: Hash,
    /// Runtime state hash after executing the transactions (before the block is sealed into the
    /// recent-blockhash window, which only adds data from this header).
    pub state_hash: Hash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub txs: Vec<Transaction>,
}

impl BlockHeader {
    /// The block's hash: it commits to the transactions through `tx_root`.
    pub fn hash(&self) -> Hash {
        sha256(&[b"btcf-block-v1", &encode(self)])
    }
}

impl Block {
    pub fn hash(&self) -> Hash {
        self.header.hash()
    }

    pub fn tx_root(txs: &[Transaction]) -> Hash {
        let mut h = Sha256::new();
        h.update(b"btcf-txs-v1");
        h.update((txs.len() as u64).to_le_bytes());
        for tx in txs {
            h.update((tx.signatures.len() as u64).to_le_bytes());
            for s in &tx.signatures {
                h.update(s.as_ref());
            }
            h.update(tx.message.hash().as_ref());
        }
        Hash::new_from_array(h.finalize().into())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VoteKind {
    Prevote,
    Precommit,
}

/// A prevote or precommit for a block hash (`None` = nil) at `(height, round)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vote {
    pub chain: Hash,
    pub kind: VoteKind,
    pub height: u64,
    pub round: u32,
    pub block: Option<Hash>,
    pub validator: Pubkey,
    pub signature: Signature,
    /// ML-DSA-65 signature of the same payload; empty for a validator without a registered key.
    pub pq_signature: Vec<u8>,
}

impl Vote {
    fn payload(chain: &Hash, kind: VoteKind, height: u64, round: u32, block: &Option<Hash>) -> Vec<u8> {
        encode(&(b"btcf-vote-v1", chain, kind, height, round, block))
    }

    pub fn new(id: &Identity, chain: Hash, kind: VoteKind, height: u64, round: u32, block: Option<Hash>) -> Self {
        let (signature, pq_signature) = id.sign(&Self::payload(&chain, kind, height, round, &block));
        Self { chain, kind, height, round, block, validator: id.pubkey(), signature, pq_signature }
    }

    pub fn verify(&self, pq_keys: &PqKeys) -> bool {
        let msg = Self::payload(&self.chain, self.kind, self.height, self.round, &self.block);
        hybrid_ok(&self.validator, &msg, &self.signature, &self.pq_signature, pq_keys)
    }
}

/// A block proposal for `(height, round)`; `valid_round` is the round in which the proposer saw
/// the block gather a quorum of prevotes, if any (Tendermint's `validRound`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub chain: Hash,
    pub height: u64,
    pub round: u32,
    pub valid_round: Option<u32>,
    /// Shared, not copied, between the consensus state, the messages re-sent and the decision
    /// (encoded exactly as a plain `Block`).
    pub block: Arc<Block>,
    pub proposer: Pubkey,
    pub signature: Signature,
    pub pq_signature: Vec<u8>,
}

impl Proposal {
    fn payload(chain: &Hash, height: u64, round: u32, valid_round: Option<u32>, block: &Hash) -> Vec<u8> {
        encode(&(b"btcf-proposal-v1", chain, height, round, valid_round, block))
    }

    pub fn new(id: &Identity, chain: Hash, height: u64, round: u32, valid_round: Option<u32>, block: impl Into<Arc<Block>>) -> Self {
        let block = block.into();
        let (signature, pq_signature) = id.sign(&Self::payload(&chain, height, round, valid_round, &block.hash()));
        Self { chain, height, round, valid_round, block, proposer: id.pubkey(), signature, pq_signature }
    }

    pub fn verify(&self, pq_keys: &PqKeys) -> bool {
        let msg = Self::payload(&self.chain, self.height, self.round, self.valid_round, &self.block.hash());
        hybrid_ok(&self.proposer, &msg, &self.signature, &self.pq_signature, pq_keys)
    }

    /// The same proposal with each transaction replaced by its first signature.
    pub fn compact(&self) -> CompactProposal {
        CompactProposal {
            chain: self.chain,
            height: self.height,
            round: self.round,
            valid_round: self.valid_round,
            header: self.block.header.clone(),
            ids: self.block.txs.iter().map(|tx| tx.signatures.first().copied().unwrap_or_default()).collect(),
            proposer: self.proposer,
            signature: self.signature,
            pq_signature: self.pq_signature.clone(),
        }
    }
}

/// A proposal sent without its transactions, which the validators already received from the
/// relay: `ids[i]` is the first signature of transaction `i`. The proposer's signature covers the
/// header, whose `tx_root` commits to the transactions, so a receiver that rebuilds the block from
/// its mempool gets exactly the proposed block or a block that fails `tx_root` (see
/// [`CompactProposal::rebuild`]). Missing transactions are asked from the sender
/// ([`Message::GetBlockTxs`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactProposal {
    pub chain: Hash,
    pub height: u64,
    pub round: u32,
    pub valid_round: Option<u32>,
    pub header: BlockHeader,
    pub ids: Vec<Signature>,
    pub proposer: Pubkey,
    pub signature: Signature,
    pub pq_signature: Vec<u8>,
}

impl CompactProposal {
    pub fn block_hash(&self) -> Hash {
        self.header.hash()
    }

    /// The proposer's signatures, checked before any work on the transactions.
    pub fn verify(&self, pq_keys: &PqKeys) -> bool {
        let msg = Proposal::payload(&self.chain, self.height, self.round, self.valid_round, &self.block_hash());
        hybrid_ok(&self.proposer, &msg, &self.signature, &self.pq_signature, pq_keys)
    }

    /// The full proposal, if `txs` are the transactions the ids name and they match `tx_root`.
    pub fn rebuild(&self, txs: Vec<Transaction>) -> Option<Proposal> {
        if txs.len() != self.ids.len()
            || txs.iter().zip(&self.ids).any(|(tx, id)| tx.signatures.first() != Some(id))
            || Block::tx_root(&txs) != self.header.tx_root
        {
            return None;
        }
        Some(Proposal {
            chain: self.chain,
            height: self.height,
            round: self.round,
            valid_round: self.valid_round,
            block: Arc::new(Block { header: self.header.clone(), txs }),
            proposer: self.proposer,
            signature: self.signature,
            pq_signature: self.pq_signature.clone(),
        })
    }
}

/// One precommit inside a certificate: the validator and its two signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Precommit {
    pub validator: Pubkey,
    pub signature: Signature,
    pub pq_signature: Vec<u8>,
}

/// Precommits of a quorum for one block: proof that the block is final.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    pub height: u64,
    pub round: u32,
    pub block: Hash,
    pub votes: Vec<Precommit>,
}

impl Certificate {
    /// Checks `q = floor(2n/3)+1` distinct valid precommits from `validators` for this block, each
    /// with an ML-DSA signature too when the validator has a registered key.
    pub fn verify(&self, chain: &Hash, validators: &[Pubkey], pq_keys: &PqKeys) -> bool {
        let n = validators.len();
        if n == 0 {
            return false;
        }
        let q = 2 * n / 3 + 1;
        if self.votes.len() < q {
            return false;
        }
        let mut seen = std::collections::HashSet::with_capacity(self.votes.len());
        for p in &self.votes {
            if !validators.contains(&p.validator) || !seen.insert(p.validator) {
                return false;
            }
        }
        let msg = Vote::payload(chain, VoteKind::Precommit, self.height, self.round, &Some(self.block));
        let msg_ref = msg.as_slice();
        let workers = std::thread::available_parallelism().map_or(1, |k| k.get()).min(4);
        if self.votes.len() < 8 || workers <= 1 {
            return self.votes.iter().all(|p| hybrid_ok(&p.validator, msg_ref, &p.signature, &p.pq_signature, pq_keys));
        }
        let chunk_size = self.votes.len().div_ceil(workers);
        std::thread::scope(|s| {
            let handles: Vec<_> = self
                .votes
                .chunks(chunk_size)
                .map(|chunk| s.spawn(move || chunk.iter().all(|p| hybrid_ok(&p.validator, msg_ref, &p.signature, &p.pq_signature, pq_keys))))
                .collect();
            handles.into_iter().all(|h| h.join().unwrap_or(false))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_registered_post_quantum_key_makes_votes_hybrid() {
        let chain = Hash::new_from_array([1; 32]);
        let pq_key = PqKeypair::from_seed([9; 32]);
        let mut keys = PqKeys::new();
        let id = Identity::new(Keypair::new_from_array([3; 32]), Some(PqKeypair::from_seed([9; 32])));
        keys.insert(id.pubkey(), Arc::from(&pq_key.public_key()[..]));
        let block = Some(Hash::new_from_array([2; 32]));

        let v = Vote::new(&id, chain, VoteKind::Precommit, 5, 0, block);
        assert!(v.verify(&keys));
        // Ed25519 alone (an attacker who broke it, or a stripped message) is not enough.
        let classical = Vote::new(&Identity::from(id.key.insecure_clone()), chain, VoteKind::Precommit, 5, 0, block);
        assert!(classical.verify(&PqKeys::new()) && !classical.verify(&keys));
        let mut moved = v.clone();
        moved.round = 1;
        assert!(!moved.verify(&keys), "the ML-DSA signature covers the vote too");
        let mut swapped = v.clone();
        swapped.pq_signature = Vote::new(&id, chain, VoteKind::Prevote, 5, 0, block).pq_signature;
        assert!(!swapped.verify(&keys));

        let cert = |votes: Vec<&Vote>| Certificate {
            height: 5,
            round: 0,
            block: block.unwrap(),
            votes: votes.into_iter().map(|v| Precommit { validator: v.validator, signature: v.signature, pq_signature: v.pq_signature.clone() }).collect(),
        };
        let validators = [id.pubkey()];
        assert!(cert(vec![&v]).verify(&chain, &validators, &keys));
        assert!(!cert(vec![&classical]).verify(&chain, &validators, &keys));
        assert!(!cert(vec![&v, &v]).verify(&chain, &validators, &keys), "no duplicate voter");

        let p = Proposal::new(&id, chain, 5, 0, None, Block {
            header: BlockHeader { height: 5, parent: Hash::default(), timestamp: 0, producer: id.pubkey(), tx_root: Block::tx_root(&[]), state_hash: Hash::default() },
            txs: vec![],
        });
        assert!(p.verify(&keys));
        let mut stripped = p.clone();
        stripped.pq_signature.clear();
        assert!(!stripped.verify(&keys));
    }

    #[test]
    fn a_compact_proposal_rebuilds_only_the_proposed_block() {
        let id = Identity::from(Keypair::new_from_array([3; 32]));
        let payer = Keypair::new_from_array([4; 32]);
        let txs: Vec<Transaction> = (0..3u8)
            .map(|i| {
                let ix = solana_instruction::Instruction::new_with_bytes(payer.pubkey(), &[i], vec![]);
                Transaction::new_signed_with_payer(&[ix], Some(&payer.pubkey()), &[&payer], Hash::default())
            })
            .collect();
        let header = BlockHeader { height: 5, parent: Hash::default(), timestamp: 0, producer: id.pubkey(), tx_root: Block::tx_root(&txs), state_hash: Hash::default() };
        let p = Proposal::new(&id, Hash::default(), 5, 0, None, Block { header, txs: txs.clone() });
        let c = p.compact();
        assert!(c.verify(&PqKeys::new()) && c.block_hash() == p.block.hash());
        assert!(bincode::serialize(&c).unwrap().len() < bincode::serialize(&p).unwrap().len());
        assert_eq!(c.rebuild(txs.clone()), Some(p.clone()));
        let mut swapped = txs.clone();
        swapped.swap(0, 1);
        assert_eq!(c.rebuild(swapped), None, "order is part of the block");
        assert_eq!(c.rebuild(txs[..2].to_vec()), None);
        let mut forged = c.clone();
        forged.header.timestamp = 1;
        assert!(!forged.verify(&PqKeys::new()), "the signature covers the header");
    }

    #[test]
    fn tx_root_and_compact_rebuild_commit_to_all_signatures() {
        let id = Identity::from(Keypair::new_from_array([3; 32]));
        let payer = Keypair::new_from_array([4; 32]);
        let cosigner = Keypair::new_from_array([5; 32]);
        let ix = solana_instruction::Instruction::new_with_bytes(
            payer.pubkey(),
            &[1],
            vec![solana_instruction::AccountMeta::new_readonly(cosigner.pubkey(), true)],
        );
        let tx = Transaction::new_signed_with_payer(&[ix], Some(&payer.pubkey()), &[&payer, &cosigner], Hash::default());
        assert_eq!(tx.signatures.len(), 2);

        let header = BlockHeader {
            height: 5,
            parent: Hash::default(),
            timestamp: 0,
            producer: id.pubkey(),
            tx_root: Block::tx_root(std::slice::from_ref(&tx)),
            state_hash: Hash::default(),
        };
        let p = Proposal::new(&id, Hash::default(), 5, 0, None, Block { header, txs: vec![tx.clone()] });
        let c = p.compact();
        assert_eq!(c.rebuild(vec![tx.clone()]), Some(p));

        let mut mutated = tx;
        mutated.signatures[1] = Signature::from([9u8; 64]);
        assert_ne!(Block::tx_root(std::slice::from_ref(&mutated)), c.header.tx_root);
        assert_eq!(c.rebuild(vec![mutated]), None, "second signature must be covered by tx_root");
    }

    #[test]
    fn parallel_certificate_verification_enforces_quorum_and_rejects_bad_votes() {
        let chain = Hash::new_from_array([7; 32]);
        let block = Hash::new_from_array([8; 32]);
        let ids: Vec<Identity> = (10u8..20).map(|i| Identity::new(Keypair::new_from_array([i; 32]), Some(PqKeypair::from_seed([i; 32])))).collect();
        let validators: Vec<Pubkey> = ids.iter().map(Identity::pubkey).collect();
        let pq_keys: PqKeys = ids.iter().map(|id| (id.pubkey(), Arc::from(&id.pq.as_ref().unwrap().public_key()[..]))).collect();

        let make_precommit = |v: &Vote| Precommit { validator: v.validator, signature: v.signature, pq_signature: v.pq_signature.clone() };
        let votes: Vec<Precommit> = ids[..8].iter().map(|id| make_precommit(&Vote::new(id, chain, VoteKind::Precommit, 12, 0, Some(block)))).collect();
        // Quorum for 10 validators is floor(20/3)+1 = 7; 8 votes triggers the parallel path (>= 8).
        let cert = Certificate { height: 12, round: 0, block, votes: votes.clone() };
        assert!(cert.verify(&chain, &validators, &pq_keys));

        // Fewer than quorum fails fast.
        let short = Certificate { height: 12, round: 0, block, votes: votes[..6].to_vec() };
        assert!(!short.verify(&chain, &validators, &pq_keys));

        // Duplicate voter fails.
        let mut dup = votes.clone();
        dup[7] = dup[0].clone();
        assert!(!Certificate { height: 12, round: 0, block, votes: dup }.verify(&chain, &validators, &pq_keys));

        // Corrupted PQ signature inside a chunk fails.
        let mut forged = votes;
        forged[6].pq_signature[0] ^= 1;
        assert!(!Certificate { height: 12, round: 0, block, votes: forged }.verify(&chain, &validators, &pq_keys));
    }
}

/// Everything validators exchange.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Message {
    Proposal(Box<Proposal>),
    Vote(Vote),
    Tx(Box<Transaction>),
    /// "Send me the committed blocks from this height on."
    SyncRequest { from: u64 },
    /// A finalized block, with its certificate where the sender keeps one (see [`crate::chain`]).
    Committed(Box<Block>, Option<Certificate>),
    /// Handshake: the sender's identity, chain and committed height.
    Hello { node: Pubkey, chain: Hash, height: u64 },
    /// Asks for the state snapshot after block `height` (a node starting from a trusted block).
    SnapshotRequest { height: u64 },
    /// Part `index` of `total` of an encoded [`crate::chain::Snapshot`].
    SnapshotPart { height: u64, index: u32, total: u32, bytes: Vec<u8> },
    /// Transactions accepted by the sender since its last such message, relayed in one frame.
    Txs(Vec<Transaction>),
    /// A proposal whose transactions the receivers rebuild from their mempool.
    CompactProposal(Box<CompactProposal>),
    /// "Send me these transactions (by position) of the block with this hash."
    GetBlockTxs { block: Hash, indices: Vec<u32> },
    /// The answer: transactions of the block, with their positions.
    BlockTxs { block: Hash, txs: Vec<(u32, Transaction)> },
}
