//! Blocks, votes, proposals and commit certificates, with their ed25519 signatures.

use btcf_runtime::{Hash, Keypair, Pubkey, Signature, Signer, Transaction};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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

impl Block {
    pub fn hash(&self) -> Hash {
        sha256(&[b"btcf-block-v1", &encode(&self.header)])
    }

    pub fn tx_root(txs: &[Transaction]) -> Hash {
        let mut h = Sha256::new();
        h.update(b"btcf-txs-v1");
        h.update((txs.len() as u64).to_le_bytes());
        for tx in txs {
            h.update(tx.signatures.first().map(|s| s.as_ref()).unwrap_or(&[0u8; 64]));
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
}

impl Vote {
    fn payload(chain: &Hash, kind: VoteKind, height: u64, round: u32, block: &Option<Hash>) -> Vec<u8> {
        encode(&(b"btcf-vote-v1", chain, kind, height, round, block))
    }

    pub fn new(key: &Keypair, chain: Hash, kind: VoteKind, height: u64, round: u32, block: Option<Hash>) -> Self {
        let signature = key.sign_message(&Self::payload(&chain, kind, height, round, &block));
        Self { chain, kind, height, round, block, validator: key.pubkey(), signature }
    }

    pub fn verify(&self) -> bool {
        let msg = Self::payload(&self.chain, self.kind, self.height, self.round, &self.block);
        self.signature.verify(self.validator.as_ref(), &msg)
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
    pub block: Block,
    pub proposer: Pubkey,
    pub signature: Signature,
}

impl Proposal {
    fn payload(chain: &Hash, height: u64, round: u32, valid_round: Option<u32>, block: &Hash) -> Vec<u8> {
        encode(&(b"btcf-proposal-v1", chain, height, round, valid_round, block))
    }

    pub fn new(key: &Keypair, chain: Hash, height: u64, round: u32, valid_round: Option<u32>, block: Block) -> Self {
        let signature = key.sign_message(&Self::payload(&chain, height, round, valid_round, &block.hash()));
        Self { chain, height, round, valid_round, block, proposer: key.pubkey(), signature }
    }

    pub fn verify(&self) -> bool {
        let msg = Self::payload(&self.chain, self.height, self.round, self.valid_round, &self.block.hash());
        self.signature.verify(self.proposer.as_ref(), &msg)
    }
}

/// Precommits of a quorum for one block: proof that the block is final.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    pub height: u64,
    pub round: u32,
    pub block: Hash,
    pub votes: Vec<(Pubkey, Signature)>,
}

impl Certificate {
    /// Checks `q = floor(2n/3)+1` distinct valid precommits from `validators` for this block.
    pub fn verify(&self, chain: &Hash, validators: &[Pubkey]) -> bool {
        let n = validators.len();
        if n == 0 {
            return false;
        }
        let q = 2 * n / 3 + 1;
        let mut seen: Vec<Pubkey> = Vec::new();
        for (v, sig) in &self.votes {
            if !validators.contains(v) || seen.contains(v) {
                return false;
            }
            let msg = Vote::payload(chain, VoteKind::Precommit, self.height, self.round, &Some(self.block));
            if !sig.verify(v.as_ref(), &msg) {
                return false;
            }
            seen.push(*v);
        }
        seen.len() >= q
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
    Committed(Box<Block>, Certificate),
    /// Handshake: the sender's identity, chain and committed height.
    Hello { node: Pubkey, chain: Hash, height: u64 },
}
