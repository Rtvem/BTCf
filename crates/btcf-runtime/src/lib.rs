//! BTCf chain runtime: executes Solana-format transactions against the BTCf state.
//!
//! The chain reuses Solana's account model and wire format (32-byte ed25519 addresses, legacy
//! `Transaction`/`Message`, recent-blockhash replay protection, per-signature fees) but has exactly
//! two built-in programs ([`instruction::TOKEN_PROGRAM`], [`instruction::BANK_PROGRAM`]) and no program
//! loader. The only assets are BTCf and sBTCf, held as native balances; fees are paid in BTCf.
//!
//! Determinism: every validator executes the same transactions in block order and must reach the
//! same [`Runtime::state_hash`]. Nothing here reads a clock or a random source: time is the block
//! timestamp chosen by the producer and checked by the consensus layer.

#![forbid(unsafe_code)]

pub mod instruction;
pub mod pq;
mod state;

pub use state::{Accounts, Recent};

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use btcf_chain::{Bank, OutPoint};
use btcf_core::Params;
use instruction::{BankInstruction, TokenInstruction, BANK_PROGRAM, TOKEN_PROGRAM};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
pub use solana_hash::Hash;
pub use solana_keypair::Keypair;
pub use solana_pubkey::Pubkey;
pub use solana_signature::Signature;
pub use solana_signer::Signer;
pub use solana_transaction::Transaction;

/// Largest serialized transaction accepted. Solana's packet payload is 1232 bytes; BTCf allows
/// more so that a transaction can carry ML-DSA signatures (3309 bytes each) and keys (1952 bytes).
pub const MAX_TX_SIZE: usize = 12 * 1024;
/// A transaction must reference one of the last `MAX_RECENT_BLOCKHASHES` block hashes.
pub const MAX_RECENT_BLOCKHASHES: usize = 150;
/// Longest Bitcoin output script a redemption may designate.
pub const MAX_SCRIPT_LEN: usize = 80;
/// Encoding of [`Runtime::snapshot`]. 2: Bitcoin transactions already recorded (`btc_spends`).
/// 3: the multisig the reserve is moving to, fixed for the whole move.
pub const SNAPSHOT_VERSION: u32 = 3;
/// Multisigs the reserve left that the chain keeps (see [`Runtime::retired_custodies`]).
pub const RETIRED_KEPT: usize = 4;

/// What [`Runtime::seal`] overwrote: with it, a sealed state gives back the state that its block
/// header committed to ([`Runtime::unsealed`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unseal {
    slot: u64,
    timestamp: i64,
    /// The oldest recent blockhashes, dropped to make room for the sealed block's.
    dropped: Vec<(Hash, Vec<Signature>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotError {
    Undecodable,
    Version(u32),
    /// Another genesis, fee or monetary parameters.
    OtherChain,
    /// Fields that contradict each other or the invariants.
    Inconsistent,
}

/// Serde has no impl for 33-byte arrays (compressed Bitcoin keys): byte sequences, checked back.
mod key33 {
    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    fn key<E: Error>(v: Vec<u8>) -> Result<[u8; 33], E> {
        v.try_into().map_err(|_| E::custom("a compressed key has 33 bytes"))
    }

    pub mod list {
        pub fn serialize<S: super::Serializer>(keys: &[[u8; 33]], s: S) -> Result<S::Ok, S::Error> {
            super::Serialize::serialize(&keys.iter().map(|k| k.as_slice()).collect::<Vec<_>>(), s)
        }

        pub fn deserialize<'de, D: super::Deserializer<'de>>(d: D) -> Result<Vec<[u8; 33]>, D::Error> {
            <Vec<Vec<u8>> as super::Deserialize>::deserialize(d)?.into_iter().map(super::key).collect()
        }
    }

    pub mod map {
        use std::collections::BTreeMap;

        use solana_pubkey::Pubkey;

        pub fn serialize<S: super::Serializer>(keys: &BTreeMap<Pubkey, [u8; 33]>, s: S) -> Result<S::Ok, S::Error> {
            super::Serialize::serialize(&keys.iter().map(|(p, k)| (p, k.as_slice())).collect::<Vec<_>>(), s)
        }

        pub fn deserialize<'de, D: super::Deserializer<'de>>(d: D) -> Result<BTreeMap<Pubkey, [u8; 33]>, D::Error> {
            let pairs = <Vec<(Pubkey, Vec<u8>)> as super::Deserialize>::deserialize(d)?;
            let n = pairs.len();
            let map: BTreeMap<_, _> = pairs.into_iter().map(|(p, k)| Ok((p, super::key(k)?))).collect::<Result<_, D::Error>>()?;
            if map.len() != n {
                return Err(super::Error::custom("a validator listed twice"));
            }
            Ok(map)
        }
    }
}

/// Native balances of an account. Accounts exist implicitly; an all-zero account is not stored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    /// BTCf, in fsat (1e-8 BTCf).
    pub btcf: u64,
    /// sBTCf staking-pool shares.
    pub sbtcf: u64,
}

/// A redemption waiting for its Bitcoin payment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedeemRecord {
    pub owner: Pubkey,
    pub payout_sats: u64,
    pub script_pubkey: Vec<u8>,
}

/// What a validator attests on its own (`AttestDeposit` / `AttestSettle`), awaiting a quorum.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Attestation {
    Deposit { txid: [u8; 32], vout: u32, sats: u64, recipient: Pubkey },
    Settle { id: u64, btc_txid: [u8; 32] },
    /// Bitcoin transaction `btc_txid` moved the whole reserve to the federation whose
    /// [`Custody::hash`] is `target`, paying `fee_sats` to miners.
    Rotation { btc_txid: [u8; 32], fee_sats: u64, target: [u8; 32] },
    /// Bitcoin transaction `btc_txid` merged outputs of the current multisig into one of its
    /// outputs, paying `fee_sats` to miners.
    Consolidation { btc_txid: [u8; 32], fee_sats: u64 },
    /// Redemption `id` cannot be paid on Bitcoin: refund it.
    Refund { id: u64 },
}

/// A Bitcoin multisig of the reserve: compressed keys in ascending order and the signatures
/// needed to spend, `floor(2n/3) + 1` like the chain's own quorum.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Custody {
    pub threshold: u8,
    #[serde(with = "key33::list")]
    pub keys: Vec<[u8; 33]>,
}

impl Custody {
    pub fn of(keys: impl IntoIterator<Item = [u8; 33]>) -> Self {
        let keys: Vec<[u8; 33]> = keys.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
        let threshold = if keys.is_empty() { 0 } else { (2 * keys.len() / 3 + 1) as u8 };
        Self { threshold, keys }
    }

    /// Names a federation in `AttestRotation`, so that attestations made for a target that has
    /// since changed (another validator seated or gone) cannot add up.
    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"btcf-custody-v1");
        h.update([self.threshold]);
        for k in &self.keys {
            h.update(k);
        }
        h.finalize().into()
    }
}

/// Chain parameters fixed at genesis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Genesis {
    pub genesis_ts: i64,
    pub params: GenesisParams,
    pub validators: Vec<Pubkey>,
    /// Network fee, in fsat per signature, paid by the fee payer (first signer).
    pub fee_per_signature: u64,
    /// ML-DSA-65 public keys registered from the start (the genesis validators'), hex in JSON.
    #[serde(default, with = "hex_keys")]
    pub pq_keys: Vec<(Pubkey, Vec<u8>)>,
    /// Compressed Bitcoin key (33 bytes, hex in JSON) of each genesis validator: the first
    /// reserve multisig. Empty for a chain without a Bitcoin side.
    #[serde(default, with = "hex_keys")]
    pub bitcoin_keys: Vec<(Pubkey, Vec<u8>)>,
}

mod hex_keys {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use solana_pubkey::Pubkey;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    pub fn serialize<S: Serializer>(keys: &[(Pubkey, Vec<u8>)], s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            keys.iter().map(|(k, v)| (k.to_string(), hex(v))).collect::<Vec<_>>().serialize(s)
        } else {
            keys.serialize(s)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<(Pubkey, Vec<u8>)>, D::Error> {
        use serde::de::Error;
        if d.is_human_readable() {
            let raw = Vec::<(String, String)>::deserialize(d)?;
            raw.into_iter()
                .map(|(k, v)| {
                    let key = k.parse::<Pubkey>().map_err(D::Error::custom)?;
                    if v.len() % 2 != 0 {
                        return Err(D::Error::custom("odd hex length"));
                    }
                    let bytes = (0..v.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&v[i..i + 2], 16).map_err(D::Error::custom))
                        .collect::<Result<Vec<u8>, _>>()?;
                    Ok((key, bytes))
                })
                .collect()
        } else {
            Vec::<(Pubkey, Vec<u8>)>::deserialize(d)
        }
    }
}

/// Serializable mirror of [`btcf_core::Params`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisParams {
    pub mint_fee_bps: u16,
    pub redeem_fee_bps: u16,
    pub min_deposit_sats: u64,
    pub min_redeem_sats: u64,
    pub min_stake: u64,
    pub unbonding_seconds: i64,
}

impl From<GenesisParams> for Params {
    fn from(p: GenesisParams) -> Self {
        Params {
            mint_fee_bps: p.mint_fee_bps,
            redeem_fee_bps: p.redeem_fee_bps,
            min_deposit_sats: p.min_deposit_sats,
            min_redeem_sats: p.min_redeem_sats,
            min_stake: p.min_stake,
            unbonding_seconds: p.unbonding_seconds,
        }
    }
}

impl Default for GenesisParams {
    /// No protocol fee on minting or redeeming: the only cost of a transaction is the network fee
    /// in BTCf (and, for a redemption, the Bitcoin miner fee of the payment).
    fn default() -> Self {
        let p = Params::default();
        Self {
            mint_fee_bps: 0,
            redeem_fee_bps: 0,
            min_deposit_sats: p.min_deposit_sats,
            min_redeem_sats: p.min_redeem_sats,
            min_stake: p.min_stake,
            unbonding_seconds: p.unbonding_seconds,
        }
    }
}

impl Genesis {
    /// Hash identifying the chain; also the first recent blockhash.
    pub fn hash(&self) -> Hash {
        let bytes = bincode::serialize(self).expect("genesis encoding cannot fail");
        Hash::new_from_array(Sha256::digest([b"btcf-genesis".as_slice(), &bytes].concat()).into())
    }
}

/// Where and when a block is executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockContext {
    pub slot: u64,
    /// Unix seconds, chosen by the producer, checked by consensus (monotonic).
    pub timestamp: i64,
    /// The validator producing the block: it receives the network fees.
    pub producer: Pubkey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxError {
    TooLarge,
    /// Signature count, account indices or header inconsistent with the message.
    Malformed,
    InvalidSignature,
    /// A signer with a registered ML-DSA key did not include a valid ML-DSA signature.
    MissingPqSignature,
    /// Not a well-formed ML-DSA-65 public key, or registered twice.
    InvalidPqKey,
    BlockhashNotFound,
    AlreadyProcessed,
    /// Only the built-in token and bank programs exist.
    UnknownProgram,
    InvalidInstructionData,
    MissingSigner,
    /// An account that is modified is not writable in the message.
    ReadonlyAccount,
    InvalidAccounts,
    /// The fee payer cannot pay the network fee: the transaction is not included.
    InsufficientFundsForFee,
    /// The owner account holds less BTCf or sBTCf than the instruction needs.
    InsufficientBalance,
    NotOwner,
    InvalidScript,
    /// Rejected by the bank or the monetary engine.
    Bank(String),
}

impl From<btcf_chain::Error> for TxError {
    fn from(e: btcf_chain::Error) -> Self {
        TxError::Bank(match e {
            btcf_chain::Error::Engine(e) => format!("{e:?}"),
            e => format!("{e:?}"),
        })
    }
}

/// Result of an included transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub signature: Signature,
    pub fee: u64,
    /// `Err` means the instructions were rolled back; the fee was still charged.
    pub status: Result<(), TxError>,
    pub logs: Vec<String>,
}

/// Serializable for state snapshots ([Runtime::snapshot]); what is derived from other fields is rebuilt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Runtime {
    genesis_hash: Hash,
    fee_per_signature: u64,
    bank: Bank<Pubkey>,
    accounts: Accounts,
    /// BTCf locked by accounts waiting to become validators, or already seated. Spendable balance excludes it.
    bonds: BTreeMap<Pubkey, u64>,
    // Shared copy-on-write (here and `pq_keys`): rarely written, so a snapshot of the state taken
    // for a transaction does not copy them.
    redeems: Arc<BTreeMap<u64, RedeemRecord>>,
    ticket_owners: Arc<BTreeMap<u64, Pubkey>>,
    /// Individual attestations not yet at quorum, with the validators that made them.
    attestations: BTreeMap<Attestation, BTreeSet<Pubkey>>,
    /// Registered ML-DSA-65 public keys: such an account only signs with ed25519 *and* ML-DSA.
    pq_keys: Arc<BTreeMap<Pubkey, Arc<[u8]>>>,
    /// Bitcoin key of every validator seated with one (genesis or `DeclareSigner`).
    #[serde(with = "key33::map")]
    btc_keys: BTreeMap<Pubkey, [u8; 33]>,
    /// The multisig that holds the reserve now. When the active validators change it differs
    /// from [`Runtime::target_custody`] until the bridges have moved the reserve (`AttestRotation`).
    custody: Custody,
    /// The multisigs the reserve left, most recent first (at most [`RETIRED_KEPT`]): payments
    /// they made before a move stay verifiable, and what reaches them later is moved on.
    retired: Vec<Custody>,
    /// The multisig the reserve is moving to, fixed when the move starts (see
    /// [`Runtime::target_custody`]).
    moving_to: Option<Custody>,
    /// Every Bitcoin transaction a settlement, a reserve move or a merge was recorded for: one
    /// Bitcoin transaction can never account for two of them (a payment replayed for another
    /// redemption to the same address, an old move replayed when the same multisigs alternate).
    btc_spends: Arc<BTreeSet<[u8; 32]>>,
    /// Recent block hashes, oldest first, with the signatures processed under each.
    recent: Recent,
    slot: u64,
    timestamp: i64,
    /// While a transaction executes: the previous value of every account it wrote, oldest first,
    /// so that a failure rolls the accounts back without a copy of the state.
    #[serde(skip)]
    journal: Option<Vec<(Pubkey, Option<Account>)>>,
    #[serde(skip)]
    hashed: Hashed,
}

/// Digests of the shared sets that change rarely (ML-DSA keys, credited deposits), with the
/// version of the set each was computed from: holding that `Arc` keeps it from being reused.
#[derive(Clone, Default)]
struct Hashed {
    pq_keys: Option<(Arc<BTreeMap<Pubkey, Arc<[u8]>>>, [u8; 32])>,
    credited: Option<(Arc<BTreeSet<OutPoint>>, [u8; 32])>,
}

/// Derived from the state: never a difference between two states.
impl PartialEq for Hashed {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Hashed {}

impl std::fmt::Debug for Hashed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hashed")
    }
}

/// Accounts of the transaction being executed, with the message's signer/writable flags.
struct Keys<'a> {
    keys: &'a [Pubkey],
    num_signers: usize,
    num_readonly_signed: usize,
    num_readonly_unsigned: usize,
}

impl Keys<'_> {
    fn is_signer(&self, i: usize) -> bool {
        i < self.num_signers
    }

    fn is_writable(&self, i: usize) -> bool {
        if i < self.num_signers {
            i < self.num_signers - self.num_readonly_signed
        } else {
            i < self.keys.len() - self.num_readonly_unsigned
        }
    }
}

/// One instruction with its accounts resolved.
struct Ix<'a> {
    keys: &'a Keys<'a>,
    accounts: &'a [u8],
}

impl Ix<'_> {
    fn key(&self, pos: usize) -> Result<Pubkey, TxError> {
        let i = *self.accounts.get(pos).ok_or(TxError::InvalidAccounts)? as usize;
        Ok(self.keys.keys[i])
    }

    fn index(&self, pos: usize) -> Result<usize, TxError> {
        Ok(*self.accounts.get(pos).ok_or(TxError::InvalidAccounts)? as usize)
    }

    fn signer(&self, pos: usize) -> Result<Pubkey, TxError> {
        if !self.keys.is_signer(self.index(pos)?) {
            return Err(TxError::MissingSigner);
        }
        self.key(pos)
    }

    fn writable(&self, pos: usize) -> Result<Pubkey, TxError> {
        if !self.keys.is_writable(self.index(pos)?) {
            return Err(TxError::ReadonlyAccount);
        }
        self.key(pos)
    }

    fn writable_signer(&self, pos: usize) -> Result<Pubkey, TxError> {
        self.signer(pos)?;
        self.writable(pos)
    }

    /// Attesters: every account from `pos` on, each of which must have signed the transaction.
    fn attesters(&self, from: usize) -> Result<Vec<Pubkey>, TxError> {
        (from..self.accounts.len()).map(|p| self.signer(p)).collect()
    }

    fn expect_len(&self, n: usize) -> Result<(), TxError> {
        if self.accounts.len() == n {
            Ok(())
        } else {
            Err(TxError::InvalidAccounts)
        }
    }
}

impl Runtime {
    pub fn new(genesis: &Genesis) -> Result<Self, TxError> {
        let bank = Bank::new(genesis.genesis_ts, genesis.params.into(), &genesis.validators)?;
        let genesis_hash = genesis.hash();
        let mut pq_keys = BTreeMap::new();
        for (who, key) in &genesis.pq_keys {
            if !pq::is_valid_public_key(key) || pq_keys.insert(*who, Arc::from(key.as_slice())).is_some() {
                return Err(TxError::InvalidPqKey);
            }
        }
        let mut btc_keys = BTreeMap::new();
        for (who, key) in &genesis.bitcoin_keys {
            let key: [u8; 33] = key.as_slice().try_into().map_err(|_| TxError::InvalidInstructionData)?;
            if !matches!(key[0], 2 | 3) || !genesis.validators.contains(who) || btc_keys.insert(*who, key).is_some() {
                return Err(TxError::InvalidInstructionData);
            }
        }
        let custody = Custody::of(btc_keys.values().copied());
        let xs: BTreeSet<&[u8]> = custody.keys.iter().map(|k| &k[1..]).collect();
        if custody.keys.len() != btc_keys.len()
            || xs.len() != custody.keys.len()
            || custody.keys.iter().any(|k| secp256k1::PublicKey::from_slice(k).is_err())
        {
            return Err(TxError::InvalidInstructionData);
        }
        Ok(Self {
            pq_keys: Arc::new(pq_keys),
            btc_keys,
            custody,
            retired: Vec::new(),
            moving_to: None,
            btc_spends: Arc::default(),
            genesis_hash,
            fee_per_signature: genesis.fee_per_signature,
            bank,
            accounts: Accounts::default(),
            bonds: BTreeMap::new(),
            redeems: Arc::default(),
            ticket_owners: Arc::default(),
            attestations: BTreeMap::new(),
            recent: Recent::new(genesis_hash),
            slot: 0,
            timestamp: genesis.genesis_ts,
            journal: None,
            hashed: Hashed::default(),
        })
    }

    // ---------------------------------------------------------------- read access

    pub fn genesis_hash(&self) -> Hash {
        self.genesis_hash
    }

    pub fn bank(&self) -> &Bank<Pubkey> {
        &self.bank
    }

    /// The ML-DSA-65 public key `who` registered, if any.
    pub fn pq_key(&self, who: &Pubkey) -> Option<&[u8]> {
        self.pq_keys.get(who).map(|k| &k[..])
    }

    pub fn pq_keys(&self) -> &BTreeMap<Pubkey, Arc<[u8]>> {
        &self.pq_keys
    }

    pub fn btc_keys(&self) -> &BTreeMap<Pubkey, [u8; 33]> {
        &self.btc_keys
    }

    pub fn custody(&self) -> &Custody {
        &self.custody
    }

    /// The multisigs the reserve left, most recent first.
    pub fn retired_custodies(&self) -> &[Custody] {
        &self.retired
    }

    /// Keeps `c` among the multisigs the reserve left, first, unless it holds the reserve.
    fn retire(&mut self, c: Custody) {
        self.retired.retain(|r| *r != c && *r != self.custody);
        if c != self.custody && !c.keys.is_empty() {
            self.retired.insert(0, c);
        }
        self.retired.truncate(RETIRED_KEPT);
    }

    /// Has Bitcoin transaction `txid` already been recorded (settlement, move or merge)?
    pub fn btc_spent(&self, txid: &[u8; 32]) -> bool {
        self.btc_spends.contains(txid)
    }

    fn record_btc_spend(&mut self, txid: [u8; 32]) {
        Arc::make_mut(&mut self.btc_spends).insert(txid);
    }

    fn unused_btc_tx(&self, txid: &[u8; 32]) -> Result<(), TxError> {
        match self.btc_spends.contains(txid) {
            true => Err(TxError::Bank("BitcoinTxAlreadyUsed".into())),
            false => Ok(()),
        }
    }

    /// The multisig of the active validators' Bitcoin keys.
    pub fn active_custody(&self) -> Custody {
        Custody::of(self.bank.validators().keys().filter_map(|v| self.btc_keys.get(v).copied()))
    }

    /// The multisig the reserve must be in: the active validators' one when the current move
    /// started, or the custody itself when no move is under way. It stays the target until the
    /// bridges have moved the reserve (`AttestRotation`) even if the validators change again
    /// meanwhile, the next move following: a move in flight towards a multisig the chain no
    /// longer named would leave the reserve in neither.
    pub fn target_custody(&self) -> Custody {
        self.moving_to.clone().unwrap_or_else(|| self.custody.clone())
    }

    /// Writes down the miners' fee of a reserve move or merge, at most the uncommitted reserve:
    /// committed sats belong to pending redemptions. A fee the books cannot take (the reserve
    /// almost all committed) must not block the move it paid for, or redemptions waiting for
    /// that move would wait forever; the remainder stays on the books and is logged.
    fn write_down_fee(&mut self, fee_sats: u64, by: &[Pubkey], logs: &mut Vec<String>) -> Result<(), TxError> {
        let free = self.bank.ledger().reserve_free().map_err(|e| TxError::Bank(format!("{e:?}")))?;
        let booked = fee_sats.min(free);
        if booked > 0 {
            self.bank.write_down_reserve(booked, by)?;
        }
        if booked < fee_sats {
            logs.push(format!("{} sats of Bitcoin fee not written down: the rest of the reserve is committed", fee_sats - booked));
        }
        Ok(())
    }

    /// Starts a move when none is under way and the active validators' multisig is not the custody.
    fn start_move(&mut self) {
        if self.moving_to.is_none() {
            let next = self.active_custody();
            if next != self.custody && !next.keys.is_empty() {
                // A multisig the reserve left and goes back to is a target, not a retired one:
                // the two lists never overlap (a bridge would sweep it into itself).
                self.retired.retain(|r| *r != next);
                self.moving_to = Some(next);
            }
        }
    }

    /// Governance replaced the validators: the move, if any, now goes to their multisig (the one
    /// it went to may need a key that is lost). The abandoned target joins the multisigs the
    /// reserve left, so that a version of the move that still confirms towards it is moved on.
    fn redirect_move(&mut self) {
        let next = self.active_custody();
        if let Some(old) = self.moving_to.take() {
            if old != next {
                self.retire(old);
            } else {
                self.moving_to = Some(old);
            }
        }
        self.start_move();
    }

    pub fn account(&self, key: &Pubkey) -> Account {
        self.accounts.get(key).copied().unwrap_or_default()
    }

    pub fn accounts(&self) -> &Accounts {
        &self.accounts
    }

    pub fn redeems(&self) -> &BTreeMap<u64, RedeemRecord> {
        &self.redeems
    }

    pub fn ticket_owners(&self) -> &BTreeMap<u64, Pubkey> {
        &self.ticket_owners
    }

    pub fn attestations(&self) -> &BTreeMap<Attestation, BTreeSet<Pubkey>> {
        &self.attestations
    }

    pub fn fee_per_signature(&self) -> u64 {
        self.fee_per_signature
    }

    /// The most recent block hash: the one new transactions should reference.
    pub fn latest_blockhash(&self) -> Hash {
        self.recent.latest()
    }

    pub fn is_recent_blockhash(&self, hash: &Hash) -> bool {
        self.recent.position(hash).is_some()
    }

    pub fn slot(&self) -> u64 {
        self.slot
    }

    pub fn timestamp(&self) -> i64 {
        self.timestamp
    }

    /// Network fee a transaction will pay (0 for federation/system transactions): per ed25519 and
    /// per ML-DSA signature.
    pub fn fee_for(&self, tx: &Transaction) -> u64 {
        match decode(tx) {
            Ok(ixs) if is_system(&ixs) => 0,
            Ok(ixs) => {
                let pq = ixs.iter().filter(|d| matches!(d, Decoded::Pq)).count();
                self.fee_per_signature.saturating_mul((tx.message.header.num_required_signatures as usize + pq) as u64)
            }
            Err(_) => self.fee_per_signature.saturating_mul(tx.signatures.len() as u64),
        }
    }

    /// Hybrid authentication: every signer with a registered ML-DSA key, and every account
    /// registering one, must be covered by a valid ML-DSA signature in a [`pq::PQ_PROGRAM`]
    /// instruction. Returns the number of ML-DSA signatures (each is charged like a signature).
    fn verify_pq(&self, tx: &Transaction, decoded: &[Decoded], num_signers: usize) -> Result<usize, TxError> {
        let keys = &tx.message.account_keys;
        let mut sigs: BTreeMap<Pubkey, Vec<&[u8]>> = BTreeMap::new();
        let mut count = 0;
        for (ix, d) in tx.message.instructions.iter().zip(decoded) {
            if !matches!(d, Decoded::Pq) {
                continue;
            }
            let [signer] = ix.accounts[..] else { return Err(TxError::InvalidAccounts) };
            if signer as usize >= num_signers {
                return Err(TxError::MissingSigner);
            }
            if ix.data.len() != pq::SIGNATURE_LEN {
                return Err(TxError::InvalidInstructionData);
            }
            sigs.entry(keys[signer as usize]).or_default().push(&ix.data);
            count += 1;
        }
        if count == 0 && !self.signers_need_pq(keys, num_signers) && !decoded.iter().any(|d| matches!(d, Decoded::Bank(BankInstruction::RegisterPqKey { .. }))) {
            return Ok(0);
        }
        let payload = pq::signing_payload(&tx.message);
        let signed_by = |who: &Pubkey, key: &[u8]| sigs.get(who).is_some_and(|s| s.iter().any(|sig| pq::verify(key, &payload, sig)));
        for who in &keys[..num_signers] {
            if let Some(key) = self.pq_keys.get(who) {
                if !signed_by(who, key) {
                    return Err(TxError::MissingPqSignature);
                }
            }
        }
        // Proof of possession: a new key is registered only with a signature made by that key.
        for (ix, d) in tx.message.instructions.iter().zip(decoded) {
            if let Decoded::Bank(BankInstruction::RegisterPqKey { key }) = d {
                let who = ix.accounts.first().and_then(|i| keys.get(*i as usize)).ok_or(TxError::InvalidAccounts)?;
                if !pq::is_valid_public_key(key) {
                    return Err(TxError::InvalidPqKey);
                }
                if !signed_by(who, key) {
                    return Err(TxError::MissingPqSignature);
                }
            }
        }
        Ok(count)
    }

    fn signers_need_pq(&self, keys: &[Pubkey], num_signers: usize) -> bool {
        !self.pq_keys.is_empty() && keys[..num_signers].iter().any(|k| self.pq_keys.contains_key(k))
    }

    // ---------------------------------------------------------------- execution

    /// Executes `tx` in block `ctx`. `Err` means the transaction is **rejected**: the state is
    /// unchanged and the transaction must not be included in a block. `Ok` means it is included;
    /// its instructions either all applied or were all rolled back (the fee is charged either way).
    pub fn process(&mut self, ctx: &BlockContext, tx: &Transaction) -> Result<Receipt, TxError> {
        self.run(ctx, tx, true, false)
    }

    /// [`Runtime::process`] for a transaction whose ed25519 signatures the caller has already
    /// verified, on exactly these bytes (ML-DSA signatures, which depend on the state, are still
    /// checked here).
    pub fn process_verified(&mut self, ctx: &BlockContext, tx: &Transaction) -> Result<Receipt, TxError> {
        self.run(ctx, tx, true, true)
    }

    /// What [`Runtime::process`] would return in block `ctx`, leaving the state unchanged
    /// (preflight). Across an epoch boundary it runs on a copy that started the block.
    pub fn simulate(&mut self, ctx: &BlockContext, tx: &Transaction) -> Result<Receipt, TxError> {
        self.simulate_with(ctx, tx, false)
    }

    /// [`Runtime::simulate`] for a transaction whose ed25519 signatures the caller verified.
    pub fn simulate_verified(&mut self, ctx: &BlockContext, tx: &Transaction) -> Result<Receipt, TxError> {
        self.simulate_with(ctx, tx, true)
    }

    fn simulate_with(&mut self, ctx: &BlockContext, tx: &Transaction, verified: bool) -> Result<Receipt, TxError> {
        if self.epoch_due(ctx.timestamp) {
            let mut next = self.clone();
            next.begin_block(ctx);
            return next.run(ctx, tx, false, verified);
        }
        self.run(ctx, tx, false, verified)
    }

    fn run(&mut self, ctx: &BlockContext, tx: &Transaction, commit: bool, verified: bool) -> Result<Receipt, TxError> {
        let size = bincode::serialized_size(tx).map_err(|_| TxError::Malformed)?;
        if size as usize > MAX_TX_SIZE {
            return Err(TxError::TooLarge);
        }
        let header = &tx.message.header;
        let keys = &tx.message.account_keys;
        let num_signers = header.num_required_signatures as usize;
        if num_signers == 0
            || tx.signatures.len() != num_signers
            || keys.len() < num_signers
            || header.num_readonly_signed_accounts as usize >= num_signers
            || header.num_readonly_unsigned_accounts as usize > keys.len() - num_signers
            || tx.message.has_duplicates()
        {
            return Err(TxError::Malformed);
        }
        for ix in &tx.message.instructions {
            let program = keys.get(ix.program_id_index as usize).ok_or(TxError::Malformed)?;
            if *program != TOKEN_PROGRAM && *program != BANK_PROGRAM && *program != pq::PQ_PROGRAM {
                return Err(TxError::UnknownProgram);
            }
            if ix.accounts.iter().any(|a| *a as usize >= keys.len()) {
                return Err(TxError::Malformed);
            }
        }
        let decoded = decode(tx)?;
        if !verified && tx.verify().is_err() {
            return Err(TxError::InvalidSignature);
        }
        let pq_signatures = self.verify_pq(tx, &decoded, num_signers)?;
        let signature = tx.signatures[0];
        let recent = self.recent.position(&tx.message.recent_blockhash).ok_or(TxError::BlockhashNotFound)?;
        if self.recent.is_processed(recent, &signature) {
            return Err(TxError::AlreadyProcessed);
        }

        let keys = Keys {
            keys,
            num_signers,
            num_readonly_signed: header.num_readonly_signed_accounts as usize,
            num_readonly_unsigned: header.num_readonly_unsigned_accounts as usize,
        };
        let system = is_system(&decoded);
        let fee = if system { 0 } else { self.fee_per_signature.saturating_mul((num_signers + pq_signatures) as u64) };

        if fee > 0 && (!keys.is_writable(0) || self.account(&keys.keys[0]).btcf < fee) {
            return Err(TxError::InsufficientFundsForFee);
        }

        // Token and PQ instructions mutate only `self.accounts` (journaled); skip cloning the rest of
        // `Runtime` unless an instruction can touch bank/custody state.
        let accounts_only = !system && decoded.iter().all(|d| matches!(d, Decoded::Token(_) | Decoded::Pq));
        if accounts_only {
            let fee_snap = (fee > 0).then(|| self.bank.fee_snapshot(&ctx.producer));
            self.journal = Some(Vec::with_capacity(4));
            if fee > 0 {
                let payer = keys.keys[0];
                let charged = self
                    .debit(&payer, fee, 0)
                    .and_then(|()| self.bank.collect_fee(ctx.producer, fee).map_err(|_| TxError::InsufficientFundsForFee));
                if let Err(e) = charged {
                    self.rollback_accounts(0);
                    if let Some(snap) = fee_snap {
                        self.bank.restore_fee(ctx.producer, snap);
                    }
                    return Err(e);
                }
            }
            let mark = self.journal.as_ref().map_or(0, Vec::len);
            let mut logs = Vec::new();
            let mut status = Ok(());
            for (ix, data) in tx.message.instructions.iter().zip(&decoded) {
                let ix = Ix { keys: &keys, accounts: &ix.accounts };
                if let Err(e) = self.execute(ctx, &ix, data, &mut logs) {
                    status = Err(e);
                    break;
                }
            }
            if let Err(e) = status.clone() {
                self.rollback_accounts(mark);
                logs.push(format!("failed: {e:?}"));
            }
            if commit {
                self.journal = None;
                self.recent.record(recent, signature);
            } else {
                self.rollback_accounts(0);
                if let Some(snap) = fee_snap {
                    self.bank.restore_fee(ctx.producer, snap);
                }
            }
            return Ok(Receipt { signature, fee, status, logs });
        }

        // Executed in place: a failure restores the light copy and undoes the journal.
        let before = self.light_copy();
        self.journal = Some(Vec::new());
        if fee > 0 {
            let payer = keys.keys[0];
            let charged = self
                .debit(&payer, fee, 0)
                .and_then(|()| self.bank.collect_fee(ctx.producer, fee).map_err(|_| TxError::InsufficientFundsForFee));
            if let Err(e) = charged {
                self.rollback(before, 0);
                return Err(e);
            }
        }
        let after_fee = self.light_copy();
        let mark = self.journal.as_ref().map_or(0, Vec::len);

        let mut logs = Vec::new();
        let mut status = Ok(());
        for (ix, data) in tx.message.instructions.iter().zip(&decoded) {
            let ix = Ix { keys: &keys, accounts: &ix.accounts };
            if let Err(e) = self.execute(ctx, &ix, data, &mut logs) {
                status = Err(e);
                break;
            }
        }
        if let Err(e) = status.clone() {
            if system {
                // Nobody paid for a failed federation transaction: drop it.
                self.rollback(before, 0);
                return Err(e);
            }
            self.rollback(after_fee, mark);
            logs.push(format!("failed: {e:?}"));
        }
        if commit {
            self.journal = None;
            self.recent.record(recent, signature);
        } else {
            self.rollback(before, 0);
        }
        Ok(Receipt { signature, fee, status, logs })
    }

    /// A copy of the state without its large parts (accounts, recent signatures, journal), which
    /// [`Runtime::rollback`] keeps from the live state.
    fn light_copy(&mut self) -> Self {
        let accounts = std::mem::replace(&mut self.accounts, Accounts::placeholder());
        let recent = std::mem::replace(&mut self.recent, Recent::placeholder());
        let journal = self.journal.take();
        let snap = self.clone();
        self.accounts = accounts;
        self.recent = recent;
        self.journal = journal;
        snap
    }

    /// Restores written accounts back to journal index `mark`. Ends the journal at `mark == 0`.
    fn rollback_accounts(&mut self, mark: usize) {
        let mut journal = self.journal.take().unwrap_or_default();
        while journal.len() > mark {
            let (key, prev) = journal.pop().expect("longer than mark");
            match prev {
                Some(a) => self.accounts.insert(key, a),
                None => self.accounts.remove(&key),
            };
        }
        self.journal = (mark > 0).then_some(journal);
    }

    /// Back to `snap` (taken when the journal held `mark` entries): accounts written since are
    /// restored from the journal, everything else from the snapshot. Ends the journal at 0.
    fn rollback(&mut self, snap: Self, mark: usize) {
        self.rollback_accounts(mark);
        let journal = self.journal.take();
        let accounts = std::mem::replace(&mut self.accounts, Accounts::placeholder());
        let recent = std::mem::replace(&mut self.recent, Recent::placeholder());
        *self = snap;
        self.accounts = accounts;
        self.recent = recent;
        self.journal = journal;
    }

    /// Starts block `ctx`, before any of its transactions: closes every epoch that ended by its
    /// timestamp (the daily emission, then the seating of joiners whose probation is over). Every
    /// node calls it for every block, empty or not, so that no transaction ever meets an epoch
    /// waiting to be advanced. Returns what it did, as log lines.
    pub fn begin_block(&mut self, ctx: &BlockContext) -> Vec<String> {
        let mut logs = Vec::new();
        while self.epoch_due(ctx.timestamp) {
            // Cannot fail (the emission is truncated at the cap); if it ever did, the block's
            // transactions would be refused with `EpochAdvanceRequired`, on every node alike.
            match self.close_epoch(ctx.timestamp) {
                Ok(l) => logs.extend(l),
                Err(_) => break,
            }
        }
        logs
    }

    fn epoch_due(&self, now: i64) -> bool {
        self.bank.ledger().epoch_end_ts().is_ok_and(|end| end <= now)
    }

    fn close_epoch(&mut self, now: i64) -> Result<Vec<String>, btcf_chain::Error> {
        let o = self.bank.advance_epoch(now)?;
        let seated = self.bank.seat_ready(now)?;
        let mut logs = Vec::new();
        if !seated.is_empty() {
            logs.push(format!("seated {} validator(s) into the signing set", seated.len()));
        }
        self.btc_keys.extend(seated);
        self.start_move();
        logs.push(format!(
            "epoch {} closed: emission {} fsat (validators {}, stakers {})",
            o.report.epoch, o.report.emission, o.report.validator_minted, o.report.staker_minted
        ));
        Ok(logs)
    }

    /// Closes block `ctx` whose hash is `block_hash`: it becomes the latest recent blockhash.
    /// Returns what sealing overwrote ([`Runtime::unsealed`]).
    pub fn seal(&mut self, ctx: &BlockContext, block_hash: Hash) -> Unseal {
        let mut unseal = Unseal { slot: self.slot, timestamp: self.timestamp, dropped: Vec::new() };
        self.slot = ctx.slot;
        self.timestamp = self.timestamp.max(ctx.timestamp);
        unseal.dropped = self.recent.push(block_hash, MAX_RECENT_BLOCKHASHES);
        unseal
    }

    /// The state as it was before sealing block `block_hash` returned `unseal`: the state that block's
    /// header commits to (`state_hash`). `None` if this state was not sealed that way.
    pub fn unsealed(&self, block_hash: &Hash, unseal: &Unseal) -> Option<Runtime> {
        if unseal.timestamp > self.timestamp || self.recent.len() - 1 + unseal.dropped.len() > MAX_RECENT_BLOCKHASHES {
            return None;
        }
        let mut rt = self.clone();
        rt.recent = self.recent.unpush(block_hash, &unseal.dropped)?;
        rt.slot = unseal.slot;
        rt.timestamp = unseal.timestamp;
        Some(rt)
    }

    /// The complete state, for a snapshot (format [`SNAPSHOT_VERSION`]).
    pub fn snapshot(&self) -> Vec<u8> {
        bincode::serialize(&(SNAPSHOT_VERSION, self)).expect("in-memory encoding cannot fail")
    }

    /// A state read back from [`Runtime::snapshot`] bytes of a chain started from `genesis`. Checks
    /// its consistency, not its truth: the caller compares a state hash with a certified block.
    pub fn from_snapshot(genesis: &Genesis, bytes: &[u8]) -> Result<Self, SnapshotError> {
        // Decoding already refuses a signature listed twice under one block hash.
        let (version, rt): (u32, Runtime) = bincode::deserialize(bytes).map_err(|_| SnapshotError::Undecodable)?;
        if version != SNAPSHOT_VERSION {
            return Err(SnapshotError::Version(version));
        }
        let params: Params = genesis.params.into();
        if rt.genesis_hash != genesis.hash() || rt.fee_per_signature != genesis.fee_per_signature || rt.bank.ledger().params != params {
            return Err(SnapshotError::OtherChain);
        }
        if rt.recent.is_empty() || rt.recent.len() > MAX_RECENT_BLOCKHASHES {
            return Err(SnapshotError::Inconsistent);
        }
        // Bitcoin keys as Runtime::new and DeclareSigner accept them: on the curve, one x
        // coordinate per key (the Taproot leaf only holds x).
        fn distinct_x<'a>(keys: impl IntoIterator<Item = &'a [u8; 33]>) -> bool {
            let mut seen = BTreeSet::new();
            keys.into_iter().all(|k| secp256k1::PublicKey::from_slice(k).is_ok() && seen.insert(&k[1..]))
        }
        let keys_ok = rt.pq_keys.values().all(|k| pq::is_valid_public_key(k))
            && distinct_x(rt.btc_keys.values())
            && distinct_x(&rt.custody.keys)
            && rt.retired.iter().chain(&rt.moving_to).all(|r| distinct_x(&r.keys))
            && rt.retired.len() <= RETIRED_KEPT
            && !rt.retired.contains(&rt.custody)
            && !rt.moving_to.as_ref().is_some_and(|t| rt.retired.contains(t));
        if !keys_ok || rt.accounts.values().any(|a| *a == Account::default()) {
            return Err(SnapshotError::Inconsistent);
        }
        rt.check_invariants().map_err(|_| SnapshotError::Inconsistent)?;
        Ok(rt)
    }

    /// The only way accounts change: the journal keeps the previous value for a rollback.
    fn set_account(&mut self, key: &Pubkey, a: Account) {
        let prev = if a == Account::default() { self.accounts.remove(key) } else { self.accounts.insert(*key, a) };
        if let Some(j) = &mut self.journal {
            j.push((*key, prev));
        }
    }

    fn credit(&mut self, key: &Pubkey, btcf: u64, sbtcf: u64) -> Result<(), TxError> {
        let a = self.account(key);
        let a = Account {
            btcf: a.btcf.checked_add(btcf).ok_or(TxError::Bank("Overflow".into()))?,
            sbtcf: a.sbtcf.checked_add(sbtcf).ok_or(TxError::Bank("Overflow".into()))?,
        };
        self.set_account(key, a);
        Ok(())
    }

    fn debit(&mut self, key: &Pubkey, btcf: u64, sbtcf: u64) -> Result<(), TxError> {
        let a = self.account(key);
        let bond = self.bonds.get(key).copied().unwrap_or(0);
        if a.btcf < btcf || a.sbtcf < sbtcf || a.btcf - btcf < bond {
            return Err(TxError::InsufficientBalance);
        }
        self.set_account(key, Account { btcf: a.btcf - btcf, sbtcf: a.sbtcf - sbtcf });
        Ok(())
    }

    fn execute(&mut self, ctx: &BlockContext, ix: &Ix, data: &Decoded, logs: &mut Vec<String>) -> Result<(), TxError> {
        let now = ctx.timestamp;
        match data {
            Decoded::Token(TokenInstruction::Transfer { amount }) => {
                ix.expect_len(2)?;
                let (from, to) = (ix.writable_signer(0)?, ix.writable(1)?);
                self.debit(&from, *amount, 0)?;
                self.credit(&to, *amount, 0)?;
            }
            Decoded::Token(TokenInstruction::TransferShares { amount }) => {
                ix.expect_len(2)?;
                let (from, to) = (ix.writable_signer(0)?, ix.writable(1)?);
                self.debit(&from, 0, *amount)?;
                self.credit(&to, 0, *amount)?;
            }
            Decoded::Pq => {}
            Decoded::Bank(b) => match b {
                BankInstruction::Deposit { txid, vout, sats } => {
                    let recipient = ix.writable(0)?;
                    let by = ix.attesters(1)?;
                    let r = self.bank.deposit(now, OutPoint { txid: *txid, vout: *vout }, *sats, &by)?;
                    self.credit(&recipient, r.minted, 0)?;
                    self.forget_deposit(txid, *vout);
                    logs.push(format!("deposit {sats} sats -> {} fsat (fee {} sats)", r.minted, r.fee_sats));
                }
                BankInstruction::RequestRedeem { amount, min_sats_out, script_pubkey } => {
                    ix.expect_len(1)?;
                    let owner = ix.writable_signer(0)?;
                    if script_pubkey.len() > MAX_SCRIPT_LEN || !standard_destination(script_pubkey) {
                        return Err(TxError::InvalidScript);
                    }
                    if self.account(&owner).btcf < *amount {
                        return Err(TxError::InsufficientBalance);
                    }
                    let (id, r) = self.bank.request_redeem(now, *amount, *min_sats_out)?;
                    self.debit(&owner, *amount, 0)?;
                    Arc::make_mut(&mut self.redeems).insert(
                        id,
                        RedeemRecord { owner, payout_sats: r.payout_sats, script_pubkey: script_pubkey.clone() },
                    );
                    logs.push(format!("redeem #{id}: {amount} fsat -> {} sats (fee {} sats)", r.payout_sats, r.fee_sats));
                }
                BankInstruction::SettleRedeem { id, btc_txid } => {
                    let by = ix.attesters(0)?;
                    let payout = self.bank.settle_redeem(*id, &by)?;
                    Arc::make_mut(&mut self.redeems).remove(id);
                    self.forget_redeem(*id);
                    logs.push(format!("redeem #{id} settled: {payout} sats in bitcoin tx {}", txid_hex(btc_txid)));
                }
                BankInstruction::RefundRedeem { id } => {
                    let owner = ix.writable(0)?;
                    let by = ix.attesters(1)?;
                    match self.redeems.get(id) {
                        Some(r) if r.owner != owner => return Err(TxError::NotOwner),
                        _ => {}
                    }
                    let (minted, payout) = self.bank.refund_redeem(now, *id, &by)?;
                    Arc::make_mut(&mut self.redeems).remove(id);
                    self.forget_redeem(*id);
                    self.credit(&owner, minted, 0)?;
                    logs.push(format!("redeem #{id} refunded: {payout} sats -> {minted} fsat"));
                }
                BankInstruction::Stake { amount, min_shares_out } => {
                    ix.expect_len(1)?;
                    let owner = ix.writable_signer(0)?;
                    if self.account(&owner).btcf < *amount {
                        return Err(TxError::InsufficientBalance);
                    }
                    let shares = self.bank.stake(now, *amount, *min_shares_out)?;
                    self.debit(&owner, *amount, 0)?;
                    self.credit(&owner, 0, shares)?;
                    logs.push(format!("stake {amount} fsat -> {shares} sBTCf"));
                }
                BankInstruction::RequestUnstake { shares, min_assets_out } => {
                    ix.expect_len(1)?;
                    let owner = ix.writable_signer(0)?;
                    if self.account(&owner).sbtcf < *shares {
                        return Err(TxError::InsufficientBalance);
                    }
                    let (id, r) = self.bank.request_unstake(now, *shares, *min_assets_out)?;
                    self.debit(&owner, 0, *shares)?;
                    Arc::make_mut(&mut self.ticket_owners).insert(id, owner);
                    logs.push(format!("unstake ticket #{id}: {} fsat unlocked at {}", r.assets, r.unlock_ts));
                }
                BankInstruction::ClaimUnstake { ticket } => {
                    ix.expect_len(1)?;
                    let owner = ix.writable_signer(0)?;
                    match self.ticket_owners.get(ticket) {
                        Some(o) if *o != owner => return Err(TxError::NotOwner),
                        _ => {}
                    }
                    let amount = self.bank.claim_unstake(now, *ticket)?;
                    Arc::make_mut(&mut self.ticket_owners).remove(ticket);
                    self.credit(&owner, amount, 0)?;
                    logs.push(format!("ticket #{ticket} claimed: {amount} fsat"));
                }
                BankInstruction::ClaimValidatorRewards => {
                    ix.expect_len(1)?;
                    let validator = ix.writable_signer(0)?;
                    let amount = self.bank.claim_validator(validator)?;
                    self.credit(&validator, amount, 0)?;
                    logs.push(format!("validator rewards claimed: {amount} fsat"));
                }
                BankInstruction::RegisterPqKey { key } => {
                    // Possession of the key was proven before execution (`verify_pq`).
                    ix.expect_len(1)?;
                    let who = ix.signer(0)?;
                    Arc::make_mut(&mut self.pq_keys).insert(who, Arc::from(key.as_slice()));
                    logs.push(format!("{who} is protected by ML-DSA-65: ed25519 alone no longer signs for it"));
                }
                BankInstruction::Join => {
                    ix.expect_len(1)?;
                    let who = ix.writable_signer(0)?;
                    // A validator signs blocks and Bitcoin payments: it must be quantum-resistant.
                    if !self.pq_keys.contains_key(&who) {
                        return Err(TxError::MissingPqSignature);
                    }
                    let held = self.bonds.get(&who).copied().unwrap_or(0);
                    let free = self.account(&who).btcf.saturating_sub(held);
                    let quote = self.bank.ledger();
                    let bond = btcf_chain::bond_covering_one_btc(
                        quote.reserve_free().map_err(|e| TxError::Bank(format!("{e:?}")))?,
                        quote.effective_supply().map_err(|e| TxError::Bank(format!("{e:?}")))?,
                    )?;
                    if free < bond {
                        return Err(TxError::InsufficientBalance);
                    }
                    self.bonds.insert(who, held + bond);
                    self.bank.enroll(now, who)?;
                    logs.push(format!(
                        "validator candidate {who}: {bond} fsat locked, equal to 1 BTC; signing key asked only after one year"
                    ));
                }
                BankInstruction::DeclareSigner { key } => {
                    ix.expect_len(1)?;
                    let who = ix.signer(0)?;
                    let key: [u8; 33] = key.as_slice().try_into().map_err(|_| TxError::InvalidInstructionData)?;
                    // The reserve leaf uses x coordinates: a key off the curve, or sharing its x
                    // with another validator's key (or an active/retired reserve), would make the
                    // next multisig unbuildable or reuse keys across custody sets.
                    let own = self.btc_keys.get(&who).copied();
                    let taken = self
                        .btc_keys
                        .iter()
                        .filter(|(v, _)| **v != who)
                        .map(|(_, k)| *k)
                        .chain(self.bank.candidates().iter().filter(|(v, _)| **v != who).filter_map(|(_, c)| c.signing_key))
                        .chain(
                            self.custody
                                .keys
                                .iter()
                                .chain(self.retired.iter().chain(&self.moving_to).flat_map(|c| c.keys.iter()))
                                .copied()
                                .filter(|k| Some(*k) != own),
                        )
                        .any(|k| k[1..] == key[1..]);
                    if secp256k1::PublicKey::from_slice(&key).is_err() || taken {
                        return Err(TxError::Bank("invalid or already used Bitcoin key".into()));
                    }
                    self.bank.declare_signing_key(now, who, key)?;
                    logs.push(format!("validator candidate {who} gave a multisig key"));
                }
                BankInstruction::Check { hash } => {
                    ix.expect_len(1)?;
                    let who = ix.signer(0)?;
                    let claimed = Hash::new_from_array(*hash);
                    let correct = self.is_recent_blockhash(&claimed);
                    self.bank.note_check(now, who, correct, self.slot)?;
                    logs.push(format!("candidate {who} check {}", if correct { "ok" } else { "wrong" }));
                }
                BankInstruction::Leave => {
                    ix.expect_len(1)?;
                    let who = ix.writable_signer(0)?;
                    self.bank.resign(who)?;
                    self.bonds.remove(&who);
                    self.start_move();
                    logs.push(format!("validator {who} stopped; bond unlocked"));
                }
                BankInstruction::AdvanceEpoch => {
                    // Blocks close their due epochs themselves (`begin_block`); kept for compatibility.
                    ix.expect_len(0)?;
                    logs.extend(self.close_epoch(now)?);
                }
                BankInstruction::WriteDownReserve { sats } => {
                    self.bank.write_down_reserve(*sats, &ix.attesters(0)?)?;
                    logs.push(format!("reserve written down by {sats} sats"));
                }
                BankInstruction::WriteUpReserve { sats } => {
                    self.bank.write_up_reserve(*sats, &ix.attesters(0)?)?;
                    logs.push(format!("reserve written up by {sats} sats"));
                }
                BankInstruction::SetValidators { validators } => {
                    self.bank.set_validators(validators, &ix.attesters(0)?)?;
                    self.redirect_move();
                    logs.push(format!("federation replaced: {} validators", validators.len()));
                }
                BankInstruction::AttestDeposit { txid, vout, sats } => {
                    ix.expect_len(2)?;
                    let recipient = ix.writable(0)?;
                    let validator = ix.signer(1)?;
                    let outpoint = OutPoint { txid: *txid, vout: *vout };
                    if self.bank.is_credited(&outpoint) {
                        return Err(btcf_chain::Error::DuplicateDeposit.into());
                    }
                    let key = Attestation::Deposit { txid: *txid, vout: *vout, sats: *sats, recipient };
                    match self.attest(key, validator)? {
                        Some(by) => {
                            let r = self.bank.deposit(now, outpoint, *sats, &by)?;
                            self.credit(&recipient, r.minted, 0)?;
                            self.forget_deposit(txid, *vout);
                            logs.push(format!("deposit {sats} sats attested by {} -> {} fsat (fee {} sats)", by.len(), r.minted, r.fee_sats));
                        }
                        None => logs.push(format!("deposit {}:{vout} attestation recorded", txid_hex(txid))),
                    }
                }
                BankInstruction::AttestSettle { id, btc_txid } => {
                    ix.expect_len(1)?;
                    let validator = ix.signer(0)?;
                    if !self.redeems.contains_key(id) {
                        return Err(btcf_chain::Error::UnknownRedeem.into());
                    }
                    self.unused_btc_tx(btc_txid)?;
                    match self.attest(Attestation::Settle { id: *id, btc_txid: *btc_txid }, validator)? {
                        Some(by) => {
                            let payout = self.bank.settle_redeem(*id, &by)?;
                            self.record_btc_spend(*btc_txid);
                            Arc::make_mut(&mut self.redeems).remove(id);
                            self.forget_redeem(*id);
                            logs.push(format!("redeem #{id} settled: {payout} sats in bitcoin tx {}", txid_hex(btc_txid)));
                        }
                        None => logs.push(format!("redeem #{id} payment attestation recorded")),
                    }
                }
                BankInstruction::AttestRotation { btc_txid, fee_sats, target } => {
                    ix.expect_len(1)?;
                    let validator = ix.signer(0)?;
                    let next = self.target_custody();
                    if next == self.custody || next.hash() != *target || next.keys.is_empty() {
                        return Err(TxError::Bank("StaleRotation".into()));
                    }
                    // Nothing worth moving (no reserve, or only outputs that would cost more than
                    // they bring): the custody changes hands without a Bitcoin transaction, and
                    // what the old multisig holds is moved on once that pays (`retired`).
                    if *btc_txid == [0; 32] && *fee_sats != 0 {
                        return Err(TxError::Bank("FeeWithoutTransaction".into()));
                    }
                    self.unused_btc_tx(btc_txid)?;
                    // Attestations towards a multisig that is no longer the target can never add up.
                    self.attestations.retain(|a, _| !matches!(a, Attestation::Rotation { target: t, .. } if t != target));
                    let key = Attestation::Rotation { btc_txid: *btc_txid, fee_sats: *fee_sats, target: *target };
                    match self.attest(key, validator)? {
                        Some(by) => {
                            // The miners' fee leaves the reserve: a loss shared by all holders.
                            self.write_down_fee(*fee_sats, &by, logs)?;
                            if *btc_txid != [0; 32] {
                                self.record_btc_spend(*btc_txid);
                            }
                            let old = std::mem::replace(&mut self.custody, next);
                            self.retire(old);
                            self.moving_to = None;
                            self.start_move();
                            // Merges keep their attestations: one confirmed just before the move
                            // is still attested, as a merge of the previous multisig.
                            self.attestations.retain(|a, _| !matches!(a, Attestation::Rotation { .. }));
                            logs.push(format!(
                                "reserve moved to the {}-of-{} multisig of the active validators by bitcoin tx {} (fee {fee_sats} sats)",
                                self.custody.threshold,
                                self.custody.keys.len(),
                                txid_hex(btc_txid)
                            ));
                        }
                        None => logs.push("reserve rotation attestation recorded".into()),
                    }
                }
                BankInstruction::AttestRefund { id } => {
                    ix.expect_len(1)?;
                    let validator = ix.signer(0)?;
                    let owner = self.redeems.get(id).ok_or(btcf_chain::Error::UnknownRedeem)?.owner;
                    match self.attest(Attestation::Refund { id: *id }, validator)? {
                        Some(by) => {
                            let (minted, payout) = self.bank.refund_redeem(now, *id, &by)?;
                            Arc::make_mut(&mut self.redeems).remove(id);
                            self.forget_redeem(*id);
                            self.credit(&owner, minted, 0)?;
                            logs.push(format!("redeem #{id} cannot be paid on Bitcoin: refunded {payout} sats -> {minted} fsat"));
                        }
                        None => logs.push(format!("redeem #{id} refund attestation recorded")),
                    }
                }
                BankInstruction::AttestConsolidation { btc_txid, fee_sats } => {
                    ix.expect_len(1)?;
                    let validator = ix.signer(0)?;
                    if self.custody.keys.is_empty() || *btc_txid == [0; 32] {
                        return Err(TxError::Bank("NoReserve".into()));
                    }
                    self.unused_btc_tx(btc_txid)?;
                    match self.attest(Attestation::Consolidation { btc_txid: *btc_txid, fee_sats: *fee_sats }, validator)? {
                        Some(by) => {
                            self.write_down_fee(*fee_sats, &by, logs)?;
                            self.record_btc_spend(*btc_txid);
                            self.attestations.retain(|a, _| !matches!(a, Attestation::Consolidation { btc_txid: t, .. } if t == btc_txid));
                            logs.push(format!("reserve outputs merged by bitcoin tx {} (fee {fee_sats} sats)", txid_hex(btc_txid)));
                        }
                        None => logs.push("reserve consolidation attestation recorded".into()),
                    }
                }
            },
        }
        Ok(())
    }

    /// Records `validator`'s attestation. Returns the attesters once the active ones reach the quorum.
    fn attest(&mut self, key: Attestation, validator: Pubkey) -> Result<Option<Vec<Pubkey>>, TxError> {
        let active = self.bank.validators();
        if !active.contains_key(&validator) {
            return Err(btcf_chain::Error::UnknownValidator.into());
        }
        let set = self.attestations.entry(key).or_default();
        let fresh = set.insert(validator);
        let by: Vec<Pubkey> = set.iter().filter(|v| active.contains_key(v)).copied().collect();
        let quorum = btcf_core::quorum::threshold(active.len()).map_err(|e| TxError::Bank(format!("{e:?}")))?;
        // The quorum can fall below the attesters already recorded (a validator left): one of
        // them attesting again then completes the entry, which nobody else could.
        match (by.len() >= quorum, fresh) {
            (true, _) => Ok(Some(by)),
            (false, true) => Ok(None),
            (false, false) => Err(btcf_chain::Error::DuplicateAttester.into()),
        }
    }

    fn forget_deposit(&mut self, txid: &[u8; 32], vout: u32) {
        self.attestations.retain(|a, _| !matches!(a, Attestation::Deposit { txid: t, vout: v, .. } if t == txid && *v == vout));
    }

    fn forget_redeem(&mut self, id: u64) {
        self.attestations.retain(|a, _| !matches!(a, Attestation::Settle { id: i, .. } | Attestation::Refund { id: i } if *i == id));
    }

    // ---------------------------------------------------------------- integrity

    /// Bank invariants plus the account ones: `Σ BTCf balances = liquid` (I2), `Σ sBTCf = Sh`,
    /// and the runtime registries mirror the bank's.
    pub fn check_invariants(&self) -> Result<(), TxError> {
        self.bank.check_invariants()?;
        let l = self.bank.ledger();
        let btcf: u128 = self.accounts.values().map(|a| a.btcf as u128).sum();
        let sbtcf: u128 = self.accounts.values().map(|a| a.sbtcf as u128).sum();
        let liquid = l.liquid().map_err(|e| TxError::Bank(format!("{e:?}")))?;
        let registries_match = self.redeems.len() == self.bank.redeems().len()
            && self.redeems.iter().all(|(id, r)| self.bank.redeems().get(id) == Some(&r.payout_sats))
            && self.ticket_owners.len() == self.bank.tickets().len()
            && self.ticket_owners.keys().all(|id| self.bank.tickets().contains_key(id));
        if btcf == liquid as u128 && sbtcf == l.pool_shares as u128 && registries_match {
            Ok(())
        } else {
            Err(TxError::Bank("AccountingViolation".into()))
        }
    }

    /// Commitment to the complete state, compared by validators after every block.
    pub fn state_hash(&self) -> Hash {
        self.hash_with(self.accounts.root(), self.recent.root(), self.pq_digest(), self.credited_digest())
    }

    /// [`Runtime::state_hash`], keeping the digests it computed: the next call only hashes again
    /// what changed in between (the accounts and signatures a block wrote), not the whole state.
    pub fn commit_hash(&mut self) -> Hash {
        let (accounts, recent) = (self.accounts.fold(), self.recent.fold());
        let (pq, credited) = (self.pq_digest(), self.credited_digest());
        self.hashed = Hashed { pq_keys: Some((self.pq_keys.clone(), pq)), credited: Some((self.bank.credited_set().clone(), credited)) };
        self.hash_with(accounts, recent, pq, credited)
    }

    fn pq_digest(&self) -> [u8; 32] {
        match &self.hashed.pq_keys {
            Some((keys, d)) if Arc::ptr_eq(keys, &self.pq_keys) => *d,
            _ => section_digest(b"pq-keys", self.pq_keys.iter().map(|(k, key)| [k.as_ref(), Sha256::digest(key).as_slice()].concat())),
        }
    }

    fn credited_digest(&self) -> [u8; 32] {
        let set = self.bank.credited_set();
        match &self.hashed.credited {
            Some((s, d)) if Arc::ptr_eq(s, set) => *d,
            _ => section_digest(b"credited", set.iter().map(|o| [o.txid.as_slice(), &o.vout.to_le_bytes()].concat())),
        }
    }

    fn hash_with(&self, accounts: [u8; 32], recent: [u8; 32], pq_keys: [u8; 32], credited: [u8; 32]) -> Hash {
        let mut h = Sha256::new();
        // v3: accounts, recent signatures, ML-DSA keys and credited deposits enter as digests
        // kept between blocks.
        h.update(b"btcf-state-v3");
        h.update(self.genesis_hash.as_ref());
        h.update(self.slot.to_le_bytes());
        h.update(self.timestamp.to_le_bytes());
        let l = self.bank.ledger();
        for x in [
            l.reserve_total,
            l.reserve_committed,
            l.supply,
            l.pool_assets,
            l.pool_shares,
            l.unvested_rewards,
            l.unbonding_total,
            l.validator_unclaimed,
            l.epoch,
        ] {
            h.update(x.to_le_bytes());
        }
        for t in [l.vest_last_ts, l.vest_end_ts, l.epoch_start_ts, l.last_accrual_ts] {
            h.update(t.to_le_bytes());
        }
        h.update(l.acc_supply_seconds.to_le_bytes());
        h.update(self.bank.next_redeem_id().to_le_bytes());
        h.update(self.bank.next_ticket_id().to_le_bytes());
        section(&mut h, b"validators", self.bank.validators().iter().map(|(k, p)| [k.as_ref(), &p.to_le_bytes()].concat()));
        section(&mut h, b"candidates", self.bank.candidates().iter().map(|(k, c)| {
            let mut v = k.as_ref().to_vec();
            v.extend_from_slice(&c.since.to_le_bytes());
            v.extend_from_slice(&c.hits.to_le_bytes());
            v.extend_from_slice(&c.misses.to_le_bytes());
            // v2: the last scored slot is state too (a snapshot must not be able to reset it).
            match c.last_slot {
                Some(s) => v.extend([&[1u8][..], &s.to_le_bytes()].concat()),
                None => v.push(0),
            }
            v.extend_from_slice(c.signing_key.as_ref().map(|b| b.as_slice()).unwrap_or(&[]));
            v
        }));
        section(&mut h, b"bonds", self.bonds.iter().map(|(k, b)| [k.as_ref(), &b.to_le_bytes()].concat()));
        h.update(pq_keys);
        section(&mut h, b"btc-keys", self.btc_keys.iter().map(|(k, key)| [k.as_ref(), key.as_slice()].concat()));
        section(&mut h, b"custody", std::iter::once(&self.custody).chain(&self.retired).map(|c| c.hash().to_vec()));
        // Absent while no move is under way.
        if let Some(next) = &self.moving_to {
            section(&mut h, b"moving-to", std::iter::once(next.hash().to_vec()));
        }
        // Absent while empty: a state without one hashes as before the set existed.
        if !self.btc_spends.is_empty() {
            section(&mut h, b"btc-spends", self.btc_spends.iter().map(|t| t.to_vec()));
        }
        section(&mut h, b"balances", self.bank.validator_balances().iter().map(|(k, b)| [k.as_ref(), &b.to_le_bytes()].concat()));
        section(&mut h, b"tickets", self.bank.tickets().iter().map(|(id, t)| {
            [id.to_le_bytes(), t.assets.to_le_bytes(), t.unlock_ts.to_le_bytes()].concat()
        }));
        h.update(credited);
        h.update(b"accounts");
        h.update((self.accounts.len() as u64).to_le_bytes());
        h.update(accounts);
        section(&mut h, b"redeems", self.redeems.iter().map(|(id, r)| {
            [&id.to_le_bytes(), r.owner.as_ref(), &r.payout_sats.to_le_bytes(), &(r.script_pubkey.len() as u64).to_le_bytes(), &r.script_pubkey].concat()
        }));
        section(&mut h, b"ticket-owners", self.ticket_owners.iter().map(|(id, o)| [&id.to_le_bytes(), o.as_ref()].concat()));
        section(&mut h, b"attestations", self.attestations.iter().map(|(a, by)| {
            let mut v = bincode::serialize(a).expect("attestation encoding cannot fail");
            v.extend((by.len() as u64).to_le_bytes());
            for k in by {
                v.extend_from_slice(k.as_ref());
            }
            v
        }));
        h.update(b"recent");
        h.update(recent);
        Hash::new_from_array(h.finalize().into())
    }
}

fn section_digest(name: &[u8], items: impl Iterator<Item = Vec<u8>>) -> [u8; 32] {
    let mut h = Sha256::new();
    section(&mut h, name, items);
    h.finalize().into()
}

fn section(h: &mut Sha256, name: &[u8], items: impl Iterator<Item = Vec<u8>>) {
    h.update(name);
    let mut n = 0u64;
    for item in items {
        h.update((item.len() as u64).to_le_bytes());
        h.update(&item);
        n += 1;
    }
    h.update(n.to_le_bytes());
}

/// An output script a Bitcoin payment can go to: P2PKH, P2SH, P2WPKH, P2WSH or P2TR. Any other
/// script would be refused by the bridges, and the redemption could never be paid.
pub fn standard_destination(s: &[u8]) -> bool {
    match s.len() {
        25 => s[..3] == [0x76, 0xa9, 0x14] && s[23..] == [0x88, 0xac],
        23 => s[..2] == [0xa9, 0x14] && s[22] == 0x87,
        22 => s[..2] == [0x00, 0x14],
        34 => s[..2] == [0x00, 0x20] || s[..2] == [0x51, 0x20],
        _ => false,
    }
}

/// A Bitcoin txid stored in internal byte order, displayed the way Bitcoin tools show it (reversed).
pub fn txid_hex(txid: &[u8; 32]) -> String {
    txid.iter().rev().map(|b| format!("{b:02x}")).collect()
}

/// A decoded instruction of one of the two built-in programs.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Decoded {
    Token(TokenInstruction),
    Bank(BankInstruction),
    /// An ML-DSA signature, checked before execution ([`Runtime::verify_pq`]); a no-op when run.
    Pq,
}

fn decode(tx: &Transaction) -> Result<Vec<Decoded>, TxError> {
    let keys = &tx.message.account_keys;
    tx.message
        .instructions
        .iter()
        .map(|ix| {
            let program = keys.get(ix.program_id_index as usize).ok_or(TxError::Malformed)?;
            let bad = |_| TxError::InvalidInstructionData;
            if *program == TOKEN_PROGRAM {
                Ok(Decoded::Token(bincode::deserialize(&ix.data).map_err(bad)?))
            } else if *program == BANK_PROGRAM {
                Ok(Decoded::Bank(bincode::deserialize(&ix.data).map_err(bad)?))
            } else if *program == pq::PQ_PROGRAM {
                Ok(Decoded::Pq)
            } else {
                Err(TxError::UnknownProgram)
            }
        })
        .collect()
}

/// A transaction is a system one when all its instructions are, and it has at least one.
/// Federation/system transactions are free: every instruction is a system bank instruction (or the
/// ML-DSA signature of its signer), and there is at least one bank instruction.
fn is_system(ixs: &[Decoded]) -> bool {
    ixs.iter().any(|d| matches!(d, Decoded::Bank(_)))
        && ixs.iter().all(|d| matches!(d, Decoded::Pq) || matches!(d, Decoded::Bank(b) if b.is_system()))
}
