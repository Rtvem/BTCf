//! BTCf chain bank: the caller layer around the monetary engine (SPEC §4.2, §6, §7, §8).
//!
//! The engine (`btcf-core`) decides *how much* and keeps the aggregate books. The bank holds what the
//! engine deliberately does not know: the active federation and its points, the quorum rule, the
//! registries of pending redemptions, unbonding tickets, validator balances and credited Bitcoin
//! deposits. Every check of the bank runs **before** the engine's, and every operation is atomic: an
//! error leaves the bank exactly as it was.
//!
//! The bank does not move tokens or verify signatures: its caller (the chain runtime) authenticates
//! the attesters and transfers BTCf/sBTCf according to the receipts returned here.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use btcf_core::quorum::threshold;
use btcf_core::{EpochReport, Ledger, Params, RedeemReceipt, UnstakeReceipt, MAX_VALIDATORS, UNIT, YEAR_SECONDS};

/// Six months (half a Julian year) before a joiner may verify transactions.
pub const OBSERVE_AFTER: i64 = YEAR_SECONDS / 2;
/// A year from the stake before they may vote on BTC and BTCf sends.
pub const VOTE_AFTER: i64 = YEAR_SECONDS;
/// Samples required so that 95 % is not an empty record.
pub const MIN_CHECKS: u64 = 20;
/// Floor of accepted checks over all checks, in percent.
pub const MIN_ACCURACY_PERCENT: u64 = 95;

/// BTCf that covers one bitcoin at the current rate. At parity this is one BTCf.
pub fn bond_covering_one_btc(reserve_free: u64, supply_eff: u64) -> Result<u64> {
    if reserve_free == 0 || supply_eff == 0 {
        return Ok(UNIT);
    }
    let need = (UNIT as u128)
        .checked_mul(supply_eff as u128)
        .ok_or_else(overflow)?;
    let bond = (need + reserve_free as u128 - 1) / reserve_free as u128;
    u64::try_from(bond).map_err(|_| overflow())
}

/// A joiner. The bond itself sits with the runtime; this is the clock and the score.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Candidacy {
    pub since: i64,
    pub hits: u64,
    pub misses: u64,
    pub last_slot: Option<u64>,
    /// Compressed Bitcoin key for the reserve multisig. Absent until they may vote.
    #[cfg_attr(feature = "serde", serde(with = "key33"))]
    pub signing_key: Option<[u8; 33]>,
}

/// Serde has no impl for 33-byte arrays: encoded as a byte sequence, checked on the way back.
#[cfg(feature = "serde")]
mod key33 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(key: &Option<[u8; 33]>, s: S) -> core::result::Result<S::Ok, S::Error> {
        key.as_ref().map(|k| k.as_slice()).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> core::result::Result<Option<[u8; 33]>, D::Error> {
        Option::<Vec<u8>>::deserialize(d)?
            .map(|v| v.try_into().map_err(|_| serde::de::Error::custom("a compressed key has 33 bytes")))
            .transpose()
    }
}

/// Validator identifiers: any ordered, copyable key (the chain uses the validator's 32-byte account,
/// the differential tests use the reference model's `u64`).
pub trait ValidatorId: Ord + Copy + core::fmt::Debug {}
impl<T: Ord + Copy + core::fmt::Debug> ValidatorId for T {}

pub type RedeemId = u64;
pub type TicketId = u64;

/// Identity of a Bitcoin deposit (SPEC §8): it can be credited at most once (I6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OutPoint {
    pub txid: [u8; 32],
    pub vout: u32,
}

/// An unbonding ticket: `assets` BTCf released at `unlock_ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Ticket {
    pub assets: u64,
    pub unlock_ts: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Rejected by the monetary engine.
    Engine(btcf_core::Error),
    /// The same validator appears twice among the attesters.
    DuplicateAttester,
    /// An attester is not in the active federation, or a claimant is not a known validator.
    UnknownValidator,
    /// Fewer than `floor(2n/3) + 1` distinct active attesters.
    QuorumNotReached,
    /// A proposed federation lists the same validator twice.
    DuplicateValidator,
    UnknownRedeem,
    UnknownTicket,
    /// The validator has no reward balance.
    NothingToClaim,
    /// This Bitcoin output has already been credited.
    DuplicateDeposit,
    /// Verification is only counted between six months and one year.
    NotObserving,
    /// This block was already scored.
    AlreadyChecked,
    /// The signing address is accepted only once the joiner may vote.
    NotYetVoting,
}

impl From<btcf_core::Error> for Error {
    fn from(e: btcf_core::Error) -> Self {
        Error::Engine(e)
    }
}

pub type Result<T> = core::result::Result<T, Error>;

/// Outcome of an epoch transition, with the payouts attributed to validator identities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochOutcome<V> {
    pub report: EpochReport,
    /// Points used for the distribution, by validator (ascending id).
    pub points: Vec<(V, u64)>,
    /// BTCf credited to each active validator (ascending id).
    pub payouts: Vec<(V, u64)>,
}

fn overflow() -> Error {
    Error::Engine(btcf_core::Error::Overflow)
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(bound(serialize = "V: serde::Serialize", deserialize = "V: serde::Deserialize<'de> + Ord")))]
pub struct Bank<V = u64> {
    ledger: Ledger,
    /// Active federation and the points each member earned in the current epoch.
    validators: BTreeMap<V, u64>,
    /// Stake is locked. They verify after six months and vote only after a year at 95 %.
    candidates: BTreeMap<V, Candidacy>,
    /// Unclaimed rewards of every validator ever active. Their sum is `V`.
    balances: BTreeMap<V, u64>,
    redeems: BTreeMap<RedeemId, u64>,
    tickets: BTreeMap<TicketId, Ticket>,
    /// Every credited deposit: it only grows, so copies of the bank share it until one credits.
    deposits: Arc<BTreeSet<OutPoint>>,
    next_redeem_id: RedeemId,
    next_ticket_id: TicketId,
}

impl<V: ValidatorId> Bank<V> {
    pub fn new(genesis_ts: i64, params: Params, validators: &[V]) -> Result<Self> {
        let federation = federation(validators)?;
        let ledger = Ledger::new(genesis_ts, params)?;
        Ok(Self {
            ledger,
            balances: federation.keys().map(|v| (*v, 0)).collect(),
            validators: federation,
            candidates: BTreeMap::new(),
            redeems: BTreeMap::new(),
            tickets: BTreeMap::new(),
            deposits: Arc::default(),
            next_redeem_id: 0,
            next_ticket_id: 0,
        })
    }

    // ---------------------------------------------------------------- read access

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// Active federation with the points of the current epoch.
    pub fn validators(&self) -> &BTreeMap<V, u64> {
        &self.validators
    }

    pub fn candidates(&self) -> &BTreeMap<V, Candidacy> {
        &self.candidates
    }

    pub fn validator_balances(&self) -> &BTreeMap<V, u64> {
        &self.balances
    }

    pub fn redeems(&self) -> &BTreeMap<RedeemId, u64> {
        &self.redeems
    }

    pub fn tickets(&self) -> &BTreeMap<TicketId, Ticket> {
        &self.tickets
    }

    pub fn is_credited(&self, outpoint: &OutPoint) -> bool {
        self.deposits.contains(outpoint)
    }

    /// Every Bitcoin output credited so far, in ascending order.
    pub fn credited(&self) -> impl Iterator<Item = &OutPoint> {
        self.deposits.iter()
    }

    /// The same set, shared: an unchanged `Arc` means an unchanged set (it is copied on write).
    pub fn credited_set(&self) -> &Arc<BTreeSet<OutPoint>> {
        &self.deposits
    }

    pub fn next_redeem_id(&self) -> RedeemId {
        self.next_redeem_id
    }

    pub fn next_ticket_id(&self) -> TicketId {
        self.next_ticket_id
    }

    /// Engine invariants plus the registry ones: I7 (`Σ redeems = R_com`, `Σ tickets = B`) and
    /// `Σ validator balances = V`.
    pub fn check_invariants(&self) -> Result<()> {
        self.ledger.check_invariants()?;
        let redeems = sum(self.redeems.values().copied())?;
        let tickets = sum(self.tickets.values().map(|t| t.assets))?;
        let balances = sum(self.balances.values().copied())?;
        let l = &self.ledger;
        if redeems == l.reserve_committed as u128
            && tickets == l.unbonding_total as u128
            && balances == l.validator_unclaimed as u128
            && self.validators.len() <= MAX_VALIDATORS
            && self.validators.keys().all(|v| self.balances.contains_key(v))
        {
            Ok(())
        } else {
            Err(btcf_core::Error::AccountingViolation.into())
        }
    }

    // ---------------------------------------------------------------- quorum

    /// Checks, in this order: duplicates, membership, threshold.
    fn attest(&self, attesters: &[V]) -> Result<()> {
        for (i, a) in attesters.iter().enumerate() {
            if attesters[..i].contains(a) {
                return Err(Error::DuplicateAttester);
            }
        }
        if attesters.iter().any(|a| !self.validators.contains_key(a)) {
            return Err(Error::UnknownValidator);
        }
        // An empty federation can authorise nothing.
        let n = self.validators.len();
        if n == 0 || attesters.len() < threshold(n)? {
            return Err(Error::QuorumNotReached);
        }
        Ok(())
    }

    /// Points after awarding one to each attester of an executed operation (SPEC §7).
    fn awarded(&self, attesters: &[V]) -> Result<BTreeMap<V, u64>> {
        let mut points = self.validators.clone();
        for a in attesters {
            let p = points.get_mut(a).ok_or(Error::UnknownValidator)?;
            *p = p.checked_add(1).ok_or_else(overflow)?;
        }
        Ok(points)
    }

    // ---------------------------------------------------------------- operations that touch the state

    /// Read-only quote refresh (`preview`) committed to the state: accrual and vesting up to `now`.
    pub fn touch(&mut self, now: i64) -> Result<()> {
        let mut ledger = self.ledger;
        ledger.touch(now)?;
        self.ledger = ledger;
        Ok(())
    }

    /// Credits a confirmed Bitcoin deposit attested by the quorum. Returns the receipt of the mint.
    pub fn deposit(
        &mut self,
        now: i64,
        outpoint: OutPoint,
        sats: u64,
        attesters: &[V],
    ) -> Result<btcf_core::MintReceipt> {
        self.attest(attesters)?;
        if self.deposits.contains(&outpoint) {
            return Err(Error::DuplicateDeposit);
        }
        let mut ledger = self.ledger;
        let receipt = ledger.deposit(now, sats)?;
        let points = self.awarded(attesters)?;
        self.ledger = ledger;
        self.validators = points;
        Arc::make_mut(&mut self.deposits).insert(outpoint);
        Ok(receipt)
    }

    /// Burns `amount` BTCf of the caller and registers the sat claim.
    pub fn request_redeem(
        &mut self,
        now: i64,
        amount: u64,
        min_sats_out: u64,
    ) -> Result<(RedeemId, RedeemReceipt)> {
        let mut ledger = self.ledger;
        let receipt = ledger.request_redeem(now, amount, min_sats_out)?;
        let id = self.next_redeem_id;
        let next_id = id.checked_add(1).ok_or_else(overflow)?;
        self.ledger = ledger;
        self.redeems.insert(id, receipt.payout_sats);
        self.next_redeem_id = next_id;
        Ok((id, receipt))
    }

    /// The Bitcoin settlement cannot happen: the claim is converted back into BTCf. No points.
    pub fn refund_redeem(&mut self, now: i64, id: RedeemId, attesters: &[V]) -> Result<(u64, u64)> {
        self.attest(attesters)?;
        let payout = *self.redeems.get(&id).ok_or(Error::UnknownRedeem)?;
        let mut ledger = self.ledger;
        let minted = ledger.refund_redeem(now, payout)?;
        self.ledger = ledger;
        self.redeems.remove(&id);
        Ok((minted, payout))
    }

    pub fn stake(&mut self, now: i64, amount: u64, min_shares_out: u64) -> Result<u64> {
        let mut ledger = self.ledger;
        let shares = ledger.stake(now, amount, min_shares_out)?;
        self.ledger = ledger;
        Ok(shares)
    }

    pub fn request_unstake(
        &mut self,
        now: i64,
        shares: u64,
        min_assets_out: u64,
    ) -> Result<(TicketId, UnstakeReceipt)> {
        let mut ledger = self.ledger;
        let receipt = ledger.request_unstake(now, shares, min_assets_out)?;
        let id = self.next_ticket_id;
        let next_id = id.checked_add(1).ok_or_else(overflow)?;
        self.ledger = ledger;
        self.tickets.insert(id, Ticket { assets: receipt.assets, unlock_ts: receipt.unlock_ts });
        self.next_ticket_id = next_id;
        Ok((id, receipt))
    }

    // ---------------------------------------------------------------- operations that do not touch the state

    /// The Bitcoin payment of a redemption is confirmed. Returns the sats that left the reserve.
    pub fn settle_redeem(&mut self, id: RedeemId, attesters: &[V]) -> Result<u64> {
        self.attest(attesters)?;
        let payout = *self.redeems.get(&id).ok_or(Error::UnknownRedeem)?;
        let mut ledger = self.ledger;
        ledger.settle_redeem(payout)?;
        let points = self.awarded(attesters)?;
        self.ledger = ledger;
        self.validators = points;
        self.redeems.remove(&id);
        Ok(payout)
    }

    /// Releases an unbonding ticket (raw `now` compared to its unlock time). Returns the BTCf owed.
    pub fn claim_unstake(&mut self, now: i64, id: TicketId) -> Result<u64> {
        let ticket = *self.tickets.get(&id).ok_or(Error::UnknownTicket)?;
        let mut ledger = self.ledger;
        ledger.claim_unstake(now, ticket.assets, ticket.unlock_ts)?;
        self.ledger = ledger;
        self.tickets.remove(&id);
        Ok(ticket.assets)
    }

    /// A validator, active or retired, withdraws its whole reward balance.
    pub fn claim_validator(&mut self, validator: V) -> Result<u64> {
        let amount = *self.balances.get(&validator).ok_or(Error::UnknownValidator)?;
        if amount == 0 {
            return Err(Error::NothingToClaim);
        }
        let mut ledger = self.ledger;
        ledger.claim_validator_rewards(amount)?;
        self.ledger = ledger;
        self.balances.insert(validator, 0);
        Ok(amount)
    }

    /// Snapshot of the ledger and `producer`'s reward balance before [`Bank::collect_fee`].
    pub fn fee_snapshot(&self, producer: &V) -> (Ledger, Option<u64>) {
        (self.ledger, self.balances.get(producer).copied())
    }

    /// Restores the ledger and `producer`'s reward balance from [`Bank::fee_snapshot`].
    pub fn restore_fee(&mut self, producer: V, (ledger, balance): (Ledger, Option<u64>)) {
        self.ledger = ledger;
        match balance {
            Some(b) => {
                self.balances.insert(producer, b);
            }
            None => {
                self.balances.remove(&producer);
            }
        }
    }

    /// Credits a transaction fee paid in liquid BTCf to the block producer (an active validator).
    pub fn collect_fee(&mut self, producer: V, amount: u64) -> Result<()> {
        if !self.validators.contains_key(&producer) {
            return Err(Error::UnknownValidator);
        }
        let balance = self.balances.get(&producer).copied().unwrap_or(0);
        let balance = balance.checked_add(amount).ok_or_else(overflow)?;
        let mut ledger = self.ledger;
        ledger.collect_fee(amount)?;
        self.ledger = ledger;
        self.balances.insert(producer, balance);
        Ok(())
    }

    pub fn write_down_reserve(&mut self, sats: u64, attesters: &[V]) -> Result<()> {
        self.attest(attesters)?;
        let mut ledger = self.ledger;
        ledger.write_down_reserve(sats)?;
        let points = self.awarded(attesters)?;
        self.ledger = ledger;
        self.validators = points;
        Ok(())
    }

    pub fn write_up_reserve(&mut self, sats: u64, attesters: &[V]) -> Result<()> {
        self.attest(attesters)?;
        let mut ledger = self.ledger;
        ledger.write_up_reserve(sats)?;
        let points = self.awarded(attesters)?;
        self.ledger = ledger;
        self.validators = points;
        Ok(())
    }

    /// Records the stake moment. The account does not sign until `seat_ready` accepts them.
    pub fn enroll(&mut self, now: i64, validator: V) -> Result<()> {
        if self.validators.contains_key(&validator) || self.candidates.contains_key(&validator) {
            return Err(Error::DuplicateValidator);
        }
        self.candidates.insert(
            validator,
            Candidacy { since: now, hits: 0, misses: 0, last_slot: None, signing_key: None },
        );
        Ok(())
    }

    /// One verification of the latest block. Only counted from month 6 to month 12, once per slot.
    pub fn note_check(&mut self, now: i64, validator: V, correct: bool, slot: u64) -> Result<()> {
        let c = self.candidates.get_mut(&validator).ok_or(Error::UnknownValidator)?;
        let age = now.saturating_sub(c.since);
        if age < OBSERVE_AFTER || age >= VOTE_AFTER {
            return Err(Error::NotObserving);
        }
        if c.last_slot == Some(slot) {
            return Err(Error::AlreadyChecked);
        }
        c.last_slot = Some(slot);
        if correct {
            c.hits = c.hits.checked_add(1).ok_or_else(overflow)?;
        } else {
            c.misses = c.misses.checked_add(1).ok_or_else(overflow)?;
        }
        Ok(())
    }

    /// The compressed Bitcoin key used in the reserve multisig.
    /// Refused until the joiner has the right to vote on sends.
    pub fn declare_signing_key(&mut self, now: i64, validator: V, key: [u8; 33]) -> Result<()> {
        let c = self.candidates.get_mut(&validator).ok_or(Error::UnknownValidator)?;
        if !eligible(now, c) {
            return Err(Error::NotYetVoting);
        }
        if key[0] != 2 && key[0] != 3 {
            return Err(Error::Engine(btcf_core::Error::InvalidParams));
        }
        c.signing_key = Some(key);
        Ok(())
    }

    /// Seats candidates who may vote and have given their multisig key, up to `MAX_VALIDATORS`.
    /// Returns each seated validator with that key: from now on it co-signs the reserve.
    pub fn seat_ready(&mut self, now: i64) -> Result<Vec<(V, [u8; 33])>> {
        let ready: Vec<(V, [u8; 33])> = self
            .candidates
            .iter()
            .filter(|(_, c)| eligible(now, c))
            .filter_map(|(v, c)| c.signing_key.map(|k| (*v, k)))
            .collect();
        let mut seated = Vec::new();
        for (v, key) in ready {
            if self.validators.len() >= MAX_VALIDATORS {
                break;
            }
            self.candidates.remove(&v);
            self.validators.insert(v, 0);
            self.balances.entry(v).or_insert(0);
            seated.push((v, key));
        }
        Ok(seated)
    }

    /// Drops a candidate, or an active validator if at least one signer would remain.
    /// The caller returns the locked BTCf.
    pub fn resign(&mut self, validator: V) -> Result<()> {
        if self.candidates.remove(&validator).is_some() {
            return Ok(());
        }
        if !self.validators.contains_key(&validator) {
            return Err(Error::UnknownValidator);
        }
        if self.validators.len() <= 1 {
            return Err(Error::QuorumNotReached);
        }
        self.validators.remove(&validator);
        Ok(())
    }

    /// Governance: replaces the active federation. Attesters earn their point first; kept members
    /// keep their points, new ones start at 0, removed ones lose theirs (their balance stays claimable).
    pub fn set_validators(&mut self, validators: &[V], attesters: &[V]) -> Result<()> {
        self.attest(attesters)?;
        let proposed = federation(validators)?;
        let points = self.awarded(attesters)?;
        let mut balances = self.balances.clone();
        for v in proposed.keys() {
            balances.entry(*v).or_insert(0);
        }
        self.validators =
            proposed.keys().map(|v| (*v, points.get(v).copied().unwrap_or(0))).collect();
        self.balances = balances;
        Ok(())
    }

    // ---------------------------------------------------------------- emission

    /// Closes the current epoch (permissionless, one per call) and credits validator payouts.
    pub fn advance_epoch(&mut self, now: i64) -> Result<EpochOutcome<V>> {
        let points: Vec<(V, u64)> = self.validators.iter().map(|(v, p)| (*v, *p)).collect();
        let weights: Vec<u64> = points.iter().map(|(_, p)| *p).collect();
        let mut ledger = self.ledger;
        let report = ledger.advance_epoch(now, &weights)?;
        let mut balances = self.balances.clone();
        let mut payouts = Vec::with_capacity(points.len());
        for (i, (v, _)) in points.iter().enumerate() {
            let pay = report.payouts[i];
            let b = balances.get_mut(v).ok_or_else(|| Error::Engine(btcf_core::Error::AccountingViolation))?;
            *b = b.checked_add(pay).ok_or_else(overflow)?;
            payouts.push((*v, pay));
        }
        self.ledger = ledger;
        self.balances = balances;
        for p in self.validators.values_mut() {
            *p = 0;
        }
        Ok(EpochOutcome { report, points, payouts })
    }
}

/// A federation: at most `MAX_VALIDATORS` distinct members, all starting with 0 points.
fn federation<V: ValidatorId>(validators: &[V]) -> Result<BTreeMap<V, u64>> {
    if validators.len() > MAX_VALIDATORS {
        return Err(btcf_core::Error::TooManyValidators.into());
    }
    let mut set = BTreeMap::new();
    for v in validators {
        if set.insert(*v, 0).is_some() {
            return Err(Error::DuplicateValidator);
        }
    }
    Ok(set)
}

fn eligible(now: i64, c: &Candidacy) -> bool {
    if now.saturating_sub(c.since) < VOTE_AFTER {
        return false;
    }
    let total = c.hits.saturating_add(c.misses);
    total >= MIN_CHECKS && c.hits.saturating_mul(100) >= MIN_ACCURACY_PERCENT.saturating_mul(total)
}

fn sum(mut values: impl Iterator<Item = u64>) -> Result<u128> {
    values.try_fold(0u128, |acc, v| acc.checked_add(v as u128).ok_or_else(overflow))
}

#[cfg(test)]
mod tests {
    use super::*;
    use btcf_core::{EPOCH_SECONDS, UNIT};

    const T0: i64 = 1_700_000_000;

    fn outpoint(n: u8) -> OutPoint {
        OutPoint { txid: [n; 32], vout: 0 }
    }

    fn bank() -> Bank {
        Bank::new(T0, Params::default(), &[1, 2, 3, 4]).unwrap()
    }

    #[test]
    fn a_deposit_is_credited_once() {
        let mut b = bank();
        b.deposit(T0 + 1, outpoint(1), UNIT, &[1, 2, 3]).unwrap();
        let before = b.clone();
        assert_eq!(b.deposit(T0 + 2, outpoint(1), UNIT, &[1, 2, 3]), Err(Error::DuplicateDeposit));
        assert_eq!(b, before);
        b.deposit(T0 + 3, outpoint(2), UNIT, &[2, 3, 4]).unwrap();
        assert_eq!(b.ledger().reserve_total, 2 * UNIT);
        assert_eq!(b.validators()[&1], 1);
        assert_eq!(b.validators()[&2], 2);
        b.check_invariants().unwrap();
    }

    #[test]
    fn quorum_checks_run_in_order() {
        let mut b = bank();
        // q = floor(8/3) + 1 = 3.
        assert_eq!(b.deposit(T0, outpoint(1), UNIT, &[1, 1, 9]), Err(Error::DuplicateAttester));
        assert_eq!(b.deposit(T0, outpoint(1), UNIT, &[1, 9]), Err(Error::UnknownValidator));
        assert_eq!(b.deposit(T0, outpoint(1), UNIT, &[1, 2]), Err(Error::QuorumNotReached));
        let mut empty: Bank = Bank::new(T0, Params::default(), &[]).unwrap();
        assert_eq!(empty.write_up_reserve(1, &[]), Err(Error::QuorumNotReached));
    }

    #[test]
    fn full_cycle_keeps_the_registries_consistent() {
        let mut b = bank();
        let q = [1, 2, 3];
        b.deposit(T0 + 10, outpoint(1), 10 * UNIT, &q).unwrap();
        let shares = b.stake(T0 + 20, 4 * UNIT, 0).unwrap();
        let (r1, receipt) = b.request_redeem(T0 + 30, UNIT, 0).unwrap();
        let (r2, _) = b.request_redeem(T0 + 40, UNIT, 0).unwrap();
        assert_eq!(b.settle_redeem(r1, &q), Ok(receipt.payout_sats));
        b.refund_redeem(T0 + 50, r2, &q).unwrap();
        assert_eq!(b.settle_redeem(r2, &q), Err(Error::UnknownRedeem));
        b.check_invariants().unwrap();

        let end = T0 + EPOCH_SECONDS;
        assert_eq!(b.touch(end), Err(Error::Engine(btcf_core::Error::EpochAdvanceRequired)));
        let outcome = b.advance_epoch(end).unwrap();
        assert!(outcome.report.emission > 0);
        let paid: u64 = outcome.payouts.iter().map(|(_, p)| p).sum();
        assert_eq!(paid, outcome.report.validator_minted);
        assert!(b.validators().values().all(|p| *p == 0));
        b.check_invariants().unwrap();

        let (t, ticket) = b.request_unstake(end + 1, shares, 0).unwrap();
        assert_eq!(
            b.claim_unstake(ticket.unlock_ts - 1, t),
            Err(Error::Engine(btcf_core::Error::StillLocked))
        );
        assert_eq!(b.claim_unstake(ticket.unlock_ts, t), Ok(ticket.assets));
        let owed = b.validator_balances()[&1];
        assert_eq!(b.claim_validator(1), Ok(owed));
        assert_eq!(b.claim_validator(1), Err(Error::NothingToClaim));
        assert_eq!(b.claim_validator(42), Err(Error::UnknownValidator));
        b.check_invariants().unwrap();
    }

    #[test]
    fn retired_validators_keep_their_balance() {
        let mut b = bank();
        b.deposit(T0 + 1, outpoint(1), UNIT, &[1, 2, 3]).unwrap();
        b.advance_epoch(T0 + EPOCH_SECONDS).unwrap();
        assert_eq!(b.set_validators(&[2, 3, 3], &[1, 2, 3]), Err(Error::DuplicateValidator));
        b.set_validators(&[2, 3, 5], &[1, 2, 3]).unwrap();
        assert_eq!(b.validators().keys().copied().collect::<Vec<_>>(), vec![2, 3, 5]);
        assert_eq!(b.validators()[&2], 1);
        assert_eq!(b.validators()[&5], 0);
        assert!(b.validator_balances()[&1] > 0);
        assert_eq!(b.deposit(T0 + EPOCH_SECONDS + 1, outpoint(2), UNIT, &[1, 2, 3]), Err(Error::UnknownValidator));
        let owed = b.validator_balances()[&1];
        assert_eq!(b.claim_validator(1), Ok(owed));
        b.check_invariants().unwrap();
    }

    #[test]
    fn a_joiner_gives_a_signing_key_only_once_they_may_vote() {
        let mut b = bank();
        b.enroll(T0, 9).unwrap();
        let key = [2u8; 33];
        assert_eq!(b.declare_signing_key(T0 + VOTE_AFTER, 9, key), Err(Error::NotYetVoting));
        for slot in 1..=MIN_CHECKS {
            b.note_check(T0 + OBSERVE_AFTER + slot as i64, 9, true, slot).unwrap();
        }
        assert!(b.seat_ready(T0 + VOTE_AFTER).unwrap().is_empty());
        b.declare_signing_key(T0 + VOTE_AFTER, 9, key).unwrap();
        assert_eq!(b.seat_ready(T0 + VOTE_AFTER).unwrap(), vec![(9, key)]);
        assert!(b.validators().contains_key(&9));
        assert_eq!(bond_covering_one_btc(2 * UNIT, 4 * UNIT).unwrap(), 2 * UNIT);
        b.check_invariants().unwrap();
    }
}
