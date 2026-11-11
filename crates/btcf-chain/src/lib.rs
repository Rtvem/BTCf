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

use btcf_core::quorum::threshold;
use btcf_core::{EpochReport, Ledger, Params, RedeemReceipt, UnstakeReceipt, MAX_VALIDATORS};

/// Validator identifiers: any ordered, copyable key (the chain uses the validator's 32-byte account,
/// the differential tests use the reference model's `u64`).
pub trait ValidatorId: Ord + Copy + core::fmt::Debug {}
impl<T: Ord + Copy + core::fmt::Debug> ValidatorId for T {}

pub type RedeemId = u64;
pub type TicketId = u64;

/// Identity of a Bitcoin deposit (SPEC §8): it can be credited at most once (I6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutPoint {
    pub txid: [u8; 32],
    pub vout: u32,
}

/// An unbonding ticket: `assets` BTCf released at `unlock_ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
pub struct Bank<V = u64> {
    ledger: Ledger,
    /// Active federation and the points each member earned in the current epoch.
    validators: BTreeMap<V, u64>,
    /// Unclaimed rewards of every validator ever active. Their sum is `V`.
    balances: BTreeMap<V, u64>,
    redeems: BTreeMap<RedeemId, u64>,
    tickets: BTreeMap<TicketId, Ticket>,
    deposits: BTreeSet<OutPoint>,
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
            redeems: BTreeMap::new(),
            tickets: BTreeMap::new(),
            deposits: BTreeSet::new(),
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
        self.deposits.insert(outpoint);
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
}
