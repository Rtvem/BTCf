//! A small "world" around the ledger: users, tickets, pending redemptions and validators.
//! It plays the role of the token program and of the on-chain records, so that the tests can check
//! the invariants that span the ledger and its environment (SPEC §9).

#![allow(dead_code)]

use btcf_core::{Error, Ledger, Params, MAX_VALIDATORS};

pub const USERS: usize = 6;
pub const GENESIS: i64 = 1_800_000_000;

#[derive(Debug, Clone)]
pub enum Op {
    Deposit { user: usize, sats: u64 },
    Redeem { user: usize, pct: u64 },
    Settle { index: usize },
    Refund { index: usize },
    Stake { user: usize, pct: u64 },
    Unstake { user: usize, pct: u64 },
    ClaimUnstake { index: usize },
    Transfer { from: usize, to: usize, pct: u64 },
    /// Lets time pass; `crank` advances every epoch that became due.
    Wait { dt: i64, crank: bool },
    Advance,
    SetValidators { n: usize },
    Points { validator: usize, points: u64 },
    ValidatorClaim { validator: usize, pct: u64 },
    WriteDown { bps: u64 },
}

#[derive(Debug, Clone)]
pub struct World {
    pub ledger: Ledger,
    pub now: i64,
    pub balances: [u64; USERS],
    pub shares: [u64; USERS],
    /// (user, assets, unlock_ts)
    pub tickets: Vec<(usize, u64, i64)>,
    /// (user, payout_sats)
    pub redemptions: Vec<(usize, u64)>,
    pub validators: usize,
    pub points: [u64; MAX_VALIDATORS],
    pub validator_unclaimed: [u64; MAX_VALIDATORS],
    pub sats_in: u128,
    pub sats_out: u128,
    pub written_down: u128,
}

fn frac_ge(a: (u64, u64), b: (u64, u64)) -> bool {
    (a.0 as u128) * (b.1 as u128) >= (b.0 as u128) * (a.1 as u128)
}

fn pct_of(x: u64, pct: u64) -> u64 {
    ((x as u128) * (pct.min(100) as u128) / 100) as u64
}

impl World {
    pub fn new(params: Params) -> Self {
        Self {
            ledger: Ledger::new(GENESIS, params).unwrap(),
            now: GENESIS,
            balances: [0; USERS],
            shares: [0; USERS],
            tickets: Vec::new(),
            redemptions: Vec::new(),
            validators: 3,
            points: [0; MAX_VALIDATORS],
            validator_unclaimed: [0; MAX_VALIDATORS],
            sats_in: 0,
            sats_out: 0,
            written_down: 0,
        }
    }

    pub fn crank(&mut self) {
        while self.now >= self.ledger.epoch_end_ts().unwrap() {
            self.advance().unwrap();
        }
    }

    pub fn advance(&mut self) -> Result<btcf_core::EpochReport, Error> {
        let supply_before = self.ledger.supply;
        let stakers_before = self.ledger.pool_shares > 0;
        let report = self.ledger.advance_epoch(self.now, &self.points[..self.validators])?;
        // I5: never more than the rule allows; exact (up to per-validator dust) when both groups exist.
        assert_eq!(report.validator_emission + report.staker_emission, report.emission);
        assert_eq!(report.validator_emission, report.emission / 4);
        assert!(report.validator_minted <= report.validator_emission);
        assert!(report.staker_minted <= report.staker_emission);
        if self.validators > 0 {
            assert!(report.validator_emission - report.validator_minted < self.validators as u64);
        } else {
            assert_eq!(report.validator_minted, 0);
        }
        assert_eq!(report.staker_minted, if stakers_before { report.staker_emission } else { 0 });
        assert_eq!(self.ledger.supply, supply_before + report.validator_minted + report.staker_minted);
        let mut paid = 0;
        for i in 0..MAX_VALIDATORS {
            if i >= self.validators {
                assert_eq!(report.payouts[i], 0);
            }
            self.validator_unclaimed[i] += report.payouts[i];
            paid += report.payouts[i];
        }
        assert_eq!(paid, report.validator_minted);
        self.points = [0; MAX_VALIDATORS];
        Ok(report)
    }

    /// Applies `op`, then checks every invariant. Returns the ledger error, if any.
    pub fn apply(&mut self, op: &Op) -> Result<(), Error> {
        let ledger_before = self.ledger;
        let preview = self.ledger.preview(self.now);
        let mut may_lower_coverage = false;

        let result: Result<(), Error> = (|| {
            match *op {
                Op::Deposit { user, sats } => {
                    let r = self.ledger.deposit(self.now, sats)?;
                    assert!(r.minted > 0);
                    self.balances[user] += r.minted;
                    self.sats_in += sats as u128;
                }
                Op::Redeem { user, pct } => {
                    let amount = pct_of(self.balances[user], pct);
                    let r = self.ledger.request_redeem(self.now, amount, 0)?;
                    self.balances[user] -= amount;
                    self.redemptions.push((user, r.payout_sats));
                }
                Op::Settle { index } => {
                    if self.redemptions.is_empty() {
                        return Ok(());
                    }
                    let (_, payout) = self.redemptions[index % self.redemptions.len()];
                    self.ledger.settle_redeem(payout)?;
                    self.redemptions.swap_remove(index % self.redemptions.len());
                    self.sats_out += payout as u128;
                }
                Op::Refund { index } => {
                    if self.redemptions.is_empty() {
                        return Ok(());
                    }
                    let (user, payout) = self.redemptions[index % self.redemptions.len()];
                    let minted = self.ledger.refund_redeem(self.now, payout)?;
                    self.redemptions.swap_remove(index % self.redemptions.len());
                    self.balances[user] += minted;
                }
                Op::Stake { user, pct } => {
                    let amount = pct_of(self.balances[user], pct);
                    let shares = self.ledger.stake(self.now, amount, 0)?;
                    self.balances[user] -= amount;
                    self.shares[user] += shares;
                }
                Op::Unstake { user, pct } => {
                    let shares = pct_of(self.shares[user], pct);
                    let r = self.ledger.request_unstake(self.now, shares, 0)?;
                    self.shares[user] -= shares;
                    self.tickets.push((user, r.assets, r.unlock_ts));
                }
                Op::ClaimUnstake { index } => {
                    if self.tickets.is_empty() {
                        return Ok(());
                    }
                    let (user, assets, unlock) = self.tickets[index % self.tickets.len()];
                    self.ledger.claim_unstake(self.now, assets, unlock)?;
                    self.tickets.swap_remove(index % self.tickets.len());
                    self.balances[user] += assets;
                }
                Op::Transfer { from, to, pct } => {
                    let amount = pct_of(self.balances[from], pct);
                    self.balances[from] -= amount;
                    self.balances[to] += amount;
                }
                Op::Wait { dt, crank } => {
                    self.now += dt;
                    may_lower_coverage = true;
                    if crank {
                        self.crank();
                    }
                }
                Op::Advance => {
                    may_lower_coverage = true;
                    self.advance()?;
                }
                Op::SetValidators { n } => {
                    self.validators = n.min(MAX_VALIDATORS);
                    for i in self.validators..MAX_VALIDATORS {
                        self.points[i] = 0;
                    }
                }
                Op::Points { validator, points } => {
                    if self.validators > 0 {
                        self.points[validator % self.validators] += points;
                    }
                }
                Op::ValidatorClaim { validator, pct } => {
                    let v = validator % MAX_VALIDATORS;
                    let amount = pct_of(self.validator_unclaimed[v], pct);
                    self.ledger.claim_validator_rewards(amount)?;
                    self.validator_unclaimed[v] -= amount;
                    self.balances[v % USERS] += amount;
                }
                Op::WriteDown { bps } => {
                    may_lower_coverage = true;
                    let sats = ((self.ledger.reserve_free()? as u128) * (bps.min(10_000) as u128) / 10_000) as u64;
                    self.ledger.write_down_reserve(sats)?;
                    self.written_down += sats as u128;
                }
            }
            Ok(())
        })();

        if result.is_err() {
            assert_eq!(self.ledger, ledger_before, "a failed operation must not change the ledger: {op:?}");
        }
        self.check(op, &preview, may_lower_coverage);
        result
    }

    fn check(&self, op: &Op, before: &Result<Ledger, Error>, may_lower_coverage: bool) {
        let l = &self.ledger;
        l.check_invariants().unwrap_or_else(|e| panic!("{e:?} after {op:?}: {l:#?}"));

        // I1
        assert!(l.reserve_committed <= l.reserve_total);
        // I2
        let liquid: u128 = self.balances.iter().map(|b| *b as u128).sum();
        assert_eq!(liquid, l.liquid().unwrap() as u128, "I2 liquid after {op:?}");
        let shares: u128 = self.shares.iter().map(|b| *b as u128).sum();
        assert_eq!(shares, l.pool_shares as u128, "shares after {op:?}");
        let unclaimed: u128 = self.validator_unclaimed.iter().map(|b| *b as u128).sum();
        assert_eq!(unclaimed, l.validator_unclaimed as u128);
        // I7
        let tickets: u128 = self.tickets.iter().map(|t| t.1 as u128).sum();
        assert_eq!(tickets, l.unbonding_total as u128, "I7 tickets after {op:?}");
        let owed: u128 = self.redemptions.iter().map(|t| t.1 as u128).sum();
        assert_eq!(owed, l.reserve_committed as u128, "I7 redemptions after {op:?}");
        // Reserve conservation: every sat is accounted for.
        assert_eq!(l.reserve_total as u128 + self.sats_out + self.written_down, self.sats_in);

        // Compare both states at the same instant: some operations do not bring the ledger to `now`.
        if let (Ok(before), Ok(after), false) = (before, &l.preview(self.now), may_lower_coverage) {
            // I3: coverage never decreases under a user operation.
            if before.supply > 0 && after.supply > 0 {
                let (b, a) = (before.coverage().unwrap(), after.coverage().unwrap());
                assert!(frac_ge(a, b), "I3 after {op:?}: {b:?} -> {a:?}");
            }
            // I4: the share price never decreases while the pool has shares.
            if before.pool_shares > 0 && after.pool_shares > 0 {
                let (b, a) = (before.share_price().unwrap(), after.share_price().unwrap());
                assert!(frac_ge(a, b), "I4 after {op:?}: {b:?} -> {a:?}");
            }
        }
    }

    /// I9: everybody leaves. Every claim must be payable out of the reserve.
    pub fn run_on_the_bank(&mut self) {
        // The random clock may have gone backwards; tickets are dated with the ledger's own clock.
        self.now = self.now.max(self.ledger.last_accrual_ts);
        // Leave the staking pool, wait for the unbonding delay, claim.
        self.crank();
        for user in 0..USERS {
            let _ = self.apply(&Op::Unstake { user, pct: 100 });
        }
        assert_eq!(self.ledger.pool_shares, 0, "all shares must be redeemable");
        self.now += self.ledger.params.unbonding_seconds;
        self.crank();
        while !self.tickets.is_empty() {
            self.apply(&Op::ClaimUnstake { index: 0 }).unwrap();
        }
        for v in 0..MAX_VALIDATORS {
            self.apply(&Op::ValidatorClaim { validator: v, pct: 100 }).unwrap();
        }
        // Everything that exists is now liquid.
        assert_eq!(self.ledger.liquid().unwrap(), self.ledger.supply);
        if self.ledger.supply > 0 && self.ledger.reserve_free().unwrap() == 0 {
            // The whole free reserve was written down: nothing is left to share out.
            return;
        }
        let pending_before = self.redemptions.len();
        let free_before = self.ledger.reserve_free().unwrap();
        for user in 0..USERS {
            match self.apply(&Op::Redeem { user, pct: 100 }) {
                Ok(()) => {}
                // Dust: below the minimum payout, or the rest of the supply would fall under the floor.
                Err(Error::BelowMinimum) | Err(Error::ZeroAmount) | Err(Error::BelowSupplyFloor) => {}
                Err(e) => panic!("redeem failed during the run: {e:?}"),
            }
        }
        // Dust holders can pool their BTCf: the last holder redeems the whole remaining supply.
        for user in 1..USERS {
            self.apply(&Op::Transfer { from: user, to: 0, pct: 100 }).unwrap();
        }
        match self.apply(&Op::Redeem { user: 0, pct: 100 }) {
            Ok(()) => assert_eq!(self.ledger.supply, 0),
            Err(Error::BelowMinimum) | Err(Error::ZeroAmount) => {
                let l = self.ledger.preview(self.now).unwrap();
                let (r, s) = l.coverage().unwrap();
                let value = (l.supply as u128) * (r as u128) / (s.max(1) as u128);
                assert!(value < 2 * l.params.min_redeem_sats as u128, "only dust may remain: {l:#?}");
            }
            Err(e) => panic!("final redeem failed: {e:?}"),
        }
        let owed: u128 = self.redemptions[pending_before..].iter().map(|r| r.1 as u128).sum();
        assert!(owed <= free_before as u128, "I9: claims exceed the free reserve");
        while !self.redemptions.is_empty() {
            self.apply(&Op::Settle { index: 0 }).unwrap();
        }
        assert_eq!(self.ledger.reserve_committed, 0);
    }
}
