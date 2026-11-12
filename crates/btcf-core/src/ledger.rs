//! The BTCf ledger: reserve, supply, emission and staking pool (SPEC §3-6).

use crate::math::{add, mul_div_ceil, mul_div_floor, sub};
use crate::{
    Error, Result, BPS_DEN, EPOCH_SECONDS, MAX_FEE_BPS, MAX_RESERVE_SATS, MAX_SUPPLY,
    MAX_UNBONDING_SECONDS, MAX_VALIDATORS, MIN_SUPPLY, EPOCH_RATE_NUM, RATE_DEN,
    VALIDATOR_SHARE_BPS, VIRTUAL_ASSETS, VIRTUAL_SHARES,
};

/// Bounded configuration parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Params {
    pub mint_fee_bps: u16,
    pub redeem_fee_bps: u16,
    pub min_deposit_sats: u64,
    pub min_redeem_sats: u64,
    pub min_stake: u64,
    pub unbonding_seconds: i64,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            mint_fee_bps: 0,
            redeem_fee_bps: 10,
            min_deposit_sats: 10_000,
            min_redeem_sats: 10_000,
            min_stake: 1_000,
            unbonding_seconds: 7 * 86_400,
        }
    }
}

impl Params {
    pub fn validate(&self) -> Result<()> {
        let ok = self.mint_fee_bps <= MAX_FEE_BPS
            && self.redeem_fee_bps <= MAX_FEE_BPS
            && self.min_deposit_sats >= 1
            && self.min_redeem_sats >= 1
            && self.min_stake >= 1
            && (0..=MAX_UNBONDING_SECONDS).contains(&self.unbonding_seconds);
        if ok {
            Ok(())
        } else {
            Err(Error::InvalidParams)
        }
    }
}

/// Complete monetary state. Field names follow SPEC §3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Ledger {
    pub params: Params,

    /// `R_tot`: sats under custody, as attested by the validator quorum.
    pub reserve_total: u64,
    /// `R_com`: sats owed to redemptions awaiting Bitcoin settlement.
    pub reserve_committed: u64,

    /// `S`: BTCf minted and not burned, whoever holds them (vaults included).
    pub supply: u64,

    /// `A`: BTCf owned by the staking pool (vested).
    pub pool_assets: u64,
    /// `Sh`: sBTCf outstanding.
    pub pool_shares: u64,
    /// `U`: staking rewards minted but not yet vested.
    pub unvested_rewards: u64,
    pub vest_last_ts: i64,
    pub vest_end_ts: i64,
    /// `B`: BTCf leaving the pool, waiting for the unbonding delay.
    pub unbonding_total: u64,
    /// `V`: BTCf minted for validators and not yet claimed.
    pub validator_unclaimed: u64,

    pub epoch: u64,
    pub epoch_start_ts: i64,
    /// Supply integrated over time since the start of the epoch (fsat·seconds).
    pub acc_supply_seconds: u128,
    pub last_accrual_ts: i64,
}

/// Outcome of a deposit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MintReceipt {
    pub minted: u64,
    pub fee_sats: u64,
}

/// Outcome of a redemption request. `payout_sats` is the sat-denominated claim on the reserve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedeemReceipt {
    pub payout_sats: u64,
    pub fee_sats: u64,
}

/// Outcome of an unstake request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnstakeReceipt {
    /// BTCf owed to the staker once `unlock_ts` is reached. Fixed: no reward accrues meanwhile.
    pub assets: u64,
    pub unlock_ts: i64,
    /// BTCf burned because the pool became empty (virtual-share residue and unvested rewards).
    pub burned: u64,
}

/// Outcome of an epoch transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochReport {
    /// The epoch that just ended.
    pub epoch: u64,
    /// Emission accrued over the whole epoch, before truncation at the supply cap.
    pub pending: u64,
    /// `E = min(pending, MAX_SUPPLY − S)`: the emission allowed by the monetary rule.
    pub emission: u64,
    pub validator_emission: u64,
    pub staker_emission: u64,
    /// What was actually minted (≤ the corresponding emission).
    pub validator_minted: u64,
    pub staker_minted: u64,
    /// Per-validator payouts, in the order of the `points` slice.
    pub payouts: [u64; MAX_VALIDATORS],
}

impl Ledger {
    pub fn new(genesis_ts: i64, params: Params) -> Result<Self> {
        params.validate()?;
        // The first epoch must be representable.
        genesis_ts.checked_add(EPOCH_SECONDS).ok_or(Error::Overflow)?;
        Ok(Self {
            params,
            reserve_total: 0,
            reserve_committed: 0,
            supply: 0,
            pool_assets: 0,
            pool_shares: 0,
            unvested_rewards: 0,
            vest_last_ts: genesis_ts,
            vest_end_ts: genesis_ts,
            unbonding_total: 0,
            validator_unclaimed: 0,
            epoch: 0,
            epoch_start_ts: genesis_ts,
            acc_supply_seconds: 0,
            last_accrual_ts: genesis_ts,
        })
    }

    // ---------------------------------------------------------------- derived quantities

    /// `R`: reserve not committed to pending redemptions.
    pub fn reserve_free(&self) -> Result<u64> {
        sub(self.reserve_total, self.reserve_committed)
    }

    pub fn epoch_end_ts(&self) -> Result<i64> {
        self.epoch_start_ts.checked_add(EPOCH_SECONDS).ok_or(Error::Overflow)
    }

    /// Emission accrued so far in the current epoch (as of `last_accrual_ts`).
    pub fn pending_emission(&self) -> Result<u64> {
        let avg = self.acc_supply_seconds / (EPOCH_SECONDS as u128);
        let avg = u64::try_from(avg).map_err(|_| Error::Overflow)?;
        mul_div_floor(avg, EPOCH_RATE_NUM, RATE_DEN)
    }

    /// `S_eff`: minted supply plus accrued emission. The only supply used for quotes.
    pub fn effective_supply(&self) -> Result<u64> {
        add(self.supply, self.pending_emission()?)
    }

    /// BTCf freely held by users: `S − A − U − B − V`.
    pub fn liquid(&self) -> Result<u64> {
        let locked = add(
            add(self.pool_assets, self.unvested_rewards)?,
            add(self.unbonding_total, self.validator_unclaimed)?,
        )?;
        sub(self.supply, locked)
    }

    /// Coverage `P` as an exact fraction `(sats, fsat)`.
    pub fn coverage(&self) -> Result<(u64, u64)> {
        Ok((self.reserve_free()?, self.effective_supply()?))
    }

    /// sBTCf price as an exact fraction `(assets, shares)`, virtual offsets included.
    pub fn share_price(&self) -> Result<(u64, u64)> {
        Ok((add(self.pool_assets, VIRTUAL_ASSETS)?, add(self.pool_shares, VIRTUAL_SHARES)?))
    }

    /// The ledger as it would be at `now`, for read-only quotes.
    pub fn preview(&self, now: i64) -> Result<Self> {
        let mut copy = *self;
        copy.touch(now)?;
        Ok(copy)
    }

    // ---------------------------------------------------------------- time

    /// Time never runs backwards for the ledger.
    fn clamp(&self, now: i64) -> i64 {
        now.max(self.last_accrual_ts)
    }

    fn accrue_to(&mut self, t: i64) -> Result<()> {
        let dt = t.checked_sub(self.last_accrual_ts).ok_or(Error::Overflow)?;
        let dt = u128::try_from(dt).map_err(|_| Error::AccountingViolation)?;
        let add = (self.supply as u128).checked_mul(dt).ok_or(Error::Overflow)?;
        self.acc_supply_seconds =
            self.acc_supply_seconds.checked_add(add).ok_or(Error::Overflow)?;
        self.last_accrual_ts = t;
        Ok(())
    }

    fn sync_vesting(&mut self, now: i64) -> Result<()> {
        let t = now.min(self.vest_end_ts);
        if t <= self.vest_last_ts {
            return Ok(());
        }
        let released = if t == self.vest_end_ts {
            self.unvested_rewards
        } else {
            let elapsed = (t - self.vest_last_ts) as u64;
            let remaining = (self.vest_end_ts - self.vest_last_ts) as u64;
            mul_div_floor(self.unvested_rewards, elapsed, remaining)?
        };
        self.unvested_rewards = sub(self.unvested_rewards, released)?;
        self.pool_assets = add(self.pool_assets, released)?;
        self.vest_last_ts = t;
        Ok(())
    }

    /// Brings the ledger to `now`: accrues emission and vests staking rewards.
    /// Fails once the epoch is over: the epoch must be advanced first.
    pub fn touch(&mut self, now: i64) -> Result<i64> {
        let now = self.clamp(now);
        if now >= self.epoch_end_ts()? {
            return Err(Error::EpochAdvanceRequired);
        }
        self.accrue_to(now)?;
        self.sync_vesting(now)?;
        Ok(now)
    }

    // ---------------------------------------------------------------- BTC <-> BTCf

    /// Converts `sats` (free reserve) into BTCf at the current coverage. No fee, rounds down.
    fn sats_to_fsat(&self, sats: u64) -> Result<u64> {
        if self.supply == 0 {
            // Genesis rule: 1 BTCf = 1 BTC.
            return Ok(sats);
        }
        let reserve = self.reserve_free()?;
        if reserve == 0 {
            return Err(Error::ReserveEmpty);
        }
        mul_div_floor(sats, self.effective_supply()?, reserve)
    }

    /// Adds user-requested BTCf to the supply, within the cap (accrued emission included).
    fn mint(&mut self, amount: u64) -> Result<()> {
        self.supply = add(self.supply, amount)?;
        // `S + pending` may not fit in 64 bits when `S` is near `u64::MAX`: that is a cap breach,
        // not an overflow of a stored field.
        let pending = self.pending_emission()?;
        if self.supply > MAX_SUPPLY || pending > MAX_SUPPLY - self.supply {
            return Err(Error::SupplyCapExceeded);
        }
        Ok(())
    }

    /// Mints BTCf against `sats` of confirmed Bitcoin deposit.
    pub fn deposit(&mut self, now: i64, sats: u64) -> Result<MintReceipt> {
        let mut next = *self;
        next.touch(now)?;
        if sats < next.params.min_deposit_sats {
            return Err(Error::BelowMinimum);
        }
        let fee_sats = mul_div_ceil(sats, next.params.mint_fee_bps as u64, BPS_DEN)?;
        let net = sub(sats, fee_sats)?;
        let minted = next.sats_to_fsat(net)?;
        if minted == 0 {
            return Err(Error::ZeroAmount);
        }
        next.reserve_total = add(next.reserve_total, sats)?;
        if next.reserve_total > MAX_RESERVE_SATS {
            return Err(Error::ReserveCapExceeded);
        }
        next.mint(minted)?;
        *self = next;
        Ok(MintReceipt { minted, fee_sats })
    }

    /// Burns `amount` BTCf and commits the corresponding sats of reserve.
    pub fn request_redeem(&mut self, now: i64, amount: u64, min_sats_out: u64) -> Result<RedeemReceipt> {
        let mut next = *self;
        next.touch(now)?;
        if amount == 0 {
            return Err(Error::ZeroAmount);
        }
        if amount > next.liquid()? {
            return Err(Error::InsufficientLiquid);
        }
        let gross = mul_div_floor(amount, next.reserve_free()?, next.effective_supply()?)?;
        let fee_sats = mul_div_ceil(gross, next.params.redeem_fee_bps as u64, BPS_DEN)?;
        let payout_sats = sub(gross, fee_sats)?;
        if payout_sats < next.params.min_redeem_sats {
            return Err(Error::BelowMinimum);
        }
        if payout_sats < min_sats_out {
            return Err(Error::SlippageExceeded);
        }
        next.supply = sub(next.supply, amount)?;
        if next.supply != 0 && next.supply < MIN_SUPPLY {
            return Err(Error::BelowSupplyFloor);
        }
        next.reserve_committed = add(next.reserve_committed, payout_sats)?;
        if next.reserve_committed > next.reserve_total {
            return Err(Error::AccountingViolation);
        }
        *self = next;
        Ok(RedeemReceipt { payout_sats, fee_sats })
    }

    /// The Bitcoin payment of a redemption is confirmed: the sats leave the reserve.
    pub fn settle_redeem(&mut self, payout_sats: u64) -> Result<()> {
        if payout_sats > self.reserve_committed {
            return Err(Error::InsufficientCommitted);
        }
        self.reserve_committed -= payout_sats;
        self.reserve_total = sub(self.reserve_total, payout_sats)?;
        Ok(())
    }

    /// A redemption cannot be settled on Bitcoin: its sat claim is converted back into BTCf at the
    /// current coverage, as a fee-less deposit. Returns the BTCf to mint to the claimant.
    pub fn refund_redeem(&mut self, now: i64, payout_sats: u64) -> Result<u64> {
        let mut next = *self;
        next.touch(now)?;
        if payout_sats == 0 {
            return Err(Error::ZeroAmount);
        }
        if payout_sats > next.reserve_committed {
            return Err(Error::InsufficientCommitted);
        }
        // Quote against the reserve *before* the claim is released.
        let minted = next.sats_to_fsat(payout_sats)?;
        if minted == 0 {
            return Err(Error::ZeroAmount);
        }
        next.reserve_committed -= payout_sats;
        next.mint(minted)?;
        *self = next;
        Ok(minted)
    }

    /// Quorum-approved reserve write-down (loss, theft, unrecoverable output). Lowers coverage.
    pub fn write_down_reserve(&mut self, sats: u64) -> Result<()> {
        if sats > self.reserve_free()? {
            return Err(Error::InsufficientReserve);
        }
        self.reserve_total -= sats;
        Ok(())
    }

    /// Quorum-approved reserve write-up (surplus found in custody). Raises coverage, mints nothing.
    pub fn write_up_reserve(&mut self, sats: u64) -> Result<()> {
        let total = add(self.reserve_total, sats)?;
        if total > MAX_RESERVE_SATS {
            return Err(Error::ReserveCapExceeded);
        }
        self.reserve_total = total;
        Ok(())
    }

    // ---------------------------------------------------------------- staking

    /// Stakes `amount` BTCf; returns the sBTCf to mint.
    pub fn stake(&mut self, now: i64, amount: u64, min_shares_out: u64) -> Result<u64> {
        let mut next = *self;
        next.touch(now)?;
        if amount < next.params.min_stake {
            return Err(Error::BelowMinimum);
        }
        if amount > next.liquid()? {
            return Err(Error::InsufficientLiquid);
        }
        let (assets, shares) = next.share_price()?;
        let minted = mul_div_floor(amount, shares, assets)?;
        if minted == 0 {
            return Err(Error::ZeroAmount);
        }
        if minted < min_shares_out {
            return Err(Error::SlippageExceeded);
        }
        next.pool_assets = add(next.pool_assets, amount)?;
        next.pool_shares = add(next.pool_shares, minted)?;
        // Keep the virtual-offset sums representable.
        next.share_price()?;
        *self = next;
        Ok(minted)
    }

    /// Burns `shares` sBTCf and starts the unbonding delay.
    pub fn request_unstake(&mut self, now: i64, shares: u64, min_assets_out: u64) -> Result<UnstakeReceipt> {
        let mut next = *self;
        let now = next.touch(now)?;
        if shares == 0 {
            return Err(Error::ZeroAmount);
        }
        if shares > next.pool_shares {
            return Err(Error::InsufficientShares);
        }
        let (price_assets, price_shares) = next.share_price()?;
        let assets = mul_div_floor(shares, price_assets, price_shares)?;
        if assets == 0 {
            return Err(Error::ZeroAmount);
        }
        if assets < min_assets_out {
            return Err(Error::SlippageExceeded);
        }
        next.pool_shares -= shares;
        next.pool_assets = sub(next.pool_assets, assets)?;
        next.unbonding_total = add(next.unbonding_total, assets)?;

        let mut burned = 0;
        if next.pool_shares == 0 {
            // Nobody is left to own the virtual-share residue and the unvested rewards.
            burned = add(next.pool_assets, next.unvested_rewards)?;
            next.supply = sub(next.supply, burned)?;
            next.pool_assets = 0;
            next.unvested_rewards = 0;
        }
        let unlock_ts = now.checked_add(next.params.unbonding_seconds).ok_or(Error::Overflow)?;
        *self = next;
        Ok(UnstakeReceipt { assets, unlock_ts, burned })
    }

    /// Releases an unbonding ticket. The caller owns the ticket and passes its content.
    pub fn claim_unstake(&mut self, now: i64, assets: u64, unlock_ts: i64) -> Result<()> {
        if now < unlock_ts {
            return Err(Error::StillLocked);
        }
        if assets > self.unbonding_total {
            return Err(Error::InsufficientUnbonding);
        }
        self.unbonding_total -= assets;
        Ok(())
    }

    /// A transaction fee of `amount` liquid BTCf is credited to the block producer's unclaimed
    /// rewards. Supply-neutral (`S` unchanged, `liquid` → `V`): coverage `P` does not move.
    /// Does not touch the state, so it stays possible while the epoch awaits its advance.
    pub fn collect_fee(&mut self, amount: u64) -> Result<()> {
        if amount > self.liquid()? {
            return Err(Error::InsufficientLiquid);
        }
        self.validator_unclaimed = add(self.validator_unclaimed, amount)?;
        Ok(())
    }

    /// A validator withdraws `amount` of its minted rewards.
    pub fn claim_validator_rewards(&mut self, amount: u64) -> Result<()> {
        if amount > self.validator_unclaimed {
            return Err(Error::InsufficientValidatorRewards);
        }
        self.validator_unclaimed -= amount;
        Ok(())
    }

    // ---------------------------------------------------------------- emission

    /// Closes the current epoch and mints its emission. Permissionless; one epoch per call.
    ///
    /// `points[i]` is the number of operations validator `i` attested during the epoch; the slice
    /// length is the number of active validators.
    pub fn advance_epoch(&mut self, now: i64, points: &[u64]) -> Result<EpochReport> {
        if points.len() > MAX_VALIDATORS {
            return Err(Error::TooManyValidators);
        }
        let mut next = *self;
        let now = next.clamp(now);
        let end = next.epoch_end_ts()?;
        if now < end {
            return Err(Error::EpochNotOver);
        }
        let new_end = end.checked_add(EPOCH_SECONDS).ok_or(Error::Overflow)?;
        next.accrue_to(end)?;
        // Rewards of the previous epoch are fully vested at `end`.
        next.sync_vesting(end)?;
        if next.unvested_rewards != 0 {
            return Err(Error::AccountingViolation);
        }

        // Truncated at the supply cap: the transition itself can never overflow.
        let pending = next.pending_emission()?;
        let emission = pending.min(MAX_SUPPLY.saturating_sub(next.supply));
        let validator_emission = mul_div_floor(emission, VALIDATOR_SHARE_BPS, BPS_DEN)?;
        let staker_emission = sub(emission, validator_emission)?;

        let mut payouts = [0u64; MAX_VALIDATORS];
        let mut validator_minted = 0u64;
        if !points.is_empty() {
            // 128-bit weights: no value of `points` can make the epoch transition fail.
            let total: u128 = points.iter().map(|p| *p as u128).sum();
            for (i, p) in points.iter().enumerate() {
                let (weight, weights) =
                    if total == 0 { (1, points.len() as u128) } else { (*p as u128, total) };
                // weight <= weights, so the quotient fits in 64 bits.
                payouts[i] = ((validator_emission as u128) * weight / weights) as u64;
                validator_minted = add(validator_minted, payouts[i])?;
            }
        }

        let staker_minted = if next.pool_shares > 0 { staker_emission } else { 0 };
        if staker_minted > 0 {
            next.unvested_rewards = staker_minted;
        }
        next.vest_last_ts = end;
        next.vest_end_ts = new_end;

        next.supply = add(next.supply, add(validator_minted, staker_minted)?)?;
        next.validator_unclaimed = add(next.validator_unclaimed, validator_minted)?;

        let report = EpochReport {
            epoch: next.epoch,
            pending,
            emission,
            validator_emission,
            staker_emission,
            validator_minted,
            staker_minted,
            payouts,
        };
        next.epoch = next.epoch.checked_add(1).ok_or(Error::Overflow)?;
        next.epoch_start_ts = end;
        next.acc_supply_seconds = 0;
        next.last_accrual_ts = end;
        *self = next;
        Ok(report)
    }

    // ---------------------------------------------------------------- self-check

    /// Structural invariants that must hold after every operation (SPEC §9: I1, I2, I4 bound).
    /// The chain bank asserts this at the end of every transaction.
    pub fn check_invariants(&self) -> Result<()> {
        let end = self.epoch_end_ts()?;
        let ok = self.reserve_committed <= self.reserve_total
            && self.reserve_total <= MAX_RESERVE_SATS
            && self.supply <= MAX_SUPPLY
            && self.liquid().is_ok()
            // The share price never drops below 1.
            && self.pool_assets >= self.pool_shares
            // An empty pool owns nothing.
            && (self.pool_shares > 0 || (self.pool_assets == 0 && self.unvested_rewards == 0))
            && self.epoch_start_ts <= self.last_accrual_ts
            && self.last_accrual_ts <= end
            && self.vest_last_ts <= self.vest_end_ts
            && self.vest_end_ts <= end
            && (self.unvested_rewards == 0 || self.vest_last_ts < self.vest_end_ts)
            && self.effective_supply().is_ok();
        if ok {
            Ok(())
        } else {
            Err(Error::AccountingViolation)
        }
    }
}
