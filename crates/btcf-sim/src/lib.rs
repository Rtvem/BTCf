//! Economic simulator for BTCf.
//!
//! The simulator does not re-implement the monetary rules: it drives the real engine
//! (`btcf_core::Ledger`) with aggregate behaviour (deposits, redemptions, staking, validators) and
//! reports what happens to supply, reserve, coverage and to three reference investors.
//!
//! Floating point is used here for scenario inputs and for display only. Every monetary quantity
//! is computed by the engine, in integers.

use btcf_core::{Error, Ledger, Params, EPOCH_SECONDS, MAX_VALIDATORS, UNIT};

/// Scenario parameters. Rates are fractions (0.6 = 60 %), amounts are in BTC.
#[derive(Debug, Clone, PartialEq)]
pub struct Scenario {
    /// Number of epochs (days) to simulate.
    pub days: u32,
    /// Engine steps per epoch.
    pub steps_per_epoch: u32,
    /// BTC deposited at genesis.
    pub initial_btc: f64,
    /// Share of the supply the holders try to keep staked.
    pub staked_share: f64,
    /// Number of protocol validators (0..=MAX_VALIDATORS) and how many of them attest nothing.
    pub validators: usize,
    pub validators_offline: usize,
    /// Share of their rewards the validators redeem into BTC as soon as they receive them.
    pub validator_redeem_share: f64,
    /// New BTC deposited each day, and its daily growth ("adoption").
    pub daily_deposit_btc: f64,
    pub deposit_growth: f64,
    /// Share of the liquid BTCf redeemed each day.
    pub daily_redeem_share: f64,
    /// Bitcoin settlement delay of a redemption, in steps.
    pub settlement_steps: u32,
    pub mint_fee_bps: u16,
    pub redeem_fee_bps: u16,
    pub unbonding_days: u32,
    /// Mass withdrawal: at the start of day `run_day`, holders of `run_share` of the supply leave.
    pub run_day: Option<u32>,
    pub run_share: f64,
    /// Reserve loss: at the start of day `loss_day`, `loss_share` of the free reserve is written down.
    pub loss_day: Option<u32>,
    pub loss_share: f64,
    /// BTC price in USD at genesis and its daily drift. Only used to express amounts in USD.
    pub btc_price_usd: f64,
    pub btc_price_drift: f64,
}

impl Default for Scenario {
    fn default() -> Self {
        Self {
            days: 1_826,
            steps_per_epoch: 24,
            initial_btc: 1_000.0,
            staked_share: 0.6,
            validators: 7,
            validators_offline: 0,
            validator_redeem_share: 0.5,
            daily_deposit_btc: 0.0,
            deposit_growth: 0.0,
            daily_redeem_share: 0.0,
            settlement_steps: 1,
            mint_fee_bps: 0,
            redeem_fee_bps: 10,
            unbonding_days: 7,
            run_day: None,
            run_share: 0.0,
            loss_day: None,
            loss_share: 0.0,
            btc_price_usd: 100_000.0,
            btc_price_drift: 0.0,
        }
    }
}

impl Scenario {
    /// Sets a parameter from its command-line name.
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        fn num<T: core::str::FromStr>(key: &str, value: &str) -> Result<T, String> {
            value.parse().map_err(|_| format!("invalid value for --{key}: {value}"))
        }
        match key {
            "days" => self.days = num(key, value)?,
            "steps-per-epoch" => self.steps_per_epoch = num(key, value)?,
            "initial-btc" => self.initial_btc = num(key, value)?,
            "staked-share" => self.staked_share = num(key, value)?,
            "validators" => self.validators = num(key, value)?,
            "validators-offline" => self.validators_offline = num(key, value)?,
            "validator-redeem-share" => self.validator_redeem_share = num(key, value)?,
            "daily-deposit-btc" => self.daily_deposit_btc = num(key, value)?,
            "deposit-growth" => self.deposit_growth = num(key, value)?,
            "daily-redeem-share" => self.daily_redeem_share = num(key, value)?,
            "settlement-steps" => self.settlement_steps = num(key, value)?,
            "mint-fee-bps" => self.mint_fee_bps = num(key, value)?,
            "redeem-fee-bps" => self.redeem_fee_bps = num(key, value)?,
            "unbonding-days" => self.unbonding_days = num(key, value)?,
            "run-day" => self.run_day = Some(num(key, value)?),
            "run-share" => self.run_share = num(key, value)?,
            "loss-day" => self.loss_day = Some(num(key, value)?),
            "loss-share" => self.loss_share = num(key, value)?,
            "btc-price-usd" => self.btc_price_usd = num(key, value)?,
            "btc-price-drift" => self.btc_price_drift = num(key, value)?,
            _ => return Err(format!("unknown parameter --{key}")),
        }
        Ok(())
    }

    pub const KEYS: &'static [(&'static str, &'static str)] = &[
        ("days", "epochs (days) to simulate"),
        ("steps-per-epoch", "engine steps per epoch"),
        ("initial-btc", "BTC deposited at genesis"),
        ("staked-share", "share of the supply kept staked (0..1)"),
        ("validators", "number of protocol validators (0..=100)"),
        ("validators-offline", "validators attesting nothing"),
        ("validator-redeem-share", "share of validator rewards redeemed into BTC (0..1)"),
        ("daily-deposit-btc", "new BTC deposited each day"),
        ("deposit-growth", "daily growth of the deposits (0.001 = +0.1 %)"),
        ("daily-redeem-share", "share of the liquid BTCf redeemed each day (0..1)"),
        ("settlement-steps", "Bitcoin settlement delay of a redemption, in steps"),
        ("mint-fee-bps", "deposit fee, basis points (max 100)"),
        ("redeem-fee-bps", "redemption fee, basis points (max 100)"),
        ("unbonding-days", "unstaking delay, days (max 90)"),
        ("run-day", "day of a mass withdrawal"),
        ("run-share", "share of the supply leaving in the mass withdrawal (0..1)"),
        ("loss-day", "day of a reserve loss"),
        ("loss-share", "share of the free reserve lost (0..1)"),
        ("btc-price-usd", "BTC price at genesis, USD (display only)"),
        ("btc-price-drift", "daily BTC price drift (display only)"),
    ];

    fn validate(&self) -> Result<(), String> {
        let share = |name: &str, x: f64| {
            if (0.0..=1.0).contains(&x) {
                Ok(())
            } else {
                Err(format!("{name} must be between 0 and 1"))
            }
        };
        share("staked-share", self.staked_share)?;
        share("validator-redeem-share", self.validator_redeem_share)?;
        share("daily-redeem-share", self.daily_redeem_share)?;
        share("run-share", self.run_share)?;
        share("loss-share", self.loss_share)?;
        if self.validators > MAX_VALIDATORS || self.validators_offline > self.validators {
            return Err(format!("validators must be 0..={MAX_VALIDATORS} and validators-offline <= validators"));
        }
        if self.steps_per_epoch == 0 || EPOCH_SECONDS % self.steps_per_epoch as i64 != 0 {
            return Err(format!("steps-per-epoch must divide {EPOCH_SECONDS}"));
        }
        if !(self.initial_btc >= 0.0001 && self.initial_btc <= 21_000_000.0) {
            return Err("initial-btc must be between 0.0001 and 21000000".into());
        }
        if !(self.daily_deposit_btc >= 0.0 && self.deposit_growth > -1.0) {
            return Err("daily-deposit-btc must be >= 0 and deposit-growth > -1".into());
        }
        Ok(())
    }
}

/// State of the system at the end of an epoch. BTC and BTCf amounts are in base units.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub day: u32,
    pub supply: u64,
    pub reserve: u64,
    pub reserve_committed: u64,
    /// Sats backing one BTCf (1.0 at genesis).
    pub coverage: f64,
    pub emission: u64,
    pub validator_minted: u64,
    pub staker_minted: u64,
    pub staked: u64,
    pub liquid: u64,
    pub unbonding: u64,
    /// BTCf price of one sBTCf.
    pub share_price: f64,
    /// Sats paid out to redemptions during the epoch.
    pub redeemed_sats: u64,
    pub deposited_sats: u64,
    /// Validator rewards of the epoch, valued in sats at the epoch's coverage.
    pub validator_income_sats: f64,
    /// BTC value of 1 BTC converted at genesis and kept liquid / staked.
    pub liquid_holder_btc: f64,
    pub staker_btc: f64,
    pub btc_price_usd: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub scenario: Scenario,
    pub rows: Vec<Row>,
    /// Redemption requests the engine refused (below minimum, supply floor, ...).
    pub refused_redemptions: u32,
    pub ledger: Ledger,
}

fn sats(btc: f64) -> u64 {
    (btc * UNIT as f64).round().max(0.0) as u64
}

fn frac(x: u64, share: f64) -> u64 {
    ((x as f64) * share).floor().max(0.0).min(x as f64) as u64
}

fn ratio(n: u64, d: u64) -> f64 {
    if d == 0 {
        0.0
    } else {
        n as f64 / d as f64
    }
}

struct Sim<'a> {
    sc: &'a Scenario,
    ledger: Ledger,
    now: i64,
    step: u64,
    /// (settle at step, payout sats)
    redemptions: Vec<(u64, u64)>,
    /// (assets, unlock_ts, redeem once claimed)
    tickets: Vec<(u64, i64, bool)>,
    refused: u32,
    redeemed_sats: u64,
    deposited_sats: u64,
    /// Liquid BTCf whose owners want out and wait for the engine to accept the redemption.
    leaving: u64,
}

impl Sim<'_> {
    fn fail(&self, what: &str, e: Error) -> String {
        format!("step {} (epoch {}): {what} failed: {e:?}", self.step, self.ledger.epoch)
    }

    fn deposit(&mut self, amount: u64) -> Result<(), String> {
        if amount < self.ledger.params.min_deposit_sats {
            return Ok(());
        }
        self.ledger.deposit(self.now, amount).map_err(|e| self.fail("deposit", e))?;
        self.deposited_sats += amount;
        Ok(())
    }

    /// Redeems up to `amount` liquid BTCf. Returns what was actually burned.
    fn redeem(&mut self, amount: u64) -> Result<u64, String> {
        let amount = amount.min(self.ledger.liquid().map_err(|e| self.fail("liquid", e))?);
        if amount == 0 {
            return Ok(0);
        }
        match self.ledger.request_redeem(self.now, amount, 0) {
            Ok(r) => {
                self.redemptions.push((self.step + self.sc.settlement_steps as u64, r.payout_sats));
                Ok(amount)
            }
            Err(Error::BelowMinimum | Error::BelowSupplyFloor | Error::ReserveEmpty) => {
                self.refused += 1;
                Ok(0)
            }
            Err(e) => Err(self.fail("redeem", e)),
        }
    }

    fn settle_and_claim(&mut self) -> Result<(), String> {
        let step = self.step;
        let mut i = 0;
        while i < self.redemptions.len() {
            if self.redemptions[i].0 <= step {
                let (_, payout) = self.redemptions.swap_remove(i);
                self.ledger.settle_redeem(payout).map_err(|e| self.fail("settle", e))?;
                self.redeemed_sats += payout;
            } else {
                i += 1;
            }
        }
        let mut i = 0;
        while i < self.tickets.len() {
            if self.tickets[i].1 <= self.now {
                let (assets, unlock, leave) = self.tickets.swap_remove(i);
                self.ledger.claim_unstake(self.now, assets, unlock).map_err(|e| self.fail("claim", e))?;
                if leave {
                    self.leaving += assets;
                }
            } else {
                i += 1;
            }
        }
        if self.leaving > 0 {
            let burned = self.redeem(self.leaving)?;
            self.leaving -= burned.min(self.leaving);
        }
        Ok(())
    }

    fn unstake(&mut self, shares: u64, leave: bool) -> Result<(), String> {
        if shares == 0 {
            return Ok(());
        }
        let r = self.ledger.request_unstake(self.now, shares, 0).map_err(|e| self.fail("unstake", e))?;
        self.tickets.push((r.assets, r.unlock_ts, leave));
        Ok(())
    }

    /// Moves the staked share of the supply towards the scenario's target.
    fn rebalance(&mut self) -> Result<(), String> {
        let l = self.ledger;
        let staked = l.pool_assets + l.unvested_rewards;
        // BTCf already on their way out are not available for staking.
        let free = l.liquid().map_err(|e| self.fail("liquid", e))?.saturating_sub(self.leaving);
        let target = frac(staked + free, self.sc.staked_share);
        if staked < target {
            let amount = (target - staked).min(free);
            if amount >= l.params.min_stake {
                self.ledger.stake(self.now, amount, 0).map_err(|e| self.fail("stake", e))?;
            }
        } else if staked > target && l.pool_shares > 0 {
            // Tolerance band: rewards continuously push the staked share up; do not churn for dust.
            let excess = staked - target;
            if excess as f64 > 0.002 * (staked + free) as f64 {
                let shares = frac(l.pool_shares, excess as f64 / staked as f64);
                self.unstake(shares, false)?;
            }
        }
        Ok(())
    }

    fn mass_withdrawal(&mut self) -> Result<(), String> {
        let share = self.sc.run_share;
        let liquid = self.ledger.liquid().map_err(|e| self.fail("liquid", e))?;
        self.leaving += frac(liquid, share);
        let shares = frac(self.ledger.pool_shares, share);
        self.unstake(shares, true)?;
        let burned = self.redeem(self.leaving)?;
        self.leaving -= burned.min(self.leaving);
        Ok(())
    }
}

/// Runs a scenario on the real engine.
pub fn simulate(sc: &Scenario) -> Result<Report, String> {
    sc.validate()?;
    let params = Params {
        mint_fee_bps: sc.mint_fee_bps,
        redeem_fee_bps: sc.redeem_fee_bps,
        unbonding_seconds: sc.unbonding_days as i64 * 86_400,
        ..Params::default()
    };
    let genesis = 1_800_000_000i64;
    let ledger = Ledger::new(genesis, params).map_err(|e| format!("invalid parameters: {e:?}"))?;
    let mut sim = Sim {
        sc,
        ledger,
        now: genesis,
        step: 0,
        redemptions: Vec::new(),
        tickets: Vec::new(),
        refused: 0,
        redeemed_sats: 0,
        deposited_sats: 0,
        leaving: 0,
    };
    let dt = EPOCH_SECONDS / sc.steps_per_epoch as i64;

    // Genesis: the initial deposit, then the reference investors' entry prices.
    sim.deposit(sats(sc.initial_btc))?;
    sim.deposited_sats = 0;
    sim.rebalance()?;
    let start = sim.ledger;
    // 1 BTC converted at genesis: BTCf received, and sBTCf received if staked at once.
    let (r0, s0) = start.coverage().map_err(|e| sim.fail("coverage", e))?;
    let liquid_units = UNIT as f64 * ratio(s0, r0);
    let (a0, sh0) = start.share_price().map_err(|e| sim.fail("share price", e))?;
    let staker_shares = liquid_units * ratio(sh0, a0);

    let mut points = [0u64; MAX_VALIDATORS];
    for p in points.iter_mut().take(sc.validators).skip(sc.validators_offline) {
        *p = 1;
    }
    let mut price = sc.btc_price_usd;
    let mut daily_deposit = sc.daily_deposit_btc;
    let mut rows = Vec::with_capacity(sc.days as usize);

    for day in 1..=sc.days {
        if sc.loss_day == Some(day) {
            let free = sim.ledger.reserve_free().map_err(|e| sim.fail("reserve", e))?;
            sim.ledger.write_down_reserve(frac(free, sc.loss_share)).map_err(|e| sim.fail("write-down", e))?;
        }
        if sc.run_day == Some(day) {
            sim.mass_withdrawal()?;
        }
        for k in 0..sc.steps_per_epoch {
            sim.settle_and_claim()?;
            sim.deposit(sats(daily_deposit / sc.steps_per_epoch as f64))?;
            if sc.daily_redeem_share > 0.0 {
                let liquid = sim.ledger.liquid().map_err(|e| sim.fail("liquid", e))?;
                let available = liquid.saturating_sub(sim.leaving);
                sim.redeem(frac(available, sc.daily_redeem_share / sc.steps_per_epoch as f64))?;
            }
            sim.rebalance()?;
            sim.step += 1;
            // The last step lands exactly on the epoch boundary.
            sim.now = sim.ledger.epoch_start_ts + (k as i64 + 1) * dt;
        }

        let before = sim.ledger;
        let report = sim
            .ledger
            .advance_epoch(sim.now, &points[..sc.validators])
            .map_err(|e| sim.fail("advance_epoch", e))?;
        // Validators collect their rewards at once and sell part of them for BTC.
        let rewards = sim.ledger.validator_unclaimed;
        sim.ledger.claim_validator_rewards(rewards).map_err(|e| sim.fail("validator claim", e))?;
        sim.redeem(frac(rewards, sc.validator_redeem_share))?;

        let l = sim.ledger;
        let (r, s) = l.coverage().map_err(|e| sim.fail("coverage", e))?;
        let coverage = ratio(r, s);
        let (a, sh) = l.share_price().map_err(|e| sim.fail("share price", e))?;
        let share_price = ratio(a, sh);
        let (rb, sb) = before.coverage().map_err(|e| sim.fail("coverage", e))?;
        price *= 1.0 + sc.btc_price_drift;
        rows.push(Row {
            day,
            supply: l.supply,
            reserve: l.reserve_total,
            reserve_committed: l.reserve_committed,
            coverage,
            emission: report.emission,
            validator_minted: report.validator_minted,
            staker_minted: report.staker_minted,
            staked: l.pool_assets + l.unvested_rewards,
            liquid: l.liquid().map_err(|e| sim.fail("liquid", e))?,
            unbonding: l.unbonding_total,
            share_price,
            redeemed_sats: sim.redeemed_sats,
            deposited_sats: sim.deposited_sats,
            validator_income_sats: report.validator_minted as f64 * ratio(rb, sb),
            liquid_holder_btc: liquid_units * coverage / UNIT as f64,
            staker_btc: staker_shares * share_price * coverage / UNIT as f64,
            btc_price_usd: price,
        });
        sim.redeemed_sats = 0;
        sim.deposited_sats = 0;
        daily_deposit *= 1.0 + sc.deposit_growth;
        sim.ledger.check_invariants().map_err(|e| sim.fail("invariants", e))?;
    }

    Ok(Report { scenario: sc.clone(), rows, refused_redemptions: sim.refused, ledger: sim.ledger })
}

fn btc(x: u64) -> f64 {
    x as f64 / UNIT as f64
}

/// Epochs in a Julian year.
const DAYS_A_YEAR: f64 = btcf_core::YEAR_SECONDS as f64 / EPOCH_SECONDS as f64;

/// Annualised rate from a growth factor over `days`.
fn annualise(factor: f64, days: u32) -> f64 {
    if factor <= 0.0 || days == 0 {
        return f64::NAN;
    }
    factor.powf(DAYS_A_YEAR / days as f64) - 1.0
}

impl Report {
    pub fn to_csv(&self) -> String {
        let mut out = String::from(
            "day,supply_btcf,reserve_btc,reserve_committed_btc,coverage,emission_btcf,validator_minted_btcf,\
             staker_minted_btcf,staked_btcf,liquid_btcf,unbonding_btcf,share_price,deposited_btc,redeemed_btc,\
             validator_income_btc,liquid_holder_btc,staker_btc,wrapped_btc_holder_btc,btc_price_usd\n",
        );
        for r in &self.rows {
            out.push_str(&format!(
                "{},{:.8},{:.8},{:.8},{:.10},{:.8},{:.8},{:.8},{:.8},{:.8},{:.8},{:.10},{:.8},{:.8},{:.8},{:.8},{:.8},1.00000000,{:.2}\n",
                r.day,
                btc(r.supply),
                btc(r.reserve),
                btc(r.reserve_committed),
                r.coverage,
                btc(r.emission),
                btc(r.validator_minted),
                btc(r.staker_minted),
                btc(r.staked),
                btc(r.liquid),
                btc(r.unbonding),
                r.share_price,
                btc(r.deposited_sats),
                btc(r.redeemed_sats),
                r.validator_income_sats / UNIT as f64,
                r.liquid_holder_btc,
                r.staker_btc,
                r.btc_price_usd,
            ));
        }
        out
    }

    /// Human-readable summary (Markdown).
    pub fn summary(&self) -> String {
        let Some(last) = self.rows.last() else {
            return "no epoch simulated\n".into();
        };
        let days = last.day;
        let sc = &self.scenario;
        let validator_income: f64 = self.rows.iter().map(|r| r.validator_income_sats).sum::<f64>() / UNIT as f64;
        let avg_reserve: f64 = self.rows.iter().map(|r| btc(r.reserve)).sum::<f64>() / self.rows.len() as f64;
        let emitted: u64 = self.rows.iter().map(|r| r.validator_minted + r.staker_minted).sum();
        let pct = |x: f64| format!("{:+.3} %", x * 100.0);
        let mut out = String::new();
        out.push_str(&format!("## BTCf simulation: {days} daily epochs, staked share target {:.0} %\n\n", sc.staked_share * 100.0));
        out.push_str("| | start | end |\n|---|---:|---:|\n");
        out.push_str(&format!("| Reserve (BTC) | {:.4} | {:.4} |\n", sc.initial_btc, btc(last.reserve)));
        out.push_str(&format!("| Supply (BTCf) | {:.4} | {:.4} |\n", sc.initial_btc, btc(last.supply)));
        out.push_str(&format!("| Coverage (BTC per BTCf) | 1.000000 | {:.6} |\n", last.coverage));
        out.push_str(&format!("| sBTCf price (BTCf) | 1.000000 | {:.6} |\n", last.share_price));
        out.push_str(&format!(
            "| Staked share | {:.1} % | {:.1} % |\n",
            sc.staked_share * 100.0,
            100.0 * ratio(last.staked, last.supply)
        ));
        out.push_str(&format!("| Reserve (USD) | {:.0} | {:.0} |\n", sc.initial_btc * sc.btc_price_usd, btc(last.reserve) * last.btc_price_usd));
        out.push_str(&format!(
            "\nEmitted: {:.4} BTCf ({} a year on the supply). Pending redemptions: {:.4} BTC. Unbonding: {:.4} BTCf. Refused redemptions: {}.\n",
            btc(emitted),
            pct(annualise(ratio(last.supply, self.rows[0].supply.saturating_sub(self.rows[0].validator_minted + self.rows[0].staker_minted)), days)),
            btc(last.reserve_committed),
            btc(last.unbonding),
            self.refused_redemptions,
        ));
        out.push_str("\n### What 1 BTC becomes, in BTC\n\n| Strategy | value | per year |\n|---|---:|---:|\n");
        out.push_str(&format!("| Fully backed, non-inflationary BTC token | 1.000000 | {} |\n", pct(0.0)));
        out.push_str(&format!(
            "| Liquid BTCf | {:.6} | {} |\n",
            last.liquid_holder_btc,
            pct(annualise(last.liquid_holder_btc, days))
        ));
        out.push_str(&format!("| Staked BTCf (sBTCf) | {:.6} | {} |\n", last.staker_btc, pct(annualise(last.staker_btc, days))));
        out.push_str(&format!(
            "\nNominal sBTCf yield: {} a year in BTCf. It is paid by dilution, not by an external income.\n",
            pct(annualise(last.share_price, days))
        ));
        out.push_str(&format!(
            "Validators received the equivalent of {:.6} BTC ({} of the average reserve a year), {:.4} BTC a year per validator.\n",
            validator_income,
            pct(validator_income / avg_reserve * DAYS_A_YEAR / days as f64),
            if sc.validators > sc.validators_offline {
                validator_income * DAYS_A_YEAR / days as f64 / (sc.validators - sc.validators_offline) as f64
            } else {
                0.0
            },
        ));
        out.push_str("Conversion to BTC ignores redemption and Bitcoin network fees. Not a forecast: a mechanical consequence of the rules.\n");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= tol
    }

    #[test]
    fn closed_system_matches_the_closed_form() {
        // No flows, no fees paid, validators keep their BTCf: after four years of daily epochs the
        // supply grew by 4 % a year, the reserve did not move, and liquid holders lost 1 - 1/1.04^4.
        for sigma in [0.25, 0.5, 0.75, 1.0] {
            let sc = Scenario { days: 1_461, staked_share: sigma, validator_redeem_share: 0.0, ..Scenario::default() };
            let r = simulate(&sc).unwrap();
            let last = r.rows.last().unwrap();
            assert_eq!(last.reserve, sats(sc.initial_btc));
            let growth = 1.04f64.powi(4);
            assert!(close(ratio(last.supply, sats(sc.initial_btc)), growth, 1e-7), "{sigma}: {}", ratio(last.supply, sats(sc.initial_btc)));
            assert!(close(last.liquid_holder_btc, 1.0 / growth, 1e-7), "{sigma}: {}", last.liquid_holder_btc);
            // Stakers share 3 % of the supply; in BTC terms they break even at a 75 % staked share.
            let real = last.staker_btc - 1.0;
            match sigma {
                s if s < 0.75 => assert!(real > 0.001, "{sigma}: {real}"),
                s if s > 0.75 => assert!(real < -0.001, "{sigma}: {real}"),
                // Rewards vest over the following day: the last one is not counted yet.
                _ => assert!(real < 0.0 && real > -0.001, "{sigma}: {real}"),
            }
        }
    }

    #[test]
    fn stakers_break_even_at_a_75_percent_staked_share() {
        // Over ten years the one-epoch vesting lag is negligible: at 75 % staked the stakers' 4 %
        // nominal yield exactly offsets the dilution. Below they gain, above they lose.
        let real = |sigma: f64| {
            let sc = Scenario { days: 3_653, staked_share: sigma, validator_redeem_share: 0.0, ..Scenario::default() };
            let r = simulate(&sc).unwrap();
            annualise(r.rows.last().unwrap().staker_btc, 3_653)
        };
        assert!(real(0.75).abs() < 0.001, "{}", real(0.75));
        assert!(real(0.5) > 0.015 && real(0.5) < 0.02, "{}", real(0.5));
        assert!(real(1.0) < -0.008 && real(1.0) > -0.011, "{}", real(1.0));
    }

    #[test]
    fn validators_selling_their_rewards_drain_one_percent_a_year() {
        let sc = Scenario { days: 365, validator_redeem_share: 1.0, redeem_fee_bps: 0, ..Scenario::default() };
        let r = simulate(&sc).unwrap();
        let last = r.rows.last().unwrap();
        // The last redemption is still awaiting its Bitcoin settlement: count the free reserve.
        let drained = 1.0 - ratio(last.reserve - last.reserve_committed, sats(sc.initial_btc));
        // 25 % of 4 %, valued at a coverage that falls from 1 to 1/1.03.
        assert!(drained > 0.0095 && drained < 0.0100, "{drained}");
    }

    #[test]
    fn mass_withdrawal_is_paid_pro_rata() {
        let sc = Scenario { days: 180, run_day: Some(90), run_share: 0.9, validator_redeem_share: 0.0, ..Scenario::default() };
        let calm = simulate(&Scenario { run_day: None, ..sc.clone() }).unwrap();
        let run = simulate(&sc).unwrap();
        let (a, b) = (calm.rows.last().unwrap(), run.rows.last().unwrap());
        // 90 % of the holders left; those who stayed are not worse off (they keep the exit fees).
        assert!(ratio(b.reserve, a.reserve) < 0.12);
        assert!(b.coverage >= a.coverage, "{} < {}", b.coverage, a.coverage);
        assert_eq!(b.reserve_committed, 0);
        assert_eq!(b.unbonding, 0);
    }

    #[test]
    fn a_reserve_loss_is_shared_by_everyone() {
        let sc = Scenario { days: 4, loss_day: Some(2), loss_share: 0.2, validator_redeem_share: 0.0, ..Scenario::default() };
        let r = simulate(&sc).unwrap();
        let (before, after) = (&r.rows[0], &r.rows[1]);
        assert!(close(after.coverage / before.coverage, 0.8 / (1.0 + 0.000107386), 1e-6));
    }

    #[test]
    fn flows_and_parameters_are_validated() {
        let sc = Scenario { days: 24, daily_deposit_btc: 50.0, deposit_growth: 0.03, daily_redeem_share: 0.05, ..Scenario::default() };
        let r = simulate(&sc).unwrap();
        assert_eq!(r.rows.len(), 24);
        assert!(r.rows.iter().all(|row| row.deposited_sats > 0 && row.redeemed_sats > 0));
        assert!(r.to_csv().lines().count() == 25);
        assert!(r.summary().contains("Liquid BTCf"));

        assert!(simulate(&Scenario { staked_share: 1.5, ..Scenario::default() }).is_err());
        assert!(simulate(&Scenario { validators: MAX_VALIDATORS + 1, ..Scenario::default() }).is_err());
        assert!(simulate(&Scenario { steps_per_epoch: 7, ..Scenario::default() }).is_err());
        assert!(simulate(&Scenario { redeem_fee_bps: 101, ..Scenario::default() }).is_err());
        let mut sc = Scenario::default();
        for (key, _) in Scenario::KEYS {
            sc.set(key, "1").unwrap();
        }
        assert!(sc.set("nope", "1").is_err());
        assert!(sc.set("days", "x").is_err());
    }
}
