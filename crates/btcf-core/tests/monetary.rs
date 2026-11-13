//! Deterministic tests of the monetary rule: 4 % a year minted daily, 25/75 split, staking yields,
//! and the economic attacks the design is meant to resist.

use btcf_core::{
    Error, Ledger, Params, EPOCH_RATE_NUM, EPOCH_SECONDS, MAX_RESERVE_SATS, MAX_SUPPLY, MAX_VALIDATORS, MIN_SUPPLY,
    RATE_DEN, UNIT, VIRTUAL_SHARES, YEAR_SECONDS,
};

const GENESIS: i64 = 1_800_000_000;
/// Four Julian years of daily epochs: 1.04^4 exactly, without a fraction of an epoch.
const FOUR_YEARS: u64 = 1_461;
/// 1.04^4 = 116_985_856 / 100_000_000.
const GROWTH_4Y: (u128, u128) = (116_985_856, 100_000_000);

fn no_fees() -> Params {
    Params { mint_fee_bps: 0, redeem_fee_bps: 0, ..Params::default() }
}

fn end(l: &Ledger) -> i64 {
    l.epoch_end_ts().unwrap()
}

// ------------------------------------------------------------------ the rate constant

/// Little-endian base-1e9 big integers: just enough to check the rate constant exactly.
fn big_mul(a: &[u64], b: &[u64]) -> Vec<u64> {
    const BASE: u64 = 1_000_000_000;
    let mut out = vec![0u64; a.len() + b.len() + 1];
    for (i, x) in a.iter().enumerate() {
        let mut carry = 0u64;
        for (j, y) in b.iter().enumerate() {
            let cur = out[i + j] + x * y + carry;
            out[i + j] = cur % BASE;
            carry = cur / BASE;
        }
        let mut k = i + b.len();
        while carry > 0 {
            let cur = out[k] + carry;
            out[k] = cur % BASE;
            carry = cur / BASE;
            k += 1;
        }
    }
    while out.len() > 1 && *out.last().unwrap() == 0 {
        out.pop();
    }
    out
}

fn big_pow(x: u64, n: u32) -> Vec<u64> {
    const BASE: u64 = 1_000_000_000;
    let base = vec![x % BASE, x / BASE % BASE, x / BASE / BASE];
    let mut acc = vec![1u64];
    for _ in 0..n {
        acc = big_mul(&acc, &base);
    }
    acc
}

fn big_cmp(a: &[u64], b: &[u64]) -> core::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| a.iter().rev().cmp(b.iter().rev()))
}

#[test]
fn daily_rate_is_the_exact_floor() {
    // A Julian year is 365.25 = 1461/4 epochs: (1 + NUM/DEN)^1461 <= 1.04^4 < (1 + (NUM+1)/DEN)^1461,
    // in exact integer arithmetic: (DEN + NUM)^1461 * 10^8 <= 116_985_856 * 10^26298 (DEN^1461).
    // 10^26298 = (10^9)^2922: limbs [0; 2922], then 116_985_856.
    let mut target = vec![0u64; 2922];
    target.push(116_985_856);
    let scaled = |n: u64| big_mul(&big_pow(RATE_DEN + n, 1461), &[100_000_000]);
    assert_ne!(big_cmp(&scaled(EPOCH_RATE_NUM), &target), core::cmp::Ordering::Greater, "rate too high");
    assert_eq!(big_cmp(&scaled(EPOCH_RATE_NUM + 1), &target), core::cmp::Ordering::Greater, "rate not the floor");
    assert_eq!(YEAR_SECONDS * 4, EPOCH_SECONDS * FOUR_YEARS as i64);
}

// ------------------------------------------------------------------ emission

/// A ledger with `supply` BTCf of which `staked` are in the pool, at genesis.
fn setup(supply: u64, staked: u64) -> Ledger {
    let mut l = Ledger::new(GENESIS, no_fees()).unwrap();
    assert_eq!(l.deposit(GENESIS, supply).unwrap().minted, supply);
    if staked > 0 {
        l.stake(GENESIS, staked, 0).unwrap();
    }
    l
}

#[test]
fn genesis_parity() {
    let l = setup(UNIT, 0);
    assert_eq!((l.supply, l.reserve_total), (UNIT, UNIT));
    assert_eq!(l.coverage().unwrap(), (UNIT, UNIT));
}

/// Advances `n` epochs with the given validator points; returns (validators, stakers) minted.
fn run_epochs(l: &mut Ledger, n: u64, points: &[u64]) -> (u128, u128) {
    let (mut validators, mut stakers) = (0u128, 0u128);
    for _ in 0..n {
        let r = l.advance_epoch(end(l), points).unwrap();
        validators += r.validator_minted as u128;
        stakers += r.staker_minted as u128;
    }
    (validators, stakers)
}

#[test]
fn four_years_of_daily_epochs_make_four_percent_a_year() {
    for s0 in [UNIT, 1_000 * UNIT, 21_000_000 * UNIT] {
        let mut l = setup(s0, s0 / 2);
        let r = l.advance_epoch(end(&l), &[5, 3, 0]).unwrap();
        assert_eq!(r.validator_emission, r.emission / 4);
        // The validator without points earns nothing; the others share 5:3.
        assert_eq!(r.payouts[2], 0);
        assert_eq!(r.payouts[0], (r.validator_emission as u128 * 5 / 8) as u64);
        let (validators, stakers) = run_epochs(&mut l, FOUR_YEARS - 1, &[5, 3, 0]);
        let (validators, stakers) = (validators + r.validator_minted as u128, stakers + r.staker_minted as u128);
        let exact = s0 as u128 * GROWTH_4Y.0 / GROWTH_4Y.1;
        let got = l.supply as u128;
        // Never more than 4 % a year, and short by integer dust only (a few fsat an epoch: the
        // emission floor and the validators' rounding, which is not minted).
        assert!(got <= exact, "{got} > {exact}");
        assert!(exact - got <= 4 * FOUR_YEARS as u128 + 8, "{exact} - {got}");
        assert_eq!(got, s0 as u128 + validators + stakers);
        // 25 % / 75 %, within the same dust (floor of a quarter, then of each payout).
        let emitted = validators + stakers;
        assert!(validators * 4 <= emitted && emitted - validators * 4 <= 12 * FOUR_YEARS as u128);
        l.check_invariants().unwrap();
    }
}

#[test]
fn emission_is_time_weighted() {
    // A deposit made in the middle of the epoch earns half an epoch of emission.
    let mut full = setup(1_000 * UNIT, 500 * UNIT);
    let e_full = full.advance_epoch(end(&full), &[1]).unwrap().emission;

    let mut l = setup(1_000 * UNIT, 500 * UNIT);
    let half = GENESIS + EPOCH_SECONDS / 2;
    let minted = l.deposit(half, 1_000 * UNIT).unwrap().minted;
    let e = l.advance_epoch(end(&l), &[1]).unwrap().emission;
    // Average supply = 1000 + minted/2.
    let avg = 1_000 * UNIT + minted / 2;
    let expected = (avg as u128 * EPOCH_RATE_NUM as u128 / RATE_DEN as u128) as u64;
    assert!(e.abs_diff(expected) <= 1, "{e} vs {expected}");
    assert!(e > e_full && e < 2 * e_full);
}

#[test]
fn undistributable_emission_is_not_minted() {
    // Nobody stakes: the stakers' 75 % is not minted (no jackpot to capture later).
    let mut l = setup(1_000 * UNIT, 0);
    let r = l.advance_epoch(end(&l), &[1, 1]).unwrap();
    assert_eq!(r.staker_minted, 0);
    assert!(r.staker_emission > 0);
    assert_eq!(l.supply, 1_000 * UNIT + r.validator_minted);
    assert_eq!(l.unvested_rewards, 0);

    // No validators: their 25 % is not minted either.
    let mut l = setup(1_000 * UNIT, 500 * UNIT);
    let r = l.advance_epoch(end(&l), &[]).unwrap();
    assert_eq!(r.validator_minted, 0);
    assert_eq!(l.supply, 1_000 * UNIT + r.staker_emission);

    // Validators without any attested operation share equally.
    let mut l = setup(1_000 * UNIT, 500 * UNIT);
    let r = l.advance_epoch(end(&l), &[0, 0, 0, 0]).unwrap();
    assert_eq!(r.payouts[0], r.validator_emission / 4);
    assert_eq!(r.payouts[..4], [r.payouts[0]; 4]);
}

#[test]
fn epochs_advance_one_at_a_time_and_block_everything_else() {
    let mut l = setup(10 * UNIT, 5 * UNIT);
    let before_end = end(&l) - 1;
    assert_eq!(l.advance_epoch(before_end, &[1]), Err(Error::EpochNotOver));

    let late = GENESIS + 3 * EPOCH_SECONDS + 10;
    assert_eq!(l.deposit(late, UNIT), Err(Error::EpochAdvanceRequired));
    assert_eq!(l.stake(late, UNIT, 0), Err(Error::EpochAdvanceRequired));
    assert_eq!(l.request_redeem(late, UNIT, 0), Err(Error::EpochAdvanceRequired));
    assert_eq!(l.request_unstake(late, UNIT, 0), Err(Error::EpochAdvanceRequired));
    for expected in 0..3 {
        assert_eq!(l.advance_epoch(late, &[1]).unwrap().epoch, expected);
    }
    assert_eq!(l.advance_epoch(late, &[1]), Err(Error::EpochNotOver));
    assert_eq!(l.epoch, 3);
    l.deposit(late, UNIT).unwrap();
    l.check_invariants().unwrap();
}

#[test]
fn absurd_validator_points_cannot_block_the_epoch() {
    let mut l = setup(1_000 * UNIT, 500 * UNIT);
    let r = l.advance_epoch(end(&l), &[u64::MAX; MAX_VALIDATORS]).unwrap();
    assert_eq!(r.payouts, [r.validator_emission / MAX_VALIDATORS as u64; MAX_VALIDATORS]);
}

#[test]
fn caps_keep_the_epoch_transition_alive() {
    let p = Params { min_deposit_sats: 1, min_redeem_sats: 1, ..no_fees() };
    let mut l = Ledger::new(GENESIS, p).unwrap();
    // More bitcoin than can exist is refused, whoever attests it.
    assert_eq!(l.deposit(GENESIS, MAX_RESERVE_SATS + 1), Err(Error::ReserveCapExceeded));
    l.deposit(GENESIS, MAX_RESERVE_SATS).unwrap();
    assert_eq!(l.write_up_reserve(1), Err(Error::ReserveCapExceeded));

    // Worst case for the supply: almost all the reserve is lost, then deposits mint at a huge rate.
    l.write_down_reserve(MAX_RESERVE_SATS - 1).unwrap();
    l.deposit(GENESIS, 2_000).unwrap();
    assert!(l.supply > MAX_SUPPLY / 10 * 9);
    assert_eq!(l.deposit(GENESIS, 200), Err(Error::SupplyCapExceeded));
    l.stake(GENESIS, l.supply / 2, 0).unwrap();

    // The emission is truncated at the cap; the transition never fails (from 90 % of the cap,
    // about 980 daily epochs).
    for _ in 0..1_100 {
        let r = l.advance_epoch(end(&l), &[1]).unwrap();
        assert_eq!(r.validator_minted + r.staker_minted, r.emission);
        l.check_invariants().unwrap();
    }
    assert_eq!(l.supply, MAX_SUPPLY);
    assert_eq!(l.advance_epoch(end(&l), &[1]).unwrap().emission, 0);
    // Quotes still work at the cap.
    let now = l.last_accrual_ts;
    l.claim_validator_rewards(l.validator_unclaimed).unwrap();
    l.request_redeem(now, l.liquid().unwrap() / 2, 0).unwrap();
    l.check_invariants().unwrap();
}

#[test]
fn a_supply_past_64_bits_with_accrual_is_a_cap_breach_not_an_overflow() {
    let p = Params { min_deposit_sats: 1, min_redeem_sats: 1, ..no_fees() };
    let mut l = Ledger::new(GENESIS, p).unwrap();
    l.deposit(GENESIS, MAX_RESERVE_SATS).unwrap();
    l.write_down_reserve(MAX_RESERVE_SATS - 1_000_000).unwrap();
    let now = GENESIS + EPOCH_SECONDS / 2;
    let q = l.preview(now).unwrap();
    let s = q.supply as u128;
    let pending = q.pending_emission().unwrap() as u128;
    let reserve = q.reserve_free().unwrap() as u128;
    assert!(pending > 0);
    // A deposit after which `S` still fits in 64 bits but `S + pending` does not (SPEC §4.1).
    let target = u64::MAX as u128 - s - pending / 2;
    let sats = (target * reserve).div_ceil(s + pending);
    let minted = sats * (s + pending) / reserve;
    assert!(s + minted <= u64::MAX as u128 && s + minted + pending > u64::MAX as u128);
    assert_eq!(l.deposit(now, sats as u64), Err(Error::SupplyCapExceeded));
}

// ------------------------------------------------------------------ staking yield

#[test]
fn staker_yield_is_three_percent_over_the_staked_share() {
    // Stakers receive 75 % of the emission: over four years, 0.75 * (1.04^4 - 1) of the initial
    // supply, i.e. 3 % a year (before compounding) divided by the staked share sigma.
    for sigma in [25u128, 50, 75, 100] {
        let s0 = 100_000 * UNIT;
        let staked = (s0 as u128 / 100 * sigma) as u64;
        let mut l = setup(s0, staked);
        let (_, rewards) = run_epochs(&mut l, FOUR_YEARS, &[1]);
        // Internal accounting: the pool owns exactly the principal plus the rewards.
        assert_eq!((l.pool_assets + l.unvested_rewards) as u128, staked as u128 + rewards);
        // rewards / staked against 3/4 * (GROWTH - 1) * 100 / sigma, cross-multiplied.
        let lhs = rewards * GROWTH_4Y.1 * 4 * sigma;
        let rhs = 3 * (GROWTH_4Y.0 - GROWTH_4Y.1) * 100 * staked as u128;
        assert!(lhs <= rhs && rhs - lhs <= rhs / 1_000_000, "sigma {sigma}: {lhs} vs {rhs}");
        // At 75 % staked the yield is 4 % a year: exactly what the dilution takes from everyone.
        if sigma == 75 {
            assert!(rewards * 100 / staked as u128 == 16, "{rewards}");
        }
    }
}

#[test]
fn rewards_vest_linearly_over_the_next_epoch() {
    let s0 = 1_000 * UNIT;
    let mut l = setup(s0, s0);
    let shares = l.pool_shares;
    let r = l.advance_epoch(end(&l), &[1]).unwrap();
    assert_eq!(l.unvested_rewards, r.staker_minted);
    assert_eq!(l.pool_assets, s0);

    let quarter = l.epoch_start_ts + EPOCH_SECONDS / 4;
    let p = l.preview(quarter).unwrap();
    assert!(p.pool_assets.abs_diff(s0 + r.staker_minted / 4) <= 1);

    // At the end of the epoch everything has vested and the staker can take it out.
    let r2 = l.advance_epoch(end(&l), &[1]).unwrap();
    assert_eq!(l.pool_assets, s0 + r.staker_minted);
    assert_eq!(l.unvested_rewards, r2.staker_minted);
    let now = l.epoch_start_ts;
    let u = l.request_unstake(now, shares, 0).unwrap();
    // The virtual shares keep their (tiny) part: VIRTUAL_SHARES / (shares + VIRTUAL_SHARES).
    let lost = (r.staker_minted as u128 * VIRTUAL_SHARES as u128 / (shares + VIRTUAL_SHARES) as u128) as u64;
    assert!(u.assets <= s0 + r.staker_minted);
    assert!(s0 + r.staker_minted - u.assets <= lost + 1);
    // The pool is empty: the residue and the unvested rewards are burned, not left to be captured.
    assert_eq!(u.burned, s0 + r.staker_minted - u.assets + r2.staker_minted);
    assert_eq!((l.pool_assets, l.pool_shares, l.unvested_rewards), (0, 0, 0));
    assert_eq!(l.claim_unstake(u.unlock_ts - 1, u.assets, u.unlock_ts), Err(Error::StillLocked));
    l.claim_unstake(u.unlock_ts, u.assets, u.unlock_ts).unwrap();
    l.claim_validator_rewards(l.validator_unclaimed).unwrap();
    assert_eq!(l.liquid().unwrap(), l.supply);
    l.check_invariants().unwrap();
}

// ------------------------------------------------------------------ attacks

#[test]
fn no_ex_date_arbitrage_on_conversion() {
    // Redeeming just before the daily mint and depositing again just after gains nothing:
    // the accrued emission is already in the price.
    let s0 = 1_000 * UNIT;
    let mut l = setup(s0, s0 / 2);
    let user = 100 * UNIT;
    let t = end(&l) - 1;
    let before = l.preview(t).unwrap().coverage().unwrap();
    let sats = l.request_redeem(t, user, 0).unwrap().payout_sats;
    l.settle_redeem(sats).unwrap();
    l.advance_epoch(end(&l), &[1]).unwrap();
    let after = l.coverage().unwrap();
    let back = l.deposit(l.epoch_start_ts, sats).unwrap().minted;
    // The only difference is the one second of dilution spent outside BTCf (r / L = 1.2e-9);
    // a discrete daily mint would have given 0.011 % here.
    assert!(back + 2 >= user && back <= user + user / 100_000_000, "{back} vs {user}");
    // Coverage is continuous across the boundary.
    let lhs = before.0 as u128 * after.1 as u128;
    let rhs = after.0 as u128 * before.1 as u128;
    assert!(lhs.abs_diff(rhs) <= lhs / 100_000_000, "{before:?} -> {after:?}");
}

#[test]
fn holding_liquid_btcf_dilutes_at_the_emission_rate() {
    let s0 = 1_000 * UNIT;
    let mut l = setup(s0, s0 / 2);
    run_epochs(&mut l, FOUR_YEARS, &[1]);
    // After four years 1 BTCf is worth 1/1.04^4 BTC.
    let (r, s) = l.coverage().unwrap();
    let sats_per_btcf = (UNIT as u128 * r as u128 / s as u128) as u64;
    let want = (UNIT as u128 * GROWTH_4Y.1 / GROWTH_4Y.0) as u64;
    assert!(sats_per_btcf.abs_diff(want) <= 2, "{sats_per_btcf} vs {want}");
}

#[test]
fn just_in_time_staking_earns_nothing() {
    let s0 = 1_000 * UNIT;
    let mut l = setup(s0, s0 / 2);
    let t = end(&l) - 1;
    let amount = 400 * UNIT;
    let shares = l.stake(t, amount, 0).unwrap();
    let r = l.advance_epoch(end(&l), &[1]).unwrap();
    let u = l.request_unstake(l.epoch_start_ts + 1, shares, 0).unwrap();
    // One second of vesting at most.
    let bound = r.staker_minted / (EPOCH_SECONDS as u64) + 1;
    assert!(u.assets <= amount + bound, "{} > {} + {}", u.assets, amount, bound);
    // And the BTCf stay locked for the whole unbonding delay, without rewards.
    assert_eq!(u.unlock_ts, l.epoch_start_ts + 1 + l.params.unbonding_seconds);
}

#[test]
fn first_staker_cannot_steal_from_the_next_one() {
    // Classic share-inflation attack: tiny first stake, price pumped by rewards, victim rounded down.
    let s0 = 100_000 * UNIT;
    let mut l = setup(s0, 0);
    let attacker_shares = l.stake(GENESIS, l.params.min_stake, 0).unwrap();
    // About a month of daily emissions vested into a pool holding 0.00001 BTCf.
    run_epochs(&mut l, 31, &[1]);
    let now = l.epoch_start_ts;
    let (assets, shares) = l.share_price().unwrap();
    let price = assets / shares;
    assert!(price > 10_000 && price < 100_000, "{price}");
    let victim = 10 * UNIT;
    let victim_shares = l.stake(now, victim, 0).unwrap();
    let back = l.preview(now).unwrap().request_unstake(now, victim_shares, 0).unwrap().assets;
    // The victim loses at most one share of rounding: less than 0.001 BTCf, whatever the stake.
    assert!(victim - back <= price + 1, "victim lost {} of {}", victim - back, victim);
    // The attacker's stake is worth what the rule gives it, not the victim's money.
    let a = l.request_unstake(now, attacker_shares, 0).unwrap().assets;
    assert!(a < UNIT);
}

#[test]
fn supply_cannot_be_shrunk_to_dust() {
    // A sole holder redeems all but one fsat: the redemption fee would stay in the reserve and
    // make that fsat worth a fortune, so that later deposits lose their rounding remainder.
    let mut l = Ledger::new(GENESIS, Params::default()).unwrap();
    l.deposit(GENESIS, 1_000 * UNIT).unwrap();
    assert_eq!(l.request_redeem(GENESIS, 1_000 * UNIT - 1, 0), Err(Error::BelowSupplyFloor));
    assert_eq!(l.request_redeem(GENESIS, 1_000 * UNIT - MIN_SUPPLY + 1, 0), Err(Error::BelowSupplyFloor));
    l.request_redeem(GENESIS, 1_000 * UNIT - MIN_SUPPLY, 0).unwrap();
    // Worst case reachable in one round: a deposit loses at most one fsat, worth `coverage` sats.
    let (r, s) = l.coverage().unwrap();
    assert!(r / s <= 1_001, "{r}/{s}");
    let d = l.deposit(GENESIS, UNIT).unwrap();
    let value = d.minted as u128 * (r as u128) / (s as u128);
    assert!(UNIT as u128 - value <= 2 * (r / s) as u128 + 1);
    // Leaving entirely is always allowed.
    let all = l.supply;
    l.request_redeem(GENESIS, all, 0).unwrap();
    assert_eq!(l.supply, 0);
}

#[test]
fn redemption_is_pro_rata_after_a_loss() {
    // 10 % of the reserve is lost: every holder bears 10 %, first or last to leave.
    let mut l = setup(1_000 * UNIT, 0);
    l.write_down_reserve(100 * UNIT).unwrap();
    let first = l.request_redeem(GENESIS, 500 * UNIT, 0).unwrap().payout_sats;
    let last = l.request_redeem(GENESIS, 500 * UNIT, 0).unwrap().payout_sats;
    assert_eq!(first, 450 * UNIT);
    assert_eq!(last, 450 * UNIT);
    assert_eq!(l.reserve_free().unwrap(), 0);
}

#[test]
fn refund_restores_the_claim_at_the_current_rate() {
    let mut l = setup(1_000 * UNIT, 0);
    let r = l.request_redeem(GENESIS, 100 * UNIT, 0).unwrap();
    assert_eq!(l.reserve_committed, r.payout_sats);
    assert_eq!(l.refund_redeem(GENESIS, r.payout_sats + 1), Err(Error::InsufficientCommitted));
    let minted = l.refund_redeem(GENESIS, r.payout_sats).unwrap();
    assert_eq!(minted, 100 * UNIT);
    assert_eq!((l.supply, l.reserve_committed, l.reserve_total), (1_000 * UNIT, 0, 1_000 * UNIT));
}

#[test]
fn slippage_limits_are_enforced() {
    let mut l = setup(1_000 * UNIT, 0);
    assert_eq!(l.request_redeem(GENESIS, UNIT, UNIT + 1), Err(Error::SlippageExceeded));
    assert_eq!(l.stake(GENESIS, UNIT, UNIT + 1), Err(Error::SlippageExceeded));
    let shares = l.stake(GENESIS, UNIT, UNIT).unwrap();
    assert_eq!(l.request_unstake(GENESIS, shares, UNIT + 1), Err(Error::SlippageExceeded));
    assert_eq!(l.stake(GENESIS, 1_000 * UNIT, 0), Err(Error::InsufficientLiquid));
    assert_eq!(l.request_redeem(GENESIS, 1_000 * UNIT, 0), Err(Error::InsufficientLiquid));
}
