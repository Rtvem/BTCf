//! Property tests: random sequences of operations never break an invariant of SPEC §9.

mod common;

use btcf_core::{Ledger, Params, EPOCH_SECONDS, MAX_VALIDATORS};
use common::{Op, World, GENESIS, USERS};
use proptest::prelude::*;

fn amount() -> impl Strategy<Value = u64> {
    prop_oneof![
        6 => 1u64..30_000,                              // around the minimums
        24 => 10_000u64..10_000_000_000,                // 0.0001 .. 100 BTC
        4 => 10_000_000_000u64..10_000_000_000_000,     // up to 100,000 BTC
        1 => 10_000_000_000u64..=2_100_000_000_000_000, // up to all the bitcoin there is
        1 => any::<u64>(),                              // absurd values: must fail cleanly
    ]
}

fn pct() -> impl Strategy<Value = u64> {
    prop_oneof![3 => 1u64..100, 2 => Just(100u64), 1 => Just(0u64)]
}

fn dt() -> impl Strategy<Value = i64> {
    prop_oneof![
        6 => 0i64..86_400,
        3 => 0i64..EPOCH_SECONDS,
        1 => 0i64..4 * EPOCH_SECONDS,
        1 => -10_000i64..0, // a clock stepping backwards must be harmless
    ]
}

fn op() -> impl Strategy<Value = Op> {
    let user = 0..USERS;
    prop_oneof![
        10 => (user.clone(), amount()).prop_map(|(user, sats)| Op::Deposit { user, sats }),
        6 => (user.clone(), pct()).prop_map(|(user, pct)| Op::Redeem { user, pct }),
        5 => any::<usize>().prop_map(|index| Op::Settle { index }),
        2 => any::<usize>().prop_map(|index| Op::Refund { index }),
        8 => (user.clone(), pct()).prop_map(|(user, pct)| Op::Stake { user, pct }),
        6 => (user.clone(), pct()).prop_map(|(user, pct)| Op::Unstake { user, pct }),
        5 => any::<usize>().prop_map(|index| Op::ClaimUnstake { index }),
        4 => (user.clone(), user.clone(), pct()).prop_map(|(from, to, pct)| Op::Transfer { from, to, pct }),
        10 => (dt(), prop::bool::weighted(0.9)).prop_map(|(dt, crank)| Op::Wait { dt, crank }),
        2 => Just(Op::Advance),
        1 => (0..=MAX_VALIDATORS).prop_map(|n| Op::SetValidators { n }),
        4 => (0..MAX_VALIDATORS, 0u64..1_000).prop_map(|(validator, points)| Op::Points { validator, points }),
        2 => (0..MAX_VALIDATORS, pct()).prop_map(|(validator, pct)| Op::ValidatorClaim { validator, pct }),
    ]
}

fn op_with_losses() -> impl Strategy<Value = Op> {
    prop_oneof![
        60 => op(),
        1 => prop_oneof![1u64..100, 1u64..=10_000].prop_map(|bps| Op::WriteDown { bps }),
    ]
}

fn params() -> impl Strategy<Value = Params> {
    (0u16..=100, 0u16..=100, 1u64..50_000, 1u64..50_000, 1u64..10_000, 0i64..=30 * 86_400).prop_map(
        |(mint_fee_bps, redeem_fee_bps, min_deposit_sats, min_redeem_sats, min_stake, unbonding_seconds)| Params {
            mint_fee_bps,
            redeem_fee_bps,
            min_deposit_sats,
            min_redeem_sats,
            min_stake,
            unbonding_seconds,
        },
    )
}

fn run(params: Params, ops: &[Op]) -> World {
    let mut world = World::new(params);
    for op in ops {
        // Errors are expected (insufficient balance, epoch over, ...): `apply` checks that they
        // leave the ledger untouched and that every invariant still holds.
        let _ = world.apply(op);
    }
    world
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]

    /// I1-I8 after every single operation, with default parameters.
    #[test]
    fn random_operations(ops in prop::collection::vec(op(), 1..300)) {
        run(Params::default(), &ops);
    }

    /// Same, over the whole parameter space, including reserve losses.
    #[test]
    fn random_operations_any_params(p in params(), ops in prop::collection::vec(op_with_losses(), 1..300)) {
        run(p, &ops);
    }

    /// I9: after any history, everybody can leave and every claim is paid out of the reserve.
    #[test]
    fn everybody_can_leave(p in params(), ops in prop::collection::vec(op(), 1..200)) {
        let mut world = run(p, &ops);
        world.run_on_the_bank();
    }

    /// I9 still holds pro rata after reserve losses.
    #[test]
    fn everybody_can_leave_after_losses(ops in prop::collection::vec(op_with_losses(), 1..200)) {
        let mut world = run(Params::default(), &ops);
        world.run_on_the_bank();
    }

    /// The engine never panics, whatever it is fed, and an error never changes the state.
    #[test]
    fn garbage_in_error_out(
        calls in prop::collection::vec((0u8..12, any::<u64>(), any::<u64>(), any::<i64>(), any::<bool>()), 1..200)
    ) {
        let mut ledger = Ledger::new(GENESIS, Params::default()).unwrap();
        let mut now = GENESIS;
        for (kind, a, b, t, big) in calls {
            // Half of the time use plausible magnitudes so that operations actually succeed.
            let (a, b) = if big { (a, b) } else { (a % 1_000_000_000_000, b % 1_000_000) };
            now = if big { t } else { now.saturating_add(t.rem_euclid(EPOCH_SECONDS / 3)) };
            let before = ledger;
            let failed = match kind {
                0 => ledger.deposit(now, a).is_err(),
                1 => ledger.request_redeem(now, a, b).is_err(),
                2 => ledger.settle_redeem(a).is_err(),
                3 => ledger.refund_redeem(now, a).is_err(),
                4 => ledger.stake(now, a, b).is_err(),
                5 => ledger.request_unstake(now, a, b).is_err(),
                6 => ledger.claim_unstake(now, a, t).is_err(),
                7 => ledger.claim_validator_rewards(a).is_err(),
                8 => ledger.advance_epoch(now, &[a, b, u64::MAX]).is_err(),
                9 => ledger.write_down_reserve(a).is_err(),
                10 => ledger.write_up_reserve(a).is_err(),
                _ => ledger.touch(now).is_err(),
            };
            if failed {
                prop_assert_eq!(ledger, before);
            }
            prop_assert!(ledger.check_invariants().is_ok(), "{:?}", ledger);
        }
    }
}

/// The properties above are only worth something if the random operations actually succeed often
/// enough: count the operations that changed the ledger, per kind, over one long history.
#[test]
fn the_harness_exercises_every_operation() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;

    let mut runner = TestRunner::deterministic();
    let mut effective = std::collections::BTreeMap::new();
    let mut attempts = std::collections::BTreeMap::new();
    let mut epochs = 0;
    // Short and long histories, with and without reserve losses.
    for (len, losses) in [(30_000, false), (300, true), (300, true), (300, true), (300, true)] {
        let strategy = if losses { op_with_losses().boxed() } else { op().boxed() };
        let ops = prop::collection::vec(strategy, len).new_tree(&mut runner).unwrap().current();
        let mut world = World::new(Params::default());
        for op in &ops {
            let before = world.ledger;
            let name = format!("{op:?}");
            let kind = name.split([' ', '{']).next().unwrap().to_string();
            *attempts.entry(kind.clone()).or_insert(0u32) += 1;
            if world.apply(op).is_ok() && world.ledger != before {
                *effective.entry(kind).or_insert(0u32) += 1;
            }
        }
        epochs += world.ledger.epoch;
    }
    println!("attempted: {attempts:?}\neffective: {effective:?}\nepochs: {epochs}");
    let minimums = [
        ("Deposit", 1_000),
        ("Redeem", 500),
        ("Settle", 300),
        ("Refund", 100),
        ("Stake", 1_000),
        ("Unstake", 500),
        ("ClaimUnstake", 300),
        ("Wait", 1_000),
        ("Advance", 5),
        ("ValidatorClaim", 100),
        ("WriteDown", 3),
    ];
    for (kind, minimum) in minimums {
        let n = effective.get(kind).copied().unwrap_or(0);
        assert!(n >= minimum, "{kind} only took effect {n} times: {effective:?}");
    }
    assert!(epochs >= 100);
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 16, failure_persistence: None, ..ProptestConfig::default() })]

    /// Long histories: several thousand operations per case.
    #[test]
    fn soak(ops in prop::collection::vec(op(), 5_000..6_000)) {
        let mut world = run(Params::default(), &ops);
        world.run_on_the_bank();
    }
}
