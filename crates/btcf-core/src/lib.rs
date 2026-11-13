//! BTCf monetary engine.
//!
//! A deterministic, integer-only state machine implementing `docs/SPEC.md`: Bitcoin reserve
//! accounting, BTCf supply, time-weighted daily emission, and the sBTCf staking pool.
//!
//! The engine knows nothing about Solana, Bitcoin transactions or signatures. Callers (the on-chain
//! program, the simulator, the tests) are responsible for authorisation and for moving the actual
//! tokens; the engine decides *how much* and keeps the books.

#![no_std]
#![forbid(unsafe_code)]

pub mod ledger;
pub mod math;
pub mod quorum;

pub use ledger::{EpochReport, Ledger, MintReceipt, Params, RedeemReceipt, UnstakeReceipt};

/// Fixed-point denominator of the per-epoch rate.
pub const RATE_DEN: u64 = 1_000_000_000_000_000_000;
/// `floor(((1.04)^(1/365.25) - 1) * 10^18)`: the epochs of a Julian year, compounded, give 4 %.
pub const EPOCH_RATE_NUM: u64 = 107_386_225_866_594;
/// One epoch: a day. The emission is minted daily.
pub const EPOCH_SECONDS: i64 = 86_400;
/// A Julian year (365.25 days): 4 % of the supply is minted over it.
pub const YEAR_SECONDS: i64 = 31_557_600;
/// Validators receive 25 % of every emission, stakers the remaining 75 %.
pub const VALIDATOR_SHARE_BPS: u64 = 2_500;
pub const BPS_DEN: u64 = 10_000;
/// Virtual shares/assets permanently present in the staking pool (anti-manipulation offset).
pub const VIRTUAL_SHARES: u64 = 1_000_000;
pub const VIRTUAL_ASSETS: u64 = 1_000_000;
/// Size of the validator set. Beyond it, a height costs more than 2n² post-quantum votes on the
/// wire (3.3 KB each), and the reserve tapscript more than 100 Bitcoin signature checks.
pub const MAX_VALIDATORS: usize = 100;
/// Upper bound on conversion fees, in basis points.
pub const MAX_FEE_BPS: u16 = 100;
/// Upper bound on the unbonding delay (90 days).
pub const MAX_UNBONDING_SECONDS: i64 = 90 * 86_400;

/// A redemption must leave either no BTCf at all or at least this much (0.001 BTCf). Without this
/// floor a sole holder could shrink the supply to a few fsat while redemption fees stay in the
/// reserve, making one fsat worth many sats and every later deposit lose its rounding remainder.
pub const MIN_SUPPLY: u64 = 100_000;

/// No more than 21 million BTC can ever exist: a larger attested reserve is necessarily bogus.
pub const MAX_RESERVE_SATS: u64 = 2_100_000_000_000_000;
/// Hard cap on the BTCf supply (2^62 fsat, about 46 billion BTCf). It keeps every sum of the
/// engine inside 64 bits, so that no deposit, however absurd, can make a later epoch transition
/// overflow. At 4 % a year a 21 million BTCf supply reaches it after roughly 195 years; from then
/// on the emission is truncated to the cap.
pub const MAX_SUPPLY: u64 = 1 << 62;

/// Number of base units in one BTC / one BTCf (both use 8 decimals).
pub const UNIT: u64 = 100_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A result does not fit its integer type.
    Overflow,
    DivisionByZero,
    /// An internal subtraction underflowed: the books are inconsistent. Must never happen.
    AccountingViolation,
    /// The current epoch is over: `advance_epoch` must run before anything else.
    EpochAdvanceRequired,
    /// `advance_epoch` was called before the end of the epoch.
    EpochNotOver,
    ZeroAmount,
    BelowMinimum,
    /// The redemption would leave a non-zero supply below `MIN_SUPPLY`.
    BelowSupplyFloor,
    /// The reserve would exceed `MAX_RESERVE_SATS`.
    ReserveCapExceeded,
    /// The supply would exceed `MAX_SUPPLY`.
    SupplyCapExceeded,
    /// Supply exists but the free reserve is empty: no conversion rate can be quoted.
    ReserveEmpty,
    /// The result is worse than the caller's limit (`min_*_out`).
    SlippageExceeded,
    /// More BTCf than is freely held.
    InsufficientLiquid,
    InsufficientShares,
    InsufficientReserve,
    InsufficientCommitted,
    InsufficientUnbonding,
    InsufficientValidatorRewards,
    /// The unbonding delay has not elapsed.
    StillLocked,
    InvalidParams,
    TooManyValidators,
}

pub type Result<T> = core::result::Result<T, Error>;
