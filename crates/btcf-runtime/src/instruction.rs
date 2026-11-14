//! The two built-in programs of the BTCf chain and their instructions.
//!
//! There is no program loader: a transaction may only call these two programs, so no other token
//! than BTCf and sBTCf can ever exist on the chain.

use serde::{Deserialize, Serialize};
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;

/// Native token program: moves BTCf and sBTCf between accounts.
pub const TOKEN_PROGRAM: Pubkey = Pubkey::new_from_array(*b"BTCf-token-program-v1___________");
/// Monetary program: conversion, staking, emission and federation governance (SPEC §4-7).
pub const BANK_PROGRAM: Pubkey = Pubkey::new_from_array(*b"BTCf-bank-program-v1____________");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenInstruction {
    /// Accounts: `[from (signer, writable), to (writable)]`. Amount in fsat.
    Transfer { amount: u64 },
    /// Accounts: `[from (signer, writable), to (writable)]`. Amount in sBTCf shares.
    TransferShares { amount: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BankInstruction {
    /// Credits a confirmed Bitcoin deposit. Accounts: `[recipient (writable), attesters (signers)…]`.
    Deposit { txid: [u8; 32], vout: u32, sats: u64 },
    /// Burns BTCf and registers a claim payable to the Bitcoin `script_pubkey`.
    /// Accounts: `[owner (signer, writable)]`.
    RequestRedeem { amount: u64, min_sats_out: u64, script_pubkey: Vec<u8> },
    /// The Bitcoin payment `btc_txid` of redemption `id` is confirmed. Accounts: `[attesters…]`.
    SettleRedeem { id: u64, btc_txid: [u8; 32] },
    /// Redemption `id` cannot be paid on Bitcoin: its claim is converted back into BTCf for its owner.
    /// Accounts: `[owner (writable), attesters…]`.
    RefundRedeem { id: u64 },
    /// Accounts: `[owner (signer, writable)]`.
    Stake { amount: u64, min_shares_out: u64 },
    /// Accounts: `[owner (signer, writable)]`.
    RequestUnstake { shares: u64, min_assets_out: u64 },
    /// Accounts: `[owner (signer, writable)]`.
    ClaimUnstake { ticket: u64 },
    /// Accounts: `[validator (signer, writable)]`.
    ClaimValidatorRewards,
    /// Permissionless. Accounts: `[]`.
    AdvanceEpoch,
    /// Accounts: `[attesters…]`.
    WriteDownReserve { sats: u64 },
    /// Accounts: `[attesters…]`.
    WriteUpReserve { sats: u64 },
    /// Accounts: `[attesters…]`.
    SetValidators { validators: Vec<Pubkey> },
    /// One validator's own attestation of a confirmed Bitcoin deposit (`txid` in Bitcoin's internal
    /// byte order). Once a quorum of the active federation has attested the same outpoint, amount and
    /// recipient, the deposit is credited exactly as by `Deposit`. Each validator signs alone, so no
    /// key ever has to be shared or gathered. Accounts: `[recipient (writable), validator (signer)]`.
    AttestDeposit { txid: [u8; 32], vout: u32, sats: u64 },
    /// One validator's attestation that redemption `id` was paid by Bitcoin transaction `btc_txid`;
    /// settles it at quorum. Accounts: `[validator (signer)]`.
    AttestSettle { id: u64, btc_txid: [u8; 32] },
    /// Lock the BTCf that covers one bitcoin. No signing key yet. Accounts: `[account (signer, writable)]`.
    Join,
    /// Give the Bitcoin key for the reserve multisig. Only once the account may vote. Accounts: `[account (signer)]`.
    /// 33 bytes, compressed. A `Vec` because serde does not derive arrays above 32.
    DeclareSigner { key: Vec<u8> },
    /// Compare a block hash during the verification window. Accounts: `[account (signer)]`.
    Check { hash: [u8; 32] },
    /// Stop validating and unlock the bond. Accounts: `[account (signer, writable)]`.
    Leave,
    /// Protect the account with an ML-DSA-65 public key (1952 bytes): from then on it signs with
    /// ed25519 and ML-DSA. The same transaction must carry a signature made by that key
    /// (proof of possession). Accounts: `[account (signer)]`.
    RegisterPqKey { key: Vec<u8> },
    /// One validator's attestation that Bitcoin transaction `btc_txid` (all zeros if the reserve
    /// is empty) moved the whole reserve to the multisig of the active validators, whose
    /// `Custody::hash` is `target`. At quorum that multisig holds the reserve and the miners' fee
    /// is written off. Accounts: `[validator (signer)]`.
    AttestRotation { btc_txid: [u8; 32], fee_sats: u64, target: [u8; 32] },
    /// One validator's attestation that Bitcoin transaction `btc_txid` merged outputs of the
    /// reserve multisig into one output of the same multisig, paying `fee_sats` to miners. At
    /// quorum the fee is written off, once per transaction. Accounts: `[validator (signer)]`.
    AttestConsolidation { btc_txid: [u8; 32], fee_sats: u64 },
    /// One validator's attestation that redemption `id` can never be paid (a destination the
    /// bridges do not pay, or an amount below the Bitcoin fee of its payment). At quorum the
    /// claim is released and the owner credited at the current rate. Accounts: `[validator (signer)]`.
    AttestRefund { id: u64 },
}

impl BankInstruction {
    /// Federation-authorised instructions, validator reward claims and the epoch advance:
    /// fee-exempt, and a transaction made of them is dropped instead of being included when it
    /// fails (no free spam, no fee needed to bootstrap a chain whose validators hold no BTCf yet).
    pub fn is_system(&self) -> bool {
        matches!(
            self,
            Self::Deposit { .. }
                | Self::SettleRedeem { .. }
                | Self::RefundRedeem { .. }
                | Self::ClaimValidatorRewards
                | Self::AdvanceEpoch
                | Self::WriteDownReserve { .. }
                | Self::WriteUpReserve { .. }
                | Self::SetValidators { .. }
                | Self::AttestDeposit { .. }
                | Self::AttestSettle { .. }
                | Self::AttestRotation { .. }
                | Self::AttestConsolidation { .. }
                | Self::AttestRefund { .. }
        )
    }
}

fn data<T: Serialize>(ix: &T) -> Vec<u8> {
    bincode::serialize(ix).expect("instruction encoding cannot fail")
}

fn attesters(list: &[Pubkey]) -> impl Iterator<Item = AccountMeta> + '_ {
    list.iter().map(|a| AccountMeta::new_readonly(*a, true))
}

pub fn transfer(from: &Pubkey, to: &Pubkey, amount: u64) -> Instruction {
    Instruction::new_with_bytes(
        TOKEN_PROGRAM,
        &data(&TokenInstruction::Transfer { amount }),
        vec![AccountMeta::new(*from, true), AccountMeta::new(*to, false)],
    )
}

pub fn transfer_shares(from: &Pubkey, to: &Pubkey, amount: u64) -> Instruction {
    Instruction::new_with_bytes(
        TOKEN_PROGRAM,
        &data(&TokenInstruction::TransferShares { amount }),
        vec![AccountMeta::new(*from, true), AccountMeta::new(*to, false)],
    )
}

fn bank(ix: BankInstruction, accounts: Vec<AccountMeta>) -> Instruction {
    Instruction::new_with_bytes(BANK_PROGRAM, &data(&ix), accounts)
}

pub fn deposit(recipient: &Pubkey, txid: [u8; 32], vout: u32, sats: u64, by: &[Pubkey]) -> Instruction {
    let mut accounts = vec![AccountMeta::new(*recipient, false)];
    accounts.extend(attesters(by));
    bank(BankInstruction::Deposit { txid, vout, sats }, accounts)
}

pub fn request_redeem(owner: &Pubkey, amount: u64, min_sats_out: u64, script_pubkey: Vec<u8>) -> Instruction {
    bank(
        BankInstruction::RequestRedeem { amount, min_sats_out, script_pubkey },
        vec![AccountMeta::new(*owner, true)],
    )
}

pub fn settle_redeem(id: u64, btc_txid: [u8; 32], by: &[Pubkey]) -> Instruction {
    bank(BankInstruction::SettleRedeem { id, btc_txid }, attesters(by).collect())
}

pub fn refund_redeem(owner: &Pubkey, id: u64, by: &[Pubkey]) -> Instruction {
    let mut accounts = vec![AccountMeta::new(*owner, false)];
    accounts.extend(attesters(by));
    bank(BankInstruction::RefundRedeem { id }, accounts)
}

pub fn stake(owner: &Pubkey, amount: u64, min_shares_out: u64) -> Instruction {
    bank(BankInstruction::Stake { amount, min_shares_out }, vec![AccountMeta::new(*owner, true)])
}

pub fn request_unstake(owner: &Pubkey, shares: u64, min_assets_out: u64) -> Instruction {
    bank(BankInstruction::RequestUnstake { shares, min_assets_out }, vec![AccountMeta::new(*owner, true)])
}

pub fn claim_unstake(owner: &Pubkey, ticket: u64) -> Instruction {
    bank(BankInstruction::ClaimUnstake { ticket }, vec![AccountMeta::new(*owner, true)])
}

pub fn claim_validator_rewards(validator: &Pubkey) -> Instruction {
    bank(BankInstruction::ClaimValidatorRewards, vec![AccountMeta::new(*validator, true)])
}

pub fn advance_epoch() -> Instruction {
    bank(BankInstruction::AdvanceEpoch, vec![])
}

pub fn write_down_reserve(sats: u64, by: &[Pubkey]) -> Instruction {
    bank(BankInstruction::WriteDownReserve { sats }, attesters(by).collect())
}

pub fn write_up_reserve(sats: u64, by: &[Pubkey]) -> Instruction {
    bank(BankInstruction::WriteUpReserve { sats }, attesters(by).collect())
}

pub fn set_validators(validators: Vec<Pubkey>, by: &[Pubkey]) -> Instruction {
    bank(BankInstruction::SetValidators { validators }, attesters(by).collect())
}

pub fn attest_deposit(recipient: &Pubkey, txid: [u8; 32], vout: u32, sats: u64, validator: &Pubkey) -> Instruction {
    bank(
        BankInstruction::AttestDeposit { txid, vout, sats },
        vec![AccountMeta::new(*recipient, false), AccountMeta::new_readonly(*validator, true)],
    )
}

pub fn register_pq_key(account: &Pubkey, key: &[u8]) -> Instruction {
    bank(BankInstruction::RegisterPqKey { key: key.to_vec() }, vec![AccountMeta::new_readonly(*account, true)])
}

pub fn join(account: &Pubkey) -> Instruction {
    bank(BankInstruction::Join, vec![AccountMeta::new(*account, true)])
}

pub fn declare_signer(account: &Pubkey, key: [u8; 33]) -> Instruction {
    bank(BankInstruction::DeclareSigner { key: key.to_vec() }, vec![AccountMeta::new_readonly(*account, true)])
}

pub fn check(account: &Pubkey, hash: [u8; 32]) -> Instruction {
    bank(BankInstruction::Check { hash }, vec![AccountMeta::new_readonly(*account, true)])
}

pub fn leave(account: &Pubkey) -> Instruction {
    bank(BankInstruction::Leave, vec![AccountMeta::new(*account, true)])
}

pub fn attest_rotation(btc_txid: [u8; 32], fee_sats: u64, target: [u8; 32], validator: &Pubkey) -> Instruction {
    bank(BankInstruction::AttestRotation { btc_txid, fee_sats, target }, vec![AccountMeta::new_readonly(*validator, true)])
}

pub fn attest_consolidation(btc_txid: [u8; 32], fee_sats: u64, validator: &Pubkey) -> Instruction {
    bank(BankInstruction::AttestConsolidation { btc_txid, fee_sats }, vec![AccountMeta::new_readonly(*validator, true)])
}

pub fn attest_refund(id: u64, validator: &Pubkey) -> Instruction {
    bank(BankInstruction::AttestRefund { id }, vec![AccountMeta::new_readonly(*validator, true)])
}

pub fn attest_settle(id: u64, btc_txid: [u8; 32], validator: &Pubkey) -> Instruction {
    bank(BankInstruction::AttestSettle { id, btc_txid }, vec![AccountMeta::new_readonly(*validator, true)])
}
