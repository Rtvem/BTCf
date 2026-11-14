//! Runtime behaviour with real signed Solana transactions.

use btcf_chain::{OBSERVE_AFTER, VOTE_AFTER};
use btcf_core::{EPOCH_SECONDS, UNIT};
use btcf_runtime::instruction::{self as ix, BANK_PROGRAM};
use btcf_runtime::*;
use solana_instruction::{AccountMeta, Instruction};

const T0: i64 = 1_800_000_000;

struct Chain {
    rt: Runtime,
    validators: Vec<Keypair>,
    slot: u64,
    now: i64,
    deposits: u32,
    /// What the last block did on opening (the epochs it closed).
    opened: Vec<String>,
}

impl Chain {
    fn new(n: usize) -> Self {
        Self::build(n, false)
    }

    /// Genesis validator `i` holds Bitcoin key `btc_key(i + 1)`: the first reserve multisig.
    fn with_bitcoin(n: usize) -> Self {
        Self::build(n, true)
    }

    fn build(n: usize, bitcoin: bool) -> Self {
        let validators: Vec<Keypair> = (0..n).map(|i| Keypair::new_from_array([i as u8 + 1; 32])).collect();
        let bitcoin_keys = match bitcoin {
            true => validators.iter().enumerate().map(|(i, k)| (k.pubkey(), btc_key(i as u8 + 1).to_vec())).collect(),
            false => Vec::new(),
        };
        let genesis = Genesis {
            genesis_ts: T0,
            params: GenesisParams::default(),
            validators: validators.iter().map(|k| k.pubkey()).collect(),
            fee_per_signature: 5,
            pq_keys: Vec::new(),
            bitcoin_keys,
        };
        Self { rt: Runtime::new(&genesis).unwrap(), validators, slot: 0, now: T0, deposits: 0, opened: Vec::new() }
    }

    /// Moves the clock to `t` and produces an empty block there, which closes every epoch that
    /// ended on the way.
    fn advance_to(&mut self, t: i64) {
        self.now = t;
        let ctx = self.ctx();
        self.opened = self.rt.begin_block(&ctx);
        self.seal(ctx);
        assert!(self.rt.bank().ledger().epoch_end_ts().unwrap() > self.now);
    }

    fn ctx(&self) -> BlockContext {
        let active: Vec<Pubkey> = self
            .validators
            .iter()
            .map(Signer::pubkey)
            .filter(|k| self.rt.bank().validators().contains_key(k))
            .collect();
        let producer = active[(self.slot as usize) % active.len()];
        BlockContext { slot: self.slot + 1, timestamp: self.now, producer }
    }

    fn tx(&self, ixs: &[Instruction], signers: &[&Keypair]) -> Transaction {
        Transaction::new_signed_with_payer(ixs, Some(&signers[0].pubkey()), signers, self.rt.latest_blockhash())
    }

    /// Processes `tx` in its own block, then seals the block.
    fn run(&mut self, tx: &Transaction) -> Result<Receipt, TxError> {
        let ctx = self.ctx();
        self.opened = self.rt.begin_block(&ctx);
        let r = self.rt.process(&ctx, tx);
        self.rt.check_invariants().unwrap();
        self.seal(ctx);
        r
    }

    fn seal(&mut self, ctx: BlockContext) {
        self.slot += 1;
        let hash = Hash::new_from_array([(self.slot % 251) as u8; 32]);
        let mut h = self.rt.state_hash().to_bytes();
        h[0] ^= hash.to_bytes()[0];
        self.rt.seal(&ctx, Hash::new_from_array(h));
    }

    /// Hybrid transaction: ed25519 by `signers`, ML-DSA by every `(account, key)` of `pq`.
    fn pq_tx(&self, ixs: &[Instruction], signers: &[&Keypair], pq: &[(&Keypair, &pq::PqKeypair)]) -> Transaction {
        let pq: Vec<(Pubkey, &pq::PqKeypair)> = pq.iter().map(|(k, q)| (k.pubkey(), *q)).collect();
        let pq: Vec<(&Pubkey, &pq::PqKeypair)> = pq.iter().map(|(k, q)| (k, *q)).collect();
        pq::sign_transaction(ixs, signers, &pq, self.rt.latest_blockhash())
    }

    /// Registers a fresh ML-DSA key for `who` (who pays the fee) and returns it.
    fn protect(&mut self, who: &Keypair, seed: u8) -> pq::PqKeypair {
        let key = pq::PqKeypair::from_seed([seed; 32]);
        let tx = self.pq_tx(&[ix::register_pq_key(&who.pubkey(), key.public_key())], &[who], &[(who, &key)]);
        assert_eq!(self.run(&tx).unwrap().status, Ok(()));
        key
    }

    /// The first `n` validators (owned copies, so the chain stays mutable while they sign).
    fn first(&self, n: usize) -> Vec<Keypair> {
        self.validators.iter().take(n).map(|k| k.insecure_clone()).collect()
    }

    fn quorum(&self) -> Vec<Keypair> {
        self.first(2 * self.validators.len() / 3 + 1)
    }

    fn deposit(&mut self, to: &Pubkey, sats: u64) -> Receipt {
        self.deposits += 1;
        let mut txid = [0u8; 32];
        txid[..4].copy_from_slice(&self.deposits.to_le_bytes());
        let q = self.quorum();
        let tx = self.tx(&[ix::deposit(to, txid, 0, sats, &keys(&q))], &refs(&q));
        self.run(&tx).unwrap()
    }
}

/// The compressed secp256k1 key of secret `[i; 32]`.
fn btc_key(i: u8) -> [u8; 33] {
    let secret = secp256k1::SecretKey::from_slice(&[i; 32]).unwrap();
    secp256k1::PublicKey::from_secret_key(&secp256k1::Secp256k1::signing_only(), &secret).serialize()
}

fn keys(k: &[Keypair]) -> Vec<Pubkey> {
    k.iter().map(|k| k.pubkey()).collect()
}

fn refs(k: &[Keypair]) -> Vec<&Keypair> {
    k.iter().collect()
}

#[test]
fn simulation_leaves_the_state_unchanged_and_a_failed_instruction_only_costs_the_fee() {
    let mut c = Chain::new(4);
    let (alice, bob, carol) = (Keypair::new_from_array([50; 32]), Keypair::new_from_array([51; 32]), Keypair::new_from_array([52; 32]));
    c.deposit(&alice.pubkey(), UNIT);
    let ctx = c.ctx();
    let before = c.rt.clone();

    // A success, a failure inside the instructions (fee charged), a rejection: none changes anything.
    let ok = c.tx(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), 1_000)], &[&alice]);
    let half = c.tx(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), 1_000), ix::transfer(&alice.pubkey(), &carol.pubkey(), 2 * UNIT)], &[&alice]);
    let broke = c.tx(&[ix::transfer(&bob.pubkey(), &alice.pubkey(), 1)], &[&bob]);
    assert_eq!(c.rt.simulate(&ctx, &ok).unwrap().status, Ok(()));
    assert!(c.rt.simulate(&ctx, &half).unwrap().status.is_err());
    assert_eq!(c.rt.simulate(&ctx, &broke), Err(TxError::InsufficientFundsForFee));
    assert_eq!(c.rt, before, "simulation wrote nothing");
    assert_eq!(c.rt.state_hash(), before.state_hash());

    // Processed for real: the first transfer of `half` is rolled back with the failing one, the fee stays.
    let r = c.rt.process(&ctx, &half).unwrap();
    assert!(r.status.is_err());
    assert_eq!(c.rt.account(&alice.pubkey()).btcf, UNIT - 5);
    assert_eq!(c.rt.account(&bob.pubkey()), Account::default());
    assert!(!c.rt.accounts().contains_key(&carol.pubkey()), "no empty account stored");
    c.rt.check_invariants().unwrap();
    // The same signature cannot be processed twice, and the simulation knows it.
    assert_eq!(c.rt.simulate(&ctx, &half), Err(TxError::AlreadyProcessed));
    assert_eq!(c.rt.process(&ctx, &ok).unwrap().status, Ok(()));
    assert_eq!(c.rt.account(&bob.pubkey()).btcf, 1_000);
}

#[test]
fn a_transfer_pays_its_fee_in_btcf_to_the_block_producer() {
    let mut c = Chain::new(4);
    let (alice, bob) = (Keypair::new_from_array([50; 32]), Keypair::new_from_array([51; 32]));
    c.deposit(&alice.pubkey(), UNIT);
    assert_eq!(c.rt.account(&alice.pubkey()).btcf, UNIT);

    let producer = c.ctx().producer;
    let tx = c.tx(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), 1_000)], &[&alice]);
    let r = c.run(&tx).unwrap();
    assert_eq!(r.status, Ok(()));
    assert_eq!(r.fee, 5);
    assert_eq!(c.rt.account(&alice.pubkey()).btcf, UNIT - 1_000 - 5);
    assert_eq!(c.rt.account(&bob.pubkey()).btcf, 1_000);
    assert_eq!(c.rt.bank().validator_balances()[&producer], 5);
    // The fee moved liquid BTCf to the producer: the supply did not change.
    assert_eq!(c.rt.bank().ledger().supply, UNIT);
}

#[test]
fn a_sponsor_can_pay_the_fee_so_the_sender_needs_nothing_else() {
    let mut c = Chain::new(4);
    let (sponsor, alice, bob) =
        (Keypair::new_from_array([60; 32]), Keypair::new_from_array([61; 32]), Keypair::new_from_array([62; 32]));
    c.deposit(&sponsor.pubkey(), UNIT);
    c.deposit(&alice.pubkey(), 20_000);
    let tx = c.tx(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), 20_000)], &[&sponsor, &alice]);
    let r = c.run(&tx).unwrap();
    assert_eq!((r.status, r.fee), (Ok(()), 10));
    assert_eq!(c.rt.account(&alice.pubkey()), Account::default());
    assert_eq!(c.rt.account(&bob.pubkey()).btcf, 20_000);
    assert_eq!(c.rt.account(&sponsor.pubkey()).btcf, UNIT - 10);
}

#[test]
fn only_the_two_builtin_programs_exist() {
    let mut c = Chain::new(4);
    let alice = Keypair::new_from_array([70; 32]);
    c.deposit(&alice.pubkey(), UNIT);
    // A would-be SPL token program, or any deployed program: refused, not even included.
    let foreign = Instruction::new_with_bytes(Pubkey::new_from_array([9; 32]), &[0], vec![AccountMeta::new(alice.pubkey(), true)]);
    let tx = c.tx(&[foreign], &[&alice]);
    assert_eq!(c.run(&tx), Err(TxError::UnknownProgram));
    // Garbage for a built-in program.
    let garbage = Instruction::new_with_bytes(BANK_PROGRAM, &[0xff; 3], vec![]);
    let tx = c.tx(&[garbage], &[&alice]);
    assert_eq!(c.run(&tx), Err(TxError::InvalidInstructionData));
    assert_eq!(c.rt.account(&alice.pubkey()).btcf, UNIT);
}

#[test]
fn signatures_blockhashes_and_replays_are_checked() {
    let mut c = Chain::new(4);
    let (alice, bob) = (Keypair::new_from_array([80; 32]), Keypair::new_from_array([81; 32]));
    c.deposit(&alice.pubkey(), UNIT);

    let mut forged = c.tx(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), 500)], &[&alice]);
    forged.signatures[0] = Signature::from([7u8; 64]);
    assert_eq!(c.run(&forged), Err(TxError::InvalidSignature));

    let tx = c.tx(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), 500)], &[&alice]);
    c.run(&tx).unwrap();
    assert_eq!(c.run(&tx), Err(TxError::AlreadyProcessed));

    let stale = Transaction::new_signed_with_payer(
        &[ix::transfer(&alice.pubkey(), &bob.pubkey(), 1)],
        Some(&alice.pubkey()),
        &[&alice],
        Hash::new_from_array([42; 32]),
    );
    assert_eq!(c.run(&stale), Err(TxError::BlockhashNotFound));

    // Bob signs a transfer out of Alice's account: Alice is not a signer.
    let mut theft = Instruction::new_with_bytes(
        ix::TOKEN_PROGRAM,
        &bincode::serialize(&ix::TokenInstruction::Transfer { amount: 1 }).unwrap(),
        vec![AccountMeta::new(alice.pubkey(), false), AccountMeta::new(bob.pubkey(), true)],
    );
    let tx = c.tx(std::slice::from_ref(&theft), &[&bob]);
    let r = c.run(&tx);
    // Bob has 500 fsat: the fee is charged, the transfer fails.
    assert_eq!(r.as_ref().map(|r| r.status.clone()), Ok(Err(TxError::MissingSigner)));
    assert_eq!(c.rt.account(&bob.pubkey()).btcf, 495);
    // A read-only destination cannot be credited.
    theft.accounts = vec![AccountMeta::new(bob.pubkey(), true), AccountMeta::new_readonly(alice.pubkey(), false)];
    let tx = c.tx(&[theft], &[&bob]);
    assert_eq!(c.run(&tx).map(|r| r.status), Ok(Err(TxError::ReadonlyAccount)));
}

#[test]
fn an_account_without_btcf_cannot_pay_fees_and_is_not_included() {
    let mut c = Chain::new(4);
    let (poor, bob) = (Keypair::new_from_array([90; 32]), Keypair::new_from_array([91; 32]));
    let tx = c.tx(&[ix::transfer(&poor.pubkey(), &bob.pubkey(), 0)], &[&poor]);
    assert_eq!(c.run(&tx), Err(TxError::InsufficientFundsForFee));
}

#[test]
fn deposits_need_a_quorum_of_signatures_and_are_credited_once() {
    let mut c = Chain::new(4);
    let alice = Keypair::new_from_array([100; 32]);
    let two = c.first(2);
    let tx = c.tx(&[ix::deposit(&alice.pubkey(), [1; 32], 0, UNIT, &keys(&two))], &refs(&two));
    assert_eq!(c.run(&tx), Err(TxError::Bank("QuorumNotReached".into())));

    // Listing a third attester who did not sign is not enough either.
    let three = keys(&c.first(3));
    let mut unsigned = Transaction::new_unsigned(solana_message::Message::new(
        &[ix::deposit(&alice.pubkey(), [1; 32], 0, UNIT, &three)],
        Some(&two[0].pubkey()),
    ));
    let _ = unsigned.try_partial_sign(&refs(&two), c.rt.latest_blockhash());
    assert!(matches!(c.run(&unsigned), Err(TxError::InvalidSignature)));

    let q = c.quorum();
    let tx = c.tx(&[ix::deposit(&alice.pubkey(), [1; 32], 0, UNIT, &keys(&q))], &refs(&q));
    assert_eq!(c.run(&tx).unwrap().fee, 0);
    let again = c.tx(&[ix::deposit(&alice.pubkey(), [1; 32], 0, UNIT, &keys(&q))], &refs(&q));
    assert_eq!(c.run(&again), Err(TxError::Bank("DuplicateDeposit".into())));
    assert_eq!(c.rt.account(&alice.pubkey()).btcf, UNIT);
}

#[test]
fn end_to_end_deposit_transfer_stake_emission_unstake_redeem() {
    let mut c = Chain::new(4);
    let (alice, bob) = (Keypair::new_from_array([110; 32]), Keypair::new_from_array([111; 32]));
    c.deposit(&alice.pubkey(), 10 * UNIT);
    c.deposit(&bob.pubkey(), 10 * UNIT);

    let tx = c.tx(&[ix::stake(&alice.pubkey(), 5 * UNIT, 0)], &[&alice]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    let shares = c.rt.account(&alice.pubkey()).sbtcf;
    assert_eq!(shares, 5 * UNIT);

    // A day later the first block closes the epoch by itself: nobody has to ask for the emission.
    let tx = c.tx(&[ix::advance_epoch()], &[&bob]);
    assert_eq!(c.run(&tx).unwrap_err(), TxError::Bank("EpochNotOver".into()), "free, so dropped when it fails");
    c.now = T0 + EPOCH_SECONDS;
    let tx = c.tx(&[ix::stake(&bob.pubkey(), UNIT, 0)], &[&bob]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    assert!(c.opened.iter().any(|l| l.starts_with("epoch 0 closed")), "{:?}", c.opened);
    let ledger = *c.rt.bank().ledger();
    assert_eq!(ledger.epoch, 1);
    assert!(ledger.validator_unclaimed > 0 && ledger.unvested_rewards > 0);

    // Rewards vest over the next epoch; then Alice leaves with more than she staked.
    c.now += EPOCH_SECONDS - 1;
    let tx = c.tx(&[ix::request_unstake(&alice.pubkey(), shares, 0)], &[&alice]);
    let r = c.run(&tx).unwrap();
    assert_eq!(r.status, Ok(()));
    let (ticket, owner) = c.rt.ticket_owners().iter().next().map(|(t, o)| (*t, *o)).unwrap();
    assert_eq!(owner, alice.pubkey());
    let tx = c.tx(&[ix::claim_unstake(&bob.pubkey(), ticket)], &[&bob]);
    assert_eq!(c.run(&tx).unwrap().status, Err(TxError::NotOwner));
    c.now += 7 * 86_400;
    let before = c.rt.account(&alice.pubkey()).btcf;
    let tx = c.tx(&[ix::claim_unstake(&alice.pubkey(), ticket)], &[&alice]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    assert!(c.rt.account(&alice.pubkey()).btcf - before > 5 * UNIT);

    // Validators claim their share of the emission.
    let v0 = c.validators[0].insecure_clone();
    let tx = c.tx(&[ix::claim_validator_rewards(&v0.pubkey())], &[&v0]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    assert!(c.rt.account(&v0.pubkey()).btcf > 0);

    // Bob redeems; the federation settles on Bitcoin.
    let script = vec![0x00, 0x14, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7];
    let tx = c.tx(&[ix::request_redeem(&bob.pubkey(), UNIT, 0, script.clone())], &[&bob]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    let (id, rec) = c.rt.redeems().iter().next().map(|(i, r)| (*i, r.clone())).unwrap();
    assert_eq!((rec.owner, rec.script_pubkey.clone()), (bob.pubkey(), script));
    assert!(rec.payout_sats < UNIT, "the emission diluted the coverage");
    let q = c.quorum();
    let tx = c.tx(&[ix::settle_redeem(id, [0xab; 32], &keys(&q))], &refs(&q));
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    assert!(c.rt.redeems().is_empty());
    assert_eq!(c.rt.bank().ledger().reserve_total, 20 * UNIT - rec.payout_sats);
}

#[test]
fn a_failed_instruction_rolls_back_the_whole_transaction_but_not_the_fee() {
    let mut c = Chain::new(4);
    let (alice, bob) = (Keypair::new_from_array([120; 32]), Keypair::new_from_array([121; 32]));
    c.deposit(&alice.pubkey(), UNIT);
    let tx = c.tx(
        &[ix::transfer(&alice.pubkey(), &bob.pubkey(), 1_000), ix::stake(&alice.pubkey(), 10 * UNIT, 0)],
        &[&alice],
    );
    let r = c.run(&tx).unwrap();
    assert_eq!(r.status, Err(TxError::InsufficientBalance));
    assert_eq!(c.rt.account(&alice.pubkey()).btcf, UNIT - 5);
    assert_eq!(c.rt.account(&bob.pubkey()).btcf, 0);
}

#[test]
fn the_state_hash_commits_to_every_balance() {
    let mut a = Chain::new(4);
    let alice = Keypair::new_from_array([130; 32]);
    a.deposit(&alice.pubkey(), UNIT);
    let mut b = Chain::new(4);
    b.deposit(&alice.pubkey(), UNIT);
    assert_eq!(a.rt.state_hash(), b.rt.state_hash());
    let bob = Keypair::new_from_array([131; 32]);
    let tx = a.tx(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), 1)], &[&alice]);
    let ctx = a.ctx();
    a.rt.process(&ctx, &tx).unwrap();
    assert_ne!(a.rt.state_hash(), b.rt.state_hash());
}

#[test]
fn independent_attestations_credit_a_deposit_and_settle_a_redemption_at_quorum() {
    let mut c = Chain::new(4);
    let v = c.first(4);
    let alice = Keypair::new_from_array([95; 32]);
    let outsider = Keypair::new_from_array([96; 32]);
    let txid = [0xd0; 32];
    let attest = |c: &mut Chain, k: &Keypair, sats: u64| {
        let tx = c.tx(&[ix::attest_deposit(&alice.pubkey(), txid, 1, sats, &k.pubkey())], &[k]);
        c.run(&tx)
    };
    // Only validators attest, each once; attestations are free.
    assert!(attest(&mut c, &outsider, UNIT).is_err());
    assert_eq!(attest(&mut c, &v[0], UNIT).unwrap().fee, 0);
    assert!(attest(&mut c, &v[0], UNIT).is_err());
    // A validator attesting a different amount does not count towards the same claim.
    attest(&mut c, &v[1], UNIT + 1).unwrap();
    assert_eq!(c.rt.account(&alice.pubkey()).btcf, 0);
    attest(&mut c, &v[2], UNIT).unwrap();
    assert_eq!(c.rt.account(&alice.pubkey()).btcf, 0, "2 of 4 is not a quorum");
    attest(&mut c, &v[3], UNIT).unwrap();
    let minted = c.rt.account(&alice.pubkey()).btcf;
    assert!(minted > 0, "3 of 4 attestations credit the deposit");
    assert!(c.rt.attestations().is_empty(), "every attestation of the outpoint is forgotten once credited");
    // The outpoint cannot be attested again.
    assert!(attest(&mut c, &v[1], UNIT).is_err());

    // Redemption settled by independent payment attestations.
    let script = vec![0x51, 0x20].into_iter().chain([3u8; 32]).collect();
    let tx = c.tx(&[ix::request_redeem(&alice.pubkey(), minted / 2, 0, script)], &[&alice]);
    c.run(&tx).unwrap();
    let id = *c.rt.redeems().keys().next().unwrap();
    for (i, k) in v.iter().take(3).enumerate() {
        let tx = c.tx(&[ix::attest_settle(id, [0xee; 32], &k.pubkey())], &[k]);
        c.run(&tx).unwrap();
        assert_eq!(c.rt.redeems().contains_key(&id), i < 2);
    }
    assert_eq!(c.rt.bank().ledger().reserve_committed, 0);
    let tx = c.tx(&[ix::attest_settle(id, [0xee; 32], &v[3].pubkey())], &[&v[3]]);
    assert!(c.run(&tx).is_err(), "a settled redemption cannot be attested again");

    // A second redemption to the same address: the first payment cannot settle it too.
    let script = vec![0x51, 0x20].into_iter().chain([3u8; 32]).collect();
    let tx = c.tx(&[ix::request_redeem(&alice.pubkey(), minted / 4, 0, script)], &[&alice]);
    c.run(&tx).unwrap();
    let id = *c.rt.redeems().keys().next().unwrap();
    let tx = c.tx(&[ix::attest_settle(id, [0xee; 32], &v[0].pubkey())], &[&v[0]]);
    assert_eq!(c.run(&tx), Err(TxError::Bank("BitcoinTxAlreadyUsed".into())), "one Bitcoin payment settles one redemption");
}

#[test]
fn a_new_validator_locks_one_btc_and_cannot_give_a_signing_key_yet() {
    let mut c = Chain::new(4);
    let alice = Keypair::new_from_array([40; 32]);
    c.deposit(&alice.pubkey(), 2 * UNIT);
    let tx = c.tx(&[ix::join(&alice.pubkey())], &[&alice]);
    assert_eq!(c.run(&tx).unwrap().status, Err(TxError::MissingPqSignature), "a validator must be quantum-resistant");
    let pq = c.protect(&alice, 40);
    let tx = c.pq_tx(&[ix::join(&alice.pubkey())], &[&alice], &[(&alice, &pq)]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    assert!(c.rt.bank().candidates().contains_key(&alice.pubkey()));
    assert!(!c.rt.bank().validators().contains_key(&alice.pubkey()));
    let tx = c.pq_tx(&[ix::declare_signer(&alice.pubkey(), [2u8; 33])], &[&alice], &[(&alice, &pq)]);
    assert!(c.run(&tx).unwrap().status.is_err());
    let balance = c.rt.account(&alice.pubkey()).btcf;
    let bob = c.validators[0].insecure_clone();
    let tx = c.pq_tx(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), balance)], &[&alice], &[(&alice, &pq)]);
    assert!(c.run(&tx).unwrap().status.is_err(), "the bond stays locked");
    let tx = c.pq_tx(&[ix::leave(&alice.pubkey())], &[&alice], &[(&alice, &pq)]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    assert!(c.rt.bank().candidates().is_empty());
}

#[test]
fn the_reserve_multisig_follows_the_active_validators() {
    let mut c = Chain::with_bitcoin(4);
    let v = c.first(4);
    let first = c.rt.custody().clone();
    assert_eq!((first.threshold, first.keys.len()), (3, 4));
    assert_eq!(c.rt.target_custody(), first, "nothing to move while the validators are the genesis ones");
    let alice = Keypair::new_from_array([60; 32]);
    c.deposit(&alice.pubkey(), UNIT);

    // A validator leaves: the reserve must move to the 3-of-3 multisig of the other three.
    let tx = c.tx(&[ix::transfer(&alice.pubkey(), &v[3].pubkey(), 1_000)], &[&alice]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    let tx = c.tx(&[ix::leave(&v[3].pubkey())], &[&v[3]]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    let next = c.rt.target_custody();
    assert_eq!((next.threshold, next.keys.len()), (3, 3));
    assert!(!next.keys.contains(&btc_key(4)));
    assert_eq!(c.rt.custody(), &first, "the reserve stays with the old multisig until the move is attested");

    let attest = |c: &mut Chain, k: &Keypair, txid: [u8; 32], target: [u8; 32]| {
        let tx = c.tx(&[ix::attest_rotation(txid, 1_000, target, &k.pubkey())], &[k]);
        c.run(&tx)
    };
    let stale = first.hash();
    assert_eq!(attest(&mut c, &v[0], [7; 32], stale), Err(TxError::Bank("StaleRotation".into())));
    let tx = c.tx(&[ix::attest_rotation([0; 32], 1_000, next.hash(), &v[0].pubkey())], &[&v[0]]);
    assert_eq!(c.run(&tx), Err(TxError::Bank("FeeWithoutTransaction".into())), "no Bitcoin transaction, no fee");
    assert!(attest(&mut c, &v[3], [7; 32], next.hash()).is_err(), "a validator that left does not attest");
    assert_eq!(attest(&mut c, &v[0], [7; 32], next.hash()).unwrap().status, Ok(()));
    assert_eq!(attest(&mut c, &v[1], [7; 32], next.hash()).unwrap().status, Ok(()));
    assert_eq!(c.rt.custody(), &first);
    assert_eq!(attest(&mut c, &v[2], [7; 32], next.hash()).unwrap().status, Ok(()));
    assert_eq!(c.rt.custody(), &next, "3 of 3 attested: the new multisig holds the reserve");
    assert_eq!(c.rt.retired_custodies(), [first]);
    assert_eq!(c.rt.target_custody(), next);
    assert_eq!(c.rt.bank().ledger().reserve_total, UNIT - 1_000, "the miners' fee is written off");
    assert!(c.rt.attestations().is_empty());
    assert!(attest(&mut c, &v[0], [8; 32], next.hash()).is_err(), "nothing left to move");
}

#[test]
fn a_redemption_that_cannot_be_paid_is_refunded_by_attestations() {
    let mut c = Chain::with_bitcoin(4);
    let v = c.first(4);
    let alice = Keypair::new_from_array([63; 32]);
    c.deposit(&alice.pubkey(), UNIT);
    // Only scripts a Bitcoin payment can go to: an OP_RETURN or a bare script would block the queue.
    for bad in [vec![0x6a, 0x01, 0x00], vec![0x51], [vec![0x52, 0x20], vec![1; 32]].concat()] {
        let tx = c.tx(&[ix::request_redeem(&alice.pubkey(), UNIT / 10, 0, bad)], &[&alice]);
        assert_eq!(c.run(&tx).unwrap().status, Err(TxError::InvalidScript));
    }
    let p2wpkh = [vec![0x00, 0x14], vec![2; 20]].concat();
    let tx = c.tx(&[ix::request_redeem(&alice.pubkey(), UNIT / 10, 0, p2wpkh)], &[&alice]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    let id = *c.rt.redeems().keys().next().unwrap();
    let before = c.rt.account(&alice.pubkey()).btcf;
    for (i, k) in v.iter().take(3).enumerate() {
        let tx = c.tx(&[ix::attest_refund(id, &k.pubkey())], &[k]);
        assert_eq!(c.run(&tx).unwrap().status, Ok(()));
        assert_eq!(c.rt.redeems().contains_key(&id), i < 2, "refunded at the quorum (3 of 4)");
    }
    assert_eq!(c.rt.account(&alice.pubkey()).btcf, before + UNIT / 10, "the owner gets the BTCf back");
    assert_eq!(c.rt.bank().ledger().reserve_committed, 0);
    assert!(c.rt.attestations().is_empty());
    let tx = c.tx(&[ix::attest_refund(id, &v[3].pubkey())], &[&v[3]]);
    assert!(c.run(&tx).is_err(), "nothing left to refund");
}

#[test]
fn a_merge_of_reserve_outputs_writes_its_fee_off_once() {
    let mut c = Chain::with_bitcoin(4);
    let v = c.first(4);
    let alice = Keypair::new_from_array([62; 32]);
    c.deposit(&alice.pubkey(), UNIT);
    let attest = |c: &mut Chain, k: &Keypair, txid: [u8; 32], fee: u64| {
        let tx = c.tx(&[ix::attest_consolidation(txid, fee, &k.pubkey())], &[k]);
        c.run(&tx)
    };
    assert!(attest(&mut c, &v[0], [0; 32], 700).is_err(), "a merge names its Bitcoin transaction");
    // Two validators agree on the fee, one disagrees: no quorum (3 of 4) yet.
    assert_eq!(attest(&mut c, &v[0], [9; 32], 700).unwrap().status, Ok(()));
    assert_eq!(attest(&mut c, &v[1], [9; 32], 700).unwrap().status, Ok(()));
    assert_eq!(attest(&mut c, &v[2], [9; 32], 999).unwrap().status, Ok(()));
    assert_eq!(c.rt.bank().ledger().reserve_total, UNIT);
    assert!(!c.rt.btc_spent(&[9; 32]));
    let before = c.rt.state_hash();
    assert_eq!(attest(&mut c, &v[3], [9; 32], 700).unwrap().status, Ok(()));
    assert_eq!(c.rt.bank().ledger().reserve_total, UNIT - 700, "the miners' fee is written off");
    assert!(c.rt.btc_spent(&[9; 32]));
    assert!(c.rt.attestations().is_empty(), "the other fee's attestation is dropped with it");
    assert_ne!(c.rt.state_hash(), before);
    assert_eq!(attest(&mut c, &v[2], [9; 32], 700), Err(TxError::Bank("BitcoinTxAlreadyUsed".into())), "counted once");
}

#[test]
fn a_reserve_fee_never_eats_into_committed_redemptions() {
    let mut c = Chain::with_bitcoin(4);
    let v = c.first(4);
    let alice = Keypair::new_from_array([65; 32]);
    c.deposit(&alice.pubkey(), UNIT);
    let all = c.rt.account(&alice.pubkey()).btcf;
    let p2wpkh = [vec![0x00, 0x14], vec![2; 20]].concat();
    let tx = c.tx(&[ix::request_redeem(&alice.pubkey(), all / 2, 0, p2wpkh)], &[&alice]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    let l = c.rt.bank().ledger();
    let (free, committed) = (l.reserve_free().unwrap(), l.reserve_committed);
    assert!(free > 0 && committed > 0);
    // A merge whose fee is more than the uncommitted reserve still completes.
    for k in &v[..3] {
        let tx = c.tx(&[ix::attest_consolidation([9; 32], free + 500, &k.pubkey())], &[k]);
        assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    }
    let l = c.rt.bank().ledger();
    assert!(c.rt.btc_spent(&[9; 32]));
    assert_eq!(l.reserve_committed, committed, "the redemption keeps its sats");
    assert_eq!(l.reserve_total, committed, "only the uncommitted reserve is written down");
}

#[test]
fn a_move_keeps_its_target_when_the_validators_change_again() {
    let mut c = Chain::with_bitcoin(4);
    let v = c.first(4);
    let alice = Keypair::new_from_array([64; 32]);
    c.deposit(&alice.pubkey(), UNIT);
    let first = c.rt.custody().clone();
    let leave = |c: &mut Chain, k: &Keypair| {
        let tx = c.tx(&[ix::transfer(&alice.pubkey(), &k.pubkey(), 1_000)], &[&alice]);
        assert_eq!(c.run(&tx).unwrap().status, Ok(()));
        let tx = c.tx(&[ix::leave(&k.pubkey())], &[k]);
        assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    };
    leave(&mut c, &v[3]);
    let next = c.rt.target_custody();
    assert_eq!(next.keys.len(), 3);
    // Another one leaves during the move: its Bitcoin transaction may already be on its way to
    // `next`, so the chain keeps naming `next` until the move is attested.
    leave(&mut c, &v[2]);
    assert_eq!(c.rt.target_custody(), next, "the move keeps its target");
    assert_eq!(c.rt.active_custody().keys.len(), 2);
    for k in &v[..2] {
        let tx = c.tx(&[ix::attest_rotation([7; 32], 1_000, next.hash(), &k.pubkey())], &[k]);
        assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    }
    assert_eq!(c.rt.custody(), &next, "2 of the 2 validators left attested");
    assert_eq!(c.rt.retired_custodies(), [first.clone()]);
    let last = c.rt.target_custody();
    assert_eq!(last, c.rt.active_custody(), "then the next move starts, towards the two left");
    assert_ne!(last, next);
    // Nothing worth moving (say only dust is left): the custody changes hands without a Bitcoin
    // transaction, and both multisigs the reserve left stay known, so that what reached them
    // late can still be moved on.
    let total = c.rt.bank().ledger().reserve_total;
    for k in &v[..2] {
        let tx = c.tx(&[ix::attest_rotation([0; 32], 0, last.hash(), &k.pubkey())], &[k]);
        assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    }
    assert_eq!(c.rt.custody(), &last);
    assert_eq!(c.rt.retired_custodies(), [next, first]);
    assert_eq!(c.rt.bank().ledger().reserve_total, total, "nothing written off");
}

#[test]
fn governance_redirects_a_move_towards_a_multisig_it_replaced() {
    let mut c = Chain::with_bitcoin(4);
    let v = c.first(4);
    let alice = Keypair::new_from_array([66; 32]);
    c.deposit(&alice.pubkey(), UNIT);
    let first = c.rt.custody().clone();
    let tx = c.tx(&[ix::transfer(&alice.pubkey(), &v[3].pubkey(), 1_000)], &[&alice]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    let tx = c.tx(&[ix::leave(&v[3].pubkey())], &[&v[3]]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    let abandoned = c.rt.target_custody();
    assert_eq!(abandoned.keys.len(), 3);
    // v2 lost its Bitcoin key: a 3-of-3 multisig with it could never spend. Governance drops it.
    let by: Vec<_> = v[..3].iter().map(|k| k.pubkey()).collect();
    let tx = c.tx(&[ix::set_validators(vec![v[0].pubkey(), v[1].pubkey()], &by)], &[&v[0], &v[1], &v[2]]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    let target = c.rt.target_custody();
    assert_eq!(target, c.rt.active_custody(), "the move now goes to the validators governance named");
    assert_eq!(target.keys.len(), 2);
    assert_eq!(c.rt.custody(), &first);
    assert_eq!(c.rt.retired_custodies(), [abandoned], "a version towards the old target is moved on");
}

#[test]
fn a_multisig_the_reserve_goes_back_to_is_a_target_not_a_retired_one() {
    let mut c = Chain::with_bitcoin(4);
    let v = c.first(4);
    let alice = Keypair::new_from_array([67; 32]);
    c.deposit(&alice.pubkey(), UNIT);
    let first = c.rt.custody().clone();
    let tx = c.tx(&[ix::transfer(&alice.pubkey(), &v[3].pubkey(), 1_000)], &[&alice]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    let tx = c.tx(&[ix::leave(&v[3].pubkey())], &[&v[3]]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    let next = c.rt.target_custody();
    for k in &v[..3] {
        let tx = c.tx(&[ix::attest_rotation([5; 32], 1_000, next.hash(), &k.pubkey())], &[k]);
        assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    }
    assert_eq!(c.rt.custody(), &next);
    assert_eq!(c.rt.retired_custodies(), [first.clone()]);
    // Governance seats the four again: the reserve goes back to the multisig it left.
    let by: Vec<_> = v[..3].iter().map(|k| k.pubkey()).collect();
    let all: Vec<_> = v.iter().map(|k| k.pubkey()).collect();
    let tx = c.tx(&[ix::set_validators(all, &by)], &[&v[0], &v[1], &v[2]]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    assert_eq!(c.rt.target_custody(), first);
    assert!(c.rt.retired_custodies().is_empty(), "the target is not also a multisig to sweep");
}

#[test]
fn an_attestation_completes_when_a_departure_lowers_the_quorum_below_its_attesters() {
    let mut c = Chain::with_bitcoin(4);
    let v = c.first(4);
    let alice = Keypair::new_from_array([68; 32]);
    c.deposit(&alice.pubkey(), UNIT);
    for k in &v[..2] {
        let tx = c.tx(&[ix::attest_consolidation([8; 32], 0, &k.pubkey())], &[k]);
        assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    }
    assert!(!c.rt.btc_spent(&[8; 32]));
    // Two validators leave: the quorum of the two left is 2, and both already attested.
    for k in [&v[3], &v[2]] {
        let tx = c.tx(&[ix::transfer(&alice.pubkey(), &k.pubkey(), 1_000)], &[&alice]);
        assert_eq!(c.run(&tx).unwrap().status, Ok(()));
        let tx = c.tx(&[ix::leave(&k.pubkey())], &[k]);
        assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    }
    assert!(!c.rt.btc_spent(&[8; 32]));
    // One of them attesting again completes it; before, nobody could.
    let tx = c.tx(&[ix::attest_consolidation([8; 32], 0, &v[0].pubkey())], &[&v[0]]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    assert!(c.rt.btc_spent(&[8; 32]));
}

#[test]
fn a_seated_candidate_brings_its_bitcoin_key_into_the_reserve_multisig() {
    let mut c = Chain::with_bitcoin(4);
    let v = c.first(4);
    let alice = Keypair::new_from_array([61; 32]);
    c.deposit(&alice.pubkey(), 2 * UNIT);
    let pq = c.protect(&alice, 61);
    let tx = c.pq_tx(&[ix::join(&alice.pubkey())], &[&alice], &[(&alice, &pq)]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    // From six months to a year: twenty correct checks of the latest block.
    c.advance_to(T0 + OBSERVE_AFTER + 10);
    for _ in 0..20 {
        let tip = c.rt.latest_blockhash().to_bytes();
        let tx = c.pq_tx(&[ix::check(&alice.pubkey(), tip)], &[&alice], &[(&alice, &pq)]);
        assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    }
    // After a year: the Bitcoin key is accepted, and the next epoch change seats the candidate.
    c.advance_to(T0 + VOTE_AFTER + 10);
    // Not a compressed curve point, or a genesis validator's key with the other parity (same x
    // coordinate, hence the same key in the Taproot leaf): refused.
    let mut tagged = btc_key(9);
    tagged[0] = 4;
    let mut twin = btc_key(1);
    twin[0] ^= 1;
    for bad in [tagged, twin, btc_key(2)] {
        let tx = c.pq_tx(&[ix::declare_signer(&alice.pubkey(), bad)], &[&alice], &[(&alice, &pq)]);
        assert!(c.run(&tx).unwrap().status.is_err());
    }
    let tx = c.pq_tx(&[ix::declare_signer(&alice.pubkey(), btc_key(9))], &[&alice], &[(&alice, &pq)]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    assert!(!c.rt.bank().validators().contains_key(&alice.pubkey()));
    let end = c.rt.bank().ledger().epoch_end_ts().unwrap();
    c.advance_to(end);
    assert!(c.rt.bank().validators().contains_key(&alice.pubkey()), "seated");
    assert_eq!(c.rt.btc_keys().get(&alice.pubkey()), Some(&btc_key(9)));
    let next = c.rt.target_custody();
    assert_eq!((next.threshold, next.keys.len()), (4, 5), "4 of 5 with the newcomer's key");
    assert!(next.keys.contains(&btc_key(9)));
    assert_ne!(c.rt.custody(), &next);
    // The four genesis validators (a quorum of five) attest the move.
    for k in &v {
        let tx = c.tx(&[ix::attest_rotation([5; 32], 0, next.hash(), &k.pubkey())], &[k]);
        assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    }
    assert_eq!(c.rt.custody(), &next, "the newcomer now co-signs the reserve");
}

#[test]
fn a_probation_check_accepts_a_recent_block_and_rejects_a_fake_one() {
    let mut c = Chain::new(4);
    let alice = Keypair::new_from_array([41; 32]);
    c.deposit(&alice.pubkey(), 2 * UNIT);
    c.now = T0;
    let pq = c.protect(&alice, 41);
    let join = c.pq_tx(&[ix::join(&alice.pubkey())], &[&alice], &[(&alice, &pq)]);
    assert_eq!(c.run(&join).unwrap().status, Ok(()));
    c.now = T0 + OBSERVE_AFTER + 10;
    let tip = c.rt.latest_blockhash().to_bytes();
    let good = c.pq_tx(&[ix::check(&alice.pubkey(), tip)], &[&alice], &[(&alice, &pq)]);
    assert_eq!(c.run(&good).unwrap().status, Ok(()));
    let bad = c.pq_tx(&[ix::check(&alice.pubkey(), [9u8; 32])], &[&alice], &[(&alice, &pq)]);
    assert_eq!(c.run(&bad).unwrap().status, Ok(()));
    let score = c.rt.bank().candidates()[&alice.pubkey()];
    assert_eq!((score.hits, score.misses), (1, 1));
}

#[test]
fn an_ml_dsa_protected_account_needs_both_signatures() {
    let mut c = Chain::new(4);
    let alice = Keypair::new_from_array([50; 32]);
    let bob = Keypair::new_from_array([51; 32]);
    c.deposit(&alice.pubkey(), UNIT);
    let key = pq::PqKeypair::from_seed([50; 32]);

    // Registering needs a signature by the new key itself (proof of possession).
    let impostor = pq::PqKeypair::from_seed([99; 32]);
    let tx = c.pq_tx(&[ix::register_pq_key(&alice.pubkey(), key.public_key())], &[&alice], &[(&alice, &impostor)]);
    assert_eq!(c.run(&tx).err(), Some(TxError::MissingPqSignature));
    let tx = c.tx(&[ix::register_pq_key(&alice.pubkey(), key.public_key())], &[&alice]);
    assert_eq!(c.run(&tx).err(), Some(TxError::MissingPqSignature), "no ML-DSA signature at all");
    // Any 1952 bytes decode as an ML-DSA-65 key (rho + packed t1); only the length can be wrong.
    let tx = c.pq_tx(&[ix::register_pq_key(&alice.pubkey(), &key.public_key()[..1000])], &[&alice], &[(&alice, &key)]);
    assert_eq!(c.run(&tx).err(), Some(TxError::InvalidPqKey));
    assert!(c.rt.pq_key(&alice.pubkey()).is_none());
    let before = c.rt.account(&alice.pubkey()).btcf;
    let tx = c.pq_tx(&[ix::register_pq_key(&alice.pubkey(), key.public_key())], &[&alice], &[(&alice, &key)]);
    let r = c.run(&tx).unwrap();
    assert_eq!(r.status, Ok(()));
    assert_eq!(r.fee, 2 * 5, "one ed25519 and one ML-DSA signature");
    assert_eq!(c.rt.account(&alice.pubkey()).btcf, before - 10);
    assert_eq!(c.rt.pq_key(&alice.pubkey()), Some(&key.public_key()[..]));
    assert!(tx.message.serialize().len() > 5_000, "ML-DSA key and signature travel in the transaction");

    // From now on ed25519 alone does not move alice's money, even with a valid ed25519 signature:
    // the transaction is rejected outright and pays nothing.
    let plain = c.tx(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), 1_000)], &[&alice]);
    assert_eq!(c.run(&plain).err(), Some(TxError::MissingPqSignature));
    let wrong = c.pq_tx(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), 1_000)], &[&alice], &[(&alice, &impostor)]);
    assert_eq!(c.run(&wrong).err(), Some(TxError::MissingPqSignature));
    // A signature lifted from another transaction does not verify either.
    let other = c.pq_tx(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), 2_000)], &[&alice], &[(&alice, &key)]);
    let mut replayed = c.pq_tx(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), 1_000)], &[&alice], &[(&alice, &key)]);
    let at = replayed.message.instructions.iter().position(|i| replayed.message.account_keys[i.program_id_index as usize] == pq::PQ_PROGRAM).unwrap();
    let from = other.message.instructions.iter().position(|i| other.message.account_keys[i.program_id_index as usize] == pq::PQ_PROGRAM).unwrap();
    replayed.message.instructions[at].data = other.message.instructions[from].data.clone();
    replayed.signatures = vec![];
    let mut replayed = Transaction::new_unsigned(replayed.message);
    replayed.sign(&[&alice], c.rt.latest_blockhash());
    assert_eq!(c.run(&replayed).err(), Some(TxError::MissingPqSignature));
    assert_eq!(c.rt.account(&bob.pubkey()).btcf, 0);

    // Both signatures: accepted, fee for two signatures.
    let tx = c.pq_tx(&[ix::transfer(&alice.pubkey(), &bob.pubkey(), 1_000)], &[&alice], &[(&alice, &key)]);
    let r = c.run(&tx).unwrap();
    assert_eq!(r.status, Ok(()));
    assert_eq!(r.fee, 10);
    assert_eq!(c.rt.account(&bob.pubkey()).btcf, 1_000);
    assert_eq!(c.rt.fee_for(&tx), 10);

    // Unprotected accounts keep working with ed25519 only.
    let tx = c.tx(&[ix::transfer(&bob.pubkey(), &alice.pubkey(), 1)], &[&bob]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
}

#[test]
fn an_unpayable_redemption_is_refused_upfront_or_refunded_at_quorum() {
    let mut c = Chain::new(4);
    let v = c.first(4);
    let alice = Keypair::new_from_array([70; 32]);
    let bob = Keypair::new_from_array([71; 32]);
    c.deposit(&alice.pubkey(), UNIT);

    // Non-standard Bitcoin output scripts (empty, OP_RETURN, wrong length) are refused at RequestRedeem.
    for bad in [vec![], vec![0x6a, 0x04, 1, 2, 3, 4], vec![0x51; 10], vec![0x51, 0x20]] {
        let tx = c.tx(&[ix::request_redeem(&alice.pubkey(), 50_000, 0, bad)], &[&alice]);
        assert_eq!(c.run(&tx).unwrap().status, Err(TxError::InvalidScript));
    }
    assert!(c.rt.redeems().is_empty());

    // Valid P2WPKH destination (0x00 0x14 <20 bytes>) is accepted and locks reserve_committed.
    let mut p2wpkh = vec![0x00, 0x14];
    p2wpkh.extend_from_slice(&[7u8; 20]);
    let redeem_amount = 100_000;
    let before_btcf = c.rt.account(&alice.pubkey()).btcf;
    let tx = c.tx(&[ix::request_redeem(&alice.pubkey(), redeem_amount, 0, p2wpkh)], &[&alice]);
    assert_eq!(c.run(&tx).unwrap().status, Ok(()));
    assert_eq!(c.rt.redeems().len(), 1);
    assert!(c.rt.bank().ledger().reserve_committed > 0);
    assert_eq!(c.rt.account(&alice.pubkey()).btcf, before_btcf - redeem_amount - 5);

    // Unknown redemption id is rejected.
    let bad_id = c.tx(&[ix::attest_refund(99, &v[0].pubkey())], &[&v[0]]);
    assert_eq!(c.run(&bad_id), Err(btcf_chain::Error::UnknownRedeem.into()));

    // Non-validator cannot attest a refund.
    let non_val = c.tx(&[ix::attest_refund(0, &bob.pubkey())], &[&bob]);
    assert_eq!(c.run(&non_val), Err(btcf_chain::Error::UnknownValidator.into()));

    // First two validators attest: below quorum (3 of 4), redemption still pending.
    assert_eq!(c.run(&c.tx(&[ix::attest_refund(0, &v[0].pubkey())], &[&v[0]])).unwrap().status, Ok(()));
    assert_eq!(c.run(&c.tx(&[ix::attest_refund(0, &v[0].pubkey())], &[&v[0]])), Err(btcf_chain::Error::DuplicateAttester.into()));
    assert_eq!(c.run(&c.tx(&[ix::attest_refund(0, &v[1].pubkey())], &[&v[1]])).unwrap().status, Ok(()));
    assert_eq!(c.rt.redeems().len(), 1);

    // Third validator reaches quorum: redemption is removed, reserve_committed is released, and alice is credited.
    let before_refund = c.rt.account(&alice.pubkey()).btcf;
    assert_eq!(c.run(&c.tx(&[ix::attest_refund(0, &v[2].pubkey())], &[&v[2]])).unwrap().status, Ok(()));
    assert!(c.rt.redeems().is_empty());
    assert!(c.rt.attestations().is_empty());
    assert_eq!(c.rt.bank().ledger().reserve_committed, 0);
    assert!(c.rt.account(&alice.pubkey()).btcf > before_refund);

    // Fourth validator attesting after quorum fails with UnknownRedeem.
    assert_eq!(c.run(&c.tx(&[ix::attest_refund(0, &v[3].pubkey())], &[&v[3]])), Err(btcf_chain::Error::UnknownRedeem.into()));
}

#[test]
fn declare_signer_rejects_custody_and_retired_bitcoin_key_collisions() {
    let mut c = Chain::with_bitcoin(4);
    let v = c.first(4);
    let bob = Keypair::new_from_array([73; 32]);
    c.deposit(&v[3].pubkey(), 2 * UNIT);
    c.deposit(&bob.pubkey(), 2 * UNIT);

    // v[3] leaves; its genesis key btc_key(4) remains in active custody until rotation.
    assert_eq!(c.run(&c.tx(&[ix::leave(&v[3].pubkey())], &[&v[3]])).unwrap().status, Ok(()));
    assert!(c.rt.custody().keys.contains(&btc_key(4)));

    // Rotate active custody to v[0..3] so btc_key(4) moves into retired custody.
    let target = c.rt.target_custody().hash();
    for k in &v[..3] {
        assert_eq!(c.run(&c.tx(&[ix::attest_rotation([0xaa; 32], 500, target, &k.pubkey())], &[k])).unwrap().status, Ok(()));
    }
    assert!(c.rt.retired_custodies().iter().any(|r| r.keys.contains(&btc_key(4))));

    // v[3] and bob join as candidates and complete 20 probation checks.
    let v3_pq = c.protect(&v[3], 4);
    let bob_pq = c.protect(&bob, 73);
    assert_eq!(c.run(&c.pq_tx(&[ix::join(&v[3].pubkey())], &[&v[3]], &[(&v[3], &v3_pq)])).unwrap().status, Ok(()));
    assert_eq!(c.run(&c.pq_tx(&[ix::join(&bob.pubkey())], &[&bob], &[(&bob, &bob_pq)])).unwrap().status, Ok(()));
    c.advance_to(T0 + OBSERVE_AFTER + 10);
    for _ in 0..btcf_chain::MIN_CHECKS {
        let h = c.rt.latest_blockhash().to_bytes();
        assert_eq!(c.run(&c.pq_tx(&[ix::check(&v[3].pubkey(), h)], &[&v[3]], &[(&v[3], &v3_pq)])).unwrap().status, Ok(()));
        let h = c.rt.latest_blockhash().to_bytes();
        assert_eq!(c.run(&c.pq_tx(&[ix::check(&bob.pubkey(), h)], &[&bob], &[(&bob, &bob_pq)])).unwrap().status, Ok(()));
    }
    c.advance_to(T0 + VOTE_AFTER + 10);

    // v[3] declares a new key btc_key(10) and is seated on the next epoch, removing btc_key(4) from btc_keys
    // while retired_custody still holds btc_key(4).
    assert_eq!(c.run(&c.pq_tx(&[ix::declare_signer(&v[3].pubkey(), btc_key(10))], &[&v[3]], &[(&v[3], &v3_pq)])).unwrap().status, Ok(()));
    let end = c.rt.bank().ledger().epoch_end_ts().unwrap();
    c.advance_to(end);
    assert_eq!(c.rt.btc_keys().get(&v[3].pubkey()), Some(&btc_key(10)));

    // Bob cannot reuse btc_key(4) or its parity-flipped twin even though btc_keys no longer has it.
    let mut flipped = btc_key(4);
    flipped[0] ^= 1;
    for bad in [btc_key(4), flipped] {
        let tx = c.pq_tx(&[ix::declare_signer(&bob.pubkey(), bad)], &[&bob], &[(&bob, &bob_pq)]);
        assert!(c.run(&tx).unwrap().status.is_err());
    }
    let ok = c.pq_tx(&[ix::declare_signer(&bob.pubkey(), btc_key(11))], &[&bob], &[(&bob, &bob_pq)]);
    assert_eq!(c.run(&ok).unwrap().status, Ok(()));
}

#[test]
fn accounts_only_fast_path_rolls_back_identically_on_success_failure_and_simulate() {
    let mut c = Chain::new(4);
    let (alice, bob, carol) =
        (Keypair::new_from_array([81; 32]), Keypair::new_from_array([82; 32]), Keypair::new_from_array([83; 32]));
    c.deposit(&alice.pubkey(), 2 * UNIT);

    // Stake briefly so alice also holds sBTCf shares to exercise TransferShares on the fast path.
    assert_eq!(c.run(&c.tx(&[ix::stake(&alice.pubkey(), UNIT, 0)], &[&alice])).unwrap().status, Ok(()));
    let shares = c.rt.account(&alice.pubkey()).sbtcf;
    let before_all = c.rt.clone();
    let ctx = c.ctx();

    // Failing simulate: partial token transfer fails -> state (accounts + bank fee balance) unchanged.
    let failing = c.tx(
        &[ix::transfer(&alice.pubkey(), &bob.pubkey(), 500), ix::transfer(&alice.pubkey(), &carol.pubkey(), 5 * UNIT)],
        &[&alice],
    );
    assert_eq!(c.rt.simulate(&ctx, &failing).unwrap().status, Err(TxError::InsufficientBalance));
    assert_eq!(c.rt, before_all);

    // Unknown producer on fee collection rolls back debit and ledger/validator balance cleanly.
    let bad_ctx = BlockContext { slot: ctx.slot, timestamp: ctx.timestamp, producer: carol.pubkey() };
    assert_eq!(c.rt.simulate(&bad_ctx, &failing), Err(TxError::InsufficientFundsForFee));
    assert_eq!(c.rt, before_all);

    // Failing process: second transfer fails -> first transfer rolled back, fee charged once to producer.
    let alice_before = c.rt.account(&alice.pubkey()).btcf;
    let producer_before = c.rt.bank().validator_balances().get(&ctx.producer).copied().unwrap_or(0);
    let r = c.rt.process(&ctx, &failing).unwrap();
    assert_eq!(r.status, Err(TxError::InsufficientBalance));
    assert_eq!(r.fee, 5);
    assert_eq!(c.rt.account(&alice.pubkey()).btcf, alice_before - 5);
    assert_eq!(c.rt.account(&bob.pubkey()), Account::default());
    assert_eq!(c.rt.bank().validator_balances()[&ctx.producer], producer_before + 5);

    // Succeeding Token Transfer + TransferShares + PQ noop batch.
    let pq = c.protect(&alice, 81);
    let ok = c.pq_tx(
        &[ix::transfer(&alice.pubkey(), &bob.pubkey(), 1_000), ix::transfer_shares(&alice.pubkey(), &carol.pubkey(), shares / 2)],
        &[&alice],
        &[(&alice, &pq)],
    );
    assert_eq!(c.rt.simulate(&c.ctx(), &ok).unwrap().status, Ok(()));
    let r = c.run(&ok).unwrap();
    assert_eq!(r.status, Ok(()));
    assert_eq!(c.rt.account(&bob.pubkey()).btcf, 1_000);
    assert_eq!(c.rt.account(&carol.pubkey()).sbtcf, shares / 2);
}
