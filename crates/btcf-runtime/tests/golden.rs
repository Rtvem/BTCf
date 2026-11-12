//! Golden encodings of every instruction, shared with the TypeScript SDK (`docs/instruction-vectors.json`).
//! Regenerate with `BLESS=1 cargo test -p btcf-runtime --test golden`.

use btcf_runtime::instruction::{self as ix, BANK_PROGRAM, TOKEN_PROGRAM};
use btcf_runtime::{Hash, Keypair, Pubkey, Signer, Transaction};
use solana_instruction::Instruction;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn entry(name: &str, i: &Instruction) -> String {
    let accounts: Vec<String> = i
        .accounts
        .iter()
        .map(|a| format!("{{\"pubkey\":\"{}\",\"signer\":{},\"writable\":{}}}", a.pubkey, a.is_signer, a.is_writable))
        .collect();
    format!(
        "    {{\"name\":\"{name}\",\"program\":\"{}\",\"data\":\"{}\",\"accounts\":[{}]}}",
        i.program_id,
        hex(&i.data),
        accounts.join(",")
    )
}

fn render() -> String {
    let a = Pubkey::new_from_array([1; 32]);
    let b = Pubkey::new_from_array([2; 32]);
    let v: Vec<Pubkey> = (3u8..6).map(|i| Pubkey::new_from_array([i; 32])).collect();
    let cases = [
        ("transfer", ix::transfer(&a, &b, 123_456_789)),
        ("transfer_shares", ix::transfer_shares(&a, &b, 42)),
        ("deposit", ix::deposit(&a, [0xaa; 32], 7, 100_000_000, &v)),
        ("request_redeem", ix::request_redeem(&a, 50_000_000, 49_000_000, vec![0x00, 0x14, 0xbb, 0xcc])),
        ("settle_redeem", ix::settle_redeem(3, [0xdd; 32], &v)),
        ("refund_redeem", ix::refund_redeem(&a, 4, &v)),
        ("stake", ix::stake(&a, 10_000_000, 9_999_000)),
        ("request_unstake", ix::request_unstake(&a, 10_000_000, 1)),
        ("claim_unstake", ix::claim_unstake(&a, 5)),
        ("claim_validator_rewards", ix::claim_validator_rewards(&v[0])),
        ("advance_epoch", ix::advance_epoch()),
        ("write_down_reserve", ix::write_down_reserve(1_000, &v)),
        ("write_up_reserve", ix::write_up_reserve(2_000, &v)),
        ("set_validators", ix::set_validators(vec![a, b], &v)),
        ("attest_deposit", ix::attest_deposit(&a, [0x11; 32], 3, 50_000, &b)),
        ("attest_settle", ix::attest_settle(7, [0x22; 32], &b)),
        ("join", ix::join(&a)),
        ("declare_signer", ix::declare_signer(&a, [0x02; 33])),
        ("check", ix::check(&a, [0x33; 32])),
        ("leave", ix::leave(&a)),
        ("register_pq_key", ix::register_pq_key(&a, &[0x44; btcf_runtime::pq::PUBLIC_KEY_LEN])),
        ("pq_auth_placeholder", btcf_runtime::pq::auth_placeholder(&a)),
    ];
    // A complete signed transfer: deterministic ed25519 key and fixed blockhash.
    let payer = Keypair::new_from_array([9; 32]);
    let tx = Transaction::new_signed_with_payer(
        &[ix::transfer(&payer.pubkey(), &b, 1_000)],
        Some(&payer.pubkey()),
        &[&payer],
        Hash::new_from_array([8; 32]),
    );
    let wire = bincode::serialize(&tx).unwrap();
    let body: Vec<String> = cases.iter().map(|(n, i)| entry(n, i)).collect();
    format!(
        "{{\n  \"tokenProgram\": \"{TOKEN_PROGRAM}\",\n  \"bankProgram\": \"{BANK_PROGRAM}\",\n  \"pqProgram\": \"{}\",\n  \"instructions\": [\n{}\n  ],\n  \"signedTransfer\": {{\"secretSeed\":\"{}\",\"payer\":\"{}\",\"to\":\"{b}\",\"amount\":1000,\"blockhash\":\"{}\",\"wireHex\":\"{}\"}}\n}}\n",
        btcf_runtime::pq::PQ_PROGRAM,
        body.join(",\n"),
        hex(&[9u8; 32]),
        payer.pubkey(),
        Hash::new_from_array([8; 32]),
        hex(&wire)
    )
}

#[test]
fn instruction_encodings_are_frozen() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/instruction-vectors.json");
    let fresh = render();
    if std::env::var_os("BLESS").is_some() {
        std::fs::write(path, &fresh).unwrap();
    }
    let frozen = std::fs::read_to_string(path).expect("run once with BLESS=1");
    assert_eq!(frozen, fresh, "instruction encoding changed: update the SDK, then BLESS=1");
}
