#![allow(dead_code)]
use btcf_bitcoin::{bitcoin::*, Federation};
pub fn keys() -> (Federation, Vec<secp256k1::SecretKey>) {
    let secp = secp256k1::Secp256k1::new();
    let keys: Vec<_> = (1..=3)
        .map(|i| secp256k1::SecretKey::from_slice(&[i; 32]).unwrap())
        .collect();
    let public = keys
        .iter()
        .map(|k| PublicKey::new(secp256k1::PublicKey::from_secret_key(&secp, k)))
        .collect();
    (Federation::new(2, public).unwrap(), keys)
}
pub fn tx(script: ScriptBuf, sats: u64, nonce: u32) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::from_consensus(nonce),
        input: vec![],
        output: vec![TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: script,
        }],
    }
}
