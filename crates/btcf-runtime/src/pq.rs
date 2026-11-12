//! Post-quantum authentication: ML-DSA-65 (NIST FIPS 204) beside ed25519.
//!
//! Solana addresses are ed25519 public keys, which a large quantum computer could invert. An account
//! (or a validator) therefore registers an ML-DSA-65 public key; from then on every transaction it
//! signs must also carry an ML-DSA signature, in a [`PQ_PROGRAM`] instruction, like Solana's native
//! signature-verification programs. Hybrid: forging such a transaction needs to break both schemes.
//!
//! What an ML-DSA signature covers: the legacy message bytes with the data of every `PQ_PROGRAM`
//! instruction emptied ([`signing_payload`]), so several signers can sign independently and the
//! signatures are still bound to every account, instruction, amount and the recent blockhash.

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
use solana_message::Message;
use solana_pubkey::Pubkey;

/// The built-in ML-DSA verification program. Its instruction data is a raw 3309-byte signature;
/// its only account is the signer the signature belongs to.
pub const PQ_PROGRAM: Pubkey = Pubkey::new_from_array(*b"BTCf-pq-auth-program-v1_________");
pub const PUBLIC_KEY_LEN: usize = 1952;
pub const SIGNATURE_LEN: usize = 3309;
/// FIPS 204 context string: domain separation from any other use of the same key.
const CONTEXT: &[u8] = b"btcf-tx-mldsa65-v1";

/// An ML-DSA-65 key pair, derived from a 32-byte seed (FIPS 204 `ML-DSA.KeyGen_internal(xi)`).
/// The seed must be independent from the account's ed25519 secret: deriving one from the other
/// would hand the ML-DSA key to whoever breaks ed25519.
pub struct PqKeypair {
    seed: [u8; 32],
    secret: ml_dsa_65::PrivateKey,
    public: [u8; PUBLIC_KEY_LEN],
}

impl PqKeypair {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let (public, secret) = ml_dsa_65::KG::keygen_from_seed(&seed);
        Self { seed, secret, public: public.into_bytes() }
    }

    /// A fresh key from the operating system's random source.
    pub fn generate() -> Self {
        // An ed25519 keypair is generated from OS randomness; its 32 secret bytes serve as a seed.
        Self::from_seed(solana_keypair::Keypair::new().secret_bytes()[..32].try_into().expect("32 bytes"))
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn public_key(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public
    }

    /// Hedged ML-DSA signature of a transaction payload (fresh randomness mixed with the key, as
    /// FIPS 204 recommends).
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.sign_in(CONTEXT, message)
    }

    /// Signature under another FIPS 204 context string (consensus messages use their own), so a
    /// signature made for one purpose is never valid for another.
    pub fn sign_in(&self, context: &[u8], message: &[u8]) -> Vec<u8> {
        let sig = self
            .secret
            .try_sign(message, context)
            .or_else(|_| self.secret.try_sign_with_seed(&[0u8; 32], message, context))
            .expect("ML-DSA signing with a valid key and a short context cannot fail");
        sig.to_vec()
    }
}

/// Checks an ML-DSA-65 transaction signature; any malformed key or signature is simply invalid.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    verify_in(CONTEXT, public_key, message, signature)
}

/// Checks a signature made with [`PqKeypair::sign_in`] under `context`.
pub fn verify_in(context: &[u8], public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (<[u8; PUBLIC_KEY_LEN]>::try_from(public_key), <[u8; SIGNATURE_LEN]>::try_from(signature)) else {
        return false;
    };
    match ml_dsa_65::PublicKey::try_from_bytes(pk) {
        Ok(pk) => pk.verify(message, &sig, context),
        Err(_) => false,
    }
}

/// Is this a well-formed ML-DSA-65 public key?
pub fn is_valid_public_key(public_key: &[u8]) -> bool {
    <[u8; PUBLIC_KEY_LEN]>::try_from(public_key).is_ok_and(|pk| ml_dsa_65::PublicKey::try_from_bytes(pk).is_ok())
}

/// The bytes every ML-DSA signature of a transaction covers.
pub fn signing_payload(message: &Message) -> Vec<u8> {
    let mut m = message.clone();
    for ix in &mut m.instructions {
        if m.account_keys.get(ix.program_id_index as usize) == Some(&PQ_PROGRAM) {
            ix.data.clear();
        }
    }
    m.serialize()
}

/// Placeholder instruction for `signer`'s ML-DSA signature, to put in the message before signing;
/// [`attach`] fills it in.
pub fn auth_placeholder(signer: &Pubkey) -> solana_instruction::Instruction {
    solana_instruction::Instruction::new_with_bytes(PQ_PROGRAM, &[], vec![solana_instruction::AccountMeta::new_readonly(*signer, true)])
}

/// Builds and signs a hybrid transaction: one ML-DSA placeholder per `(signer, key)` in `pq`
/// (appended after `instructions`), filled in, then the ed25519 signatures of `signers`
/// (`signers[0]` pays the fee). An account in `pq` must also be among `signers`.
pub fn sign_transaction(
    instructions: &[solana_instruction::Instruction],
    signers: &[&solana_keypair::Keypair],
    pq: &[(&Pubkey, &PqKeypair)],
    recent_blockhash: solana_hash::Hash,
) -> solana_transaction::Transaction {
    use solana_signer::Signer;
    let mut all = instructions.to_vec();
    all.extend(pq.iter().map(|(who, _)| auth_placeholder(who)));
    let payer = signers.first().map(|k| k.pubkey());
    let mut message = Message::new_with_blockhash(&all, payer.as_ref(), &recent_blockhash);
    // Sign the same payload for everyone first, then fill: each signature covers the message with
    // every placeholder empty, whichever order they are filled in.
    let payload = signing_payload(&message);
    let filled: Vec<(Pubkey, Vec<u8>)> = pq.iter().map(|(who, key)| (**who, key.sign(&payload))).collect();
    let keys = message.account_keys.clone();
    for (who, signature) in filled {
        if let Some(ix) = message.instructions.iter_mut().find(|ix| {
            keys.get(ix.program_id_index as usize) == Some(&PQ_PROGRAM)
                && ix.accounts.first().and_then(|a| keys.get(*a as usize)) == Some(&who)
                && ix.data.is_empty()
        }) {
            ix.data = signature;
        }
    }
    let mut tx = solana_transaction::Transaction::new_unsigned(message);
    tx.sign(&signers.to_vec(), recent_blockhash);
    tx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_reject() {
        let k = PqKeypair::from_seed([7; 32]);
        assert_eq!(PqKeypair::from_seed([7; 32]).public_key(), k.public_key(), "deterministic from the seed");
        let sig = k.sign(b"btcf");
        assert_eq!(sig.len(), SIGNATURE_LEN);
        assert!(verify(k.public_key(), b"btcf", &sig));
        assert!(!verify(k.public_key(), b"btcF", &sig));
        let other = PqKeypair::from_seed([8; 32]);
        assert!(!verify(other.public_key(), b"btcf", &sig));
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(!verify(k.public_key(), b"btcf", &bad));
        assert!(!verify(&k.public_key()[1..], b"btcf", &sig));
        assert!(!verify_in(b"btcf-vote", k.public_key(), b"btcf", &sig), "bound to its context");
        assert!(verify_in(b"btcf-vote", k.public_key(), b"btcf", &k.sign_in(b"btcf-vote", b"btcf")));
        assert!(is_valid_public_key(k.public_key()));
        assert!(!is_valid_public_key(&[0u8; 10]));
    }

    /// Fixed ML-DSA-65 vector for the TypeScript client: seed 7, hedged randomness 0, context
    /// `btcf-tx-mldsa65-v1`, message `btcf`. `BLESS=1` writes `packages/sdk/fixtures/pq-vector.json`.
    #[test]
    fn client_vector() {
        let (public, secret) = ml_dsa_65::KG::keygen_from_seed(&[7u8; 32]);
        let sig = secret
            .try_sign_with_seed(&[0u8; 32], b"btcf", CONTEXT)
            .expect("deterministic ML-DSA signature");
        let pk = public.into_bytes();
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packages/sdk/fixtures/pq-vector.json");
        let body = format!(
            "{{\"context\":\"btcf-tx-mldsa65-v1\",\"message\":\"btcf\",\"publicKey\":\"{}\",\"signature\":\"{}\"}}\n",
            hex(&pk),
            hex(sig.as_slice())
        );
        if std::env::var_os("BLESS").is_some() {
            std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packages/sdk/fixtures")).unwrap();
            std::fs::write(path, &body).unwrap();
        }
        let frozen = std::fs::read_to_string(path).expect("run once with BLESS=1");
        assert_eq!(frozen, body, "ML-DSA client vector changed");
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
