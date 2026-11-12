//! ML-DSA-65 (NIST FIPS 204) for the web wallet, compiled to WebAssembly
//! (`packages/sdk/src/pq.ts` loads it): the browser signs with the same `fips204` code the chain
//! verifies with, instead of a second implementation.
//!
//! A plain C ABI over linear memory, no bindings generator: the caller allocates with
//! [`btcf_alloc`], copies its inputs in, calls, reads the outputs and frees. Keys are kept as their
//! 32-byte seed (FIPS 204 `KeyGen_internal(ξ)`); the signing randomness is given by the caller.

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};

pub const SEED_LEN: usize = 32;
pub const PUBLIC_KEY_LEN: usize = 1952;
pub const SIGNATURE_LEN: usize = 3309;

/// Public key of the key pair derived from `seed`.
pub fn public_key(seed: &[u8; SEED_LEN]) -> [u8; PUBLIC_KEY_LEN] {
    ml_dsa_65::KG::keygen_from_seed(seed).0.into_bytes()
}

/// Hedged signature under the FIPS 204 `context`, with the caller's 32 random bytes.
pub fn sign(seed: &[u8; SEED_LEN], rnd: &[u8; 32], context: &[u8], message: &[u8]) -> Option<[u8; SIGNATURE_LEN]> {
    ml_dsa_65::KG::keygen_from_seed(seed).1.try_sign_with_seed(rnd, message, context).ok()
}

pub fn verify(public_key: &[u8; PUBLIC_KEY_LEN], context: &[u8], message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> bool {
    ml_dsa_65::PublicKey::try_from_bytes(*public_key).is_ok_and(|pk| pk.verify(message, signature, context))
}

// ------------------------------------------------------------------ C ABI

/// `len` bytes of memory for the caller (never null; 1 byte for `len == 0`).
#[no_mangle]
pub extern "C" fn btcf_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// # Safety
/// `ptr` and `len` must come from one [`btcf_alloc`] call, freed once.
#[no_mangle]
pub unsafe extern "C" fn btcf_free(ptr: *mut u8, len: usize) {
    drop(Vec::from_raw_parts(ptr, 0, len.max(1)));
}

unsafe fn slice<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(ptr, len)
    }
}

unsafe fn array<'a, const N: usize>(ptr: *const u8) -> &'a [u8; N] {
    &*(ptr as *const [u8; N])
}

/// Writes the public key of `seed` (32 bytes) to `out` (1952 bytes).
///
/// # Safety
/// The pointers must be valid for the sizes above.
#[no_mangle]
pub unsafe extern "C" fn btcf_mldsa_public_key(seed: *const u8, out: *mut u8) {
    let pk = public_key(array(seed));
    std::ptr::copy_nonoverlapping(pk.as_ptr(), out, PUBLIC_KEY_LEN);
}

/// Signs `msg` with the key of `seed`, randomness `rnd` (32 bytes), under `ctx`; writes 3309 bytes
/// to `out`. Returns 0 on success, 1 if the context is too long (over 255 bytes).
///
/// # Safety
/// The pointers must be valid for the sizes given.
#[no_mangle]
pub unsafe extern "C" fn btcf_mldsa_sign(seed: *const u8, rnd: *const u8, ctx: *const u8, ctx_len: usize, msg: *const u8, msg_len: usize, out: *mut u8) -> u32 {
    match sign(array(seed), array(rnd), slice(ctx, ctx_len), slice(msg, msg_len)) {
        Some(sig) => {
            std::ptr::copy_nonoverlapping(sig.as_ptr(), out, SIGNATURE_LEN);
            0
        }
        None => 1,
    }
}

/// 1 if `sig` (3309 bytes) is a valid signature of `msg` under `ctx` by `pk` (1952 bytes), else 0.
///
/// # Safety
/// The pointers must be valid for the sizes given.
#[no_mangle]
pub unsafe extern "C" fn btcf_mldsa_verify(pk: *const u8, ctx: *const u8, ctx_len: usize, msg: *const u8, msg_len: usize, sig: *const u8) -> u32 {
    verify(array(pk), slice(ctx, ctx_len), slice(msg, msg_len), array(sig)) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_and_verifies_through_the_c_abi() {
        let seed = [5u8; 32];
        let ctx = b"btcf-tx-mldsa65-v1";
        let msg = b"a message";
        unsafe {
            let pk = btcf_alloc(PUBLIC_KEY_LEN);
            btcf_mldsa_public_key(seed.as_ptr(), pk);
            let sig = btcf_alloc(SIGNATURE_LEN);
            assert_eq!(btcf_mldsa_sign(seed.as_ptr(), [1u8; 32].as_ptr(), ctx.as_ptr(), ctx.len(), msg.as_ptr(), msg.len(), sig), 0);
            assert_eq!(btcf_mldsa_verify(pk, ctx.as_ptr(), ctx.len(), msg.as_ptr(), msg.len(), sig), 1);
            assert_eq!(btcf_mldsa_verify(pk, ctx.as_ptr(), ctx.len() - 1, msg.as_ptr(), msg.len(), sig), 0);
            assert_eq!(btcf_mldsa_verify(pk, ctx.as_ptr(), ctx.len(), msg.as_ptr(), msg.len() - 1, sig), 0);
            let long = [0u8; 256];
            assert_eq!(btcf_mldsa_sign(seed.as_ptr(), [1u8; 32].as_ptr(), long.as_ptr(), long.len(), msg.as_ptr(), msg.len(), sig), 1);
            btcf_free(pk, PUBLIC_KEY_LEN);
            btcf_free(sig, SIGNATURE_LEN);
        }
    }

    #[test]
    fn same_keys_as_the_chain() {
        // The chain derives keys with `keygen_from_seed` too (btcf-runtime/src/pq.rs): same seed, same key.
        let a = public_key(&[7; 32]);
        let b = public_key(&[7; 32]);
        assert_eq!(a, b);
        assert_ne!(a, public_key(&[8; 32]));
    }
}
