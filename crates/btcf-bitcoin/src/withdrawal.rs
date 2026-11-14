//! Payments out of the reserve: a PSBT every bridge rebuilds independently, signs with Schnorr
//! (BIP 340) for the federation's tapscript leaf, and finalizes once `m` signatures are in.
use crate::{err, nums_key, Federation, Result};
use bitcoin::{
    absolute,
    hashes::Hash,
    key::{Keypair, Secp256k1, XOnlyPublicKey},
    psbt::Psbt,
    secp256k1::{Message, SecretKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot::{self, LeafVersion},
    transaction, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
};
use std::collections::BTreeSet;

/// Bitcoin Core's largest standard transaction (`MAX_STANDARD_TX_WEIGHT`).
pub const MAX_STANDARD_WEIGHT: u64 = 400_000;

#[derive(Clone, Debug)]
pub struct ReserveUtxo {
    pub outpoint: OutPoint,
    pub txout: TxOut,
    pub recipient: [u8; 32],
}
/// A payment out of the reserve. `payout_sats` leave the reserve; the destination receives them
/// minus the miners' fee, which is `max(fee_sats, fee_rate × vsize)` and at most `max_fee_sats`.
#[derive(Clone, Debug)]
pub struct Withdrawal {
    pub payout_sats: u64,
    /// Minimum fee.
    pub fee_sats: u64,
    pub max_fee_sats: u64,
    /// Sats per virtual byte of the transaction.
    pub fee_rate: u64,
    pub destination: ScriptBuf,
    /// Data of an OP_RETURN output right after the payout (which redemption it pays), or empty
    /// for none. It ties a payment to one redemption: a reserve move or a merge, which have a
    /// single output, can never pass for one.
    pub memo: Vec<u8>,
}

/// The sats one input of `fed` adds to the fee at `fee_rate`: an output worth no more than that
/// costs more to spend than it brings.
pub fn input_fee(fed: &Federation, fee_rate: u64) -> Result<u64> {
    let one = spend_weight(fed, 1, &[])? - spend_weight(fed, 0, &[])?;
    Ok(fee_rate.saturating_mul(one.div_ceil(4)))
}

/// The miners' fee of a transaction of `weight`: `fee_rate` sats per vbyte, at least `min_sats`.
pub fn fee_for(weight: u64, min_sats: u64, fee_rate: u64) -> u64 {
    min_sats.max(fee_rate.saturating_mul(weight.div_ceil(4)))
}

/// The most federation outputs one standard transaction can spend to `outputs` outputs of at
/// most 34 bytes of script (P2TR, P2WSH).
pub fn max_inputs(fed: &Federation, outputs: usize) -> Result<usize> {
    let out = vec![TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::from_bytes(vec![0; 34]) }; outputs];
    let mut k = 0;
    while spend_weight(fed, k + 1, &out)? <= MAX_STANDARD_WEIGHT {
        k += 1;
    }
    Ok(k)
}

fn varint_len(n: usize) -> u64 {
    match n {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        _ => 5,
    }
}

/// Weight of a transaction spending `inputs` federation outputs through the leaf (with exactly
/// `m` signatures) to `outputs`. Exact for 64-byte Schnorr signatures (`SIGHASH_DEFAULT`).
pub fn spend_weight(fed: &Federation, inputs: usize, outputs: &[TxOut]) -> Result<u64> {
    let n = fed.keys.len();
    let m = fed.threshold as usize;
    let script = fed.leaf([0; 32])?.len();
    let witness = varint_len(n + 2)
        + (m as u64) * 65
        + (n - m) as u64
        + varint_len(script)
        + script as u64
        + 1
        + 33;
    let base_outputs: u64 = outputs.iter().map(|o| 8 + varint_len(o.script_pubkey.len()) + o.script_pubkey.len() as u64).sum();
    let base = 4 + varint_len(inputs) + 41 * inputs as u64 + varint_len(outputs.len()) + base_outputs + 4;
    Ok(base * 4 + 2 + witness * inputs as u64)
}

/// The inputs of a payment of `payout`: largest first (fewest inputs, smallest fee), ties by
/// outpoint, so that every bridge picks the same; `first`, if given, goes before the others.
/// Stops at no change or at change of at least `min_change`: change the reserve could never
/// spend would stay on its books for nothing.
fn selected<'a>(
    fed: &Federation,
    utxos: &'a [ReserveUtxo],
    payout: u64,
    min_change: u64,
    first: Option<OutPoint>,
) -> Result<Vec<&'a ReserveUtxo>> {
    let mut ordered: Vec<_> = utxos.iter().collect();
    ordered.sort_by_key(|u| (std::cmp::Reverse(u.txout.value), u.outpoint));
    let mut ids = BTreeSet::new();
    for u in &ordered {
        if !ids.insert(u.outpoint)
            || u.txout.value == Amount::ZERO
            || u.txout.script_pubkey != fed.script_pubkey(u.recipient)?
        {
            return Err(err("invalid or duplicate trusted UTXO"));
        }
    }
    if let Some(first) = first {
        let i = ordered.iter().position(|u| u.outpoint == first).ok_or_else(|| err("first input not a trusted UTXO"))?;
        let u = ordered.remove(i);
        ordered.insert(0, u);
    }
    let mut total = 0u64;
    let mut chosen = vec![];
    for u in ordered {
        total = total
            .checked_add(u.txout.value.to_sat())
            .ok_or_else(|| err("input overflow"))?;
        chosen.push(u);
        if total == payout || total.checked_sub(payout).is_some_and(|change| change >= min_change) {
            return Ok(chosen);
        }
    }
    match total > payout {
        true => Err(err("dust change: cannot silently increase payout debit")),
        false => Err(err("insufficient reserve")),
    }
}
/// Trusted inputs must come from independently confirmed, unspent chain data.
pub fn build_withdrawal_psbt(
    fed: &Federation,
    utxos: &[ReserveUtxo],
    w: &Withdrawal,
) -> Result<Psbt> {
    build(fed, utxos, w, None)
}
/// The same payment with `first` (one of `utxos`) as its first input: a payment rebuilt after
/// the reserve's outputs changed keeps spending what its earlier versions spent, so that at
/// most one version can ever confirm. Co-signers accept any first input (`verify_withdrawal_psbt`).
pub fn build_withdrawal_psbt_from(
    fed: &Federation,
    utxos: &[ReserveUtxo],
    w: &Withdrawal,
    first: OutPoint,
) -> Result<Psbt> {
    build(fed, utxos, w, Some(first))
}
fn build(
    fed: &Federation,
    utxos: &[ReserveUtxo],
    w: &Withdrawal,
    first: Option<OutPoint>,
) -> Result<Psbt> {
    fed.validate()?;
    if w.payout_sats == 0 || w.fee_sats > w.max_fee_sats {
        return Err(err("fee exceeds maximum"));
    }
    if !matches!(w.destination.len(), 22 | 23 | 25 | 34)
        || !(w.destination.is_p2wpkh()
            || w.destination.is_p2wsh()
            || w.destination.is_p2pkh()
            || w.destination.is_p2sh()
            || w.destination.is_p2tr())
    {
        return Err(err("unsupported destination"));
    }
    let change_script = fed.reserve_script_pubkey()?;
    let min_change = change_script.minimal_non_dust().to_sat().max(input_fee(fed, w.fee_rate)?.saturating_add(1));
    let chosen = selected(fed, utxos, w.payout_sats, min_change, first)?;
    let total = chosen.iter().try_fold(0u64, |a, u| {
        a.checked_add(u.txout.value.to_sat())
            .ok_or_else(|| err("input overflow"))
    })?;
    let change = total - w.payout_sats;
    let mut outputs = vec![TxOut {
        value: Amount::ZERO,
        script_pubkey: w.destination.clone(),
    }];
    if !w.memo.is_empty() {
        let data = bitcoin::script::PushBytesBuf::try_from(w.memo.clone()).map_err(|_| err("memo too long"))?;
        if data.len() > 80 {
            return Err(err("memo over the 80 bytes Bitcoin Core relays"));
        }
        outputs.push(TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new_op_return(data) });
    }
    if change > 0 {
        outputs.push(TxOut {
            value: Amount::from_sat(change),
            script_pubkey: change_script,
        });
    }
    let weight = spend_weight(fed, chosen.len(), &outputs)?;
    if weight > MAX_STANDARD_WEIGHT {
        return Err(err(&format!(
            "{} inputs weigh {weight} WU, over the standard {MAX_STANDARD_WEIGHT}",
            chosen.len()
        )));
    }
    let fee = fee_for(weight, w.fee_sats, w.fee_rate);
    if fee > w.max_fee_sats {
        return Err(err(&format!("fee {fee} sats over the maximum {}", w.max_fee_sats)));
    }
    // Bitcoin Core relays nothing below 1 sat/vB by default.
    if fee < weight.div_ceil(4) {
        return Err(err(&format!("fee {fee} sats below 1 sat/vB for {} vB", weight.div_ceil(4))));
    }
    let paid = w.payout_sats.checked_sub(fee).ok_or_else(|| err("fee exceeds payout"))?;
    if paid < w.destination.minimal_non_dust().to_sat() {
        return Err(err("dust payout"));
    }
    outputs[0].value = Amount::from_sat(paid);
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: chosen
            .iter()
            .map(|u| TxIn {
                previous_output: u.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs,
    };
    let mut p = Psbt::from_unsigned_tx(tx)?;
    for (i, u) in chosen.iter().enumerate() {
        let info = fed.spend_info(u.recipient)?;
        let input = &mut p.inputs[i];
        input.witness_utxo = Some(u.txout.clone());
        input.tap_internal_key = Some(nums_key());
        input.tap_merkle_root = info.merkle_root();
        input.tap_scripts.insert(fed.control_block(u.recipient)?, (fed.leaf(u.recipient)?, LeafVersion::TapScript));
        input.sighash_type = Some(TapSighashType::Default.into());
    }
    Ok(p)
}
fn first_input(p: &Psbt) -> Option<OutPoint> {
    p.unsigned_tx.input.first().map(|i| i.previous_output)
}
/// Rebuild independently from the authorized redemption and trusted UTXO snapshot (with the
/// PSBT's first input first: see [`build_withdrawal_psbt_from`]).
/// Reject all metadata except valid federation `SIGHASH_DEFAULT` Schnorr signatures for the leaf.
pub fn verify_withdrawal_psbt(
    p: &Psbt,
    fed: &Federation,
    utxos: &[ReserveUtxo],
    w: &Withdrawal,
) -> Result<()> {
    let expected = build(fed, utxos, w, first_input(p))?;
    if p.inputs.len() != expected.inputs.len() || p.outputs.len() != expected.outputs.len() {
        return Err(err("PSBT cardinality mismatch"));
    }
    let keys = fed.x_only_keys();
    let secp = Secp256k1::verification_only();
    let mut stripped = p.clone();
    for (i, input) in stripped.inputs.iter_mut().enumerate() {
        let (message, leaf) = sighash(&expected, i)?;
        for ((key, leaf_hash), sig) in &input.tap_script_sigs {
            if !keys.contains(key) || *leaf_hash != leaf || sig.sighash_type != TapSighashType::Default {
                return Err(err("unapproved signature key/leaf/sighash"));
            }
            secp.verify_schnorr(&sig.signature, &message, key)?;
        }
        input.tap_script_sigs.clear();
    }
    if stripped != expected {
        return Err(err("PSBT differs from authorized withdrawal"));
    }
    Ok(())
}
/// The BIP 341 message of input `i` and the leaf it spends through.
fn sighash(p: &Psbt, i: usize) -> Result<(Message, taproot::TapLeafHash)> {
    let prevouts = p
        .inputs
        .iter()
        .map(|x| x.witness_utxo.clone().ok_or_else(|| err("missing utxo")))
        .collect::<Result<Vec<_>>>()?;
    let (script, version) = p.inputs[i].tap_scripts.values().next().ok_or_else(|| err("missing leaf"))?;
    let leaf = taproot::TapLeafHash::from_script(script, *version);
    let hash = SighashCache::new(&p.unsigned_tx).taproot_script_spend_signature_hash(
        i,
        &Prevouts::All(&prevouts),
        leaf,
        TapSighashType::Default,
    )?;
    Ok((Message::from_digest(hash.to_byte_array()), leaf))
}
pub fn sign_partial(
    p: &mut Psbt,
    fed: &Federation,
    utxos: &[ReserveUtxo],
    w: &Withdrawal,
    key: &SecretKey,
) -> Result<()> {
    verify_withdrawal_psbt(p, fed, utxos, w)?;
    let secp = Secp256k1::new();
    let keypair = Keypair::from_secret_key(&secp, key);
    let (public, _) = XOnlyPublicKey::from_keypair(&keypair);
    if !fed.x_only_keys().contains(&public) {
        return Err(err("signer not federation member"));
    }
    for i in 0..p.inputs.len() {
        let (message, leaf) = sighash(p, i)?;
        let signature = secp.sign_schnorr_no_aux_rand(&message, &keypair);
        p.inputs[i].tap_script_sigs.insert(
            (public, leaf),
            taproot::Signature { signature, sighash_type: TapSighashType::Default },
        );
    }
    Ok(())
}
pub fn combine(
    parts: &[Psbt],
    fed: &Federation,
    utxos: &[ReserveUtxo],
    w: &Withdrawal,
) -> Result<Psbt> {
    let mut combined = build(fed, utxos, w, parts.first().and_then(first_input))?;
    for part in parts {
        verify_withdrawal_psbt(part, fed, utxos, w)?;
        combined.combine(part.clone())?;
    }
    verify_withdrawal_psbt(&combined, fed, utxos, w)?;
    Ok(combined)
}
/// Witness of each input: one stack item per key, last key first (the leaf checks the first key
/// against the top of the stack): its signature for the first `m` signers in key order, empty
/// for every other key; then the leaf and its control block.
pub fn finalize(
    p: &Psbt,
    fed: &Federation,
    utxos: &[ReserveUtxo],
    w: &Withdrawal,
) -> Result<Transaction> {
    verify_withdrawal_psbt(p, fed, utxos, w)?;
    let keys = fed.x_only_keys();
    let mut tx = p.unsigned_tx.clone();
    for (i, input) in p.inputs.iter().enumerate() {
        let (control, (script, version)) = input.tap_scripts.iter().next().ok_or_else(|| err("missing leaf"))?;
        let leaf = taproot::TapLeafHash::from_script(script, *version);
        let mut left = fed.threshold as usize;
        let items: Vec<Vec<u8>> = keys
            .iter()
            .map(|k| match input.tap_script_sigs.get(&(*k, leaf)) {
                Some(sig) if left > 0 => {
                    left -= 1;
                    sig.to_vec()
                }
                _ => Vec::new(),
            })
            .collect();
        if left != 0 {
            return Err(err("insufficient signatures"));
        }
        let mut witness = Witness::new();
        for item in items.iter().rev() {
            witness.push(item);
        }
        witness.push(script.as_bytes());
        witness.push(control.serialize());
        tx.input[i].witness = witness;
    }
    Ok(tx)
}
