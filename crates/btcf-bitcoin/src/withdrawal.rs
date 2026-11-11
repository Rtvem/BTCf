use crate::{err, Federation, Result};
use bitcoin::{
    absolute, ecdsa,
    psbt::Psbt,
    secp256k1::{Message, Secp256k1, SecretKey},
    sighash::{EcdsaSighashType, SighashCache},
    transaction, Amount, OutPoint, PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Witness,
};
use std::collections::BTreeSet;
#[derive(Clone, Debug)]
pub struct ReserveUtxo {
    pub outpoint: OutPoint,
    pub txout: TxOut,
    pub recipient: [u8; 32],
}
#[derive(Clone, Debug)]
pub struct Withdrawal {
    pub payout_sats: u64,
    pub fee_sats: u64,
    pub max_fee_sats: u64,
    pub destination: ScriptBuf,
}
fn selected<'a>(
    fed: &Federation,
    utxos: &'a [ReserveUtxo],
    payout: u64,
) -> Result<Vec<&'a ReserveUtxo>> {
    let mut ordered: Vec<_> = utxos.iter().collect();
    ordered.sort_by_key(|u| u.outpoint);
    let mut ids = BTreeSet::new();
    for u in &ordered {
        if !ids.insert(u.outpoint)
            || u.txout.value == Amount::ZERO
            || u.txout.script_pubkey != fed.script(u.recipient)?.to_p2wsh()
        {
            return Err(err("invalid or duplicate trusted UTXO"));
        }
    }
    let mut total = 0u64;
    let mut chosen = vec![];
    for u in ordered {
        total = total
            .checked_add(u.txout.value.to_sat())
            .ok_or_else(|| err("input overflow"))?;
        chosen.push(u);
        if total >= payout {
            return Ok(chosen);
        }
    }
    Err(err("insufficient reserve"))
}
/// Trusted inputs must come from independently confirmed, unspent chain data.
pub fn build_withdrawal_psbt(
    fed: &Federation,
    utxos: &[ReserveUtxo],
    w: &Withdrawal,
) -> Result<Psbt> {
    fed.validate()?;
    if w.payout_sats == 0 || w.fee_sats > w.max_fee_sats {
        return Err(err("fee exceeds maximum"));
    }
    let paid = w
        .payout_sats
        .checked_sub(w.fee_sats)
        .ok_or_else(|| err("fee exceeds payout"))?;
    if !matches!(w.destination.len(), 22 | 23 | 25 | 34)
        || !(w.destination.is_p2wpkh()
            || w.destination.is_p2wsh()
            || w.destination.is_p2pkh()
            || w.destination.is_p2sh()
            || w.destination.is_p2tr())
    {
        return Err(err("unsupported destination"));
    }
    if paid < w.destination.minimal_non_dust().to_sat() {
        return Err(err("dust payout"));
    }
    let chosen = selected(fed, utxos, w.payout_sats)?;
    let total = chosen.iter().try_fold(0u64, |a, u| {
        a.checked_add(u.txout.value.to_sat())
            .ok_or_else(|| err("input overflow"))
    })?;
    let change = total - w.payout_sats;
    let change_script = fed.reserve_script()?.to_p2wsh();
    let mut outputs = vec![TxOut {
        value: Amount::from_sat(paid),
        script_pubkey: w.destination.clone(),
    }];
    if change > 0 {
        if change < change_script.minimal_non_dust().to_sat() {
            return Err(err("dust change: cannot silently increase payout debit"));
        }
        outputs.push(TxOut {
            value: Amount::from_sat(change),
            script_pubkey: change_script,
        });
    }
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
        p.inputs[i].witness_utxo = Some(u.txout.clone());
        p.inputs[i].witness_script = Some(fed.script(u.recipient)?);
        p.inputs[i].sighash_type = Some(EcdsaSighashType::All.into());
    }
    Ok(p)
}
/// Rebuild independently from the authorized redemption and trusted UTXO snapshot.
/// Reject all metadata except valid federation SIGHASH_ALL partial signatures.
pub fn verify_withdrawal_psbt(
    p: &Psbt,
    fed: &Federation,
    utxos: &[ReserveUtxo],
    w: &Withdrawal,
) -> Result<()> {
    let expected = build_withdrawal_psbt(fed, utxos, w)?;
    if p.inputs.len() != expected.inputs.len() || p.outputs.len() != expected.outputs.len() {
        return Err(err("PSBT cardinality mismatch"));
    }
    let mut stripped = p.clone();
    for (i, input) in stripped.inputs.iter_mut().enumerate() {
        let message = sighash(&expected, i)?;
        let secp = Secp256k1::verification_only();
        for (key, sig) in &input.partial_sigs {
            if !fed.keys.contains(key) || sig.sighash_type != EcdsaSighashType::All {
                return Err(err("unapproved signature key/sighash"));
            }
            secp.verify_ecdsa(&message, &sig.signature, &key.inner)?;
        }
        input.partial_sigs.clear();
    }
    if stripped != expected {
        return Err(err("PSBT differs from authorized withdrawal"));
    }
    Ok(())
}
fn sighash(p: &Psbt, i: usize) -> Result<Message> {
    let input = &p.inputs[i];
    let hash = SighashCache::new(&p.unsigned_tx).p2wsh_signature_hash(
        i,
        input
            .witness_script
            .as_ref()
            .ok_or_else(|| err("missing script"))?,
        input
            .witness_utxo
            .as_ref()
            .ok_or_else(|| err("missing utxo"))?
            .value,
        EcdsaSighashType::All,
    )?;
    Ok(Message::from_digest(hash.to_byte_array()))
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
    let public = PublicKey::new(bitcoin::secp256k1::PublicKey::from_secret_key(&secp, key));
    if !fed.keys.contains(&public) {
        return Err(err("signer not federation member"));
    }
    for i in 0..p.inputs.len() {
        let sig = secp.sign_ecdsa(&sighash(p, i)?, key);
        p.inputs[i]
            .partial_sigs
            .insert(public, ecdsa::Signature::sighash_all(sig));
    }
    Ok(())
}
pub fn combine(
    parts: &[Psbt],
    fed: &Federation,
    utxos: &[ReserveUtxo],
    w: &Withdrawal,
) -> Result<Psbt> {
    let mut combined = build_withdrawal_psbt(fed, utxos, w)?;
    for part in parts {
        verify_withdrawal_psbt(part, fed, utxos, w)?;
        combined.combine(part.clone())?;
    }
    verify_withdrawal_psbt(&combined, fed, utxos, w)?;
    Ok(combined)
}
pub fn finalize(
    p: &Psbt,
    fed: &Federation,
    utxos: &[ReserveUtxo],
    w: &Withdrawal,
) -> Result<Transaction> {
    verify_withdrawal_psbt(p, fed, utxos, w)?;
    let mut tx = p.unsigned_tx.clone();
    for (i, input) in p.inputs.iter().enumerate() {
        let sigs: Vec<_> = fed
            .keys
            .iter()
            .filter_map(|k| input.partial_sigs.get(k))
            .take(fed.threshold as usize)
            .collect();
        if sigs.len() != fed.threshold as usize {
            return Err(err("insufficient signatures"));
        }
        let mut witness = Witness::new();
        witness.push([]);
        for sig in sigs {
            witness.push(sig.to_vec());
        }
        witness.push(
            input
                .witness_script
                .as_ref()
                .ok_or_else(|| err("missing script"))?
                .as_bytes(),
        );
        tx.input[i].witness = witness;
    }
    Ok(tx)
}
use bitcoin::hashes::Hash;
