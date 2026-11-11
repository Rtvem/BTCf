//! BTCf test-network Bitcoin integration. No production custody API.
pub use bitcoin;
pub mod rpc;
pub mod watcher;
pub mod withdrawal;
use bitcoin::{opcodes::all::*, script::Builder, Address, Network, PublicKey, ScriptBuf};
pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;
pub(crate) fn err(s: &str) -> Error {
    std::io::Error::other(s.to_owned()).into()
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Federation {
    pub threshold: u8,
    pub keys: Vec<PublicKey>,
}
impl Federation {
    pub fn new(threshold: u8, mut keys: Vec<PublicKey>) -> Result<Self> {
        keys.sort_by_key(|k| k.to_bytes());
        if threshold == 0
            || threshold as usize > keys.len()
            || keys.len() > 16
            || keys.iter().any(|k| !k.compressed)
            || keys.windows(2).any(|w| w[0] == w[1])
        {
            return Err(err(
                "invalid federation: require distinct compressed keys, 1 <= m <= n <= 16",
            ));
        }
        Ok(Self { threshold, keys })
    }
    pub fn validate(&self) -> Result<()> {
        if Self::new(self.threshold, self.keys.clone())? != *self {
            return Err(err("noncanonical federation"));
        }
        Ok(())
    }
    pub fn script(&self, recipient: [u8; 32]) -> Result<ScriptBuf> {
        self.validate()?;
        let mut b = Builder::new()
            .push_slice(recipient)
            .push_opcode(OP_DROP)
            .push_int(self.threshold.into());
        for k in &self.keys {
            b = b.push_key(k);
        }
        Ok(b.push_int(self.keys.len() as i64)
            .push_opcode(OP_CHECKMULTISIG)
            .into_script())
    }
    pub fn reserve_script(&self) -> Result<ScriptBuf> {
        self.script([0; 32])
    }
}
pub fn deposit_script(recipient: [u8; 32], m: u8, pubkeys: &[PublicKey]) -> Result<ScriptBuf> {
    Federation::new(m, pubkeys.to_vec())?.script(recipient)
}
pub fn deposit_address(
    network: Network,
    recipient: [u8; 32],
    m: u8,
    pubkeys: &[PublicKey],
) -> Result<Address> {
    test_network(network)?;
    Ok(Address::p2wsh(
        &deposit_script(recipient, m, pubkeys)?,
        network,
    ))
}

/// What a Bitcoin transaction must contain for validators to mint BTCf.
///
/// The sender already has a 32-byte account. One output pays the reserve (its value is the
/// collateral). Another output in the same transaction is `OP_RETURN` plus those 32 bytes: the
/// account the protocol credits. No other shape is a mint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MintMessage {
    pub vout: u32,
    pub sats: u64,
    pub recipient: [u8; 32],
}

pub fn parse_mint_message(tx: &bitcoin::Transaction, reserve_script: &ScriptBuf) -> Option<MintMessage> {
    let mut collateral = None;
    for (i, out) in tx.output.iter().enumerate() {
        if &out.script_pubkey == reserve_script {
            if collateral.is_some() {
                return None;
            }
            collateral = Some((i as u32, out.value.to_sat()));
        }
    }
    let (vout, sats) = collateral.filter(|(_, sats)| *sats > 0)?;
    let mut recipient = None;
    for out in &tx.output {
        let Some(address) = op_return_address(&out.script_pubkey) else {
            continue;
        };
        if recipient.is_some() {
            return None;
        }
        recipient = Some(address);
    }
    let recipient = recipient.filter(|address| *address != [0u8; 32])?;
    Some(MintMessage { vout, sats, recipient })
}

fn op_return_address(script: &ScriptBuf) -> Option<[u8; 32]> {
    let mut instructions = script.instructions();
    let op = instructions.next()?.ok()?;
    let data = instructions.next()?.ok()?;
    if instructions.next().is_some() {
        return None;
    }
    match (op, data) {
        (bitcoin::script::Instruction::Op(OP_RETURN), bitcoin::script::Instruction::PushBytes(bytes))
            if bytes.len() == 32 =>
        {
            bytes.as_bytes().try_into().ok()
        }
        _ => None,
    }
}
pub fn reserve_address(network: Network, m: u8, pubkeys: &[PublicKey]) -> Result<Address> {
    deposit_address(network, [0; 32], m, pubkeys)
}
pub fn test_network(network: Network) -> Result<()> {
    if !matches!(network, Network::Regtest | Network::Signet) {
        return Err(err("only regtest and signet allowed"));
    }
    Ok(())
}
