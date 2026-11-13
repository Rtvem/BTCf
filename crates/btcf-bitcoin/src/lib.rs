//! BTCf test-network Bitcoin integration. No production custody API.
pub use bitcoin;
pub mod rpc;
pub mod watcher;
pub mod withdrawal;
use bitcoin::{
    key::{Secp256k1, XOnlyPublicKey},
    opcodes::all::*,
    script::Builder,
    taproot::{ControlBlock, LeafVersion, TapLeafHash, TaprootBuilder, TaprootSpendInfo},
    Address, Network, PublicKey, ScriptBuf,
};
pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;
pub(crate) fn err(s: &str) -> Error {
    std::io::Error::other(s.to_owned()).into()
}

/// Largest federation: one key per validator (`btcf_core::MAX_VALIDATORS`).
pub const MAX_KEYS: usize = 100;

/// Internal key of every reserve output: the BIP 341 "nothing up my sleeve" point
/// `H = lift_x(SHA256(G))`, whose discrete logarithm nobody knows. The key path is therefore
/// unspendable and the reserve moves only through the multisig leaf.
pub const NUMS_INTERNAL_KEY: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

pub fn nums_key() -> XOnlyPublicKey {
    XOnlyPublicKey::from_slice(&NUMS_INTERNAL_KEY).expect("H is a valid x-only point")
}

/// The validators' m-of-n multisig. Its outputs are Taproot (P2TR) with an unspendable internal
/// key and a single tapscript leaf (BIP 342):
///
/// `<recipient32> OP_DROP <k1> OP_CHECKSIG <k2> OP_CHECKSIGADD … <kn> OP_CHECKSIGADD <m> OP_NUMEQUAL`
///
/// Unlike `OP_CHECKMULTISIG` (at most 20 keys), it scales to [`MAX_KEYS`] keys. Keys are the
/// validators' compressed secp256k1 keys, used by their x coordinate, in ascending order.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Federation {
    pub threshold: u8,
    pub keys: Vec<PublicKey>,
}
impl Federation {
    pub fn new(threshold: u8, mut keys: Vec<PublicKey>) -> Result<Self> {
        keys.sort_by_key(|k| k.to_bytes());
        let mut xs: Vec<[u8; 32]> = keys.iter().map(|k| XOnlyPublicKey::from(k.inner).serialize()).collect();
        xs.sort();
        if threshold == 0
            || threshold as usize > keys.len()
            || keys.len() > MAX_KEYS
            || keys.iter().any(|k| !k.compressed)
            || xs.windows(2).any(|w| w[0] == w[1])
        {
            return Err(err(&format!(
                "invalid federation: require distinct compressed keys (distinct x coordinates), 1 <= m <= n <= {MAX_KEYS}"
            )));
        }
        Ok(Self { threshold, keys })
    }
    pub fn validate(&self) -> Result<()> {
        if Self::new(self.threshold, self.keys.clone())? != *self {
            return Err(err("noncanonical federation"));
        }
        Ok(())
    }
    /// The keys as they appear in the leaf.
    pub fn x_only_keys(&self) -> Vec<XOnlyPublicKey> {
        self.keys.iter().map(|k| XOnlyPublicKey::from(k.inner)).collect()
    }
    /// The tapscript leaf committing to `recipient` (all zeros for the reserve itself).
    pub fn leaf(&self, recipient: [u8; 32]) -> Result<ScriptBuf> {
        self.validate()?;
        let mut b = Builder::new().push_slice(recipient).push_opcode(OP_DROP);
        for (i, k) in self.x_only_keys().iter().enumerate() {
            b = b.push_x_only_key(k).push_opcode(if i == 0 { OP_CHECKSIG } else { OP_CHECKSIGADD });
        }
        Ok(b.push_int(self.threshold.into()).push_opcode(OP_NUMEQUAL).into_script())
    }
    pub fn leaf_hash(&self, recipient: [u8; 32]) -> Result<TapLeafHash> {
        Ok(TapLeafHash::from_script(&self.leaf(recipient)?, LeafVersion::TapScript))
    }
    /// Taproot commitment of the leaf to the NUMS internal key.
    pub fn spend_info(&self, recipient: [u8; 32]) -> Result<TaprootSpendInfo> {
        let secp = Secp256k1::verification_only();
        TaprootBuilder::new()
            .add_leaf(0, self.leaf(recipient)?)
            .map_err(|e| err(&e.to_string()))?
            .finalize(&secp, nums_key())
            .map_err(|_| err("taproot tree"))
    }
    /// What a witness must reveal, besides the signatures, to spend through the leaf.
    pub fn control_block(&self, recipient: [u8; 32]) -> Result<ControlBlock> {
        self.spend_info(recipient)?
            .control_block(&(self.leaf(recipient)?, LeafVersion::TapScript))
            .ok_or_else(|| err("leaf missing from its own tree"))
    }
    /// The P2TR output script paying this federation for `recipient`.
    pub fn script_pubkey(&self, recipient: [u8; 32]) -> Result<ScriptBuf> {
        Ok(ScriptBuf::new_p2tr_tweaked(self.spend_info(recipient)?.output_key()))
    }
    /// The reserve output script (recipient all zeros).
    pub fn reserve_script_pubkey(&self) -> Result<ScriptBuf> {
        self.script_pubkey([0; 32])
    }
}
pub fn deposit_script(recipient: [u8; 32], m: u8, pubkeys: &[PublicKey]) -> Result<ScriptBuf> {
    Federation::new(m, pubkeys.to_vec())?.leaf(recipient)
}
pub fn deposit_address(
    network: Network,
    recipient: [u8; 32],
    m: u8,
    pubkeys: &[PublicKey],
) -> Result<Address> {
    test_network(network)?;
    let info = Federation::new(m, pubkeys.to_vec())?.spend_info(recipient)?;
    Ok(Address::p2tr_tweaked(info.output_key(), network))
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
