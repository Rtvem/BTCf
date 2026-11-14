//! Bitcoin side of the federation as seen by a node: the federation's Bitcoin keys and the
//! per-recipient deposit addresses (SPEC §8). Test networks only (regtest, Signet).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use btcf_bitcoin::bitcoin::{Network, PublicKey, ScriptBuf};
use btcf_bitcoin::Federation;
use btcf_runtime::Pubkey;
use serde::{Deserialize, Serialize};

/// `bridge.json`, shared by the nodes and the validators' bridge daemons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeConfig {
    /// `regtest` or `signet`.
    pub network: String,
    /// Signatures needed to spend the reserve (the federation quorum).
    pub threshold: u8,
    /// Validator `i` (BTCf identity) holds Bitcoin key `i` (compressed, hex).
    pub validators: Vec<String>,
    pub bitcoin_keys: Vec<String>,
    /// Bitcoin confirmations before a deposit or a payment is attested.
    pub confirmations: u64,
    pub min_deposit_sats: u64,
    /// Minimum Bitcoin miners' fee of a reserve transaction (deducted from a redemption payout).
    pub withdrawal_fee_sats: u64,
    /// Miners' fee in sats per vbyte: a 67-of-100 spend weighs about 2,000 vbytes per input, so
    /// a fixed fee cannot follow the size of the federation.
    #[serde(default = "default_fee_rate")]
    pub fee_rate_sat_vb: u64,
    /// The bridges merge the reserve's outputs above this count (0: as many as one standard
    /// transaction can spend), so that a payment or the reserve move always fits in one.
    #[serde(default)]
    pub max_reserve_utxos: u64,
    /// First Bitcoin block the bridges read: 0 on regtest, a recent height on Signet.
    #[serde(default)]
    pub start_height: u64,
}

fn default_fee_rate() -> u64 {
    2
}

impl BridgeConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        let cfg: Self = serde_json::from_slice(&std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        cfg.network()?;
        cfg.federation()?;
        if cfg.validators.len() != cfg.bitcoin_keys.len() || cfg.confirmations == 0 {
            return Err("bridge.json: one Bitcoin key per validator and confirmations >= 1".into());
        }
        // Bitcoin Core relays nothing below 1 sat/vB: every reserve transaction would be stuck.
        if cfg.fee_rate_sat_vb == 0 {
            return Err("bridge.json: fee_rate_sat_vb >= 1".into());
        }
        Ok(cfg)
    }

    pub fn network(&self) -> Result<Network, String> {
        match self.network.as_str() {
            "regtest" => Ok(Network::Regtest),
            "signet" => Ok(Network::Signet),
            n => Err(format!("network {n:?} refused: regtest or signet only")),
        }
    }

    pub fn keys(&self) -> Result<Vec<PublicKey>, String> {
        self.bitcoin_keys.iter().map(|k| PublicKey::from_str(k).map_err(|e| format!("bitcoin key {k}: {e}"))).collect()
    }

    pub fn federation(&self) -> Result<Federation, String> {
        Federation::new(self.threshold, self.keys()?).map_err(|e| e.to_string())
    }

    pub fn validator_keys(&self) -> Result<Vec<Pubkey>, String> {
        self.validators.iter().map(|v| Pubkey::from_str(v).map_err(|_| format!("validator {v}"))).collect()
    }

    /// Tapscript leaf and P2TR output script of `recipient`'s deposit address.
    pub fn deposit_scripts(&self, recipient: &Pubkey) -> Result<(ScriptBuf, ScriptBuf), String> {
        let fed = self.federation()?;
        let leaf = fed.leaf(recipient.to_bytes()).map_err(|e| e.to_string())?;
        let spk = fed.script_pubkey(recipient.to_bytes()).map_err(|e| e.to_string())?;
        Ok((leaf, spk))
    }

    pub fn deposit_address(&self, recipient: &Pubkey) -> Result<String, String> {
        let keys = self.keys()?;
        btcf_bitcoin::deposit_address(self.network()?, recipient.to_bytes(), self.threshold, &keys)
            .map(|a| a.to_string())
            .map_err(|e| e.to_string())
    }

    /// Where change and consolidated reserve funds are kept.
    pub fn reserve_address(&self) -> Result<String, String> {
        btcf_bitcoin::reserve_address(self.network()?, self.threshold, &self.keys()?).map(|a| a.to_string()).map_err(|e| e.to_string())
    }
}

const _: () = assert!(btcf_bitcoin::MAX_KEYS == btcf_core::MAX_VALIDATORS, "one reserve key per validator");

/// The Bitcoin multisig of a [`btcf_runtime::Custody`] recorded on chain.
pub fn federation(c: &btcf_runtime::Custody) -> Result<Federation, String> {
    let keys = c.keys.iter().map(|k| PublicKey::from_slice(k).map_err(|e| e.to_string())).collect::<Result<Vec<_>, _>>()?;
    Federation::new(c.threshold, keys).map_err(|e| e.to_string())
}

/// Reserve address (P2TR) of a federation on `network`.
pub fn reserve_address(network: Network, fed: &Federation) -> Result<String, String> {
    btcf_bitcoin::reserve_address(network, fed.threshold, &fed.keys).map(|a| a.to_string()).map_err(|e| e.to_string())
}

/// The node's view: configuration plus the recipients it has handed deposit addresses to.
pub struct NodeBridge {
    pub config: BridgeConfig,
    pub recipients: BTreeSet<Pubkey>,
    registry: Option<PathBuf>,
}

impl NodeBridge {
    pub fn new(config: BridgeConfig, registry: Option<PathBuf>) -> Self {
        let recipients = registry
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<Vec<String>>(&b).ok())
            .map(|v| v.iter().filter_map(|s| Pubkey::from_str(s).ok()).collect())
            .unwrap_or_default();
        Self { config, recipients, registry }
    }

    /// Deposit address of `recipient` under federation `fed`, remembered so that the bridges watch it.
    pub fn register(&mut self, recipient: Pubkey, fed: &Federation) -> Result<(String, String), String> {
        let ws = fed.leaf(recipient.to_bytes()).map_err(|e| e.to_string())?;
        let address = btcf_bitcoin::deposit_address(self.config.network()?, recipient.to_bytes(), fed.threshold, &fed.keys)
            .map_err(|e| e.to_string())?
            .to_string();
        if self.recipients.insert(recipient) {
            if let Some(p) = &self.registry {
                let list: Vec<String> = self.recipients.iter().map(|k| k.to_string()).collect();
                let tmp = p.with_extension("tmp");
                std::fs::write(&tmp, serde_json::to_vec(&list).unwrap()).map_err(|e| e.to_string())?;
                std::fs::rename(&tmp, p).map_err(|e| e.to_string())?;
            }
        }
        Ok((address, ws.to_hex_string()))
    }

    /// Miners' fee of a one-input payment (payout, memo, change) from multisig `custody` (the
    /// configured minimum when the multisig is not known).
    pub fn payment_fee(&self, custody: &btcf_runtime::Custody) -> u64 {
        let min = self.config.withdrawal_fee_sats;
        let Ok(fed) = federation(custody) else { return min };
        let out = |len| btcf_bitcoin::bitcoin::TxOut {
            value: btcf_bitcoin::bitcoin::Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(vec![0; len]),
        };
        // OP_RETURN, a 19-byte push and the memo (`btcf_bridge::redeem_memo`).
        btcf_bitcoin::withdrawal::spend_weight(&fed, 1, &[out(34), out(21), out(34)])
            .map_or(min, |w| btcf_bitcoin::withdrawal::fee_for(w, min, self.config.fee_rate_sat_vb))
    }
}
