use crate::{err, Result};
use base64::Engine;
use bitcoin::consensus::deserialize;
use bitcoin::hex::FromHex;
use bitcoin::{Amount, Block, BlockHash, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use serde_json::{json, Value};
use std::{str::FromStr, time::Duration};

pub trait ChainSource {
    fn height(&self) -> Result<u64>;
    fn block_hash(&self, height: u64) -> Result<BlockHash>;
    fn block(&self, hash: BlockHash) -> Result<Block>;
    fn transaction(&self, txid: Txid) -> Result<Transaction>;
}
/// HTTP loopback only; authentication is deliberately never included in errors.
#[derive(Clone)]
pub struct BitcoinRpc {
    url: String,
    auth: String,
    agent: ureq::Agent,
}
impl BitcoinRpc {
    pub fn new(url: &str, user: &str, password: &str) -> Result<Self> {
        let tail = url
            .strip_prefix("http://")
            .ok_or_else(|| err("RPC must use loopback HTTP"))?;
        let host = tail.split('/').next().unwrap_or("");
        let port = host
            .strip_prefix("127.0.0.1:")
            .ok_or_else(|| err("RPC must use 127.0.0.1"))?;
        port.parse::<u16>()?;
        let rpc = Self {
            url: url.into(),
            auth: format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
            ),
            agent: ureq::AgentBuilder::new()
                .redirects(0)
                .timeout(Duration::from_secs(60))
                .build(),
        };
        let info = rpc.call("getblockchaininfo", json!([]))?;
        if !matches!(info["chain"].as_str(), Some("regtest" | "signet")) {
            return Err(err("RPC chain must be regtest or signet"));
        }
        Ok(rpc)
    }
    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        let response = self
            .agent
            .post(&self.url)
            .set("Authorization", &self.auth)
            .send_json(json!({"jsonrpc":"1.0","id":"btcf","method":method,"params":params}));
        let response = match response {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(_) => return Err(err("RPC transport failed")),
        };
        let v: Value = response
            .into_json()
            .map_err(|_| err("invalid RPC response"))?;
        if !v["error"].is_null() {
            return Err(err(&format!("RPC {method}: {}", v["error"])));
        }
        v.get("result")
            .cloned()
            .ok_or_else(|| err("missing RPC result"))
    }
    pub fn broadcast(&self, tx: &Transaction) -> Result<Txid> {
        Txid::from_str(
            self.call(
                "sendrawtransaction",
                json!([bitcoin::consensus::encode::serialize_hex(tx)]),
            )?
            .as_str()
            .ok_or_else(|| err("bad txid"))?,
        )
        .map_err(Into::into)
    }
    /// Full scan of explicitly registered federation scripts, anchored to one tip.
    pub fn proof_of_reserves(&self, scripts: &[ScriptBuf]) -> Result<ReserveProof> {
        if scripts.is_empty() {
            return Err(err("empty script set"));
        }
        let descriptors: Vec<_> = scripts
            .iter()
            .map(|s| format!("raw({})", s.to_hex_string()))
            .collect();
        let v = self.call("scantxoutset", json!(["start", descriptors]))?;
        if v["success"] != true {
            return Err(err("reserve scan failed"));
        }
        let mut utxos = vec![];
        for u in v["unspents"]
            .as_array()
            .ok_or_else(|| err("missing unspents"))?
        {
            let script = ScriptBuf::from_hex(
                u["scriptPubKey"]
                    .as_str()
                    .ok_or_else(|| err("bad script"))?,
            )?;
            if !scripts.contains(&script) {
                return Err(err("unregistered reserve script"));
            }
            utxos.push((
                OutPoint {
                    txid: u["txid"].as_str().ok_or_else(|| err("bad txid"))?.parse()?,
                    vout: u["vout"]
                        .as_u64()
                        .and_then(|x| u32::try_from(x).ok())
                        .ok_or_else(|| err("bad vout"))?,
                },
                TxOut {
                    value: Amount::from_sat(btc_to_sats(&u["amount"].to_string())?),
                    script_pubkey: script,
                },
            ));
        }
        utxos.sort_by_key(|u| u.0);
        let total = utxos.iter().try_fold(0u64, |a, u| {
            a.checked_add(u.1.value.to_sat())
                .ok_or_else(|| err("reserve overflow"))
        })?;
        Ok(ReserveProof {
            tip: v["bestblock"]
                .as_str()
                .ok_or_else(|| err("missing bestblock"))?
                .parse()?,
            height: v["height"].as_u64().ok_or_else(|| err("missing height"))?,
            total_sats: total,
            utxos,
        })
    }
}
#[derive(Debug)]
pub struct ReserveProof {
    pub tip: BlockHash,
    pub height: u64,
    pub total_sats: u64,
    pub utxos: Vec<(OutPoint, TxOut)>,
}
impl ReserveProof {
    pub fn matches(&self, reserve_total: u64) -> bool {
        self.total_sats == reserve_total
    }
}
/// Decimal JSON amounts are parsed without a floating point conversion.
pub fn btc_to_sats(s: &str) -> Result<u64> {
    let (whole, fraction) = s.split_once('.').unwrap_or((s, ""));
    if whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || fraction.len() > 8
        || !fraction.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(err("invalid BTC decimal"));
    }
    let mut f = fraction.to_owned();
    while f.len() < 8 {
        f.push('0');
    }
    whole
        .parse::<u64>()?
        .checked_mul(100_000_000)
        .and_then(|v| v.checked_add(f.parse::<u64>().ok()?))
        .ok_or_else(|| err("amount overflow"))
}
impl ChainSource for BitcoinRpc {
    fn height(&self) -> Result<u64> {
        self.call("getblockcount", json!([]))?
            .as_u64()
            .ok_or_else(|| err("bad height"))
    }
    fn block_hash(&self, h: u64) -> Result<BlockHash> {
        Ok(self
            .call("getblockhash", json!([h]))?
            .as_str()
            .ok_or_else(|| err("bad hash"))?
            .parse()?)
    }
    fn block(&self, h: BlockHash) -> Result<Block> {
        Ok(deserialize(&Vec::<u8>::from_hex(
            self.call("getblock", json!([h.to_string(), 0]))?
                .as_str()
                .ok_or_else(|| err("bad block"))?,
        )?)?)
    }
    fn transaction(&self, t: Txid) -> Result<Transaction> {
        Ok(deserialize(&Vec::<u8>::from_hex(
            self.call("getrawtransaction", json!([t.to_string(), false]))?
                .as_str()
                .ok_or_else(|| err("bad transaction"))?,
        )?)?)
    }
}
