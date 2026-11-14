//! The bridge daemon one validator runs next to its node. It holds that validator's two keys
//! (BTCf identity, Bitcoin multisig key) and nothing else: no key is ever shared or gathered.
//!
//! The reserve multisig is not configured: it is read from the chain on every pass. It is the
//! Bitcoin keys of the active validators (`floor(2n/3)+1` of `n`). When they change (a candidate
//! seated after its year of probation, a validator gone), the reserve must follow.
//!
//! Each step:
//! 1. as a candidate: checks the latest block during months 6 to 12 of its probation, then gives
//!    its Bitcoin key once it may vote (`Check`, `DeclareSigner`);
//! 2. watches the reserve address (and, during a rotation, the new one). A mint is a Bitcoin
//!    transaction that pays that address (the collateral) and carries the sender's existing account
//!    in an `OP_RETURN` output;
//! 3. attests every confirmed, not yet credited mint (`AttestDeposit`); the chain credits it
//!    once a quorum of validators agree;
//! 4. coordinator only (the first active validator, by account, that holds a key of the current
//!    multisig): if the active validators changed, moves the whole reserve to their multisig in
//!    one Bitcoin transaction signed by the current one; otherwise builds the withdrawal PSBT of
//!    the oldest pending redemption. Either way it asks the other bridges to co-sign, finalizes
//!    and broadcasts once the threshold is met. Before either, while the multisig holds more
//!    outputs than one standard transaction can spend (or `max_reserve_utxos`), it first merges
//!    that many of the smallest into one output of the same multisig;
//! 5. attests a redemption payment (`AttestSettle`), the reserve move (`AttestRotation`) or a
//!    merge (`AttestConsolidation`) only after checking on its own Bitcoin node that the
//!    transaction is confirmed and does exactly that, with the fee its weight calls for.
//!
//! A co-signer rebuilds the transaction from the chain and its own view of the reserve UTXOs and
//! signs only an identical PSBT (`withdrawal::sign_partial`), at most one per redemption or move.
//! Test networks only (regtest, Signet).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::thread;

use base64::Engine;
use btcf_bitcoin::bitcoin::hashes::Hash as _;
use btcf_bitcoin::bitcoin::psbt::Psbt;
use btcf_bitcoin::bitcoin::secp256k1::{Secp256k1, SecretKey};
use btcf_bitcoin::bitcoin::{OutPoint, PublicKey, ScriptBuf, Transaction as BtcTransaction, Txid};
use btcf_bitcoin::rpc::{BitcoinRpc, ChainSource};
use btcf_bitcoin::watcher::{DepositStatus, DepositWatcher, Event, WatchConfig};
use btcf_bitcoin::withdrawal::{self, ReserveUtxo, Withdrawal};
use btcf_bitcoin::Federation;
use btcf_node::bridge::BridgeConfig;
use btcf_node::client::RpcClient;
use btcf_runtime::instruction as ix;
use btcf_runtime::{Keypair, Pubkey, Signer, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub type Result<T> = std::result::Result<T, String>;

fn e<E: std::fmt::Display>(x: E) -> String {
    x.to_string()
}

/// A candidate checks the latest block at most this often (it needs 20 checks in six months).
pub const CHECK_EVERY_SECS: i64 = 3_600;
/// Steps between two reserve checks when neither Bitcoin nor the books moved.
const RESCAN_EVERY: u64 = 60;

/// The versions of one Bitcoin payment (a redemption, or a reserve move) this bridge signed. Every
/// version spends `anchor`, so at most one of them can ever confirm: no double payment, yet a
/// payment can be rebuilt when the reserve's UTXOs change.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Versions {
    pub anchor: String,
    pub txids: Vec<String>,
}

/// What this bridge remembers across restarts.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct State {
    /// `redeem:<id>` or `rotation:<target hash>` → the versions this bridge signed.
    #[serde(default)]
    pub versions: BTreeMap<String, Versions>,
    /// Redemptions this bridge (as coordinator) broadcast a payment for.
    pub paid: BTreeMap<u64, String>,
    /// Reserve moves this bridge (as coordinator) broadcast.
    #[serde(default)]
    pub rotated: BTreeMap<String, String>,
    /// Merges of reserve outputs this bridge (as coordinator) broadcast, until the chain records them.
    #[serde(default)]
    pub consolidations: BTreeMap<String, String>,
    /// Last comparison of the Bitcoin reserve with the chain's books.
    pub reserve: Option<ReserveCheck>,
    /// Outputs found to be the reserve's own, or created by a transaction this bridge signed
    /// (see [`Shared::known`]): they stay so, across restarts.
    #[serde(default)]
    pub known: BTreeSet<String>,
}

impl State {
    /// Drops paid/version entries for redemptions no longer pending on chain.
    fn prune_redeems(&mut self, pending: &BTreeSet<u64>) -> bool {
        let before = (self.paid.len(), self.versions.len());
        self.paid.retain(|id, _| pending.contains(id));
        self.versions.retain(|k, _| k.strip_prefix("redeem:").and_then(|s| s.parse::<u64>().ok()).is_none_or(|id| pending.contains(&id)));
        (self.paid.len(), self.versions.len()) != before
    }

    /// Drops rotated/version entries once the chain no longer targets those custody hashes.
    fn prune_rotations(&mut self, active_target: Option<&str>) -> bool {
        let before = (self.rotated.len(), self.versions.len());
        self.rotated.retain(|h, _| active_target == Some(h.as_str()));
        self.versions.retain(|k, _| k.strip_prefix("rotation:").is_none_or(|h| active_target == Some(h)));
        (self.rotated.len(), self.versions.len()) != before
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReserveCheck {
    pub bitcoin_height: u64,
    pub bitcoin_sats: u64,
    pub ledger_sats: u64,
}

/// The reserve as recorded on chain (`btcf_getReserve`).
#[derive(Debug, Clone)]
pub struct View {
    /// The multisig that holds the reserve.
    pub custody: Federation,
    /// The multisig of the active validators, with its hash, when it differs from `custody`.
    pub target: Option<(Federation, String)>,
    /// The multisigs the reserve left, most recent first.
    pub retired: Vec<Federation>,
    /// Their hashes, in the same order.
    pub retired_hashes: Vec<String>,
    /// Active validators with their Bitcoin key, by account.
    pub signers: Vec<(Pubkey, PublicKey)>,
    pub reserve_total: u64,
    /// The reserve no pending redemption holds: what reserve fees can be written off from.
    pub reserve_free: u64,
}

fn federation_json(v: &Value) -> Result<Federation> {
    let keys = v["keys"]
        .as_array()
        .ok_or("federation: keys expected")?
        .iter()
        .map(|k| PublicKey::from_str(k.as_str().unwrap_or_default()).map_err(e))
        .collect::<Result<Vec<_>>>()?;
    Federation::new(v["threshold"].as_u64().ok_or("federation: threshold expected")? as u8, keys).map_err(e)
}

impl View {
    pub fn parse(v: &Value) -> Result<Self> {
        let target = match &v["rotation"] {
            Value::Null => None,
            r => Some((federation_json(r)?, r["hash"].as_str().ok_or("rotation: hash expected")?.to_owned())),
        };
        let retired = v["retired"].as_array().into_iter().flatten().map(federation_json).collect::<Result<Vec<_>>>()?;
        let retired_hashes = v["retired"].as_array().into_iter().flatten().map(|r| r["hash"].as_str().unwrap_or_default().to_owned()).collect();
        let signers = v["validators"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| {
                let who = Pubkey::from_str(s["pubkey"].as_str()?).ok()?;
                Some((who, PublicKey::from_str(s["bitcoinKey"].as_str()?).ok()?))
            })
            .collect();
        Ok(Self {
            custody: federation_json(&v["custody"])?,
            target,
            retired,
            retired_hashes,
            signers,
            reserve_total: v["totalSats"].as_u64().unwrap_or(0),
            reserve_free: v["freeSats"].as_u64().unwrap_or(0),
        })
    }

    /// Where the reserve goes: the multisig it is moving to, or the one holding it.
    pub fn destination(&self) -> &Federation {
        self.target.as_ref().map(|(f, _)| f).unwrap_or(&self.custody)
    }

    /// Every multisig the chain names: the custody, the move's target, the ones the reserve left.
    pub fn federations(&self) -> Vec<&Federation> {
        std::iter::once(&self.custody).chain(self.target.as_ref().map(|(f, _)| f)).chain(&self.retired).collect()
    }

    /// The first active validator, by account, holding a key of the current multisig: it builds the
    /// Bitcoin transactions. If none does (every holder gone), the first active validator.
    pub fn coordinator(&self) -> Option<Pubkey> {
        self.signers
            .iter()
            .find(|(_, k)| self.custody.keys.contains(k))
            .or(self.signers.first())
            .map(|(v, _)| *v)
    }
}

pub struct Shared {
    pub cfg: BridgeConfig,
    pub validator: Keypair,
    /// The validator's ML-DSA-65 key: its attestations carry both signatures once it is registered.
    pub validator_pq: Option<btcf_runtime::pq::PqKeypair>,
    pub bitcoin_key: SecretKey,
    pub btc: BitcoinRpc,
    /// The node this validator runs first; others are only read for registered recipients.
    pub nodes: Vec<RpcClient>,
    state_path: PathBuf,
    pub state: Mutex<State>,
    /// Pending redemptions with a payment of the reserve in the recent blocks (set by the block
    /// scan each step): no other version of their payment is built or co-signed meanwhile.
    paid_seen: Mutex<BTreeSet<u64>>,
}

pub struct Bridge {
    pub shared: Arc<Shared>,
    peers: Vec<RpcClient>,
    dir: PathBuf,
    watched: BTreeMap<ScriptBuf, [u8; 32]>,
    watcher: Option<DepositWatcher>,
    /// Deposits the chain has credited.
    credited: BTreeSet<OutPoint>,
    /// Outputs paying the reserve that are not mints (change, merges, moves): reported once.
    ignored: BTreeSet<OutPoint>,
    steps: u64,
    /// What the last reserve check saw (Bitcoin height, booked reserve, move target): a UTXO-set
    /// scan is only redone when one of them changed, or every `RESCAN_EVERY` steps.
    reserve_seen: Option<(u64, u64, Option<String>)>,
    last_check: Option<i64>,
    declared: bool,
    /// The last `SCAN_BLOCKS` Bitcoin blocks, by height, as far as the reserve is concerned.
    scanned: BTreeMap<u64, BlockScan>,
    /// Did the last scan succeed? Without it, no move without transaction and no refund.
    scan_ok: bool,
    /// Redemptions whose payment cannot be built from the reserve's outputs, with the Bitcoin
    /// height where this was first seen: refunded only once it held for `confirmations` blocks.
    unpayable_since: BTreeMap<u64, u64>,
    pub log: Vec<String>,
}

/// Bitcoin blocks scanned for transactions of the reserve (a day of blocks).
const SCAN_BLOCKS: u64 = 144;

/// What one Bitcoin block holds of the reserve's: the transactions carrying a redemption's or a
/// move's memo, and the Taproot scripts its inputs spend.
#[derive(Debug, Default, Clone)]
struct BlockScan {
    hash: String,
    redeems: Vec<(u64, Txid)>,
    moves: Vec<([u8; 32], Txid)>,
    spent: BTreeSet<ScriptBuf>,
}

impl BlockScan {
    fn of(hash: String, block: &Value) -> Self {
        let mut b = BlockScan { hash, ..Default::default() };
        for tx in block["tx"].as_array().into_iter().flatten() {
            let Ok(txid) = Txid::from_str(tx["txid"].as_str().unwrap_or_default()) else { continue };
            for vin in tx["vin"].as_array().into_iter().flatten() {
                let hex = vin["prevout"]["scriptPubKey"]["hex"].as_str().unwrap_or_default();
                if hex.len() == 68 && hex.starts_with("5120") {
                    b.spent.extend(hex_bytes(hex).ok().map(ScriptBuf::from_bytes));
                }
            }
            for out in tx["vout"].as_array().into_iter().flatten() {
                let Ok(script) = hex_bytes(out["scriptPubKey"]["hex"].as_str().unwrap_or_default()) else { continue };
                // OP_RETURN with one direct push.
                if script.len() < 2 || script[0] != 0x6a || script[1] as usize != script.len() - 2 {
                    continue;
                }
                let data = &script[2..];
                if data.len() == 19 && data.starts_with(b"btcf-redeem") {
                    b.redeems.push((u64::from_be_bytes(data[11..].try_into().unwrap()), txid));
                } else if data.len() == 43 && data.starts_with(b"btcf-rotate") {
                    b.moves.push((data[11..].try_into().unwrap(), txid));
                }
            }
        }
        b
    }
}

pub fn bitcoin_public(key: &SecretKey) -> PublicKey {
    PublicKey::new(btcf_bitcoin::bitcoin::secp256k1::PublicKey::from_secret_key(&Secp256k1::new(), key))
}

/// A fresh secp256k1 key from the operating system's randomness (test keys).
pub fn new_bitcoin_key() -> SecretKey {
    loop {
        let seed = Keypair::new();
        if let Ok(k) = SecretKey::from_slice(seed.secret_bytes()) {
            return k;
        }
    }
}

pub fn read_bitcoin_key(path: &Path) -> Result<SecretKey> {
    let hex = std::fs::read_to_string(path).map_err(|x| format!("{}: {x}", path.display()))?;
    SecretKey::from_str(hex.trim()).map_err(|x| format!("{}: {x}", path.display()))
}

pub fn write_bitcoin_key(path: &Path, key: &SecretKey) -> Result<()> {
    std::fs::write(path, key.display_secret().to_string()).map_err(e)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(e)?;
    }
    Ok(())
}

fn b64(p: &Psbt) -> String {
    base64::engine::general_purpose::STANDARD.encode(p.serialize())
}

fn unb64(s: &str) -> Result<Psbt> {
    let bytes = base64::engine::general_purpose::STANDARD.decode(s).map_err(e)?;
    Psbt::deserialize(&bytes).map_err(e)
}

fn hex_bytes(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        return Err("odd hex".into());
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(e)).collect()
}

fn hash32(s: &str) -> Result<[u8; 32]> {
    hex_bytes(s)?.try_into().map_err(|_| "32-byte hash expected".to_string())
}

/// The OP_RETURN data of the payment of redemption `id`: 19 bytes, so never read as a mint
/// message (32 bytes).
pub fn redeem_memo(id: u64) -> Vec<u8> {
    [&b"btcf-redeem"[..], &id.to_be_bytes()].concat()
}

/// The OP_RETURN data of the reserve move to the multisig of hash `target`: 43 bytes. Only a move
/// carries it, so that a merge or a sweep of an earlier multisig can never pass for the move.
pub fn rotate_memo(target: &[u8; 32]) -> Vec<u8> {
    [&b"btcf-rotate"[..], target].concat()
}

fn op_return(data: Vec<u8>) -> Result<ScriptBuf> {
    let data = btcf_bitcoin::bitcoin::script::PushBytesBuf::try_from(data).map_err(e)?;
    Ok(ScriptBuf::new_op_return(data))
}

fn memo_script(id: u64) -> Result<ScriptBuf> {
    op_return(redeem_memo(id))
}

/// The versions key of the sweep of the previous multisig's `utxos`.
fn retired_key(utxos: &[ReserveUtxo]) -> String {
    format!("retired:{}", utxos.iter().map(|u| u.outpoint).min().map(|o| o.to_string()).unwrap_or_default())
}

/// A pending redemption as read from the chain.
#[derive(Debug, Clone)]
pub struct Redeem {
    pub id: u64,
    pub payout_sats: u64,
    pub script: ScriptBuf,
}

impl Shared {
    fn save(&self, st: &State) {
        let tmp = self.state_path.with_extension("tmp");
        if std::fs::write(&tmp, serde_json::to_vec_pretty(st).unwrap()).is_ok() {
            let _ = std::fs::rename(&tmp, &self.state_path);
        }
    }

    fn own_node(&self) -> &RpcClient {
        &self.nodes[0]
    }

    /// The reserve multisigs as this validator's node records them.
    pub fn view(&self) -> Result<View> {
        View::parse(&self.own_node().call("btcf_getReserve", json!([]))?)
    }

    /// Has the chain already recorded Bitcoin transaction `txid` (settlement, move or merge)?
    fn btc_tx_used(&self, txid: &Txid) -> Result<bool> {
        let v = self.own_node().call("btcf_getBitcoinTxStatus", json!([txid.to_string()]))?;
        v["used"].as_bool().ok_or_else(|| "btcf_getBitcoinTxStatus: used expected".into())
    }

    pub fn redeems(&self) -> Result<Vec<Redeem>> {
        let v = self.own_node().call("btcf_getRedeems", json!([]))?;
        v.as_array()
            .ok_or("btcf_getRedeems: array expected")?
            .iter()
            .map(|r| {
                Ok(Redeem {
                    id: r["id"].as_u64().ok_or("id")?,
                    payout_sats: r["payoutSats"].as_u64().ok_or("payoutSats")?,
                    script: ScriptBuf::from_bytes(hex_bytes(r["scriptPubkey"].as_str().ok_or("scriptPubkey")?)?),
                })
            })
            .collect()
    }

    fn withdrawal(&self, r: &Redeem) -> Withdrawal {
        Withdrawal {
            payout_sats: r.payout_sats,
            fee_sats: self.cfg.withdrawal_fee_sats,
            max_fee_sats: r.payout_sats,
            fee_rate: self.cfg.fee_rate_sat_vb,
            destination: r.script.clone(),
            memo: redeem_memo(r.id),
        }
    }

    /// The move of `utxos` to the reserve address of `target`: one output, their total minus
    /// the Bitcoin fee, then `memo` if any. Used for the reserve move (with its memo), merges
    /// (`target` = the same multisig) and sweeps of the multisigs the reserve left.
    fn sweep(&self, utxos: &[ReserveUtxo], target: &Federation, memo: Vec<u8>) -> Result<Withdrawal> {
        let total: u64 = utxos.iter().map(|u| u.txout.value.to_sat()).sum();
        Ok(Withdrawal {
            payout_sats: total,
            fee_sats: self.cfg.withdrawal_fee_sats,
            max_fee_sats: total,
            fee_rate: self.cfg.fee_rate_sat_vb,
            destination: target.reserve_script_pubkey().map_err(e)?,
            memo,
        })
    }

    /// The single reserve output of a move, merge or sweep `p` towards `target` is worth more
    /// than the fee of spending it, and its fee is within the uncommitted reserve, which the
    /// chain writes it off from: committed sats belong to pending redemptions.
    fn worth_it(&self, p: &Psbt, from: &Federation, target: &Federation, view: &View) -> Result<()> {
        let out = p.unsigned_tx.output[0].value.to_sat();
        let least = self.keep_min(target)?;
        if out < least {
            return Err(format!("its {out} sats output is under the {least} sats worth spending"));
        }
        let fee = self.fee(from, p.unsigned_tx.input.len(), &p.unsigned_tx.output)?;
        if fee > view.reserve_free {
            return Err(format!("its {fee} sats fee is over the {} sats not committed to redemptions", view.reserve_free));
        }
        Ok(())
    }

    /// Is nothing worth moving to `next`: no spendable output of the reserve's own in the
    /// custody, or a move that would leave less than the fee of spending its output? The custody
    /// then changes hands without a Bitcoin transaction (`AttestRotation` with no txid), and
    /// what the old multisig holds is moved on once that pays (`sweep_retired`).
    pub fn nothing_to_move(&self, view: &View, next: &Federation) -> Result<bool> {
        let utxos = self.spendable_utxos(view, &view.custody)?;
        let total: u64 = utxos.iter().map(|u| u.txout.value.to_sat()).sum();
        let out = |script: ScriptBuf| btcf_bitcoin::bitcoin::TxOut { value: btcf_bitcoin::bitcoin::Amount::ZERO, script_pubkey: script };
        let outputs = [out(next.reserve_script_pubkey().map_err(e)?), out(op_return(rotate_memo(&[0; 32]))?)];
        let fee = self.fee(&view.custody, utxos.len(), &outputs)?;
        Ok(utxos.is_empty() || total < fee.saturating_add(self.keep_min(next)?))
    }

    /// The miners' fee a reserve transaction of `fed` with `inputs` inputs and `outputs` pays.
    fn fee(&self, fed: &Federation, inputs: usize, outputs: &[btcf_bitcoin::bitcoin::TxOut]) -> Result<u64> {
        let weight = withdrawal::spend_weight(fed, inputs, outputs).map_err(e)?;
        Ok(withdrawal::fee_for(weight, self.cfg.withdrawal_fee_sats, self.cfg.fee_rate_sat_vb))
    }

    /// Why redemption `r` can never be paid by multisig `fed`, if so: a destination the bridges
    /// do not pay, or an amount that does not cover the fee of its smallest payment (one input,
    /// memo, change) plus a non-dust output. Every bridge reaches the same answer from the chain
    /// and the shared fee parameters.
    pub fn unpayable(&self, fed: &Federation, r: &Redeem) -> Result<Option<String>> {
        if !btcf_runtime::standard_destination(r.script.as_bytes()) {
            return Ok(Some("unsupported destination".into()));
        }
        let out = |script: ScriptBuf| btcf_bitcoin::bitcoin::TxOut { value: btcf_bitcoin::bitcoin::Amount::ZERO, script_pubkey: script };
        let memo = out(memo_script(r.id)?);
        let fee = self.fee(fed, 1, &[out(r.script.clone()), memo, out(fed.reserve_script_pubkey().map_err(e)?)])?;
        if r.payout_sats < fee.saturating_add(r.script.minimal_non_dust().to_sat()) {
            return Ok(Some(format!("{} sats do not cover the {fee} sats fee", r.payout_sats)));
        }
        Ok(None)
    }

    /// Why redemption `r` cannot be paid from the outputs `utxos` of `fed`, if its payment as
    /// built from them would pay more fee than the redemption is worth, or leave change the
    /// reserve could never spend: the extra inputs a payment needs, or a reserve left with one
    /// large output, make it unpayable as asked even though it covers the fee of the smallest
    /// payment. A reserve short of outputs for now (in flight, not yet confirmed) is a wait.
    /// So is a payment over the standard weight while no merge can bring the outputs down
    /// (`merge_blocked`).
    /// With the `anchor` of a version already signed, as the coordinator builds the next one.
    pub fn unpayable_from(&self, fed: &Federation, utxos: &[ReserveUtxo], r: &Redeem, merge_blocked: bool, anchor: Option<OutPoint>) -> Option<String> {
        let w = self.withdrawal(r);
        let built = match anchor {
            Some(a) => withdrawal::build_withdrawal_psbt_from(fed, utxos, &w, a),
            None => withdrawal::build_withdrawal_psbt(fed, utxos, &w),
        };
        let x = built.err()?.to_string();
        let refund = (x.starts_with("fee ") && !x.contains("below")) || x.starts_with("dust ") || (merge_blocked && x.contains(", over the standard"));
        refund.then_some(x)
    }

    /// Are `utxos` of the custody over the cap with no merge possible (one not worth it, or
    /// whose fee the uncommitted reserve cannot take)?
    fn merge_blocked(&self, view: &View, utxos: &[ReserveUtxo]) -> Result<bool> {
        let fed = &view.custody;
        let Some(set) = self.consolidation_set(fed, utxos)? else { return Ok(false) };
        let w = self.sweep(&set, fed, Vec::new())?;
        Ok(match withdrawal::build_withdrawal_psbt(fed, &set, &w) {
            Ok(p) => self.worth_it(&p, fed, fed, view).is_err(),
            Err(_) => true,
        })
    }

    /// The most outputs multisig `fed` may hold: what one standard payment (payout, memo, change:
    /// no heavier than three 34-byte outputs) can spend, or less if configured. Above it the
    /// bridges merge, so that any payment and the reserve move stay possible.
    pub fn utxo_cap(&self, fed: &Federation) -> Result<usize> {
        let auto = withdrawal::max_inputs(fed, 3).map_err(e)?;
        let cap = match self.cfg.max_reserve_utxos {
            0 => auto,
            c => auto.min(c as usize),
        };
        Ok(cap.max(2))
    }

    /// The outputs of `fed` worth spending: each at least the fee its input adds. Anyone can
    /// send dust to the reserve address; spending it would cost the reserve more than it brings.
    pub fn spendable(&self, fed: &Federation, utxos: Vec<ReserveUtxo>) -> Result<Vec<ReserveUtxo>> {
        let input_fee = withdrawal::input_fee(fed, self.cfg.fee_rate_sat_vb).map_err(e)?;
        Ok(utxos.into_iter().filter(|u| u.txout.value.to_sat() > input_fee).collect())
    }

    /// The reserve's own outputs among `utxos`: credited mints, and outputs of transactions the
    /// reserve signed (change, moves, merges, sweeps): one this bridge signed, one the chain
    /// recorded, or one whose first input spends a multisig the chain names. Anything else sent
    /// to a reserve address is not on the books: never spent, so that no one can make the
    /// reserve pay fees for it.
    pub fn known(&self, view: &View, utxos: Vec<ReserveUtxo>) -> Result<Vec<ReserveUtxo>> {
        let feds = view.federations();
        let mut out = Vec::new();
        for u in utxos {
            if !self.state.lock().unwrap().known.contains(&u.outpoint.to_string()) {
                let st = self.own_node().call("btcf_getDepositStatus", json!([u.outpoint.txid.to_string(), u.outpoint.vout]))?;
                let ours = st["credited"] == true || self.btc_tx_used(&u.outpoint.txid)? || {
                    // A reserve transaction spends federation outputs only: its first input says it.
                    let tx = self.btc.transaction(u.outpoint.txid).map_err(e)?;
                    match tx.input.first() {
                        Some(i) if !i.previous_output.is_null() => {
                            let prev = self.btc.transaction(i.previous_output.txid).map_err(e)?;
                            let txout = prev.output.get(i.previous_output.vout as usize).ok_or("missing previous output")?;
                            Self::spends_from(i, txout, &feds).is_ok()
                        }
                        _ => false,
                    }
                };
                if !ours {
                    continue;
                }
                let mut st = self.state.lock().unwrap();
                st.known.insert(u.outpoint.to_string());
                self.save(&st);
            }
            out.push(u);
        }
        Ok(out)
    }

    /// The least an output of the reserve at `fed` must hold: more than the fee of spending it,
    /// and not dust Bitcoin Core would refuse to relay.
    fn keep_min(&self, fed: &Federation) -> Result<u64> {
        let input_fee = withdrawal::input_fee(fed, self.cfg.fee_rate_sat_vb).map_err(e)?;
        Ok(input_fee.saturating_add(1).max(fed.reserve_script_pubkey().map_err(e)?.minimal_non_dust().to_sat()))
    }

    /// What one sweep of multisig `old` (one the reserve left) moves: its spendable outputs of
    /// the reserve's own, the largest first, as many as one standard transaction can spend.
    fn retired_set(&self, view: &View, old: &Federation) -> Result<Vec<ReserveUtxo>> {
        let mut utxos = self.spendable_utxos(view, old)?;
        utxos.sort_by_key(|u| (std::cmp::Reverse(u.txout.value), u.outpoint));
        utxos.truncate(withdrawal::max_inputs(old, 1).map_err(e)?);
        Ok(utxos)
    }

    /// The spendable outputs of `fed` that are the reserve's own (see [`Shared::spendable`],
    /// [`Shared::known`]).
    pub fn spendable_utxos(&self, view: &View, fed: &Federation) -> Result<Vec<ReserveUtxo>> {
        let (_, utxos) = self.reserve_utxos(fed)?;
        let utxos = self.spendable(fed, utxos)?;
        self.known(view, utxos)
    }

    /// The merge due for `utxos` of `fed`, if they are over the cap: the `cap` smallest, or the
    /// `cap` largest when the smallest do not cover the merge's fee and an output worth spending.
    fn consolidation_set(&self, fed: &Federation, utxos: &[ReserveUtxo]) -> Result<Option<Vec<ReserveUtxo>>> {
        let cap = self.utxo_cap(fed)?;
        if utxos.len() <= cap {
            return Ok(None);
        }
        let mut ordered = utxos.to_vec();
        ordered.sort_by_key(|u| (u.txout.value, u.outpoint));
        let reserve = fed.reserve_script_pubkey().map_err(e)?;
        let need = self
            .fee(fed, cap, &[btcf_bitcoin::bitcoin::TxOut { value: btcf_bitcoin::bitcoin::Amount::ZERO, script_pubkey: reserve.clone() }])?
            .saturating_add(self.keep_min(fed)?);
        let total = |set: &[ReserveUtxo]| set.iter().map(|u| u.txout.value.to_sat()).sum::<u64>();
        match total(&ordered[..cap]) >= need {
            true => Ok(Some(ordered[..cap].to_vec())),
            false => Ok(Some(ordered[ordered.len() - cap..].to_vec())),
        }
    }

    /// The UTXOs of multisig `fed`'s reserve address as this bridge's Bitcoin node sees them
    /// (confirmed only). Mints pay that address; per-recipient addresses are not used.
    pub fn reserve_utxos(&self, fed: &Federation) -> Result<(u64, Vec<ReserveUtxo>)> {
        let scripts = BTreeMap::from([(fed.reserve_script_pubkey().map_err(e)?, [0u8; 32])]);
        let list: Vec<ScriptBuf> = scripts.keys().cloned().collect();
        // One UTXO-set scan at a time per Bitcoin node: retry while another one runs.
        let mut tries = 0;
        let proof = loop {
            match self.btc.proof_of_reserves(&list) {
                Ok(p) => break p,
                Err(x) if tries < 50 && x.to_string().contains("in progress") => {
                    tries += 1;
                    thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(x) => return Err(x.to_string()),
            }
        };
        let utxos = proof
            .utxos
            .into_iter()
            .map(|(outpoint, txout)| {
                let recipient = scripts[&txout.script_pubkey];
                ReserveUtxo { outpoint, txout, recipient }
            })
            .collect();
        Ok((proof.height, utxos))
    }

    /// Signs and sends one instruction with this validator's key.
    fn submit(&self, i: solana_instruction::Instruction) -> Result<String> {
        let node = self.own_node();
        let blockhash = node.latest_blockhash()?;
        let me = self.validator.pubkey();
        let tx = match &self.validator_pq {
            Some(pq) => btcf_runtime::pq::sign_transaction(&[i], &[&self.validator], &[(&me, pq)], blockhash),
            None => Transaction::new_signed_with_payer(&[i], Some(&me), &[&self.validator], blockhash),
        };
        node.send(&tx).map(|s| s.to_string())
    }

    /// May this bridge sign `tx` as a version of payment `key`? Records it if so.
    ///
    /// Every version spends the anchor (the first input of the first one), so they exclude each
    /// other on Bitcoin. A version without the anchor is signed only once the anchor is spent by
    /// something else (the reserve move, another payment) and no version signed so far is known
    /// to Bitcoin. The coordinator builds later versions with the anchor first
    /// (`build_withdrawal_psbt_from`): a bridge that first signs one of those records the same
    /// anchor as the bridges that signed the earlier ones.
    fn may_sign(&self, key: &str, tx: &BtcTransaction) -> Result<()> {
        let txid = tx.compute_txid().to_string();
        let inputs: Vec<String> = tx.input.iter().map(|i| i.previous_output.to_string()).collect();
        let mut v = self.state.lock().unwrap().versions.get(key).cloned().unwrap_or_default();
        if v.txids.contains(&txid) {
            return Ok(());
        }
        if !v.anchor.is_empty() && !inputs.contains(&v.anchor) {
            let (anchor_txid, vout) = v.anchor.split_once(':').ok_or("anchor")?;
            // Confirmed spends only: a spend still in the mempool can be replaced or dropped,
            // and a version held back by whoever gathered its signatures could then confirm.
            let unspent = self.btc.call("gettxout", json!([anchor_txid, vout.parse::<u32>().map_err(e)?, false])).map_err(e)?;
            if !unspent.is_null() {
                return Err(format!("{key}: a signed version still spends {}; not signing one without it", v.anchor));
            }
            for t in &v.txids {
                if self.btc.call("getrawtransaction", json!([t, true])).is_ok() {
                    return Err(format!("{key}: version {t} is already on Bitcoin"));
                }
            }
            v = Versions::default();
        }
        if v.anchor.is_empty() {
            v.anchor = inputs.first().cloned().ok_or("a payment without inputs")?;
        }
        v.txids.push(txid.clone());
        let mut st = self.state.lock().unwrap();
        // Its outputs are the reserve's if it confirms, whatever the chain names by then.
        st.known.extend((0..tx.output.len()).map(|i| format!("{txid}:{i}")));
        st.versions.insert(key.to_owned(), v);
        self.save(&st);
        Ok(())
    }

    /// The anchor of payment `key`, if this bridge signed a version and the anchor is still one of
    /// `utxos`: the next version must spend it too (`build_withdrawal_psbt_from`), or `may_sign`
    /// refuses it.
    fn anchor(&self, key: &str, utxos: &[ReserveUtxo]) -> Option<OutPoint> {
        let v = self.state.lock().unwrap().versions.get(key).map(|v| v.anchor.clone())?;
        let anchor = OutPoint::from_str(&v).ok()?;
        utxos.iter().any(|u| u.outpoint == anchor).then_some(anchor)
    }

    /// Could a version of payment `key` this bridge signed still confirm? Yes while one is known
    /// to Bitcoin, or while their anchor is unspent (another bridge may hold enough signatures).
    fn may_still_pay(&self, key: &str) -> Result<bool> {
        let Some(v) = self.state.lock().unwrap().versions.get(key).cloned() else { return Ok(false) };
        if v.txids.iter().any(|t| self.btc.call("getrawtransaction", json!([t, true])).is_ok()) {
            return Ok(true);
        }
        let (txid, vout) = v.anchor.split_once(':').ok_or("anchor")?;
        // Unconfirmed spends do not count (see `may_sign`).
        let unspent = self.btc.call("gettxout", json!([txid, vout.parse::<u32>().map_err(e)?, false])).map_err(e)?;
        Ok(!unspent.is_null())
    }

    /// The versions of payment `key` signed so far.
    fn signed(&self, key: &str) -> Vec<String> {
        self.state.lock().unwrap().versions.get(key).map(|v| v.txids.clone()).unwrap_or_default()
    }

    /// Co-signs the withdrawal of redemption `id` if it is exactly the one this bridge would build.
    /// (During a move too: the coordinator pays redemptions first when the move's fee is over the
    /// uncommitted reserve, see `Bridge::rotate`.)
    pub fn cosign(&self, id: u64, psbt: &str) -> Result<String> {
        let view = self.view()?;
        let r = self.redeems()?.into_iter().find(|r| r.id == id).ok_or("unknown or already settled redemption")?;
        if self.paid_seen.lock().unwrap().contains(&id) {
            return Err(format!("redemption {id} was paid in a recent block; its settlement is being attested"));
        }
        if let Some(why) = self.unpayable(&view.custody, &r)? {
            return Err(format!("redemption {id} is to be refunded: {why}"));
        }
        let mut p = unb64(psbt)?;
        let utxos = self.spendable_utxos(&view, &view.custody)?;
        let w = self.withdrawal(&r);
        withdrawal::verify_withdrawal_psbt(&p, &view.custody, &utxos, &w).map_err(e)?;
        self.may_sign(&format!("redeem:{id}"), &p.unsigned_tx)?;
        withdrawal::sign_partial(&mut p, &view.custody, &utxos, &w, &self.bitcoin_key).map_err(e)?;
        Ok(b64(&p))
    }

    /// Co-signs the move of the reserve to the multisig `target` (its hash) if it is exactly the
    /// one this bridge would build: every UTXO of the current multisig, one output to the target.
    pub fn cosign_rotation(&self, target: &str, psbt: &str) -> Result<String> {
        let view = self.view()?;
        let next = match &view.target {
            Some((fed, hash)) if hash == target => fed.clone(),
            _ => return Err("no reserve move towards this multisig is due".into()),
        };
        let mut p = unb64(psbt)?;
        let utxos = self.spendable_utxos(&view, &view.custody)?;
        let w = self.sweep(&utxos, &next, rotate_memo(&hash32(target)?))?;
        withdrawal::verify_withdrawal_psbt(&p, &view.custody, &utxos, &w).map_err(e)?;
        self.worth_it(&p, &view.custody, &next, &view)?;
        self.may_sign(&format!("rotation:{target}"), &p.unsigned_tx)?;
        withdrawal::sign_partial(&mut p, &view.custody, &utxos, &w, &self.bitcoin_key).map_err(e)?;
        Ok(b64(&p))
    }

    /// Co-signs a merge of the current multisig's outputs if one is due in this bridge's view:
    /// exactly `cap` of its confirmed outputs into one output of the same multisig. Any choice
    /// of outputs is accepted (the coordinator may see a deposit this bridge does not yet), but
    /// only while the multisig is over the cap, so that merges cannot drain the reserve in fees.
    pub fn cosign_consolidation(&self, psbt: &str) -> Result<String> {
        let view = self.view()?;
        let fed = &view.custody;
        let utxos = self.spendable_utxos(&view, fed)?;
        let cap = self.utxo_cap(fed)?;
        if utxos.len() <= cap {
            return Err(format!("{} reserve outputs, not over {cap}: no merge is due", utxos.len()));
        }
        let mut p = unb64(psbt)?;
        let wanted: BTreeSet<OutPoint> = p.unsigned_tx.input.iter().map(|i| i.previous_output).collect();
        let set: Vec<ReserveUtxo> = utxos.into_iter().filter(|u| wanted.contains(&u.outpoint)).collect();
        if set.len() != cap || wanted.len() != cap {
            return Err(format!("a merge spends exactly {cap} known reserve outputs"));
        }
        let w = self.sweep(&set, fed, Vec::new())?;
        withdrawal::verify_withdrawal_psbt(&p, fed, &set, &w).map_err(e)?;
        self.worth_it(&p, fed, fed, &view)?;
        let first = wanted.iter().next().map(OutPoint::to_string).unwrap_or_default();
        self.may_sign(&format!("consolidation:{first}"), &p.unsigned_tx)?;
        withdrawal::sign_partial(&mut p, fed, &set, &w, &self.bitcoin_key).map_err(e)?;
        Ok(b64(&p))
    }

    /// Co-signs, as a holder of a multisig the reserve left, the move of everything of the
    /// reserve's own it still holds (a mint sent to the old address, change of a payment that
    /// confirmed after the move) to where the reserve is now going, if it is exactly the one this
    /// bridge would build.
    pub fn cosign_retired(&self, psbt: &str) -> Result<String> {
        let view = self.view()?;
        let mut p = unb64(psbt)?;
        let script = p.inputs.first().and_then(|i| i.witness_utxo.as_ref()).map(|o| o.script_pubkey.clone()).ok_or("no input")?;
        let old = view
            .retired
            .iter()
            .find(|f| f.reserve_script_pubkey().is_ok_and(|s| s == script))
            .ok_or("not an output of a multisig the reserve left")?;
        let utxos = self.retired_set(&view, old)?;
        let w = self.sweep(&utxos, view.destination(), Vec::new())?;
        withdrawal::verify_withdrawal_psbt(&p, old, &utxos, &w).map_err(e)?;
        self.worth_it(&p, old, view.destination(), &view)?;
        self.may_sign(&retired_key(&utxos), &p.unsigned_tx)?;
        withdrawal::sign_partial(&mut p, old, &utxos, &w, &self.bitcoin_key).map_err(e)?;
        Ok(b64(&p))
    }

    fn confirmations(&self, txid: &Txid) -> Result<u64> {
        let info = self.btc.call("getrawtransaction", json!([txid.to_string(), true])).map_err(e)?;
        Ok(info["confirmations"].as_u64().unwrap_or(0))
    }

    /// `input`, spending `prev`, is a spend of a federation output of one of `feds`: the output
    /// is that federation's P2TR script, and the witness reveals its leaf with its control block.
    fn spends_from(input: &btcf_bitcoin::bitcoin::TxIn, prev: &btcf_bitcoin::bitcoin::TxOut, feds: &[&Federation]) -> Result<()> {
        // A federation leaf starts with a 32-byte push of the recipient.
        let leaf = input.witness.taproot_leaf_script().ok_or("input not a script-path spend")?;
        let control = input.witness.taproot_control_block().ok_or("input not a script-path spend")?;
        let bytes = leaf.script.as_bytes();
        if leaf.version != btcf_bitcoin::bitcoin::taproot::LeafVersion::TapScript || bytes.len() < 33 || bytes[0] != 32 {
            return Err("input not from a federation script".into());
        }
        let recipient: [u8; 32] = bytes[1..33].try_into().unwrap();
        for fed in feds {
            if fed.leaf(recipient).map_err(e)?.as_bytes() == bytes
                && prev.script_pubkey == fed.script_pubkey(recipient).map_err(e)?
                && control == fed.control_block(recipient).map_err(e)?.serialize().as_slice()
            {
                return Ok(());
            }
        }
        Err("input not from a federation script".into())
    }

    /// Every input of `tx` spends a federation output of one of `feds`. Returns their total.
    fn reserve_inputs(&self, tx: &BtcTransaction, feds: &[&Federation]) -> Result<u64> {
        let mut spent = 0u64;
        for input in &tx.input {
            let prev = self.btc.transaction(input.previous_output.txid).map_err(e)?;
            let txout = prev.output.get(input.previous_output.vout as usize).ok_or("missing previous output")?;
            Self::spends_from(input, txout, feds)?;
            spent = spent.checked_add(txout.value.to_sat()).ok_or("overflow")?;
        }
        Ok(spent)
    }

    /// Confirmed with enough confirmations, and not yet recorded by the chain for anything.
    fn fresh_and_confirmed(&self, txid: &Txid) -> Result<BtcTransaction> {
        if self.btc_tx_used(txid)? {
            return Err(ALREADY_USED.into());
        }
        let conf = self.confirmations(txid)?;
        if conf < self.cfg.confirmations {
            return Err(format!("{conf} confirmations"));
        }
        self.btc.transaction(*txid).map_err(e)
    }

    /// Checks on Bitcoin that `txid` is the payment of redemption `r`, and nothing else, from the
    /// reserve, with enough confirmations: as `build_withdrawal_psbt` makes it, the payout minus
    /// the fee of exactly this transaction to `r`'s script, then `r`'s memo, then at most change
    /// back to the paying multisig. The reserve loses exactly the redemption's sats: a payment of
    /// another redemption to the same script, a reserve move or a merge never passes.
    pub fn verify_payment(&self, view: &View, r: &Redeem, txid: &Txid) -> Result<()> {
        let tx = self.fresh_and_confirmed(txid)?;
        let [payout, memo, change @ ..] = &tx.output[..] else { return Err("not a redemption payment".into()) };
        if payout.script_pubkey != r.script || memo.script_pubkey != memo_script(r.id)? || memo.value.to_sat() != 0 || change.len() > 1 {
            return Err("not the payment of this redemption".into());
        }
        // Paid by the current multisig, or by the previous one just before the reserve moved.
        for fed in std::iter::once(&view.custody).chain(&view.retired) {
            let reserve = fed.reserve_script_pubkey().map_err(e)?;
            if change.iter().any(|c| c.script_pubkey != reserve) {
                continue;
            }
            let Ok(spent) = self.reserve_inputs(&tx, &[fed]) else { continue };
            let back: u64 = change.iter().map(|c| c.value.to_sat()).sum();
            let fee = self.fee(fed, tx.input.len(), &tx.output)?;
            if spent.checked_sub(back) != Some(r.payout_sats) || payout.value.to_sat() != r.payout_sats.saturating_sub(fee) {
                return Err(format!("pays {} sats out of {} for a {} sats redemption (fee {fee})", payout.value.to_sat(), spent.saturating_sub(back), r.payout_sats));
            }
            return Ok(());
        }
        Err("not paid from the reserve".into())
    }

    /// Checks on Bitcoin that `txid` moves outputs of the current multisig, and nothing else,
    /// into one output paying `target`'s reserve followed by the move's memo (`rotate_memo`),
    /// with enough confirmations. Returns the miners' fee. Only the move carries that memo: a
    /// merge or a sweep of a multisig the reserve left (one output, no memo) or a payment (its
    /// own memo) never passes, even when the same multisigs alternate. The bridges only sign a
    /// move of every output they see (`cosign_rotation`); what reaches the old address
    /// afterwards, or what an earlier version of the move left, is swept later
    /// (`sweep_retired`); dust not worth its fee stays there.
    pub fn verify_rotation(&self, view: &View, target: &Federation, txid: &Txid) -> Result<u64> {
        let tx = self.fresh_and_confirmed(txid)?;
        let to = target.reserve_script_pubkey().map_err(e)?;
        let [out, memo] = &tx.output[..] else { return Err("a reserve move has one output and its memo".into()) };
        let hash = view.target.as_ref().map(|(_, h)| hash32(h)).transpose()?.ok_or("no move under way")?;
        if out.script_pubkey != to || memo.script_pubkey != op_return(rotate_memo(&hash))? || memo.value.to_sat() != 0 {
            return Err("not the move to the new multisig".into());
        }
        let spent = self.reserve_inputs(&tx, &[&view.custody])?;
        let fee = spent.checked_sub(out.value.to_sat()).ok_or("creates money")?;
        let expected = self.fee(&view.custody, tx.input.len(), &tx.output)?;
        if fee != expected {
            return Err(format!("fee {fee} sats, expected {expected}"));
        }
        Ok(fee)
    }

    /// Checks on Bitcoin that `txid` merges outputs of one multisig, and nothing else, into one
    /// output, not yet accounted for, with enough confirmations: outputs of the current multisig
    /// (at least two) into one of its own, or outputs of a multisig the reserve left into the
    /// current one or the move's target (`sweep_retired`), or into one of its own (a merge
    /// confirmed just before the move). Returns the miners' fee.
    ///
    /// Also a reserve move towards a multisig governance abandoned before the move was attested
    /// (`SetValidators`): its fee left the reserve all the same, and its output, at a multisig the
    /// reserve left, is swept on. And a sweep whose destination the chain stopped naming as the
    /// custody or target meanwhile (another move): any multisig the chain names will do.
    pub fn verify_consolidation(&self, view: &View, txid: &Txid) -> Result<u64> {
        let tx = self.fresh_and_confirmed(txid)?;
        let named: Vec<ScriptBuf> = view.federations().iter().map(|f| f.reserve_script_pubkey().map_err(e)).collect::<Result<_>>()?;
        let (out, abandoned) = match &tx.output[..] {
            [out] => (out, false),
            [out, memo] => {
                // Only towards a multisig the reserve left whose hash the move's memo names.
                let ok = view.retired.iter().zip(&view.retired_hashes).any(|(f, h)| {
                    hash32(h).is_ok_and(|h| op_return(rotate_memo(&h)).is_ok_and(|m| m == memo.script_pubkey))
                        && f.reserve_script_pubkey().is_ok_and(|s| s == out.script_pubkey)
                });
                if !ok || memo.value.to_sat() != 0 {
                    return Err("not a merge of reserve outputs".into());
                }
                (out, true)
            }
            _ => return Err("a merge has exactly one output".into()),
        };
        for (i, fed) in std::iter::once(&view.custody).chain(&view.retired).enumerate() {
            let own = fed.reserve_script_pubkey().map_err(e)?;
            // A merge (two outputs at least) within `fed`; a sweep (which may have one input) of a
            // multisig the reserve left to another one the chain names; an abandoned move.
            let merge = !abandoned && out.script_pubkey == own && tx.input.len() >= 2;
            let sweep = !abandoned && i > 0 && out.script_pubkey != own && named.contains(&out.script_pubkey);
            if !merge && !sweep && !(abandoned && out.script_pubkey != own) {
                continue;
            }
            let Ok(spent) = self.reserve_inputs(&tx, &[fed]) else { continue };
            let fee = spent.checked_sub(out.value.to_sat()).ok_or("creates money")?;
            let expected = self.fee(fed, tx.input.len(), &tx.output)?;
            if fee != expected {
                return Err(format!("fee {fee} sats, expected {expected}"));
            }
            return Ok(fee);
        }
        Err("not a merge of reserve outputs".into())
    }
}

/// A Bitcoin transaction the chain already recorded: never attested again.
const ALREADY_USED: &str = "already recorded on chain";
impl Bridge {
    /// `dir`: this validator's directory (`identity.json`, `bitcoin.key`; bridge state goes in
    /// `dir/bridge/`). `nodes[0]` is the validator's own node. `peers`: the other bridges.
    /// The validator may be a candidate: it checks blocks and gives its key, then signs once seated.
    pub fn new(cfg: BridgeConfig, dir: &Path, btc: BitcoinRpc, nodes: Vec<RpcClient>, peers: Vec<RpcClient>) -> Result<Self> {
        let validator = btcf_node::keyfile::read(&dir.join("identity.json"))?;
        let validator_pq = btcf_node::keyfile::read_pq(&dir.join("identity.json"))?;
        let bitcoin_key = read_bitcoin_key(&dir.join("bitcoin.key"))?;
        cfg.network()?;
        let state_dir = dir.join("bridge");
        std::fs::create_dir_all(&state_dir).map_err(e)?;
        let state_path = state_dir.join("state.json");
        let state = std::fs::read(&state_path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Ok(Self {
            shared: Arc::new(Shared { cfg, validator, validator_pq, bitcoin_key, btc, nodes, state_path, state: Mutex::new(state), paid_seen: Mutex::new(BTreeSet::new()) }),
            peers,
            dir: state_dir,
            watched: BTreeMap::new(),
            watcher: None,
            credited: BTreeSet::new(),
            ignored: BTreeSet::new(),
            steps: 0,
            reserve_seen: None,
            last_check: None,
            declared: false,
            scanned: BTreeMap::new(),
            scan_ok: false,
            unpayable_since: BTreeMap::new(),
            log: Vec::new(),
        })
    }

    /// Scans the Bitcoin blocks of the last `SCAN_BLOCKS` not scanned yet (again after a reorg),
    /// from the tip down to the first one already scanned under the same hash.
    fn scan(&mut self) -> Result<()> {
        let s = self.shared.clone();
        let tip = s.btc.height().map_err(e)?;
        let from = tip.saturating_sub(SCAN_BLOCKS - 1);
        // Fetched blocks join `scanned` only once the descent reached a known block: a failure
        // half way must not leave a gap below the tip that the next scan would skip over.
        let mut fetched = BTreeMap::new();
        for h in (from..=tip).rev() {
            let hash = s.btc.call("getblockhash", json!([h])).map_err(e)?.as_str().ok_or("getblockhash")?.to_owned();
            if self.scanned.get(&h).is_some_and(|b| b.hash == hash) {
                break;
            }
            let block = s.btc.call("getblock", json!([hash, 3])).map_err(e)?;
            fetched.insert(h, BlockScan::of(hash, &block));
        }
        self.scanned.retain(|h, _| (from..=tip).contains(h) && !fetched.contains_key(h));
        self.scanned.extend(fetched);
        Ok(())
    }

    /// Transactions of the scanned blocks paying redemption `id` (its memo).
    fn scanned_payments(&self, id: u64) -> BTreeSet<String> {
        self.scanned.values().flat_map(|b| &b.redeems).filter(|(i, _)| *i == id).map(|(_, t)| t.to_string()).collect()
    }

    /// Is there, in the scanned blocks, a transaction with redemption `id`'s memo that spends
    /// the reserve (anyone can write the memo; only the multisigs spend the reserve)?
    fn paid_recently(&self, view: &View, id: u64) -> bool {
        let feds = view.federations();
        self.scanned_payments(id).iter().any(|t| {
            let tx = Txid::from_str(t).ok().and_then(|t| self.shared.btc.transaction(t).ok());
            tx.is_some_and(|tx| self.shared.reserve_inputs(&tx, &feds).is_ok())
        })
    }

    /// Records which pending redemptions were paid in the scanned blocks, for `coordinate` and
    /// for `Shared::cosign`: a new coordinator, or one whose settlement attestation is still
    /// short of its quorum, must not pay the same redemption from other outputs.
    fn refresh_paid_seen(&self, view: &View) {
        let Ok(redeems) = self.shared.redeems() else { return };
        let seen = redeems.iter().map(|r| r.id).filter(|id| self.paid_recently(view, *id)).collect();
        *self.shared.paid_seen.lock().unwrap() = seen;
    }

    /// Transactions of the scanned blocks moving the reserve to the multisig of hash `target`.
    fn scanned_moves(&self, target: &[u8; 32]) -> BTreeSet<String> {
        self.scanned.values().flat_map(|b| &b.moves).filter(|(h, _)| h == target).map(|(_, t)| t.to_string()).collect()
    }

    /// Did one of the last `blocks` scanned blocks spend an output of `script`?
    fn recently_spent(&self, script: &ScriptBuf, blocks: u64) -> bool {
        self.scanned.values().rev().take(blocks as usize).any(|b| b.spent.contains(script))
    }

    fn note(&mut self, s: String) {
        let me = self.shared.validator.pubkey().to_string();
        eprintln!("bridge {}: {s}", &me[..8]);
        self.log.push(s);
    }

    /// One pass over Bitcoin and the chain. Errors of one part do not stop the others.
    pub fn step(&mut self) {
        if let Err(x) = self.duties() {
            self.note(format!("duties: {x}"));
        }
        self.scan_ok = match self.scan() {
            Ok(()) => true,
            Err(x) => {
                self.note(format!("Bitcoin block scan: {x}"));
                false
            }
        };
        let view = match self.shared.view() {
            Ok(v) => v,
            Err(x) => return self.note(format!("reserve: {x}")),
        };
        if self.scan_ok {
            self.refresh_paid_seen(&view);
        }
        if let Err(x) = self.deposits(&view) {
            self.note(format!("deposits: {x}"));
        }
        if view.coordinator() == Some(self.shared.validator.pubkey()) {
            // A merge that cannot be built or signed does not hold payments back.
            let merging = self.consolidate(&view).unwrap_or_else(|x| {
                self.note(format!("merge: {x}"));
                false
            });
            let r = if merging {
                Ok(())
            } else {
                // Nor does a sweep of a multisig the reserve left whose holders are gone. It runs
                // during a move too: moves can follow each other.
                if let Err(x) = self.sweep_retired(&view) {
                    self.note(format!("multisig the reserve left: {x}"));
                }
                match view.target.is_some() {
                    // A move whose fee the uncommitted reserve cannot take waits for the
                    // redemptions to be paid.
                    true => match self.rotate(&view) {
                        Ok(false) => self.coordinate(&view),
                        r => r.map(|_| ()),
                    },
                    false => self.coordinate(&view),
                }
            };
            if let Err(x) = r {
                self.note(format!("coordinator: {x}"));
            }
        }
        if let Err(x) = self.settlements(&view) {
            self.note(format!("settlements: {x}"));
        }
        if let Err(x) = self.rotations(&view) {
            self.note(format!("rotation: {x}"));
        }
        if let Err(x) = self.consolidations(&view) {
            self.note(format!("merge: {x}"));
        }
        if let Err(x) = self.refunds(&view) {
            self.note(format!("refunds: {x}"));
        }
        self.steps += 1;
        let seen = self.shared.btc.height().ok().map(|h| (h, view.reserve_total, view.target.as_ref().map(|(_, hash)| hash.clone())));
        if seen.is_none() || seen != self.reserve_seen || self.steps % RESCAN_EVERY == 0 {
            match self.check_reserve(&view) {
                Ok(()) => self.reserve_seen = seen,
                Err(x) => self.note(format!("reserve check: {x}")),
            }
        }
    }

    /// What no one else does for this validator: its probation. (Daily epochs close by themselves,
    /// at the first block after their end.)
    fn duties(&mut self) -> Result<()> {
        let s = self.shared.clone();
        let me = s.validator.pubkey();
        let ledger = s.own_node().call("btcf_getLedger", json!([]))?;
        let now = ledger["asOf"].as_i64().unwrap_or(0);
        let validators = s.own_node().call("btcf_getValidators", json!([]))?;
        let mine = validators.as_array().into_iter().flatten().find(|v| v["pubkey"].as_str() == Some(me.to_string().as_str()));
        let Some(since) = mine.and_then(|v| v["candidateSince"].as_i64()) else { return Ok(()) };
        let age = now - since;
        if (btcf_chain::OBSERVE_AFTER..btcf_chain::VOTE_AFTER).contains(&age) {
            if self.last_check.is_none_or(|t| now - t >= CHECK_EVERY_SECS) {
                self.last_check = Some(now);
                let hash = s.own_node().latest_blockhash()?.to_bytes();
                match s.submit(ix::check(&me, hash)) {
                    Ok(sig) => self.note(format!("probation check of the latest block: {sig}")),
                    Err(x) => self.note(format!("probation check refused: {x}")),
                }
            }
        } else if age >= btcf_chain::VOTE_AFTER && mine.is_some_and(|v| v["signingKey"].is_null()) && !self.declared {
            // A year of probation is over: give the Bitcoin key (refused below 95 % of 20 checks).
            let key = bitcoin_public(&s.bitcoin_key).to_bytes();
            let key: [u8; 33] = key.try_into().map_err(|_| "compressed Bitcoin key expected")?;
            match s.submit(ix::declare_signer(&me, key)) {
                Ok(sig) => {
                    self.declared = true;
                    self.note(format!("gave the Bitcoin key for the reserve multisig: {sig}"));
                }
                Err(x) => self.note(format!("Bitcoin key refused: {x}")),
            }
        }
        Ok(())
    }

    fn deposits(&mut self, view: &View) -> Result<()> {
        let s = self.shared.clone();
        // Mints pay the current reserve, or during a move the new one; a wallet that kept the
        // address of a multisig the reserve left still mints (that output is then moved on).
        let reserves = view.federations().iter().map(|f| f.reserve_script_pubkey().map_err(e)).collect::<Result<Vec<_>>>()?;
        let scripts: BTreeMap<ScriptBuf, [u8; 32]> = reserves.iter().map(|r| (r.clone(), [0u8; 32])).collect();
        if scripts != self.watched || self.watcher.is_none() {
            let mut h = Sha256::new();
            for k in scripts.keys() {
                h.update(k.as_bytes());
            }
            let name: String = h.finalize()[..8].iter().map(|b| format!("{b:02x}")).collect();
            let cfg = WatchConfig { confirmations: s.cfg.confirmations, minimum_sats: s.cfg.min_deposit_sats, scripts: scripts.clone(), start_height: s.cfg.start_height };
            self.watcher = None;
            self.watcher = Some(DepositWatcher::open(self.dir.join(format!("watcher-{name}.json")), cfg).map_err(e)?);
            self.watched = scripts;
        }
        let w = self.watcher.as_mut().unwrap();
        for ev in w.poll(&s.btc).map_err(e)? {
            if let Event::ReorgAlert(d) = ev {
                self.note(format!("REORG: deposit {} lost its confirmations after being reported", d.outpoint));
            }
        }
        let w = self.watcher.as_ref().unwrap();
        let confirmed: Vec<_> = w
            .deposits()
            .filter(|d| matches!(w.status(d.outpoint), Some(DepositStatus::Confirmed { .. })))
            .cloned()
            .collect();
        let me = s.validator.pubkey().to_string();
        let active = view.signers.iter().any(|(v, _)| *v == s.validator.pubkey());
        for d in confirmed {
            if self.credited.contains(&d.outpoint) || self.ignored.contains(&d.outpoint) || !active {
                continue;
            }
            let st = s.own_node().call("btcf_getDepositStatus", json!([d.outpoint.txid.to_string(), d.outpoint.vout]))?;
            if st["credited"] == true {
                // Final on the chain: never asked about again.
                self.credited.insert(d.outpoint);
                continue;
            }
            let recipient = Pubkey::new_from_array(d.recipient);
            let mine = st["attestations"].as_array().into_iter().flatten().any(|a| {
                a["sats"].as_u64() == Some(d.sats)
                    && a["recipient"].as_str() == Some(recipient.to_string().as_str())
                    && a["attesters"].as_array().into_iter().flatten().any(|k| k.as_str() == Some(me.as_str()))
            });
            if mine {
                continue;
            }
            let tx = s.btc.transaction(d.outpoint.txid).map_err(e)?;
            let paid = tx.output.get(d.outpoint.vout as usize).map(|o| o.script_pubkey.clone());
            let mint = paid.filter(|p| reserves.contains(p)).and_then(|p| btcf_bitcoin::parse_mint_message(&tx, &p));
            let matches = mint.is_some_and(|m| m.vout == d.outpoint.vout && m.sats == d.sats && m.recipient == d.recipient);
            if !matches {
                self.ignored.insert(d.outpoint);
                self.note(format!("ignore {}: the transaction is not collateral plus the existing account", d.outpoint));
                continue;
            }
            let txid = d.outpoint.txid.to_byte_array();
            match s.submit(ix::attest_deposit(&recipient, txid, d.outpoint.vout, d.sats, &s.validator.pubkey())) {
                Ok(sig) => self.note(format!("attested deposit {} ({} sats -> {recipient}): {sig}", d.outpoint, d.sats)),
                Err(x) => self.note(format!("attestation of {} refused: {x}", d.outpoint)),
            }
        }
        Ok(())
    }

    /// The last payment this coordinator broadcast is not in a block yet: the UTXO scan only sees
    /// confirmed spends, so building another transaction now could spend the same outputs.
    fn payment_in_flight(&self, pending: &BTreeSet<u64>) -> Result<bool> {
        let s = &self.shared;
        let st = s.state.lock().unwrap().clone();
        let mut txids: Vec<&String> = st.paid.iter().filter(|(id, _)| pending.contains(id)).map(|(_, t)| t).collect();
        txids.extend(st.rotated.values());
        txids.extend(st.consolidations.values());
        for txid in txids {
            // Unknown to the node (replaced, never relayed): nothing in flight. A new version
            // still spends the same anchor (`may_sign`), so it cannot pay twice.
            let Ok(info) = s.btc.call("getrawtransaction", json!([txid, true])) else { continue };
            if !info.is_null() && info["confirmations"].as_u64().unwrap_or(0) == 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Gathers co-signatures for `psbt` from the peers, combines, finalizes and broadcasts.
    fn gather(&mut self, method: &str, params: Value, psbt: Psbt, fed: &Federation, utxos: &[ReserveUtxo], w: &Withdrawal) -> Result<Txid> {
        let mut parts = vec![psbt];
        // Ask every peer, so that all bridges learn the transaction and can attest it.
        let peers = self.peers.clone();
        for p in &peers {
            let mut q = params.clone();
            q["psbt"] = json!(b64(&parts[0]));
            match p.call(method, q) {
                // A part that is not the same transaction with valid signatures is dropped, so
                // that one faulty bridge cannot block the payment.
                Ok(v) => match v.as_str().map(unb64) {
                    Some(Ok(part)) if withdrawal::verify_withdrawal_psbt(&part, fed, utxos, w).is_ok() => parts.push(part),
                    _ => self.note("peer returned an invalid PSBT".into()),
                },
                Err(x) => self.note(format!("peer refused to co-sign ({method}): {x}")),
            }
        }
        let signers: BTreeSet<_> = parts.iter().filter_map(|p| p.inputs.first()).flat_map(|i| i.tap_script_sigs.keys().map(|(k, _)| *k)).collect();
        let signed = signers.len();
        if signed < fed.threshold as usize {
            return Err(format!("{signed} of {} signatures", fed.threshold));
        }
        let combined = withdrawal::combine(&parts, fed, utxos, w).map_err(e)?;
        let tx = withdrawal::finalize(&combined, fed, utxos, w).map_err(e)?;
        self.shared.btc.broadcast(&tx).map_err(e)
    }

    /// Builds, gathers signatures for and broadcasts one withdrawal at a time.
    fn coordinate(&mut self, view: &View) -> Result<()> {
        let s = self.shared.clone();
        let redeems = s.redeems()?;
        let pending: BTreeSet<u64> = redeems.iter().map(|r| r.id).collect();
        if self.payment_in_flight(&pending)? {
            return Ok(());
        }
        // Redemptions this coordinator paid, as far as Bitcoin still knows the transaction: one
        // dropped from the mempool is built again (around the same anchor, see `may_sign`).
        let paid: BTreeSet<u64> = {
            let st = s.state.lock().unwrap().clone();
            st.paid.iter().filter(|(_, t)| s.btc.call("getrawtransaction", json!([t, true])).is_ok()).map(|(id, _)| *id).collect()
        };
        let seen = s.paid_seen.lock().unwrap().clone();
        let fed = &view.custody;
        let utxos = s.spendable_utxos(view, fed)?;
        // The oldest redemption that can be paid now: one that cannot (to be refunded, short of
        // reserve for now, refused by the co-signers) does not hold the others back. One paid in
        // a recent block waits for its settlement.
        for r in redeems.iter().filter(|r| !paid.contains(&r.id) && !seen.contains(&r.id)) {
            if s.unpayable(fed, r)?.is_some() {
                continue;
            }
            let w = s.withdrawal(r);
            let key = format!("redeem:{}", r.id);
            // A version signed before (and not broadcast, or replaced) keeps its anchor, this
            // bridge's or, if it signed none (a new coordinator), the one co-signers recorded.
            let anchor = match s.anchor(&key, &utxos) {
                Some(a) => Some(a),
                None => self.peer_anchor(&key, &utxos),
            };
            let built = match anchor {
                Some(anchor) => withdrawal::build_withdrawal_psbt_from(fed, &utxos, &w, anchor),
                None => withdrawal::build_withdrawal_psbt(fed, &utxos, &w),
            };
            let mut psbt = match built {
                Ok(p) => p,
                Err(x) => {
                    self.note(format!("redemption {} cannot be paid now: {x}", r.id));
                    continue;
                }
            };
            let fee = w.payout_sats - psbt.unsigned_tx.output[0].value.to_sat();
            if let Err(x) = s.may_sign(&key, &psbt.unsigned_tx) {
                self.note(x);
                continue;
            }
            // A coordinator outside the multisig (all holders gone) only gathers.
            if fed.keys.contains(&bitcoin_public(&s.bitcoin_key)) {
                withdrawal::sign_partial(&mut psbt, fed, &utxos, &w, &s.bitcoin_key).map_err(e)?;
            }
            let sent = match self.gather("bridge_cosign", json!({"id": r.id}), psbt, fed, &utxos, &w) {
                Ok(t) => t,
                Err(x) => {
                    self.note(format!("redemption {}: {x}", r.id));
                    continue;
                }
            };
            let mut st = s.state.lock().unwrap();
            st.paid.insert(r.id, sent.to_string());
            s.save(&st);
            drop(st);
            self.note(format!("redemption {} paid by bitcoin tx {sent} ({} sats, fee {fee})", r.id, w.payout_sats - fee));
            return Ok(());
        }
        Ok(())
    }

    /// The anchor most peers recorded for payment `key` (`bridge_status`) among `utxos`, if any
    /// (ties: the smallest outpoint): the version most co-signers can still sign.
    fn peer_anchor(&self, key: &str, utxos: &[ReserveUtxo]) -> Option<OutPoint> {
        let mut votes: BTreeMap<OutPoint, usize> = BTreeMap::new();
        for p in &self.peers {
            let Ok(v) = p.call("bridge_status", json!([])) else { continue };
            let Some(anchor) = v["state"]["versions"][key]["anchor"].as_str().and_then(|a| OutPoint::from_str(a).ok()) else { continue };
            if utxos.iter().any(|u| u.outpoint == anchor) {
                *votes.entry(anchor).or_default() += 1;
            }
        }
        let best = votes.values().copied().max()?;
        votes.into_iter().find(|(_, n)| *n == best).map(|(a, _)| a)
    }

    /// Attests the refund of every redemption that can never be paid (see `Shared::unpayable`).
    fn refunds(&mut self, view: &View) -> Result<()> {
        let s = self.shared.clone();
        if !view.signers.iter().any(|(v, _)| *v == s.validator.pubkey()) {
            return Ok(());
        }
        let redeems = s.redeems()?;
        if redeems.is_empty() {
            return Ok(());
        }
        let me = s.validator.pubkey().to_string();
        let att = s.own_node().call("btcf_getAttestations", json!([]))?;
        let mine: BTreeSet<u64> = att
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| a["kind"] == "refund" && a["attesters"].as_array().into_iter().flatten().any(|k| k.as_str() == Some(me.as_str())))
            .filter_map(|a| a["id"].as_u64())
            .collect();
        // Without the recent blocks, a payment signed by validators gone since may go unseen.
        if !self.scan_ok {
            return Ok(());
        }
        let height = s.btc.height().map_err(e)?;
        let pending: BTreeSet<u64> = redeems.iter().map(|r| r.id).collect();
        self.unpayable_since.retain(|id, _| pending.contains(id));
        // A payment built from the reserve's outputs is judged only on a settled view: no merge
        // due, none of this bridge's transactions in flight.
        let utxos = s.spendable_utxos(view, &view.custody)?;
        let blocked = s.merge_blocked(view, &utxos)?;
        let settled = (utxos.len() <= s.utxo_cap(&view.custody)? || blocked) && !self.payment_in_flight(&pending)?;
        for r in redeems.iter().filter(|r| !mine.contains(&r.id)) {
            let why = match s.unpayable(&view.custody, r)? {
                Some(why) => Some(why),
                None if settled => match s.unpayable_from(&view.custody, &utxos, r, blocked, s.anchor(&format!("redeem:{}", r.id), &utxos)) {
                    // Only once it held for `confirmations` blocks: a Bitcoin node a block behind
                    // may not see an output the others see.
                    Some(why) => {
                        let since = *self.unpayable_since.entry(r.id).or_insert(height);
                        (height >= since + s.cfg.confirmations).then_some(why)
                    }
                    None => {
                        self.unpayable_since.remove(&r.id);
                        None
                    }
                },
                None => {
                    // Not settled (a payment in flight, a merge due): the clock starts again.
                    self.unpayable_since.remove(&r.id);
                    None
                }
            };
            if let Some(why) = why {
                // A payment this bridge signed (or broadcast) before the reserve's multisig or
                // fee changed may still confirm, and one in a recent block may be on its way to
                // being attested (signed perhaps by validators gone since): never refund it too.
                if s.may_still_pay(&format!("redeem:{}", r.id))? || self.paid_recently(view, r.id) {
                    continue;
                }
                match s.submit(ix::attest_refund(r.id, &s.validator.pubkey())) {
                    Ok(sig) => self.note(format!("redemption {} cannot be paid ({why}): attested its refund: {sig}", r.id)),
                    Err(x) => self.note(format!("refund attestation refused: {x}")),
                }
            }
        }
        Ok(())
    }

    /// Merges the current multisig's outputs while it holds more than one standard transaction
    /// can spend. True while a merge is due or in flight: nothing else is built meanwhile.
    fn consolidate(&mut self, view: &View) -> Result<bool> {
        let s = self.shared.clone();
        let fed = &view.custody;
        let utxos = s.spendable_utxos(view, fed)?;
        let Some(set) = s.consolidation_set(fed, &utxos)? else { return Ok(false) };
        let pending: BTreeSet<u64> = s.redeems()?.iter().map(|r| r.id).collect();
        if self.payment_in_flight(&pending)? {
            return Ok(true);
        }
        let w = s.sweep(&set, fed, Vec::new())?;
        let mut psbt = withdrawal::build_withdrawal_psbt(fed, &set, &w).map_err(e)?;
        s.worth_it(&psbt, fed, fed, view).map_err(|x| format!("merge of {} reserve outputs waits: {x}", set.len()))?;
        let first = set.iter().map(|u| u.outpoint).min().map(|o| o.to_string()).unwrap_or_default();
        let key = format!("consolidation:{first}");
        s.may_sign(&key, &psbt.unsigned_tx)?;
        if fed.keys.contains(&bitcoin_public(&s.bitcoin_key)) {
            withdrawal::sign_partial(&mut psbt, fed, &set, &w, &s.bitcoin_key).map_err(e)?;
        }
        let fee = s.fee(fed, set.len(), &psbt.unsigned_tx.output)?;
        let sent = self
            .gather("bridge_consolidate", json!({}), psbt, fed, &set, &w)
            .map_err(|x| format!("merge of {} reserve outputs: {x}", set.len()))?;
        let mut st = s.state.lock().unwrap();
        st.consolidations.insert(key, sent.to_string());
        s.save(&st);
        drop(st);
        self.note(format!("{} of {} reserve outputs merged by bitcoin tx {sent} (fee {fee} sats)", set.len(), utxos.len()));
        Ok(true)
    }

    /// Moves what a multisig the reserve left still holds of the reserve's own to where the
    /// reserve is going (see `cosign_retired`): one multisig per step, most recent first. True if
    /// it broadcast such a move. Outputs whose move would not pay for itself stay where they are.
    fn sweep_retired(&mut self, view: &View) -> Result<bool> {
        let s = self.shared.clone();
        let mut due = None;
        for old in &view.retired {
            let utxos = s.retired_set(view, old)?;
            if utxos.is_empty() {
                continue;
            }
            let w = s.sweep(&utxos, view.destination(), Vec::new())?;
            let Ok(psbt) = withdrawal::build_withdrawal_psbt(old, &utxos, &w) else { continue };
            if s.worth_it(&psbt, old, view.destination(), view).is_ok() {
                due = Some((old, utxos, w, psbt));
                break;
            }
        }
        let Some((old, utxos, w, mut psbt)) = due else { return Ok(false) };
        let pending: BTreeSet<u64> = s.redeems()?.iter().map(|r| r.id).collect();
        if self.payment_in_flight(&pending)? {
            return Ok(false);
        }
        let key = retired_key(&utxos);
        s.may_sign(&key, &psbt.unsigned_tx)?;
        // Its holders sign; the coordinator may only gather.
        if old.keys.contains(&bitcoin_public(&s.bitcoin_key)) {
            withdrawal::sign_partial(&mut psbt, old, &utxos, &w, &s.bitcoin_key).map_err(e)?;
        }
        let fee = s.fee(old, utxos.len(), &psbt.unsigned_tx.output)?;
        let sent = self
            .gather("bridge_sweep_retired", json!({}), psbt, old, &utxos, &w)
            .map_err(|x| format!("sweep of {} outputs left on a multisig the reserve left: {x}", utxos.len()))?;
        let mut st = s.state.lock().unwrap();
        st.consolidations.insert(key, sent.to_string());
        s.save(&st);
        drop(st);
        self.note(format!("{} outputs left on a multisig the reserve left moved on by bitcoin tx {sent} (fee {fee} sats)", utxos.len()));
        Ok(true)
    }

    /// Attests merges (and sweeps of the previous multisig) once confirmed: the ones this bridge
    /// broadcast or signed, and the ones another validator attested.
    fn consolidations(&mut self, view: &View) -> Result<()> {
        let s = self.shared.clone();
        // Recorded on chain: no longer watched as in flight, nor remembered as signed.
        let st = s.state.lock().unwrap().clone();
        let merges = |k: &String| k.starts_with("consolidation:") || k.starts_with("retired:");
        let mut done = Vec::new();
        for (key, t) in &st.consolidations {
            if Txid::from_str(t).ok().map(|txid| s.btc_tx_used(&txid)).transpose()?.unwrap_or(true) {
                done.push(key.clone());
            }
        }
        for (key, v) in st.versions.iter().filter(|(k, _)| merges(k)) {
            let mut used = false;
            for t in v.txids.iter().filter_map(|t| Txid::from_str(t).ok()) {
                used |= s.btc_tx_used(&t)?;
            }
            // Recorded, or a version that can no longer confirm (its anchor spent by another).
            if used || !s.may_still_pay(key)? {
                done.push(key.clone());
            }
        }
        if !done.is_empty() {
            let mut st = s.state.lock().unwrap();
            for key in &done {
                st.consolidations.remove(key);
                st.versions.remove(key);
            }
            s.save(&st);
        }
        if !view.signers.iter().any(|(v, _)| *v == s.validator.pubkey()) {
            return Ok(());
        }
        let me = s.validator.pubkey().to_string();
        let st = s.state.lock().unwrap().clone();
        let mut candidates: BTreeSet<String> = st.consolidations.values().cloned().collect();
        // Versions this bridge only co-signed: most never reach Bitcoin, so failures stay quiet.
        let quiet: BTreeSet<String> = st.versions.iter().filter(|(k, _)| merges(k)).flat_map(|(_, v)| v.txids.iter().cloned()).collect();
        candidates.extend(quiet.iter().cloned());
        // Moves towards a multisig governance abandoned: their fee is written off as a merge's.
        let mut abandoned = BTreeSet::new();
        for h in view.retired_hashes.iter().filter_map(|h| hash32(h).ok()) {
            abandoned.extend(self.scanned_moves(&h));
        }
        candidates.extend(abandoned.iter().cloned());
        let quiet: BTreeSet<String> = quiet.union(&abandoned).cloned().collect();
        let mut attested_by_me = BTreeSet::new();
        let att = s.own_node().call("btcf_getAttestations", json!([]))?;
        for a in att.as_array().into_iter().flatten() {
            if a["kind"] == "consolidation" {
                let t = a["txid"].as_str().unwrap_or_default().to_owned();
                if a["attesters"].as_array().into_iter().flatten().any(|k| k.as_str() == Some(me.as_str())) {
                    attested_by_me.insert(t.clone());
                }
                candidates.insert(t);
            }
        }
        for t in candidates.difference(&attested_by_me) {
            let Ok(txid) = Txid::from_str(t) else { continue };
            match s.verify_consolidation(view, &txid) {
                Ok(fee) => match s.submit(ix::attest_consolidation(txid.to_byte_array(), fee, &s.validator.pubkey())) {
                    Ok(sig) => self.note(format!("attested the merge {txid}: {sig}")),
                    Err(x) => self.note(format!("merge attestation refused: {x}")),
                },
                Err(why) => {
                    if !why.ends_with("confirmations") && why != ALREADY_USED && !quiet.contains(t) {
                        self.note(format!("merge {txid} not attested: {why}"));
                    }
                }
            }
        }
        Ok(())
    }

    /// The active validators changed: moves the whole reserve to their multisig, signed by the
    /// current one, with the move's memo. Withdrawals wait until the chain records the move,
    /// unless its fee is over the uncommitted reserve: then false, and the redemptions are paid
    /// first (each payment takes as much off the books as off Bitcoin, so the fee stays covered
    /// by the uncommitted reserve once they are all paid or refunded).
    fn rotate(&mut self, view: &View) -> Result<bool> {
        let s = self.shared.clone();
        let Some((next, hash)) = &view.target else { return Ok(true) };
        let sent = s.state.lock().unwrap().rotated.get(hash).cloned();
        // Built again only if Bitcoin does not know it (evicted, never relayed): around the same
        // anchor, since the move spends every output.
        if sent.is_some_and(|t| s.btc.call("getrawtransaction", json!([t, true])).is_ok()) {
            return Ok(true);
        }
        let pending: BTreeSet<u64> = s.redeems()?.iter().map(|r| r.id).collect();
        if self.payment_in_flight(&pending)? {
            return Ok(true);
        }
        let fed = &view.custody;
        if s.nothing_to_move(view, next)? {
            // Each bridge attests the move without a Bitcoin transaction itself (`rotations`).
            return Ok(true);
        }
        let utxos = s.spendable_utxos(view, fed)?;
        let w = s.sweep(&utxos, next, rotate_memo(&hash32(hash)?))?;
        // A move that cannot be built or is not worth its fee yet does not hold payments back.
        let built = withdrawal::build_withdrawal_psbt(fed, &utxos, &w).map_err(e).and_then(|p| s.worth_it(&p, fed, next, view).map(|()| p));
        let mut psbt = match built {
            Ok(p) => p,
            Err(x) => {
                self.note(format!("reserve move waits; pending redemptions are paid meanwhile: {x}"));
                return Ok(false);
            }
        };
        let moved = psbt.unsigned_tx.output[0].value.to_sat();
        s.may_sign(&format!("rotation:{hash}"), &psbt.unsigned_tx)?;
        if fed.keys.contains(&bitcoin_public(&s.bitcoin_key)) {
            withdrawal::sign_partial(&mut psbt, fed, &utxos, &w, &s.bitcoin_key).map_err(e)?;
        }
        let sent = self
            .gather("bridge_rotate", json!({"target": hash}), psbt, fed, &utxos, &w)
            .map_err(|x| format!("reserve move: {x}"))?;
        let mut st = s.state.lock().unwrap();
        st.rotated.insert(hash.clone(), sent.to_string());
        s.save(&st);
        drop(st);
        self.note(format!(
            "reserve ({} sats) moved to the {}-of-{} multisig of the active validators by bitcoin tx {sent}",
            moved,
            next.threshold,
            next.keys.len()
        ));
        Ok(true)
    }

    fn settlements(&mut self, view: &View) -> Result<()> {
        let s = self.shared.clone();
        let redeems = s.redeems()?;
        let pending: BTreeSet<u64> = redeems.iter().map(|r| r.id).collect();
        {
            let mut st = s.state.lock().unwrap();
            if st.prune_redeems(&pending) {
                s.save(&st);
            }
        }
        if !view.signers.iter().any(|(v, _)| *v == s.validator.pubkey()) || redeems.is_empty() {
            return Ok(());
        }
        let att = s.own_node().call("btcf_getAttestations", json!([]))?;
        let me = s.validator.pubkey().to_string();
        let st = s.state.lock().unwrap().clone();
        for r in redeems {
            let mut candidates: BTreeSet<String> = BTreeSet::new();
            candidates.extend(s.signed(&format!("redeem:{}", r.id)));
            candidates.extend(st.paid.get(&r.id).cloned());
            // Payments in recent blocks, even ones only validators gone since then signed.
            candidates.extend(self.scanned_payments(r.id));
            let mut attested_by_me = BTreeSet::new();
            for a in att.as_array().into_iter().flatten() {
                if a["kind"] == "settle" && a["id"].as_u64() == Some(r.id) {
                    let t = a["txid"].as_str().unwrap_or_default().to_owned();
                    if a["attesters"].as_array().into_iter().flatten().any(|k| k.as_str() == Some(me.as_str())) {
                        attested_by_me.insert(t.clone());
                    }
                    candidates.insert(t);
                }
            }
            for t in candidates.difference(&attested_by_me) {
                let Ok(txid) = Txid::from_str(t) else { continue };
                match s.verify_payment(view, &r, &txid) {
                    Ok(()) => match s.submit(ix::attest_settle(r.id, txid.to_byte_array(), &s.validator.pubkey())) {
                        Ok(sig) => self.note(format!("attested payment of redemption {} by {txid}: {sig}", r.id)),
                        Err(x) => self.note(format!("payment attestation refused: {x}")),
                    },
                    Err(why) => {
                        if !why.ends_with("confirmations") && why != ALREADY_USED {
                            self.note(format!("payment {txid} of redemption {} not attested: {why}", r.id));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Attests the move of the reserve once it is confirmed on Bitcoin (or, if the reserve is
    /// empty, that there is nothing to move).
    fn rotations(&mut self, view: &View) -> Result<()> {
        let s = self.shared.clone();
        if view.target.is_none() {
            let mut st = s.state.lock().unwrap();
            if st.prune_rotations(None) {
                s.save(&st);
            }
            return Ok(());
        }
        let Some((next, hash)) = &view.target else { return Ok(()) };
        {
            let mut st = s.state.lock().unwrap();
            // Keep another hash only while its tx is still unconfirmed on Bitcoin, so payment_in_flight
            // sees it; once recorded on chain (or never broadcast), prune it.
            let before = (st.rotated.len(), st.versions.len());
            st.rotated.retain(|h, t| {
                h == hash
                    || Txid::from_str(t)
                        .ok()
                        .is_some_and(|id| s.btc_tx_used(&id).ok() == Some(false) && s.confirmations(&id).ok() == Some(0))
            });
            let remaining: BTreeSet<String> = st.rotated.keys().cloned().collect();
            st.versions.retain(|k, _| {
                k.strip_prefix("rotation:")
                    .is_none_or(|h| h == hash.as_str() || remaining.contains(h))
            });
            if (st.rotated.len(), st.versions.len()) != before {
                s.save(&st);
            }
        }
        if !view.signers.iter().any(|(v, _)| *v == s.validator.pubkey()) {
            return Ok(());
        }
        let target = hash32(hash)?;
        let att = s.own_node().call("btcf_getAttestations", json!([]))?;
        let me = s.validator.pubkey().to_string();
        let mut candidates: BTreeSet<String> = BTreeSet::new();
        let mut attested_by_me = BTreeSet::new();
        candidates.extend(s.signed(&format!("rotation:{hash}")));
        candidates.extend(s.state.lock().unwrap().rotated.get(hash).cloned());
        for a in att.as_array().into_iter().flatten() {
            if a["kind"] == "rotation" && a["target"].as_str() == Some(hash.as_str()) {
                let t = a["txid"].as_str().unwrap_or_default().to_owned();
                if a["attesters"].as_array().into_iter().flatten().any(|k| k.as_str() == Some(me.as_str())) {
                    attested_by_me.insert(t.clone());
                }
                candidates.insert(t);
            }
        }
        // Every bridge sees a move in a block as soon as it is mined, signer or not.
        candidates.extend(self.scanned_moves(&target));
        let zero = "0".repeat(64);
        candidates.remove(&zero);
        // A move known to Bitcoin, or a recent spend of the custody, empties the custody before
        // the move can be attested (it needs `confirmations`): never take that emptiness for
        // nothing to move, or the move's fee would never be written off.
        let moving = !self.scan_ok
            || candidates.iter().any(|t| {
                // Known to Bitcoin and spending the custody (anyone can write a move's memo).
                let tx = Txid::from_str(t).ok().and_then(|t| s.btc.transaction(t).ok());
                tx.is_some_and(|tx| s.reserve_inputs(&tx, &[&view.custody]).is_ok())
            })
            || self.recently_spent(&view.custody.reserve_script_pubkey().map_err(e)?, s.cfg.confirmations + 1)
            // A sweep of a multisig the reserve left, mined or not, pays the custody: its source
            // may fall off the retired list if the custody changes hands now, before the sweep
            // can be attested.
            || {
                let pending: BTreeSet<u64> = s.redeems()?.iter().map(|r| r.id).collect();
                self.payment_in_flight(&pending)?
                    || view.retired.iter().any(|old| old.reserve_script_pubkey().is_ok_and(|sc| self.recently_spent(&sc, s.cfg.confirmations + 1)))
            };
        // Dust not worth its fee does not count: moving it would cost more than it brings.
        if !moving && !attested_by_me.contains(&zero) && s.nothing_to_move(view, next)? {
            match s.submit(ix::attest_rotation([0; 32], 0, target, &s.validator.pubkey())) {
                Ok(sig) => self.note(format!("attested that the reserve, with nothing worth moving, now belongs to the new multisig: {sig}")),
                Err(x) => self.note(format!("empty reserve move refused: {x}")),
            }
            return Ok(());
        }
        for t in candidates.difference(&attested_by_me) {
            let Ok(txid) = Txid::from_str(t) else { continue };
            match s.verify_rotation(view, next, &txid) {
                Ok(fee) => match s.submit(ix::attest_rotation(txid.to_byte_array(), fee, target, &s.validator.pubkey())) {
                    Ok(sig) => self.note(format!("attested the reserve move {txid}: {sig}")),
                    Err(x) => self.note(format!("reserve move attestation refused: {x}")),
                },
                Err(why) => {
                    if !why.ends_with("confirmations") && why != ALREADY_USED {
                        self.note(format!("reserve move {txid} not attested: {why}"));
                    }
                }
            }
        }
        Ok(())
    }

    fn check_reserve(&mut self, view: &View) -> Result<()> {
        let s = self.shared.clone();
        // The reserve's own outputs, wherever they are: what else reached its addresses is not on
        // the books.
        let mut height = 0;
        let mut bitcoin_sats = 0u64;
        for fed in view.federations() {
            let (h, utxos) = s.reserve_utxos(fed)?;
            height = height.max(h);
            bitcoin_sats += s.known(view, utxos)?.iter().map(|u| u.txout.value.to_sat()).sum::<u64>();
        }
        let ledger = s.own_node().call("btcf_getLedger", json!([]))?;
        let check = ReserveCheck { bitcoin_height: height, bitcoin_sats, ledger_sats: ledger["reserveTotal"].as_u64().unwrap_or(0) };
        let mut st = s.state.lock().unwrap();
        if st.reserve.as_ref() != Some(&check) {
            st.reserve = Some(check);
            s.save(&st);
        }
        Ok(())
    }

    /// Serves `bridge_cosign`, `bridge_rotate`, `bridge_consolidate`, `bridge_sweep_retired` and `bridge_status` (JSON-RPC over HTTP) to the other bridges.
    pub fn serve(&self, listener: TcpListener) -> Result<SocketAddr> {
        let addr = listener.local_addr().map_err(e)?;
        let server = tiny_http::Server::from_listener(listener, None).map_err(e)?;
        let s = self.shared.clone();
        thread::Builder::new()
            .name(format!("bridge-{}", &s.validator.pubkey().to_string()[..8]))
            .spawn(move || {
                for mut req in server.incoming_requests() {
                    let mut body = String::new();
                    let _ = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 1 << 20), &mut body);
                    let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                    let params = &v["params"];
                    let result = match v["method"].as_str() {
                        Some("bridge_cosign") => match (params["id"].as_u64(), params["psbt"].as_str()) {
                            (Some(id), Some(p)) => s.cosign(id, p).map(Value::from),
                            _ => Err("expected {id, psbt}".into()),
                        },
                        Some("bridge_rotate") => match (params["target"].as_str(), params["psbt"].as_str()) {
                            (Some(t), Some(p)) => s.cosign_rotation(t, p).map(Value::from),
                            _ => Err("expected {target, psbt}".into()),
                        },
                        Some("bridge_consolidate") => match params["psbt"].as_str() {
                            Some(p) => s.cosign_consolidation(p).map(Value::from),
                            _ => Err("expected {psbt}".into()),
                        },
                        Some("bridge_sweep_retired") => match params["psbt"].as_str() {
                            Some(p) => s.cosign_retired(p).map(Value::from),
                            _ => Err("expected {psbt}".into()),
                        },
                        Some("bridge_status") => {
                            let st = s.state.lock().unwrap().clone();
                            Ok(json!({"validator": s.validator.pubkey().to_string(),
                                      "bitcoinKey": bitcoin_public(&s.bitcoin_key).to_string(), "state": st}))
                        }
                        _ => Err("unknown method".into()),
                    };
                    let out = match result {
                        Ok(r) => json!({"jsonrpc": "2.0", "id": v["id"], "result": r}),
                        Err(x) => json!({"jsonrpc": "2.0", "id": v["id"], "error": {"code": -32000, "message": x}}),
                    };
                    let _ = req.respond(tiny_http::Response::from_string(out.to_string()));
                }
            })
            .map_err(e)?;
        Ok(addr)
    }
}

/// Creates the federation's Bitcoin keys for a local network created by `btcf-node genesis`:
/// `dir/vN/bitcoin.key`, records them in `dir/genesis.json` (the first reserve multisig) and
/// writes `dir/bridge.json` (network, confirmations, fees). Threshold = the federation quorum.
pub fn init(dir: &Path, network: &str, confirmations: u64, min_deposit_sats: u64, withdrawal_fee_sats: u64) -> Result<BridgeConfig> {
    let gpath = dir.join("genesis.json");
    let mut genesis: btcf_runtime::Genesis =
        serde_json::from_slice(&std::fs::read(&gpath).map_err(|x| format!("genesis.json: {x}"))?).map_err(e)?;
    let n = genesis.validators.len();
    let mut validators = Vec::new();
    let mut bitcoin_keys = Vec::new();
    let mut on_chain = Vec::new();
    for i in 0..n {
        let vdir = dir.join(format!("v{i}"));
        let id = btcf_node::keyfile::read(&vdir.join("identity.json"))?;
        let kpath = vdir.join("bitcoin.key");
        let key = if kpath.exists() { read_bitcoin_key(&kpath)? } else {
            let k = new_bitcoin_key();
            write_bitcoin_key(&kpath, &k)?;
            k
        };
        validators.push(id.pubkey().to_string());
        bitcoin_keys.push(bitcoin_public(&key).to_string());
        on_chain.push((id.pubkey(), bitcoin_public(&key).to_bytes()));
    }
    if genesis.bitcoin_keys.is_empty() {
        genesis.bitcoin_keys = on_chain;
        std::fs::write(&gpath, serde_json::to_vec_pretty(&genesis).unwrap()).map_err(e)?;
    } else if genesis.bitcoin_keys != on_chain {
        return Err("genesis.json already names other Bitcoin keys than vN/bitcoin.key".into());
    }
    let cfg = BridgeConfig {
        network: network.into(),
        threshold: (2 * n / 3 + 1) as u8,
        validators,
        bitcoin_keys,
        confirmations,
        min_deposit_sats,
        withdrawal_fee_sats,
        fee_rate_sat_vb: 2,
        max_reserve_utxos: 0,
        start_height: 0,
    };
    cfg.network()?;
    cfg.federation()?;
    std::fs::write(dir.join("bridge.json"), serde_json::to_vec_pretty(&cfg).unwrap()).map_err(e)?;
    Ok(cfg)
}

pub fn outpoint_display(o: &OutPoint) -> String {
    o.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_prune_drops_finished_redeems_and_rotations_while_preserving_active() {
        let mut st = State::default();
        st.paid.insert(1, "tx1".into());
        st.paid.insert(2, "tx2".into());
        st.versions.insert("redeem:1".into(), Versions { anchor: "a:0".into(), txids: vec!["tx1".into()] });
        st.versions.insert("redeem:2".into(), Versions { anchor: "b:0".into(), txids: vec!["tx2".into()] });
        st.versions.insert("consolidation:c:0".into(), Versions { anchor: "c:0".into(), txids: vec!["txc".into()] });

        let pending = BTreeSet::from([2u64]);
        assert!(st.prune_redeems(&pending));
        assert!(!st.prune_redeems(&pending));
        assert_eq!(st.paid.keys().copied().collect::<Vec<_>>(), vec![2]);
        assert!(st.versions.contains_key("redeem:2"));
        assert!(!st.versions.contains_key("redeem:1"));
        assert!(st.versions.contains_key("consolidation:c:0"));

        st.rotated.insert("h1".into(), "r1".into());
        st.rotated.insert("h2".into(), "r2".into());
        st.versions.insert("rotation:h1".into(), Versions { anchor: "d:0".into(), txids: vec!["r1".into()] });
        st.versions.insert("rotation:h2".into(), Versions { anchor: "e:0".into(), txids: vec!["r2".into()] });
        assert!(st.prune_rotations(Some("h2")));
        assert_eq!(st.rotated.keys().cloned().collect::<Vec<_>>(), vec!["h2"]);
        assert!(!st.versions.contains_key("rotation:h1"));
        assert!(st.versions.contains_key("rotation:h2"));

        assert!(st.prune_rotations(None));
        assert!(st.rotated.is_empty());
        assert!(!st.versions.contains_key("rotation:h2"));
    }
}
