//! The bridge daemon one validator runs next to its node. It holds that validator's two keys
//! (BTCf identity, Bitcoin multisig key) and nothing else: no key is ever shared or gathered.
//!
//! The reserve multisig is not configured: it is read from the chain on every pass. It is the
//! Bitcoin keys of the active validators (`floor(2n/3)+1` of `n`). When they change (a candidate
//! seated after its year of probation, a validator gone), the reserve must follow.
//!
//! Each step:
//! 1. as a candidate: checks the latest block during months 6 to 12 of its probation, then gives
//!    its Bitcoin key once it may vote (`Check`, `DeclareSigner`); closes the monthly epoch when due;
//! 2. watches the reserve address (and, during a rotation, the new one). A mint is a Bitcoin
//!    transaction that pays that address (the collateral) and carries the sender's existing account
//!    in an `OP_RETURN` output;
//! 3. attests every confirmed, not yet credited mint (`AttestDeposit`); the chain credits it
//!    once a quorum of validators agree;
//! 4. coordinator only (the first active validator, by account, that holds a key of the current
//!    multisig): if the active validators changed, moves the whole reserve to their multisig in
//!    one Bitcoin transaction signed by the current one; otherwise builds the withdrawal PSBT of
//!    the oldest pending redemption. Either way it asks the other bridges to co-sign, finalizes
//!    and broadcasts once the threshold is met;
//! 5. attests a redemption payment (`AttestSettle`) or the reserve move (`AttestRotation`) only
//!    after checking on its own Bitcoin node that the transaction is confirmed and does exactly that.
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
    /// Last comparison of the Bitcoin reserve with the chain's books.
    pub reserve: Option<ReserveCheck>,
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
    /// The multisig before the last move.
    pub retired: Option<Federation>,
    /// Active validators with their Bitcoin key, by account.
    pub signers: Vec<(Pubkey, PublicKey)>,
    pub reserve_total: u64,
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
        let retired = match &v["retired"] {
            Value::Null => None,
            r => Some(federation_json(r)?),
        };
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
            signers,
            reserve_total: v["totalSats"].as_u64().unwrap_or(0),
        })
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
}

pub struct Bridge {
    pub shared: Arc<Shared>,
    peers: Vec<RpcClient>,
    dir: PathBuf,
    watched: BTreeMap<ScriptBuf, [u8; 32]>,
    watcher: Option<DepositWatcher>,
    /// Deposits the chain has credited.
    credited: BTreeSet<OutPoint>,
    steps: u64,
    /// What the last reserve check saw (Bitcoin height, booked reserve, move target): a UTXO-set
    /// scan is only redone when one of them changed, or every `RESCAN_EVERY` steps.
    reserve_seen: Option<(u64, u64, Option<String>)>,
    last_check: Option<i64>,
    declared: bool,
    last_epoch_try: Option<(u64, i64)>,
    pub log: Vec<String>,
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

    pub fn recipients(&self) -> BTreeSet<Pubkey> {
        let mut all = BTreeSet::new();
        for n in &self.nodes {
            if let Ok(Value::Array(list)) = n.call("btcf_getDepositRecipients", json!([])) {
                all.extend(list.iter().filter_map(|v| v.as_str()).filter_map(|s| Pubkey::from_str(s).ok()));
            }
        }
        all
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
            max_fee_sats: self.cfg.withdrawal_fee_sats,
            destination: r.script.clone(),
        }
    }

    /// The move of every UTXO of the current multisig to the reserve address of `target`: one
    /// output, the whole reserve minus the Bitcoin fee.
    fn sweep(&self, utxos: &[ReserveUtxo], target: &Federation) -> Result<Withdrawal> {
        let total: u64 = utxos.iter().map(|u| u.txout.value.to_sat()).sum();
        Ok(Withdrawal {
            payout_sats: total,
            fee_sats: self.cfg.withdrawal_fee_sats,
            max_fee_sats: self.cfg.withdrawal_fee_sats,
            destination: target.reserve_script().map_err(e)?.to_p2wsh(),
        })
    }

    /// Scripts (P2WSH outputs) of federation `fed` with the recipient each one commits to.
    fn scripts(&self, fed: &Federation, recipients: &BTreeSet<Pubkey>) -> Result<BTreeMap<ScriptBuf, [u8; 32]>> {
        let mut m = BTreeMap::new();
        m.insert(fed.reserve_script().map_err(e)?.to_p2wsh(), [0u8; 32]);
        for r in recipients {
            m.insert(fed.script(r.to_bytes()).map_err(e)?.to_p2wsh(), r.to_bytes());
        }
        Ok(m)
    }

    /// The UTXOs of multisig `fed` as this bridge's Bitcoin node sees them (confirmed only).
    pub fn reserve_utxos(&self, fed: &Federation) -> Result<(u64, Vec<ReserveUtxo>)> {
        let scripts = self.scripts(fed, &self.recipients())?;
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
    /// Every version spends the anchor (an input of the first one), so they exclude each other on
    /// Bitcoin. A version without the anchor is signed only once the anchor is spent by something
    /// else (the reserve move, another payment) and no version signed so far is known to Bitcoin.
    fn may_sign(&self, key: &str, tx: &BtcTransaction) -> Result<()> {
        let txid = tx.compute_txid().to_string();
        let inputs: Vec<String> = tx.input.iter().map(|i| i.previous_output.to_string()).collect();
        let mut v = self.state.lock().unwrap().versions.get(key).cloned().unwrap_or_default();
        if v.txids.contains(&txid) {
            return Ok(());
        }
        if !v.anchor.is_empty() && !inputs.contains(&v.anchor) {
            let (anchor_txid, vout) = v.anchor.split_once(':').ok_or("anchor")?;
            let unspent = self.btc.call("gettxout", json!([anchor_txid, vout.parse::<u32>().map_err(e)?, true])).map_err(e)?;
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
            v.anchor = inputs.iter().min().cloned().ok_or("a payment without inputs")?;
        }
        v.txids.push(txid);
        let mut st = self.state.lock().unwrap();
        st.versions.insert(key.to_owned(), v);
        self.save(&st);
        Ok(())
    }

    /// The versions of payment `key` signed so far.
    fn signed(&self, key: &str) -> Vec<String> {
        self.state.lock().unwrap().versions.get(key).map(|v| v.txids.clone()).unwrap_or_default()
    }

    /// Co-signs the withdrawal of redemption `id` if it is exactly the one this bridge would build.
    pub fn cosign(&self, id: u64, psbt: &str) -> Result<String> {
        let view = self.view()?;
        if view.target.is_some() {
            return Err("the reserve is moving to the new validators' multisig: withdrawals wait".into());
        }
        let r = self.redeems()?.into_iter().find(|r| r.id == id).ok_or("unknown or already settled redemption")?;
        let mut p = unb64(psbt)?;
        let (_, utxos) = self.reserve_utxos(&view.custody)?;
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
        let (_, utxos) = self.reserve_utxos(&view.custody)?;
        let w = self.sweep(&utxos, &next)?;
        withdrawal::verify_withdrawal_psbt(&p, &view.custody, &utxos, &w).map_err(e)?;
        self.may_sign(&format!("rotation:{target}"), &p.unsigned_tx)?;
        withdrawal::sign_partial(&mut p, &view.custody, &utxos, &w, &self.bitcoin_key).map_err(e)?;
        Ok(b64(&p))
    }

    fn confirmations(&self, txid: &Txid) -> Result<u64> {
        let info = self.btc.call("getrawtransaction", json!([txid.to_string(), true])).map_err(e)?;
        Ok(info["confirmations"].as_u64().unwrap_or(0))
    }

    /// The input of `tx` spends a script of one of `feds`.
    fn spends_from(input: &btcf_bitcoin::bitcoin::TxIn, feds: &[&Federation]) -> Result<()> {
        let ws = input.witness.last().ok_or("input without witness")?;
        // A federation witness script starts with a 32-byte push of the recipient.
        if ws.len() < 33 || ws[0] != 32 {
            return Err("input not from a federation script".into());
        }
        let recipient: [u8; 32] = ws[1..33].try_into().unwrap();
        for fed in feds {
            if fed.script(recipient).map_err(e)?.as_bytes() == ws {
                return Ok(());
            }
        }
        Err("input not from a federation script".into())
    }

    /// Checks on Bitcoin that `txid` pays redemption `r` from the reserve with enough confirmations.
    pub fn verify_payment(&self, view: &View, r: &Redeem, txid: &Txid) -> Result<()> {
        let conf = self.confirmations(txid)?;
        if conf < self.cfg.confirmations {
            return Err(format!("{conf} confirmations"));
        }
        let tx = self.btc.transaction(*txid).map_err(e)?;
        let min = r.payout_sats.saturating_sub(self.cfg.withdrawal_fee_sats);
        if !tx.output.iter().any(|o| o.script_pubkey == r.script && o.value.to_sat() >= min) {
            return Err("does not pay the redemption script".into());
        }
        // Paid by the current multisig, or by the previous one just before the reserve moved.
        let feds: Vec<&Federation> = std::iter::once(&view.custody).chain(&view.retired).collect();
        for input in &tx.input {
            Self::spends_from(input, &feds)?;
        }
        Ok(())
    }

    /// Checks on Bitcoin that `txid` moves reserve UTXOs of the current multisig, and nothing else,
    /// into one output paying `target`'s reserve, with enough confirmations. Returns the miners' fee.
    pub fn verify_rotation(&self, view: &View, target: &Federation, txid: &Txid) -> Result<u64> {
        let conf = self.confirmations(txid)?;
        if conf < self.cfg.confirmations {
            return Err(format!("{conf} confirmations"));
        }
        let tx: BtcTransaction = self.btc.transaction(*txid).map_err(e)?;
        let to = target.reserve_script().map_err(e)?.to_p2wsh();
        let [out] = &tx.output[..] else { return Err("a reserve move has exactly one output".into()) };
        if out.script_pubkey != to {
            return Err("does not pay the new multisig".into());
        }
        let mut spent = 0u64;
        for input in &tx.input {
            Self::spends_from(input, &[&view.custody])?;
            let prev = self.btc.transaction(input.previous_output.txid).map_err(e)?;
            let txout = prev.output.get(input.previous_output.vout as usize).ok_or("missing previous output")?;
            spent = spent.checked_add(txout.value.to_sat()).ok_or("overflow")?;
        }
        let fee = spent.checked_sub(out.value.to_sat()).ok_or("creates money")?;
        if fee != self.cfg.withdrawal_fee_sats {
            return Err(format!("fee {fee} sats, expected {}", self.cfg.withdrawal_fee_sats));
        }
        Ok(fee)
    }
}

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
            shared: Arc::new(Shared { cfg, validator, validator_pq, bitcoin_key, btc, nodes, state_path, state: Mutex::new(state) }),
            peers,
            dir: state_dir,
            watched: BTreeMap::new(),
            watcher: None,
            credited: BTreeSet::new(),
            steps: 0,
            reserve_seen: None,
            last_check: None,
            declared: false,
            last_epoch_try: None,
            log: Vec::new(),
        })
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
        let view = match self.shared.view() {
            Ok(v) => v,
            Err(x) => return self.note(format!("reserve: {x}")),
        };
        if let Err(x) = self.deposits(&view) {
            self.note(format!("deposits: {x}"));
        }
        if view.coordinator() == Some(self.shared.validator.pubkey()) {
            let r = if view.target.is_some() { self.rotate(&view) } else { self.coordinate(&view) };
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
        self.steps += 1;
        let seen = self.shared.btc.height().ok().map(|h| (h, view.reserve_total, view.target.as_ref().map(|(_, hash)| hash.clone())));
        if seen.is_none() || seen != self.reserve_seen || self.steps % RESCAN_EVERY == 0 {
            match self.check_reserve(&view) {
                Ok(()) => self.reserve_seen = seen,
                Err(x) => self.note(format!("reserve check: {x}")),
            }
        }
    }

    /// What no one else does for this validator: its probation, and closing the monthly epoch.
    fn duties(&mut self) -> Result<()> {
        let s = self.shared.clone();
        let me = s.validator.pubkey();
        let ledger = s.own_node().call("btcf_getLedger", json!([]))?;
        let now = ledger["asOf"].as_i64().unwrap_or(0);
        // The epoch is over: every operation waits for `AdvanceEpoch`. Anyone may send it; it is free.
        let epoch = ledger["epoch"].as_u64().unwrap_or(0);
        if now >= ledger["epochEndTs"].as_i64().unwrap_or(i64::MAX)
            && self.last_epoch_try.is_none_or(|(e, t)| e != epoch || now - t >= 10)
        {
            self.last_epoch_try = Some((epoch, now));
            match s.submit(ix::advance_epoch()) {
                Ok(sig) => self.note(format!("closed epoch {epoch}: {sig}")),
                Err(x) => self.note(format!("epoch {epoch} not closed: {x}")),
            }
        }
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
            self.declared = true;
            let key = bitcoin_public(&s.bitcoin_key).to_bytes();
            let key: [u8; 33] = key.try_into().map_err(|_| "compressed Bitcoin key expected")?;
            match s.submit(ix::declare_signer(&me, key)) {
                Ok(sig) => self.note(format!("gave the Bitcoin key for the reserve multisig: {sig}")),
                Err(x) => self.note(format!("Bitcoin key refused: {x}")),
            }
        }
        Ok(())
    }

    fn deposits(&mut self, view: &View) -> Result<()> {
        let s = self.shared.clone();
        // Mints pay the current reserve, or during a move the new one.
        let mut reserves = vec![view.custody.reserve_script().map_err(e)?.to_p2wsh()];
        if let Some((next, _)) = &view.target {
            reserves.push(next.reserve_script().map_err(e)?.to_p2wsh());
        }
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
            if self.credited.contains(&d.outpoint) || !active {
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
        for txid in txids {
            let info = s.btc.call("getrawtransaction", json!([txid, true])).map_err(e)?;
            // Unknown to the node (replaced, never relayed): nothing in flight.
            if info["confirmations"].as_u64().unwrap_or(0) == 0 && !info.is_null() {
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
                Ok(v) => match v.as_str().map(unb64) {
                    Some(Ok(part)) => parts.push(part),
                    _ => self.note("peer returned an invalid PSBT".into()),
                },
                Err(x) => self.note(format!("peer refused to co-sign ({method}): {x}")),
            }
        }
        let signed = parts.iter().filter(|p| p.inputs.first().is_some_and(|i| !i.partial_sigs.is_empty())).count();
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
        let paid = s.state.lock().unwrap().paid.clone();
        let Some(r) = redeems.iter().find(|r| !paid.contains_key(&r.id)) else { return Ok(()) };
        let fed = &view.custody;
        let (_, utxos) = s.reserve_utxos(fed)?;
        let w = s.withdrawal(r);
        let mut psbt = withdrawal::build_withdrawal_psbt(fed, &utxos, &w).map_err(e)?;
        s.may_sign(&format!("redeem:{}", r.id), &psbt.unsigned_tx)?;
        // A coordinator outside the multisig (all holders gone) only gathers.
        if fed.keys.contains(&bitcoin_public(&s.bitcoin_key)) {
            withdrawal::sign_partial(&mut psbt, fed, &utxos, &w, &s.bitcoin_key).map_err(e)?;
        }
        let sent = self
            .gather("bridge_cosign", json!({"id": r.id}), psbt, fed, &utxos, &w)
            .map_err(|x| format!("redemption {}: {x}", r.id))?;
        let mut st = s.state.lock().unwrap();
        st.paid.insert(r.id, sent.to_string());
        s.save(&st);
        drop(st);
        self.note(format!("redemption {} paid by bitcoin tx {sent} ({} sats, fee {})", r.id, w.payout_sats - w.fee_sats, w.fee_sats));
        Ok(())
    }

    /// The active validators changed: moves the whole reserve to their multisig, signed by the
    /// current one. Withdrawals wait until the chain records the move.
    fn rotate(&mut self, view: &View) -> Result<()> {
        let s = self.shared.clone();
        let Some((next, hash)) = &view.target else { return Ok(()) };
        if s.state.lock().unwrap().rotated.contains_key(hash) {
            return Ok(());
        }
        let pending: BTreeSet<u64> = s.redeems()?.iter().map(|r| r.id).collect();
        if self.payment_in_flight(&pending)? {
            return Ok(());
        }
        let fed = &view.custody;
        let (_, utxos) = s.reserve_utxos(fed)?;
        if utxos.is_empty() {
            // Nothing on Bitcoin: each bridge attests the empty move itself (`rotations`).
            return Ok(());
        }
        let w = s.sweep(&utxos, next)?;
        let mut psbt = withdrawal::build_withdrawal_psbt(fed, &utxos, &w).map_err(e)?;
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
            w.payout_sats - w.fee_sats,
            next.threshold,
            next.keys.len()
        ));
        Ok(())
    }

    fn settlements(&mut self, view: &View) -> Result<()> {
        let s = self.shared.clone();
        if !view.signers.iter().any(|(v, _)| *v == s.validator.pubkey()) {
            return Ok(());
        }
        let redeems = s.redeems()?;
        if redeems.is_empty() {
            return Ok(());
        }
        let att = s.own_node().call("btcf_getAttestations", json!([]))?;
        let me = s.validator.pubkey().to_string();
        let st = s.state.lock().unwrap().clone();
        for r in redeems {
            let mut candidates: BTreeSet<String> = BTreeSet::new();
            candidates.extend(s.signed(&format!("redeem:{}", r.id)));
            candidates.extend(st.paid.get(&r.id).cloned());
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
                        if !why.ends_with("confirmations") {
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
        let Some((next, hash)) = &view.target else { return Ok(()) };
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
        let zero = "0".repeat(64);
        if view.reserve_total == 0 && !attested_by_me.contains(&zero) && s.reserve_utxos(&view.custody)?.1.is_empty() {
            match s.submit(ix::attest_rotation([0; 32], 0, target, &s.validator.pubkey())) {
                Ok(sig) => self.note(format!("attested that the empty reserve now belongs to the new multisig: {sig}")),
                Err(x) => self.note(format!("empty reserve move refused: {x}")),
            }
            return Ok(());
        }
        candidates.remove(&zero);
        for t in candidates.difference(&attested_by_me) {
            let Ok(txid) = Txid::from_str(t) else { continue };
            match s.verify_rotation(view, next, &txid) {
                Ok(fee) => match s.submit(ix::attest_rotation(txid.to_byte_array(), fee, target, &s.validator.pubkey())) {
                    Ok(sig) => self.note(format!("attested the reserve move {txid}: {sig}")),
                    Err(x) => self.note(format!("reserve move attestation refused: {x}")),
                },
                Err(why) => {
                    if !why.ends_with("confirmations") {
                        self.note(format!("reserve move {txid} not attested: {why}"));
                    }
                }
            }
        }
        Ok(())
    }

    fn check_reserve(&mut self, view: &View) -> Result<()> {
        let s = self.shared.clone();
        let (height, utxos) = s.reserve_utxos(&view.custody)?;
        let mut bitcoin_sats: u64 = utxos.iter().map(|u| u.txout.value.to_sat()).sum();
        if let Some((next, _)) = &view.target {
            bitcoin_sats += s.reserve_utxos(next)?.1.iter().map(|u| u.txout.value.to_sat()).sum::<u64>();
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

    /// Serves `bridge_cosign`, `bridge_rotate` and `bridge_status` (JSON-RPC over HTTP) to the other bridges.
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
