//! The bridge daemon one validator runs next to its node. It holds that validator's two keys
//! (BTCf identity, Bitcoin multisig key) and nothing else: no key is ever shared or gathered.
//!
//! Each step:
//! 1. watches the reserve address. A mint is a Bitcoin transaction that pays that address
//!    (the collateral) and carries the sender's existing account in an `OP_RETURN` output;
//! 2. attests every confirmed, not yet credited mint (`AttestDeposit`); the chain credits it
//!    once a quorum of validators agree;
//! 3. coordinator only (validator 0): builds the withdrawal PSBT of the oldest pending redemption,
//!    asks the other bridges to co-sign, finalizes and broadcasts it once the threshold is met;
//! 4. attests the payment of a redemption (`AttestSettle`) only after checking on its own Bitcoin
//!    node that the transaction is confirmed, pays the redemption script and spends only
//!    federation scripts.
//!
//! A co-signer rebuilds the withdrawal from the on-chain redemption and its own view of the reserve
//! UTXOs and signs only an identical PSBT (`withdrawal::sign_partial`), at most one per redemption.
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
use btcf_bitcoin::bitcoin::{OutPoint, PublicKey, ScriptBuf, Txid};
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

/// What this bridge remembers across restarts.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct State {
    /// Redemption id → Bitcoin txid of the only withdrawal this bridge will ever co-sign for it.
    pub signed: BTreeMap<u64, String>,
    /// Redemptions this bridge (as coordinator) broadcast a payment for.
    pub paid: BTreeMap<u64, String>,
    /// Last comparison of the Bitcoin reserve with the chain's books.
    pub reserve: Option<ReserveCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReserveCheck {
    pub bitcoin_height: u64,
    pub bitcoin_sats: u64,
    pub ledger_sats: u64,
}

pub struct Shared {
    pub cfg: BridgeConfig,
    pub fed: Federation,
    pub me: usize,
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
    steps: u64,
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

    /// Federation scripts (P2WSH output scripts) with the recipient each one commits to.
    fn scripts(&self, recipients: &BTreeSet<Pubkey>) -> Result<BTreeMap<ScriptBuf, [u8; 32]>> {
        let mut m = BTreeMap::new();
        m.insert(self.fed.reserve_script().map_err(e)?.to_p2wsh(), [0u8; 32]);
        for r in recipients {
            m.insert(self.fed.script(r.to_bytes()).map_err(e)?.to_p2wsh(), r.to_bytes());
        }
        Ok(m)
    }

    /// The reserve as this bridge's Bitcoin node sees it (confirmed UTXOs of federation scripts).
    pub fn reserve_utxos(&self) -> Result<(u64, Vec<ReserveUtxo>)> {
        let scripts = self.scripts(&self.recipients())?;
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

    /// Signs and sends one system instruction with this validator's key.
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

    /// Co-signs the withdrawal of redemption `id` if it is exactly the one this bridge would build.
    pub fn cosign(&self, id: u64, psbt: &str) -> Result<String> {
        let r = self.redeems()?.into_iter().find(|r| r.id == id).ok_or("unknown or already settled redemption")?;
        let mut p = unb64(psbt)?;
        let txid = p.unsigned_tx.compute_txid().to_string();
        {
            let st = self.state.lock().unwrap();
            if let Some(prev) = st.signed.get(&id) {
                if *prev != txid {
                    return Err(format!("already co-signed another withdrawal ({prev}) for redemption {id}"));
                }
            }
        }
        let (_, utxos) = self.reserve_utxos()?;
        withdrawal::sign_partial(&mut p, &self.fed, &utxos, &self.withdrawal(&r), &self.bitcoin_key).map_err(e)?;
        let mut st = self.state.lock().unwrap();
        st.signed.insert(id, txid);
        self.save(&st);
        Ok(b64(&p))
    }

    /// Checks on Bitcoin that `txid` pays redemption `r` from the reserve with enough confirmations.
    pub fn verify_payment(&self, r: &Redeem, txid: &Txid) -> Result<()> {
        let info = self.btc.call("getrawtransaction", json!([txid.to_string(), true])).map_err(e)?;
        let conf = info["confirmations"].as_u64().unwrap_or(0);
        if conf < self.cfg.confirmations {
            return Err(format!("{conf} confirmations"));
        }
        let tx = self.btc.transaction(*txid).map_err(e)?;
        let min = r.payout_sats.saturating_sub(self.cfg.withdrawal_fee_sats);
        if !tx.output.iter().any(|o| o.script_pubkey == r.script && o.value.to_sat() >= min) {
            return Err("does not pay the redemption script".into());
        }
        for input in &tx.input {
            let ws = input.witness.last().ok_or("input without witness")?;
            // A federation witness script starts with a 32-byte push of the recipient.
            if ws.len() < 33 || ws[0] != 32 {
                return Err("input not from a federation script".into());
            }
            let recipient: [u8; 32] = ws[1..33].try_into().unwrap();
            if self.fed.script(recipient).map_err(e)?.as_bytes() != ws {
                return Err("input not from a federation script".into());
            }
        }
        Ok(())
    }
}


impl Bridge {
    /// `dir`: this validator's directory (`identity.json`, `bitcoin.key`; bridge state goes in
    /// `dir/bridge/`). `nodes[0]` is the validator's own node. `peers`: the other bridges.
    pub fn new(cfg: BridgeConfig, dir: &Path, btc: BitcoinRpc, nodes: Vec<RpcClient>, peers: Vec<RpcClient>) -> Result<Self> {
        let validator = btcf_node::keyfile::read(&dir.join("identity.json"))?;
        let validator_pq = btcf_node::keyfile::read_pq(&dir.join("identity.json"))?;
        let bitcoin_key = read_bitcoin_key(&dir.join("bitcoin.key"))?;
        let me = cfg
            .validator_keys()?
            .iter()
            .position(|v| *v == validator.pubkey())
            .ok_or("this identity is not a validator of bridge.json")?;
        if cfg.keys()?[me] != bitcoin_public(&bitcoin_key) {
            return Err("bitcoin.key does not match this validator's key in bridge.json".into());
        }
        let fed = cfg.federation()?;
        let state_dir = dir.join("bridge");
        std::fs::create_dir_all(&state_dir).map_err(e)?;
        let state_path = state_dir.join("state.json");
        let state = std::fs::read(&state_path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Ok(Self {
            shared: Arc::new(Shared { cfg, fed, me, validator, validator_pq, bitcoin_key, btc, nodes, state_path, state: Mutex::new(state) }),
            peers,
            dir: state_dir,
            watched: BTreeMap::new(),
            watcher: None,
            steps: 0,
            log: Vec::new(),
        })
    }

    fn note(&mut self, s: String) {
        eprintln!("bridge v{}: {s}", self.shared.me);
        self.log.push(s);
    }

    /// One pass over Bitcoin and the chain. Errors of one part do not stop the others.
    pub fn step(&mut self) {
        if let Err(x) = self.deposits() {
            self.note(format!("deposits: {x}"));
        }
        if self.shared.me == 0 {
            if let Err(x) = self.coordinate() {
                self.note(format!("withdrawal: {x}"));
            }
        }
        if let Err(x) = self.settlements() {
            self.note(format!("settlements: {x}"));
        }
        self.steps += 1;
        if self.steps % 5 == 1 {
            if let Err(x) = self.check_reserve() {
                self.note(format!("reserve check: {x}"));
            }
        }
    }

    fn deposits(&mut self) -> Result<()> {
        let s = self.shared.clone();
        let reserve = s.fed.reserve_script().map_err(e)?.to_p2wsh();
        let scripts = BTreeMap::from([(reserve, [0u8; 32])]);
        if scripts.is_empty() {
            return Ok(());
        }
        if scripts != self.watched || self.watcher.is_none() {
            let mut h = Sha256::new();
            for k in scripts.keys() {
                h.update(k.as_bytes());
            }
            let name: String = h.finalize()[..8].iter().map(|b| format!("{b:02x}")).collect();
            let cfg = WatchConfig { confirmations: s.cfg.confirmations, minimum_sats: s.cfg.min_deposit_sats, scripts: scripts.clone() };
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
        for d in confirmed {
            let st = s.own_node().call("btcf_getDepositStatus", json!([d.outpoint.txid.to_string(), d.outpoint.vout]))?;
            if st["credited"] == true {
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
            let reserve = s.fed.reserve_script().map_err(e)?.to_p2wsh();
            let mint = btcf_bitcoin::parse_mint_message(&tx, &reserve);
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

    /// Validator 0 builds, gathers signatures for and broadcasts one withdrawal at a time.
    fn coordinate(&mut self) -> Result<()> {
        let s = self.shared.clone();
        let redeems = s.redeems()?;
        let pending: BTreeSet<u64> = redeems.iter().map(|r| r.id).collect();
        let paid = s.state.lock().unwrap().paid.clone();
        // Wait until the previous payment is in a block: the UTXO scan only sees confirmed spends.
        for (id, txid) in &paid {
            if pending.contains(id) {
                let info = s.btc.call("getrawtransaction", json!([txid, true])).map_err(e)?;
                if info["confirmations"].as_u64().unwrap_or(0) == 0 {
                    return Ok(());
                }
            }
        }
        let Some(r) = redeems.iter().find(|r| !paid.contains_key(&r.id)) else { return Ok(()) };
        let (_, utxos) = s.reserve_utxos()?;
        let w = s.withdrawal(r);
        let mut psbt = withdrawal::build_withdrawal_psbt(&s.fed, &utxos, &w).map_err(e)?;
        let txid = psbt.unsigned_tx.compute_txid().to_string();
        {
            let mut st = s.state.lock().unwrap();
            if let Some(prev) = st.signed.get(&r.id) {
                if *prev != txid {
                    return Err(format!("redemption {} was already signed as {prev}; not signing another", r.id));
                }
            }
            st.signed.insert(r.id, txid.clone());
            s.save(&st);
        }
        withdrawal::sign_partial(&mut psbt, &s.fed, &utxos, &w, &s.bitcoin_key).map_err(e)?;
        let mut parts = vec![psbt.clone()];
        // Ask every peer, so that all bridges learn the payment and can attest it.
        let peers = self.peers.clone();
        for p in &peers {
            match p.call("bridge_cosign", json!({"id": r.id, "psbt": b64(&psbt)})) {
                Ok(v) => match v.as_str().map(unb64) {
                    Some(Ok(part)) => parts.push(part),
                    _ => self.note("peer returned an invalid PSBT".into()),
                },
                Err(x) => self.note(format!("peer refused to co-sign redemption {}: {x}", r.id)),
            }
        }
        if parts.len() < s.cfg.threshold as usize {
            return Err(format!("{} of {} signatures for redemption {}", parts.len(), s.cfg.threshold, r.id));
        }
        let combined = withdrawal::combine(&parts, &s.fed, &utxos, &w).map_err(e)?;
        let tx = withdrawal::finalize(&combined, &s.fed, &utxos, &w).map_err(e)?;
        let sent = s.btc.broadcast(&tx).map_err(e)?;
        let mut st = s.state.lock().unwrap();
        st.paid.insert(r.id, sent.to_string());
        s.save(&st);
        drop(st);
        self.note(format!("redemption {} paid by bitcoin tx {sent} ({} sats, fee {})", r.id, w.payout_sats - w.fee_sats, w.fee_sats));
        Ok(())
    }

    fn settlements(&mut self) -> Result<()> {
        let s = self.shared.clone();
        let redeems = s.redeems()?;
        if redeems.is_empty() {
            return Ok(());
        }
        let att = s.own_node().call("btcf_getAttestations", json!([]))?;
        let me = s.validator.pubkey().to_string();
        let st = s.state.lock().unwrap().clone();
        for r in redeems {
            let mut candidates: BTreeSet<String> = BTreeSet::new();
            candidates.extend(st.signed.get(&r.id).cloned());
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
                match s.verify_payment(&r, &txid) {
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

    fn check_reserve(&mut self) -> Result<()> {
        let s = self.shared.clone();
        let (height, utxos) = s.reserve_utxos()?;
        let bitcoin_sats = utxos.iter().map(|u| u.txout.value.to_sat()).sum();
        let ledger = s.own_node().call("btcf_getLedger", json!([]))?;
        let check = ReserveCheck { bitcoin_height: height, bitcoin_sats, ledger_sats: ledger["reserveTotal"].as_u64().unwrap_or(0) };
        let mut st = s.state.lock().unwrap();
        if st.reserve.as_ref() != Some(&check) {
            st.reserve = Some(check);
            s.save(&st);
        }
        Ok(())
    }

    /// Serves `bridge_cosign` and `bridge_status` (JSON-RPC over HTTP) to the other bridges.
    pub fn serve(&self, listener: TcpListener) -> Result<SocketAddr> {
        let addr = listener.local_addr().map_err(e)?;
        let server = tiny_http::Server::from_listener(listener, None).map_err(e)?;
        let s = self.shared.clone();
        thread::Builder::new()
            .name(format!("bridge-{}", s.me))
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
                        Some("bridge_status") => {
                            let st = s.state.lock().unwrap().clone();
                            Ok(json!({"validator": s.validator.pubkey().to_string(), "index": s.me,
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
/// `dir/vN/bitcoin.key` and `dir/bridge.json`. Threshold = the federation quorum.
pub fn init(dir: &Path, network: &str, confirmations: u64, min_deposit_sats: u64, withdrawal_fee_sats: u64) -> Result<BridgeConfig> {
    let genesis: btcf_runtime::Genesis =
        serde_json::from_slice(&std::fs::read(dir.join("genesis.json")).map_err(|x| format!("genesis.json: {x}"))?).map_err(e)?;
    let n = genesis.validators.len();
    let mut validators = Vec::new();
    let mut bitcoin_keys = Vec::new();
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
    }
    let cfg = BridgeConfig {
        network: network.into(),
        threshold: (2 * n / 3 + 1) as u8,
        validators,
        bitcoin_keys,
        confirmations,
        min_deposit_sats,
        withdrawal_fee_sats,
    };
    cfg.network()?;
    cfg.federation()?;
    std::fs::write(dir.join("bridge.json"), serde_json::to_vec_pretty(&cfg).unwrap()).map_err(e)?;
    Ok(cfg)
}

pub fn outpoint_display(o: &OutPoint) -> String {
    o.to_string()
}