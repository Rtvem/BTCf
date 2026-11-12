//! `btcf`: wallet and inspection CLI for a BTCf test network.
//!
//! ```text
//! btcf [--url http://127.0.0.1:8899] <command>
//!   keygen --out FILE                         new test keypair (Solana JSON format) + ML-DSA-65 seed (FILE.pq.json)
//!   pq-register --key FILE                    register the ML-DSA-65 key: from then on every tx needs both signatures
//!   address --key FILE
//!   mint-info --key FILE [--check-url URL]     reserve address (from the chain) and existing account for a Bitcoin mint
//!   join --key FILE                            lock 1 BTC of BTCf to become a validator
//!   verify --key FILE                          check the latest block during the probation
//!   declare-signer --key FILE --btc-key HEX    multisig key, only after the right to vote
//!   leave --key FILE                           stop and unlock the bond
//!   balance (--key FILE | PUBKEY)
//!   transfer --key FILE --to PUBKEY --amount BTCF [--sponsor FILE]
//!   stake --key FILE --amount BTCF            BTCf -> sBTCf
//!   unstake --key FILE --shares N             sBTCf -> unbonding ticket
//!   claim --key FILE --ticket ID              ticket -> BTCf, after unbonding
//!   redeem --key FILE --amount BTCF --address BTCADDR  command + Bitcoin address; normal tx fee only
//!   advance-epoch --key FILE                  closes the monthly epoch (permissionless, free)
//!   claim-rewards --key FILE                  validator rewards and fees (free)
//!   fed-deposit --keys F1,F2,F3 --to PUBKEY --txid HEX --vout N --sats N   (test federation)
//!   fed-settle --keys F1,F2,F3 --id N --btc-txid HEX
//!   fed-refund --keys F1,F2,F3 --id N
//!   ledger | network | validators | redeems | fees | tickets [PUBKEY] | tx SIG | history PUBKEY
//!   bench --key FILE --to PUBKEY --count N    transmission vs finality latency
//! ```

use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;
use std::time::{Duration, Instant};

use btcf_node::client::RpcClient;
use btcf_node::keyfile::{self, format_amount, parse_amount};
use btcf_node::types::Identity;
use btcf_runtime::instruction as ix;
use btcf_runtime::pq::{self, PqKeypair};
use btcf_runtime::{Keypair, Pubkey, Signer, Transaction};
use serde_json::{json, Value};
use solana_instruction::Instruction;

struct Args(Vec<String>);

impl Args {
    fn value(&self, name: &str) -> Option<String> {
        self.0.iter().position(|a| a == name).and_then(|i| self.0.get(i + 1)).cloned()
    }

    fn need(&self, name: &str) -> Result<String, String> {
        self.value(name).ok_or_else(|| format!("missing {name}"))
    }

    /// A key file and, if it exists beside it, its ML-DSA-65 companion.
    fn key(&self, name: &str) -> Result<Identity, String> {
        keyfile::read_identity(&PathBuf::from(self.need(name)?))
    }

    fn num(&self, name: &str) -> Result<u64, String> {
        self.need(name)?.parse().map_err(|_| format!("{name}: integer expected"))
    }

    fn pubkey(&self, name: &str) -> Result<Pubkey, String> {
        Pubkey::from_str(&self.need(name)?).map_err(|_| format!("{name}: base58 public key expected"))
    }

    /// First argument after the command that is not an option or an option's value.
    fn positional(&self) -> Option<String> {
        let mut i = 1;
        while i < self.0.len() {
            if self.0[i].starts_with("--") {
                i += 2;
            } else {
                return Some(self.0[i].clone());
            }
        }
        None
    }
}

/// A Bitcoin txid as Bitcoin tools display it; returned in internal byte order (reversed).
fn txid(s: &str) -> Result<[u8; 32], String> {
    let mut b: [u8; 32] = hex(s)?.try_into().map_err(|_| "expected a 32-byte txid in hex".to_string())?;
    b.reverse();
    Ok(b)
}

fn hex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd-length hex".into());
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "invalid hex".to_string())).collect()
}

/// Signs `ixs` with `signers` (the first one pays the fee): ed25519, plus ML-DSA-65 for each signer
/// whose post-quantum key is registered on chain (or for all who have one, with `all_pq`).
fn sign(c: &RpcClient, ixs: &[Instruction], signers: &[&Identity], all_pq: bool) -> Result<Transaction, String> {
    let mut pq: Vec<(Pubkey, &PqKeypair)> = Vec::new();
    for s in signers {
        if let Some(k) = &s.pq {
            if all_pq || c.balance(&s.pubkey())?["postQuantum"].as_bool() == Some(true) {
                pq.push((s.pubkey(), k));
            }
        }
    }
    let keys: Vec<&Keypair> = signers.iter().map(|s| &s.key).collect();
    let pq: Vec<(&Pubkey, &PqKeypair)> = pq.iter().map(|(p, k)| (p, *k)).collect();
    Ok(pq::sign_transaction(ixs, &keys, &pq, c.latest_blockhash()?))
}

/// Signs `ixs` with `signers` (the first one pays the fee), sends and waits for finalization.
fn send(c: &RpcClient, ixs: &[Instruction], signers: &[&Identity]) -> Result<(), String> {
    send_signed(c, sign(c, ixs, signers, false)?, signers)
}

fn send_signed(c: &RpcClient, tx: Transaction, signers: &[&Identity]) -> Result<(), String> {
    let fee = c.call("getFeeForMessage", json!([base64_message(&tx)]))?["value"].as_u64().unwrap_or(0);
    let t0 = Instant::now();
    let sig = c.send(&tx)?;
    let sent = t0.elapsed();
    let (outcome, waited) = c.wait(&sig, Duration::from_secs(60))?;
    println!("signature {sig}");
    println!("network fee {} BTCf (paid by {})", format_amount(fee), signers[0].pubkey());
    println!("accepted by the node after {:?}; finalized after {:?}", sent, sent + waited);
    match outcome {
        Ok(()) => {
            println!("status: finalized, success");
            Ok(())
        }
        Err(e) => Err(format!("finalized but failed (fee charged): {e}")),
    }
}

fn base64_message(tx: &Transaction) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bincode::serialize(&tx.message).unwrap())
}

fn keys_list(args: &Args) -> Result<Vec<Identity>, String> {
    args.need("--keys")?.split(',').map(|p| keyfile::read_identity(&PathBuf::from(p))).collect()
}

fn print(v: Value) {
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
}

fn run(args: &Args) -> Result<(), String> {
    let url = args.value("--url").unwrap_or_else(|| "http://127.0.0.1:8899".into());
    let c = RpcClient::new(&url)?;
    let cmd = args.0.first().cloned().unwrap_or_default();
    match cmd.as_str() {
        "keygen" => {
            let out = PathBuf::from(args.need("--out")?);
            if out.exists() {
                return Err(format!("{} already exists", out.display()));
            }
            let k = Keypair::new();
            keyfile::write(&out, &k)?;
            // An independent post-quantum key, registered later with `pq-register`.
            keyfile::write_pq(&out, &PqKeypair::generate())?;
            println!("{}", k.pubkey());
            println!("ML-DSA-65 key: {}", keyfile::pq_path(&out).display());
            Ok(())
        }
        "pq-register" => {
            let k = args.key("--key")?;
            let pq = k.pq.clone().ok_or_else(|| format!("no {} beside the key", keyfile::pq_path(&PathBuf::from(args.need("--key").unwrap())).display()))?;
            // Signed with the new key too: proof that the account holds it.
            let tx = sign(&c, &[ix::register_pq_key(&k.pubkey(), pq.public_key())], &[&k], true)?;
            send_signed(&c, tx, &[&k])
        }
        "address" => {
            println!("{}", args.key("--key")?.pubkey());
            Ok(())
        }
        "join" => {
            let k = args.key("--key")?;
            send(&c, &[ix::join(&k.pubkey())], &[&k])
        }
        "verify" => {
            let k = args.key("--key")?;
            let hash = c.latest_blockhash()?.to_bytes();
            send(&c, &[ix::check(&k.pubkey(), hash)], &[&k])
        }
        "declare-signer" => {
            let k = args.key("--key")?;
            let raw = hex(&args.need("--btc-key")?)?;
            let key: [u8; 33] = raw.try_into().map_err(|_| "clé Bitcoin : 33 octets compressés".to_string())?;
            send(&c, &[ix::declare_signer(&k.pubkey(), key)], &[&k])
        }
        "leave" => {
            let k = args.key("--key")?;
            send(&c, &[ix::leave(&k.pubkey())], &[&k])
        }
        "mint-info" => {
            let k = args.key("--key")?;
            let data: String = k.pubkey().to_bytes().iter().map(|b| format!("{b:02x}")).collect();
            // The multisig of the active validators, as recorded on chain (it changes when they do).
            let announced = c.call("btcf_getReserve", json!([]))?;
            let reserve = announced["address"].as_str().ok_or("ce nœud ne connaît pas de réserve Bitcoin")?.to_owned();
            // Optional cross-check with a second source: a node of another validator.
            if let Some(other) = args.value("--check-url") {
                let theirs = RpcClient::new(&other)?.call("btcf_getReserve", json!([]))?;
                if theirs["address"].as_str() != Some(reserve.as_str()) {
                    return Err(format!("{other} annonce la réserve {}, ce nœud {reserve}", theirs["address"]));
                }
            }
            println!("{}", k.pubkey());
            println!("réserve {reserve}");
            println!("OP_RETURN {data}");
            println!("une transaction Bitcoin : un UTXO paie la réserve (son montant est le collatéral), un UTXO OP_RETURN porte l'adresse ci-dessus, qui existe déjà. Les validateurs émettent les BTCf automatiquement.");
            Ok(())
        }
        "balance" => {
            let key = match args.value("--key") {
                Some(_) => args.key("--key")?.pubkey(),
                None => Pubkey::from_str(&args.positional().ok_or("balance PUBKEY or --key FILE")?).map_err(|_| "invalid public key")?,
            };
            let a = c.balance(&key)?;
            println!("{key}");
            println!("  BTCf  {}", format_amount(a["btcf"].as_u64().unwrap_or(0)));
            println!("  sBTCf {} parts (valeur {} BTCf)", format_amount(a["sbtcf"].as_u64().unwrap_or(0)), format_amount(a["sbtcfValue"].as_u64().unwrap_or(0)));
            Ok(())
        }
        "transfer" => {
            let k = args.key("--key")?;
            let amount = parse_amount(&args.need("--amount")?)?;
            let i = ix::transfer(&k.pubkey(), &args.pubkey("--to")?, amount);
            match args.value("--sponsor") {
                Some(_) => {
                    let s = args.key("--sponsor")?;
                    send(&c, &[i], &[&s, &k])
                }
                None => send(&c, &[i], &[&k]),
            }
        }
        "stake" => {
            let k = args.key("--key")?;
            send(&c, &[ix::stake(&k.pubkey(), parse_amount(&args.need("--amount")?)?, 0)], &[&k])
        }
        "unstake" => {
            let k = args.key("--key")?;
            send(&c, &[ix::request_unstake(&k.pubkey(), args.num("--shares")?, 0)], &[&k])
        }
        "claim" => {
            let k = args.key("--key")?;
            send(&c, &[ix::claim_unstake(&k.pubkey(), args.num("--ticket")?)], &[&k])
        }
        "redeem" => {
            let k = args.key("--key")?;
            let script = match args.value("--address") {
                Some(addr) => btcf_bitcoin::bitcoin::Address::from_str(&addr)
                    .map_err(|e| format!("adresse Bitcoin : {e}"))?
                    .assume_checked()
                    .script_pubkey()
                    .as_bytes()
                    .to_vec(),
                None => hex(&args.need("--script")?)?,
            };
            send(&c, &[ix::request_redeem(&k.pubkey(), parse_amount(&args.need("--amount")?)?, 0, script)], &[&k])
        }
        "advance-epoch" => {
            let k = args.key("--key")?;
            send(&c, &[ix::advance_epoch()], &[&k])
        }
        "claim-rewards" => {
            let k = args.key("--key")?;
            send(&c, &[ix::claim_validator_rewards(&k.pubkey())], &[&k])
        }
        "fed-deposit" => {
            let keys = keys_list(args)?;
            let pks: Vec<Pubkey> = keys.iter().map(|k| k.pubkey()).collect();
            let vout = args.num("--vout")? as u32;
            let i = ix::deposit(&args.pubkey("--to")?, txid(&args.need("--txid")?)?, vout, args.num("--sats")?, &pks);
            send(&c, &[i], &keys.iter().collect::<Vec<_>>())
        }
        "fed-settle" => {
            let keys = keys_list(args)?;
            let pks: Vec<Pubkey> = keys.iter().map(|k| k.pubkey()).collect();
            let i = ix::settle_redeem(args.num("--id")?, txid(&args.need("--btc-txid")?)?, &pks);
            send(&c, &[i], &keys.iter().collect::<Vec<_>>())
        }
        "fed-refund" => {
            let keys = keys_list(args)?;
            let pks: Vec<Pubkey> = keys.iter().map(|k| k.pubkey()).collect();
            let id = args.num("--id")?;
            let redeems = c.call("btcf_getRedeems", json!([]))?;
            let owner = redeems
                .as_array()
                .and_then(|a| a.iter().find(|r| r["id"].as_u64() == Some(id)))
                .and_then(|r| r["owner"].as_str())
                .ok_or("unknown redemption")?;
            let owner = Pubkey::from_str(owner).map_err(|_| "invalid owner")?;
            send(&c, &[ix::refund_redeem(&owner, id, &pks)], &keys.iter().collect::<Vec<_>>())
        }
        "ledger" => Ok(print(c.call("btcf_getLedger", json!([]))?)),
        "network" => Ok(print(c.call("btcf_getNetwork", json!([]))?)),
        "validators" => Ok(print(c.call("btcf_getValidators", json!([]))?)),
        "redeems" => Ok(print(c.call("btcf_getRedeems", json!([]))?)),
        "fees" => Ok(print(c.call("btcf_getFees", json!([]))?)),
        "tickets" => Ok(print(c.call("btcf_getTickets", json!(args.positional().into_iter().collect::<Vec<_>>()))?)),
        "tx" => Ok(print(c.call("getTransaction", json!([args.positional().ok_or("tx SIGNATURE")?]))?)),
        "history" => Ok(print(c.call("getSignaturesForAddress", json!([args.positional().ok_or("history PUBKEY")?]))?)),
        "bench" => {
            let k = args.key("--key")?;
            let to = args.pubkey("--to")?;
            let n = args.num("--count")?.max(1);
            let (mut accept, mut fin) = (Vec::new(), Vec::new());
            for i in 0..n {
                let tx = sign(&c, &[ix::transfer(&k.pubkey(), &to, 1 + i)], &[&k], false)?;
                let t0 = Instant::now();
                let sig = c.send(&tx)?;
                let a = t0.elapsed();
                let (r, w) = c.wait(&sig, Duration::from_secs(60))?;
                r?;
                accept.push(a.as_secs_f64() * 1e3);
                fin.push((a + w).as_secs_f64() * 1e3);
            }
            accept.sort_by(f64::total_cmp);
            fin.sort_by(f64::total_cmp);
            let pct = |v: &[f64], p: usize| v[(v.len() - 1) * p / 100];
            println!("{n} transfers");
            println!("transmission (send -> accepted by the node): p50 {:.1} ms, p95 {:.1} ms", pct(&accept, 50), pct(&accept, 95));
            println!("confirmation = finality (BFT: a block exists only once certified)");
            println!("finality (send -> finalized):               p50 {:.1} ms, p95 {:.1} ms", pct(&fin, 50), pct(&fin, 95));
            Ok(())
        }
        _ => Err("usage: see `btcf` source header or docs/CLI.md".into()),
    }
}

fn main() -> ExitCode {
    let mut argv: Vec<String> = std::env::args().skip(1).collect();
    // `--url` may come before the command.
    if argv.first().map(String::as_str) == Some("--url") && argv.len() >= 2 {
        let url: Vec<String> = argv.drain(..2).collect();
        argv.extend(url);
    }
    match run(&Args(argv)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
