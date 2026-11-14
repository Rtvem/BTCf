//! JSON-RPC 2.0 over HTTP (docs/RPC.md): a Solana-compatible subset plus `btcf_*` methods.
//! HTTP worker threads parse requests, decode the transactions sent and check their signatures;
//! requests are answered on the core thread.

use std::collections::HashMap;
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::mpsc::{self, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use base64::Engine;
use btcf_core::{BPS_DEN, VALIDATOR_SHARE_BPS};
use btcf_runtime::{Pubkey, Signature, Transaction};
use serde_json::{json, Value};

use crate::chain::Checked;
use crate::node::{Event, Node};

/// Largest request body accepted.
const MAX_BODY: u64 = 4 << 20;

#[derive(Debug)]
pub struct RpcError(i64, String);

/// The transactions a request sends, by call index (0 for a single call): decoded, and their
/// ed25519 signatures checked, by the HTTP worker rather than the core thread.
pub type Prepared = HashMap<usize, Result<Transaction, RpcError>>;

fn invalid(msg: impl Into<String>) -> RpcError {
    RpcError(-32602, msg.into())
}

type R = Result<Value, RpcError>;

fn param<'a>(params: &'a Value, i: usize) -> Option<&'a Value> {
    params.as_array().and_then(|a| a.get(i))
}

fn pubkey_param(params: &Value, i: usize) -> Result<Pubkey, RpcError> {
    let s = param(params, i).and_then(Value::as_str).ok_or_else(|| invalid("expected a base58 public key"))?;
    Pubkey::from_str(s).map_err(|_| invalid("invalid public key"))
}

fn sig_from(v: &Value) -> Result<Signature, RpcError> {
    let s = v.as_str().ok_or_else(|| invalid("expected a base58 signature"))?;
    Signature::from_str(s).map_err(|_| invalid("invalid signature"))
}

/// A Bitcoin txid in display hex, returned in internal byte order.
fn txid_param(params: &Value, i: usize) -> Result<[u8; 32], RpcError> {
    let s = param(params, i).and_then(Value::as_str).ok_or_else(|| invalid("expected a txid"))?;
    if s.len() != 64 {
        return Err(invalid("txid: 64 hex characters"));
    }
    let mut b = [0u8; 32];
    for (i, out) in b.iter_mut().enumerate() {
        *out = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| invalid("txid: hex"))?;
    }
    b.reverse();
    Ok(b)
}

fn b64(s: &str) -> Result<Vec<u8>, RpcError> {
    base64::engine::general_purpose::STANDARD.decode(s).map_err(|_| invalid("invalid base64"))
}

fn err_text(r: &Result<(), btcf_runtime::TxError>) -> Value {
    match r {
        Ok(()) => Value::Null,
        Err(e) => json!(format!("{e:?}")),
    }
}

fn parse_error() -> String {
    json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}}).to_string()
}

/// Handles one request body (a call or a batch) and returns the response body.
pub fn handle(node: &mut Node, body: &str) -> String {
    match serde_json::from_str(body) {
        Ok(v) => {
            let sent = prepare(&v, &node.chain.checked);
            handle_parsed(node, v, sent)
        }
        Err(_) => parse_error(),
    }
}

/// [`handle`] of a request already parsed, its transactions [`prepare`]d.
pub fn handle_parsed(node: &mut Node, request: Value, mut sent: Prepared) -> String {
    let out = match request {
        Value::Array(calls) => Value::Array(calls.iter().enumerate().map(|(i, c)| call(node, c, sent.remove(&i))).collect()),
        c => call(node, &c, sent.remove(&0)),
    };
    out.to_string()
}

/// Decodes the transactions of the `sendTransaction` calls in `request` and checks their
/// signatures (in parallel for a large batch). Runs on an HTTP worker.
pub fn prepare(request: &Value, checked: &Checked) -> Prepared {
    let calls: Vec<&Value> = match request {
        Value::Array(calls) => calls.iter().collect(),
        c => vec![c],
    };
    let mut out: Prepared = calls
        .iter()
        .enumerate()
        .filter(|(_, c)| c.get("method").and_then(Value::as_str) == Some("sendTransaction"))
        .map(|(i, c)| (i, decode_tx(c.get("params").unwrap_or(&Value::Null))))
        .collect();
    let decoded: Vec<(usize, &Transaction)> = out.iter().filter_map(|(i, r)| r.as_ref().ok().map(|tx| (*i, tx))).collect();
    let valid = checked.verify_each(&decoded.iter().map(|(_, tx)| *tx).collect::<Vec<_>>());
    let forged: Vec<usize> = decoded.iter().zip(valid).filter(|(_, ok)| !ok).map(|((i, _), _)| *i).collect();
    for i in forged {
        out.insert(i, Err(rejected(btcf_runtime::TxError::InvalidSignature)));
    }
    out
}

/// The transactions whose signatures are valid (relayed by a peer).
pub fn verified(txs: Vec<Transaction>, checked: &Checked) -> Vec<Transaction> {
    let valid = checked.verify_each(&txs.iter().collect::<Vec<_>>());
    txs.into_iter().zip(valid).filter_map(|(tx, ok)| ok.then_some(tx)).collect()
}

fn rejected(e: btcf_runtime::TxError) -> RpcError {
    RpcError(-32002, format!("Transaction rejected: {e:?}"))
}

/// The transaction of a `sendTransaction` call (base64 only).
fn decode_tx(params: &Value) -> Result<Transaction, RpcError> {
    let data = param(params, 0).and_then(Value::as_str).ok_or_else(|| invalid("expected a transaction"))?;
    let encoding = param(params, 1).and_then(|c| c.get("encoding")).and_then(Value::as_str).unwrap_or("base58");
    if encoding != "base64" {
        return Err(invalid("only base64 encoding is supported"));
    }
    bincode::deserialize(&b64(data)?).map_err(|_| invalid("invalid transaction"))
}

fn preflight(params: &Value) -> bool {
    !param(params, 1).and_then(|c| c.get("skipPreflight")).and_then(Value::as_bool).unwrap_or(false)
}

fn call(node: &mut Node, req: &Value, sent: Option<Result<Transaction, RpcError>>) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(json!([]));
    let result = match sent {
        Some(tx) => tx.and_then(|tx| node.submit_checked(tx, preflight(&params), true).map(|sig| json!(sig.to_string())).map_err(rejected)),
        None => dispatch(node, method, &params),
    };
    match result {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(RpcError(code, message)) => json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}),
    }
}

fn dispatch(node: &mut Node, method: &str, params: &Value) -> R {
    let chain = &node.chain;
    let slot = chain.height();
    let ctx = json!({"slot": slot});
    let rt = chain.runtime();
    match method {
        "getHealth" => Ok(json!("ok")),
        "getVersion" => Ok(json!({"solana-core": concat!("btcf-", env!("CARGO_PKG_VERSION")), "feature-set": 0})),
        "getGenesisHash" => Ok(json!(chain.chain_id().to_string())),
        "getSlot" | "getBlockHeight" => Ok(json!(slot)),
        "getLatestBlockhash" => Ok(json!({
            "context": ctx,
            "value": {"blockhash": rt.latest_blockhash().to_string(), "lastValidBlockHeight": slot + btcf_runtime::MAX_RECENT_BLOCKHASHES as u64}
        })),
        "getBalance" => Ok(json!({"context": ctx, "value": rt.account(&pubkey_param(params, 0)?).btcf})),
        "getMinimumBalanceForRentExemption" => Ok(json!(0)),
        "getFeeForMessage" => {
            let bytes = b64(param(params, 0).and_then(Value::as_str).ok_or_else(|| invalid("expected a base64 message"))?)?;
            let message: solana_message::Message = bincode::deserialize(&bytes).map_err(|_| invalid("invalid message"))?;
            let n = message.header.num_required_signatures as usize;
            let tx = Transaction { signatures: vec![Signature::default(); n], message };
            Ok(json!({"context": ctx, "value": rt.fee_for(&tx)}))
        }
        "sendTransaction" => {
            let tx = decode_tx(params)?;
            node.submit(tx, preflight(params)).map(|sig| json!(sig.to_string())).map_err(rejected)
        }
        "getSignatureStatuses" => {
            let sigs = param(params, 0).and_then(Value::as_array).ok_or_else(|| invalid("expected signatures"))?;
            let mut value = Vec::with_capacity(sigs.len());
            for s in sigs {
                let sig = sig_from(s)?;
                value.push(match chain.tx(&sig) {
                    Some(r) => json!({"slot": r.slot, "confirmations": null, "err": err_text(&r.receipt.status),
                                      "status": if r.receipt.status.is_ok() { json!({"Ok": null}) } else { json!({"Err": err_text(&r.receipt.status)}) },
                                      "confirmationStatus": "finalized"}),
                    // Dropped without inclusion: final unless resubmitted.
                    None => match chain.dropped(&sig) {
                        Some(e) => {
                            let err = format!("{e:?}");
                            json!({"slot": null, "confirmations": null, "err": err, "status": {"Err": err},
                                   "confirmationStatus": "dropped"})
                        }
                        None => Value::Null,
                    },
                });
            }
            Ok(json!({"context": ctx, "value": value}))
        }
        "getTransaction" => {
            let sig = sig_from(param(params, 0).ok_or_else(|| invalid("expected a signature"))?)?;
            Ok(match chain.tx(&sig).and_then(|r| chain.transaction(r).map(|tx| (r, tx))) {
                None => Value::Null,
                Some((r, tx)) => json!({
                    "slot": r.slot,
                    "blockTime": r.block_time,
                    "meta": {"fee": r.receipt.fee, "err": err_text(&r.receipt.status), "logMessages": r.receipt.logs},
                    "transaction": {
                        "signatures": tx.signatures.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                        "accounts": tx.message.account_keys.iter().map(|k| k.to_string()).collect::<Vec<_>>(),
                    },
                    "timing": {"receivedMs": r.received_ms, "finalizedMs": r.finalized_ms,
                               "latencyMs": r.received_ms.map(|t| r.finalized_ms.saturating_sub(t))},
                }),
            })
        }
        "getSignaturesForAddress" => {
            let key = pubkey_param(params, 0)?;
            let limit = param(params, 1).and_then(|c| c.get("limit")).and_then(Value::as_u64).unwrap_or(1000).min(1000) as usize;
            let list: Vec<Value> = chain
                .signatures_for(&key)
                .iter()
                .rev()
                .take(limit)
                .filter_map(|s| chain.tx(s).map(|r| (s, r)))
                .map(|(s, r)| json!({"signature": s.to_string(), "slot": r.slot, "err": err_text(&r.receipt.status), "blockTime": r.block_time,
                                     "confirmationStatus": "finalized"}))
                .collect();
            Ok(json!(list))
        }
        "getBlock" => {
            let h = param(params, 0).and_then(Value::as_u64).ok_or_else(|| invalid("expected a slot"))?;
            Ok(match chain.block(h) {
                None => Value::Null,
                Some((b, c)) => json!({
                    "slot": h,
                    "blockhash": b.hash().to_string(),
                    "previousBlockhash": b.header.parent.to_string(),
                    "parentSlot": h - 1,
                    "blockTime": b.header.timestamp,
                    "producer": b.header.producer.to_string(),
                    "stateHash": b.header.state_hash.to_string(),
                    // Null where the certificate is not kept (a descendant certifies the block).
                    "round": c.as_ref().map(|c| c.round),
                    "commitSignatures": c.as_ref().map(|c| c.votes.len()),
                    "signatures": b.txs.iter().map(|t| t.signatures[0].to_string()).collect::<Vec<_>>(),
                }),
            })
        }

        // ------------------------------------------------------------ BTCf
        "btcf_getAccount" => {
            let who = pubkey_param(params, 0)?;
            let a = rt.account(&who);
            let l = rt.bank().ledger().preview(chain.now().max(rt.timestamp())).unwrap_or(*rt.bank().ledger());
            let (assets, shares) = l.share_price().map_err(|e| RpcError(-32000, format!("{e:?}")))?;
            let value = (a.sbtcf as u128 * assets as u128 / shares as u128) as u64;
            // `postQuantum`: an ML-DSA-65 key is registered; the account's transactions need both signatures.
            // `postQuantumKey`: that public key, so a wallet can refuse a different local seed before sending.
            let pq = rt.pq_key(&who);
            Ok(json!({"btcf": a.btcf, "sbtcf": a.sbtcf, "sbtcfValue": value, "postQuantum": pq.is_some(), "postQuantumKey": pq.map(hex)}))
        }
        "btcf_getLedger" => ledger_json(node),
        "btcf_getValidators" => {
            let bank = rt.bank();
            let mut keys: Vec<&Pubkey> = bank.validator_balances().keys().collect();
            for k in bank.validators().keys().chain(bank.candidates().keys()) {
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
            keys.sort();
            Ok(json!(keys
                .into_iter()
                .map(|k| json!({
                    "pubkey": k.to_string(),
                    "active": bank.validators().contains_key(k),
                    "points": bank.validators().get(k).copied().unwrap_or(0),
                    "unclaimed": bank.validator_balances().get(k).copied().unwrap_or(0),
                    "candidateSince": bank.candidates().get(k).map(|c| c.since),
                    "checks": bank.candidates().get(k).map(|c| c.hits + c.misses),
                    "signingKey": bank.candidates().get(k).and_then(|c| c.signing_key.map(|b| b.iter().map(|x| format!("{x:02x}")).collect::<String>())),
                    "hits": bank.candidates().get(k).map(|c| c.hits),
                    "bitcoinKey": rt.btc_keys().get(k).map(|b| hex(b)),
                }))
                .collect::<Vec<_>>()))
        }
        "btcf_getRedeems" => Ok(json!(rt
            .redeems()
            .iter()
            .map(|(id, r)| json!({"id": id, "owner": r.owner.to_string(), "payoutSats": r.payout_sats,
                                  "scriptPubkey": hex(&r.script_pubkey)}))
            .collect::<Vec<_>>())),
        "btcf_getTickets" => {
            let owner = match param(params, 0) {
                Some(Value::String(_)) => Some(pubkey_param(params, 0)?),
                _ => None,
            };
            let tickets = rt.bank().tickets();
            Ok(json!(rt
                .ticket_owners()
                .iter()
                .filter(|(_, o)| owner.is_none_or(|w| w == **o))
                .filter_map(|(id, o)| tickets.get(id).map(|t| json!({"id": id, "owner": o.to_string(), "assets": t.assets, "unlockTs": t.unlock_ts})))
                .collect::<Vec<_>>()))
        }
        "btcf_getFees" => {
            let p = rt.bank().ledger().params;
            Ok(json!({
                "feePerSignature": rt.fee_per_signature(),
                "mintFeeBps": p.mint_fee_bps, "redeemFeeBps": p.redeem_fee_bps,
                "minDepositSats": p.min_deposit_sats, "minRedeemSats": p.min_redeem_sats,
                "minStake": p.min_stake, "unbondingSeconds": p.unbonding_seconds,
                "btcConfirmations": node.bridge.as_ref().map(|b| b.config.confirmations),
                // A one-input payment with change from the current multisig: the fee follows its weight.
                "btcWithdrawalFeeSats": node.bridge.as_ref().map(|b| b.payment_fee(rt.custody())),
                "btcFeeRateSatVb": node.bridge.as_ref().map(|b| b.config.fee_rate_sat_vb),
            }))
        }
        "btcf_getDepositAddress" => {
            // A mint pays the reserve address and names the account in a 32-byte OP_RETURN of the
            // same transaction (SPEC §8): the address is the reserve's, the same for everyone.
            let key = pubkey_param(params, 0)?;
            let b = node.bridge.as_ref().ok_or_else(|| RpcError(-32001, "this node has no Bitcoin bridge configured".into()))?;
            let network = b.config.network().map_err(|e| RpcError(-32001, e))?;
            let target = rt.target_custody();
            let custody = if target != *rt.custody() && !target.keys.is_empty() { target } else { rt.custody().clone() };
            let fed = crate::bridge::federation(&custody).map_err(|e| RpcError(-32001, e))?;
            let address = crate::bridge::reserve_address(network, &fed).map_err(|e| RpcError(-32001, e))?;
            Ok(json!({"address": address, "opReturn": hex(&key.to_bytes()), "network": b.config.network,
                      "confirmations": b.config.confirmations, "minDepositSats": b.config.min_deposit_sats}))
        }
        "btcf_getDepositRecipients" => {
            Ok(json!(node.bridge.as_ref().map(|b| b.recipients.iter().map(|k| k.to_string()).collect::<Vec<_>>()).unwrap_or_default()))
        }
        "btcf_getReserve" => {
            let l = rt.bank().ledger();
            let network = node.bridge.as_ref().and_then(|b| b.config.network().ok());
            // Federations as recorded on chain, with their Bitcoin address when this node knows the network.
            let describe = |c: &btcf_runtime::Custody| {
                let address = network.and_then(|n| crate::bridge::federation(c).and_then(|f| crate::bridge::reserve_address(n, &f)).ok());
                json!({"threshold": c.threshold, "keys": c.keys.iter().map(|k| hex(k)).collect::<Vec<_>>(),
                       "hash": hex(&c.hash()), "address": address})
            };
            let custody = describe(rt.custody());
            let target = rt.target_custody();
            let rotation = (target != *rt.custody() && !target.keys.is_empty()).then(|| describe(&target));
            // Mints go to the federation the reserve is moving to, so that the move leaves nothing behind.
            let address = rotation.as_ref().unwrap_or(&custody)["address"].clone();
            let active = rt.bank().validators();
            Ok(json!({
                "address": address,
                "network": node.bridge.as_ref().map(|b| b.config.network.clone()),
                "threshold": rt.custody().threshold,
                "signers": rt.custody().keys.len(),
                "custody": custody,
                "rotation": rotation,
                "retired": rt.retired_custodies().iter().map(describe).collect::<Vec<_>>(),
                "validators": rt.btc_keys().iter().filter(|(v, _)| active.contains_key(v))
                    .map(|(v, k)| json!({"pubkey": v.to_string(), "bitcoinKey": hex(k)})).collect::<Vec<_>>(),
                "totalSats": l.reserve_total, "committedSats": l.reserve_committed,
                "freeSats": l.reserve_free().unwrap_or(0),
            }))
        }
        "btcf_getBitcoinTxStatus" => {
            let txid = txid_param(params, 0)?;
            Ok(json!({"used": rt.btc_spent(&txid)}))
        }
        "btcf_getDepositStatus" => {
            let txid = txid_param(params, 0)?;
            let vout = param(params, 1).and_then(Value::as_u64).ok_or_else(|| invalid("expected vout"))? as u32;
            let credited = rt.bank().is_credited(&btcf_chain::OutPoint { txid, vout });
            let attestations: Vec<Value> = rt
                .attestations()
                .iter()
                .filter_map(|(a, by)| match a {
                    btcf_runtime::Attestation::Deposit { txid: t, vout: v, sats, recipient } if *t == txid && *v == vout => Some(json!({
                        "sats": sats, "recipient": recipient.to_string(),
                        "attesters": by.iter().map(|k| k.to_string()).collect::<Vec<_>>(),
                    })),
                    _ => None,
                })
                .collect();
            Ok(json!({"credited": credited, "attestations": attestations}))
        }
        "btcf_getAttestations" => Ok(json!(rt
            .attestations()
            .iter()
            .map(|(a, by)| {
                let by: Vec<String> = by.iter().map(|k| k.to_string()).collect();
                match a {
                    btcf_runtime::Attestation::Deposit { txid, vout, sats, recipient } => json!({"kind": "deposit",
                        "txid": btcf_runtime::txid_hex(txid), "vout": vout, "sats": sats, "recipient": recipient.to_string(), "attesters": by}),
                    btcf_runtime::Attestation::Settle { id, btc_txid } => json!({"kind": "settle", "id": id,
                        "txid": btcf_runtime::txid_hex(btc_txid), "attesters": by}),
                    btcf_runtime::Attestation::Rotation { btc_txid, fee_sats, target } => json!({"kind": "rotation",
                        "txid": btcf_runtime::txid_hex(btc_txid), "feeSats": fee_sats, "target": hex(target), "attesters": by}),
                    btcf_runtime::Attestation::Consolidation { btc_txid, fee_sats } => json!({"kind": "consolidation",
                        "txid": btcf_runtime::txid_hex(btc_txid), "feeSats": fee_sats, "attesters": by}),
                    btcf_runtime::Attestation::Refund { id } => json!({"kind": "refund", "id": id, "attesters": by}),
                }
            })
            .collect::<Vec<_>>())),
        "btcf_getNetwork" => {
            let validators = chain.validators();
            let n = validators.len();
            let mut f: Vec<u64> = node.finality_ms.iter().copied().collect();
            f.sort_unstable();
            let last = chain.block(slot).map(|(b, _)| b.header.producer.to_string());
            Ok(json!({
                "slot": slot,
                // Blocks below `firstBlock` are pruned; transactions before `snapshotBase` are not indexed.
                "firstBlock": chain.first_block(),
                "snapshotBase": chain.base(),
                "timestamp": rt.timestamp(),
                "validators": validators.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
                "quorum": 2 * n / 3 + 1,
                "producer": last,
                "finalityMs": f.get(f.len() / 2),
                "round": node.consensus.round(),
                "peers": node.peer_count(),
                "mempool": chain.mempool_len(),
                "node": node.pubkey().to_string(),
                "isValidator": node.consensus.is_validator(),
            }))
        }
        "btcf_getStateHash" => Ok(json!({"slot": slot, "stateHash": rt.state_hash().to_string(), "tip": chain.tip_hash().to_string()})),
        _ => Err(RpcError(-32601, format!("method not found: {method}"))),
    }
}

fn ledger_json(node: &Node) -> R {
    let rt = node.chain.runtime();
    let now = node.chain.now().max(rt.timestamp());
    let l = rt.bank().ledger().preview(now).unwrap_or(*rt.bank().ledger());
    let e = |e: btcf_core::Error| RpcError(-32000, format!("{e:?}"));
    let (cs, cf) = l.coverage().map_err(e)?;
    let (pa, ps) = l.share_price().map_err(e)?;
    Ok(json!({
        "reserveTotal": l.reserve_total, "reserveCommitted": l.reserve_committed, "reserveFree": l.reserve_free().map_err(e)?,
        "supply": l.supply, "pending": l.pending_emission().map_err(e)?, "supplyEffective": l.effective_supply().map_err(e)?,
        "liquid": l.liquid().map_err(e)?, "poolAssets": l.pool_assets, "poolShares": l.pool_shares,
        "unvestedRewards": l.unvested_rewards, "unbondingTotal": l.unbonding_total, "validatorUnclaimed": l.validator_unclaimed,
        "epoch": l.epoch, "epochStartTs": l.epoch_start_ts, "epochEndTs": l.epoch_end_ts().map_err(e)?, "vestEndTs": l.vest_end_ts,
        "accSupplySeconds": l.acc_supply_seconds.to_string(),
        "coverage": {"sats": cs, "fsat": cf}, "sharePrice": {"assets": pa, "shares": ps},
        "annualRate": "4%",
        "validatorShare": format!("{}%", VALIDATOR_SHARE_BPS * 100 / BPS_DEN),
        "stakerShare": format!("{}%", (BPS_DEN - VALIDATOR_SHARE_BPS) * 100 / BPS_DEN),
        "asOf": now,
    }))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// -------------------------------------------------------------------- HTTP

const CORS: [(&str, &str); 3] = [
    ("Access-Control-Allow-Origin", "*"),
    ("Access-Control-Allow-Methods", "POST, GET, OPTIONS"),
    ("Access-Control-Allow-Headers", "Content-Type, solana-client"),
];

fn header(k: &str, v: &str) -> tiny_http::Header {
    tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()).expect("static header")
}

fn with_cors<R: std::io::Read>(mut resp: tiny_http::Response<R>) -> tiny_http::Response<R> {
    for (k, v) in CORS {
        resp.add_header(header(k, v));
    }
    resp
}

fn content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    }
}

/// Resolves a URL path inside `root`, refusing anything that could escape it.
fn static_path(root: &Path, url: &str) -> Option<PathBuf> {
    let rel = url.split(['?', '#']).next().unwrap_or("/").trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };
    let rel = Path::new(rel);
    if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
        return None;
    }
    let p = root.join(rel);
    if p.is_file() {
        Some(p)
    } else {
        // Single-page app: unknown routes get the index.
        Some(root.join("index.html")).filter(|p| p.is_file())
    }
}

/// A running HTTP server; [`RpcServer::stop`] releases its socket.
pub struct RpcServer {
    pub addr: SocketAddr,
    server: Arc<tiny_http::Server>,
    workers: Vec<thread::JoinHandle<()>>,
}

impl RpcServer {
    pub fn stop(self) {
        for _ in &self.workers {
            self.server.unblock();
        }
        for w in self.workers {
            let _ = w.join();
        }
    }
}

const WORKERS: usize = 4;

/// Serves HTTP on `listener`.
pub fn serve(listener: TcpListener, core: Sender<Event>, web_dir: Option<PathBuf>, checked: Arc<Checked>) -> std::io::Result<RpcServer> {
    let addr = listener.local_addr()?;
    let server = Arc::new(tiny_http::Server::from_listener(listener, None).map_err(std::io::Error::other)?);
    let web = Arc::new(web_dir);
    let mut workers = Vec::new();
    for i in 0..WORKERS {
        let (server, core, web, checked) = (server.clone(), core.clone(), web.clone(), checked.clone());
        workers.push(thread::Builder::new().name(format!("rpc-{i}")).spawn(move || {
            for mut req in server.incoming_requests() {
                let resp = match req.method() {
                    tiny_http::Method::Options => with_cors(tiny_http::Response::empty(204).boxed()),
                    tiny_http::Method::Post => {
                        let mut body = String::new();
                        let ok = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), MAX_BODY), &mut body).is_ok();
                        // Parsing, decoding and signature checks happen here, on this worker.
                        let answer = match serde_json::from_str::<Value>(&body) {
                            _ if !ok => None,
                            Err(_) => Some(parse_error()),
                            Ok(request) => {
                                let sent = prepare(&request, &checked);
                                let (tx, rx) = mpsc::channel();
                                if core.send(Event::Rpc { request, sent, reply: tx }).is_ok() {
                                    rx.recv_timeout(Duration::from_secs(15)).ok()
                                } else {
                                    None
                                }
                            }
                        };
                        match answer {
                            Some(a) => with_cors(
                                tiny_http::Response::from_string(a).with_header(header("Content-Type", "application/json")).boxed(),
                            ),
                            None => with_cors(tiny_http::Response::from_string("node unavailable").with_status_code(503).boxed()),
                        }
                    }
                    tiny_http::Method::Get => match web.as_ref().as_ref().and_then(|root| static_path(root, req.url())) {
                        Some(p) => match fs::read(&p) {
                            Ok(bytes) => with_cors(
                                tiny_http::Response::from_data(bytes).with_header(header("Content-Type", content_type(&p))).boxed(),
                            ),
                            Err(_) => tiny_http::Response::from_string("not found").with_status_code(404).boxed(),
                        },
                        None => with_cors(tiny_http::Response::from_string("BTCf node: JSON-RPC on POST /").boxed()),
                    },
                    _ => tiny_http::Response::from_string("method not allowed").with_status_code(405).boxed(),
                };
                let _ = req.respond(resp);
            }
        })?);
    }
    Ok(RpcServer { addr, server, workers })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir(tag: &str) -> TempDir {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("btcf-node-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    #[test]
    fn static_path_resolves_files_and_spa_fallback() {
        let root = temp_dir("static");
        fs::write(root.0.join("index.html"), "<!doctype html><title>BTCf</title>").unwrap();
        fs::write(root.0.join("app.js"), "console.log('btcf');").unwrap();

        assert_eq!(static_path(&root.0, "/"), Some(root.0.join("index.html")));
        assert_eq!(static_path(&root.0, ""), Some(root.0.join("index.html")));
        assert_eq!(static_path(&root.0, "/app.js"), Some(root.0.join("app.js")));
        assert_eq!(static_path(&root.0, "/app.js?v=1"), Some(root.0.join("app.js")));
        assert_eq!(static_path(&root.0, "/unknown/route"), Some(root.0.join("index.html")));

        assert_eq!(static_path(&root.0, "/../etc/passwd"), None);
        assert_eq!(static_path(&root.0, "/a/../../x"), None);
    }

    #[test]
    fn static_path_without_index_has_no_fallback() {
        let root = temp_dir("static-no-index");

        assert_eq!(static_path(&root.0, "/missing.js"), None);
        assert_eq!(static_path(&root.0, "/"), None);
    }

    #[test]
    fn content_type_covers_static_assets() {
        assert_eq!(content_type(Path::new("index.html")), "text/html; charset=utf-8");
        assert_eq!(content_type(Path::new("app.js")), "text/javascript; charset=utf-8");
        assert_eq!(content_type(Path::new("style.css")), "text/css; charset=utf-8");
        assert_eq!(content_type(Path::new("data.json")), "application/json");
        assert_eq!(content_type(Path::new("logo.svg")), "image/svg+xml");
        assert_eq!(content_type(Path::new("bundle.unknown")), "application/octet-stream");
    }
}
