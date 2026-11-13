//! Minimal JSON-RPC client over HTTP/1.1 (std only), for the wallet CLI, the bridge and tests.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::str::FromStr;
use std::time::{Duration, Instant};

use base64::Engine;
use btcf_runtime::{Hash, Pubkey, Signature, Transaction};
use serde_json::{json, Value};

#[derive(Clone, Debug)]
pub struct RpcClient {
    addr: SocketAddr,
    host: String,
    pub timeout: Duration,
}

impl RpcClient {
    /// `url` like `http://127.0.0.1:8899` (plain HTTP only: the node is meant for local test networks).
    pub fn new(url: &str) -> Result<Self, String> {
        let hostport = url.strip_prefix("http://").ok_or("only http:// URLs are supported")?.trim_end_matches('/');
        let addr = hostport
            .to_socket_addrs()
            .map_err(|e| format!("{hostport}: {e}"))?
            .next()
            .ok_or_else(|| format!("{hostport}: no address"))?;
        Ok(Self { addr, host: hostport.to_owned(), timeout: Duration::from_secs(20) })
    }

    pub fn from_addr(addr: SocketAddr) -> Self {
        Self { addr, host: addr.to_string(), timeout: Duration::from_secs(20) }
    }

    fn post(&self, body: &str) -> Result<String, String> {
        let mut s = TcpStream::connect_timeout(&self.addr, self.timeout).map_err(|e| format!("connect {}: {e}", self.addr))?;
        s.set_read_timeout(Some(self.timeout)).ok();
        let req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.host,
            body.len(),
            body
        );
        s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).map_err(|e| e.to_string())?;
        let text = String::from_utf8(raw).map_err(|_| "non-UTF-8 response")?;
        let (head, body) = text.split_once("\r\n\r\n").ok_or("malformed HTTP response")?;
        let status = head.split_whitespace().nth(1).unwrap_or("");
        if status != "200" {
            return Err(format!("HTTP {status}: {body}"));
        }
        if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
            return Ok(dechunk(body));
        }
        Ok(body.to_owned())
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let v: Value = serde_json::from_str(&self.post(&body)?).map_err(|e| e.to_string())?;
        if let Some(e) = v.get("error") {
            return Err(e.get("message").and_then(Value::as_str).unwrap_or("error").to_owned());
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }

    pub fn latest_blockhash(&self) -> Result<Hash, String> {
        let v = self.call("getLatestBlockhash", json!([]))?;
        let s = v["value"]["blockhash"].as_str().ok_or("no blockhash")?;
        Hash::from_str(s).map_err(|e| format!("{e:?}"))
    }

    pub fn slot(&self) -> Result<u64, String> {
        self.call("getSlot", json!([]))?.as_u64().ok_or_else(|| "no slot".into())
    }

    pub fn send(&self, tx: &Transaction) -> Result<Signature, String> {
        self.send_with(tx, false)
    }

    pub fn send_with(&self, tx: &Transaction, skip_preflight: bool) -> Result<Signature, String> {
        let bytes = bincode::serialize(tx).map_err(|e| e.to_string())?;
        let data = base64::engine::general_purpose::STANDARD.encode(bytes);
        let v = self.call("sendTransaction", json!([data, {"encoding": "base64", "skipPreflight": skip_preflight}]))?;
        Signature::from_str(v.as_str().ok_or("no signature")?).map_err(|e| format!("{e:?}"))
    }

    /// Sends several transactions in one JSON-RPC batch: one result per transaction, in order.
    pub fn send_batch(&self, txs: &[Transaction], skip_preflight: bool) -> Result<Vec<Result<Signature, String>>, String> {
        let calls: Vec<Value> = txs
            .iter()
            .enumerate()
            .map(|(i, tx)| {
                let data = base64::engine::general_purpose::STANDARD.encode(bincode::serialize(tx).expect("a transaction always encodes"));
                json!({"jsonrpc": "2.0", "id": i, "method": "sendTransaction", "params": [data, {"encoding": "base64", "skipPreflight": skip_preflight}]})
            })
            .collect();
        let v: Value = serde_json::from_str(&self.post(&Value::Array(calls).to_string())?).map_err(|e| e.to_string())?;
        let answers = v.as_array().ok_or("not a batch response")?;
        if answers.len() != txs.len() {
            return Err("batch response of another length".into());
        }
        Ok(answers
            .iter()
            .map(|a| match (a.get("result").and_then(Value::as_str), a.get("error")) {
                (Some(s), _) => Signature::from_str(s).map_err(|e| format!("{e:?}")),
                (None, e) => Err(e.and_then(|e| e.get("message")).and_then(Value::as_str).unwrap_or("error").to_owned()),
            })
            .collect())
    }

    /// Status of a transaction: `None` while not finalized, else `Ok` or the failure reason.
    pub fn status(&self, sig: &Signature) -> Result<Option<Result<(), String>>, String> {
        let v = self.call("getSignatureStatuses", json!([[sig.to_string()]]))?;
        let s = &v["value"][0];
        if s.is_null() {
            return Ok(None);
        }
        Ok(Some(match &s["err"] {
            Value::Null => Ok(()),
            e => Err(e.as_str().map(str::to_owned).unwrap_or_else(|| e.to_string())),
        }))
    }

    /// Waits until `sig` is finalized; returns its outcome and the time waited.
    pub fn wait(&self, sig: &Signature, timeout: Duration) -> Result<(Result<(), String>, Duration), String> {
        let start = Instant::now();
        loop {
            if let Some(r) = self.status(sig)? {
                return Ok((r, start.elapsed()));
            }
            if start.elapsed() > timeout {
                return Err(format!("{sig} not finalized after {timeout:?}"));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn balance(&self, key: &Pubkey) -> Result<Value, String> {
        self.call("btcf_getAccount", json!([key.to_string()]))
    }
}

fn dechunk(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some((size, tail)) = rest.split_once("\r\n") {
        let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        // `get` refuses a size that is too large or falls inside a UTF-8 character.
        let (Some(chunk), Some(next)) = (tail.get(..n), tail.get(n..)) else { break };
        if n == 0 {
            break;
        }
        out.push_str(chunk);
        rest = next.trim_start_matches("\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dechunk_decodes_chunked_body() {
        assert_eq!(dechunk("5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"), "hello world");
    }

    #[test]
    fn dechunk_empty_body_is_empty() {
        assert_eq!(dechunk(""), "");
    }

    #[test]
    fn dechunk_truncated_chunk_stops_without_panicking() {
        assert_eq!(dechunk("5\r\nhel"), "");
        assert_eq!(dechunk("5\r\nhello\r\n3\r\nab"), "hello");
        // A size that ends inside a multi-byte character.
        assert_eq!(dechunk("2\r\né\r\n1\r\né\r\n0\r\n\r\n"), "é");
    }
}
