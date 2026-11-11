//! `btcf-node`: create a local test network and run validator nodes.
//!
//! ```text
//! btcf-node genesis --validators 4 --out .localnet [--fee 1000]
//! btcf-node run --dir .localnet/v0 --genesis .localnet/genesis.json --p2p 127.0.0.1:9100 \
//!               --peer 127.0.0.1:9101 ... [--rpc 127.0.0.1:8899] [--web apps/web/dist] [--block-ms 400] [--bridge .localnet/bridge.json]
//! ```
//!
//! Local test networks only: the genesis is created with freshly generated keys, and the Bitcoin
//! side (bridge) only accepts regtest or Signet.

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::ExitCode;

use btcf_node::chain::wall_secs;
use btcf_node::consensus::Timeouts;
use btcf_node::keyfile;
use btcf_node::node::{Config, Node};
use btcf_runtime::{Genesis, GenesisParams, Keypair, Signer};

struct Args(Vec<String>);

impl Args {
    fn value(&self, name: &str) -> Option<String> {
        self.0.iter().position(|a| a == name).and_then(|i| self.0.get(i + 1)).cloned()
    }

    fn values(&self, name: &str) -> Vec<String> {
        self.0.windows(2).filter(|w| w[0] == name).map(|w| w[1].clone()).collect()
    }

    fn need(&self, name: &str) -> Result<String, String> {
        self.value(name).ok_or_else(|| format!("missing {name}"))
    }
}

fn genesis(args: &Args) -> Result<(), String> {
    let n: usize = args.value("--validators").unwrap_or("4".into()).parse().map_err(|_| "--validators: integer")?;
    if !(1..=btcf_core::MAX_VALIDATORS).contains(&n) {
        return Err(format!("--validators must be between 1 and {}", btcf_core::MAX_VALIDATORS));
    }
    let out = PathBuf::from(args.value("--out").unwrap_or(".localnet".into()));
    let fee: u64 = args.value("--fee").unwrap_or("1000".into()).parse().map_err(|_| "--fee: integer fsat")?;
    let keys: Vec<Keypair> = (0..n).map(|_| Keypair::new()).collect();
    for (i, k) in keys.iter().enumerate() {
        keyfile::write(&out.join(format!("v{i}")).join("identity.json"), k)?;
    }
    let genesis = Genesis {
        genesis_ts: wall_secs(),
        params: GenesisParams::default(),
        validators: keys.iter().map(|k| k.pubkey()).collect(),
        fee_per_signature: fee,
    };
    let path = out.join("genesis.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&genesis).unwrap()).map_err(|e| e.to_string())?;
    println!("genesis {} ({} validators, fee {fee} fsat/signature)", genesis.hash(), n);
    for (i, k) in keys.iter().enumerate() {
        println!("  v{i} {}", k.pubkey());
    }
    println!("written to {}", out.display());
    Ok(())
}

fn run(args: &Args) -> Result<(), String> {
    let dir = PathBuf::from(args.need("--dir")?);
    let gpath = args.value("--genesis").map(PathBuf::from).unwrap_or_else(|| dir.join("..").join("genesis.json"));
    let genesis: Genesis = serde_json::from_slice(&std::fs::read(&gpath).map_err(|e| format!("{}: {e}", gpath.display()))?)
        .map_err(|e| format!("{}: {e}", gpath.display()))?;
    let key = keyfile::read(&dir.join("identity.json"))?;
    let p2p: SocketAddr = args.need("--p2p")?.parse().map_err(|_| "--p2p: address")?;
    let peers: Vec<SocketAddr> = args.values("--peer").iter().map(|p| p.parse().map_err(|_| format!("--peer {p}"))).collect::<Result<_, _>>()?;
    let rpc = match args.value("--rpc") {
        Some(a) => Some(TcpListener::bind(&a).map_err(|e| format!("--rpc {a}: {e}"))?),
        None => None,
    };
    let block_ms: u64 = args.value("--block-ms").unwrap_or("400".into()).parse().map_err(|_| "--block-ms: integer")?;
    let handle = Node::spawn(Config {
        genesis,
        key: key.insecure_clone(),
        data_dir: Some(dir.join("data")),
        p2p: TcpListener::bind(p2p).map_err(|e| format!("--p2p {p2p}: {e}"))?,
        peers,
        rpc,
        web_dir: args.value("--web").map(PathBuf::from),
        timeouts: Timeouts::default(),
        block_ms,
        bridge: match args.value("--bridge") {
            Some(p) => Some(btcf_node::bridge::BridgeConfig::load(std::path::Path::new(&p))?),
            None => None,
        },
    })
    .map_err(|e| e.to_string())?;
    println!("node {} p2p {} rpc {:?}", key.pubkey(), handle.p2p_addr, handle.rpc_addr);
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = Args(argv.clone());
    let r = match argv.first().map(String::as_str) {
        Some("genesis") => genesis(&args),
        Some("run") => run(&args),
        _ => Err("usage: btcf-node genesis --validators N --out DIR | btcf-node run --dir DIR --p2p ADDR [--peer ADDR]... [--rpc ADDR] [--web DIR]".into()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
