//! `btcf-node`: create a local test network and run validator nodes.
//!
//! ```text
//! btcf-node genesis --validators 4 --out .localnet [--fee 1000]
//! btcf-node run --dir .localnet/v0 --genesis .localnet/genesis.json --p2p 127.0.0.1:9100 \
//!               --peer 127.0.0.1:9101 ... [--rpc 127.0.0.1:8899] [--web apps/web/dist] [--block-ms 100] [--idle-block-ms 60000] [--bridge .localnet/bridge.json]
//!               [--prune | --archive] [--trust-block HEIGHT:HASH]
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
use btcf_runtime::pq::PqKeypair;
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
    // Each validator also gets an independent ML-DSA-65 key (post-quantum), registered at genesis:
    // its votes, blocks and transactions then need both signatures.
    let pq: Vec<PqKeypair> = (0..n).map(|_| PqKeypair::generate()).collect();
    for (i, (k, q)) in keys.iter().zip(&pq).enumerate() {
        let path = out.join(format!("v{i}")).join("identity.json");
        keyfile::write(&path, k)?;
        keyfile::write_pq(&path, q)?;
    }
    let genesis = Genesis {
        genesis_ts: wall_secs(),
        params: GenesisParams::default(),
        validators: keys.iter().map(|k| k.pubkey()).collect(),
        fee_per_signature: fee,
        pq_keys: keys.iter().zip(&pq).map(|(k, q)| (k.pubkey(), q.public_key().to_vec())).collect(),
        // Filled by `btcf-bridge init`, which creates the validators' Bitcoin keys.
        bitcoin_keys: Vec::new(),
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
    let key = keyfile::read_identity(&dir.join("identity.json"))?;
    let p2p: SocketAddr = args.need("--p2p")?.parse().map_err(|_| "--p2p: address")?;
    let peers: Vec<SocketAddr> = args.values("--peer").iter().map(|p| p.parse().map_err(|_| format!("--peer {p}"))).collect::<Result<_, _>>()?;
    let rpc = match args.value("--rpc") {
        Some(a) => Some(TcpListener::bind(&a).map_err(|e| format!("--rpc {a}: {e}"))?),
        None => None,
    };
    let block_ms: u64 = args.value("--block-ms").unwrap_or("100".into()).parse().map_err(|_| "--block-ms: integer")?;
    // An idle chain does not grow: an empty block at most every minute (0: a block every --block-ms).
    let idle: u64 = args.value("--idle-block-ms").unwrap_or("60000".into()).parse().map_err(|_| "--idle-block-ms: integer")?;
    // Restart from the last state snapshot (default); --archive replays everything and indexes every
    // transaction; --prune drops the blocks older than the last snapshot.
    let archive = args.0.iter().any(|a| a == "--archive");
    let prune = args.0.iter().any(|a| a == "--prune");
    if archive && prune {
        return Err("--archive and --prune exclude each other".into());
    }
    let trust = match args.value("--trust-block") {
        None => None,
        Some(v) => {
            let (h, hash) = v.split_once(':').ok_or("--trust-block HEIGHT:HASH")?;
            let h: u64 = h.parse().map_err(|_| "--trust-block: height")?;
            let hash: btcf_runtime::Hash = hash.parse().map_err(|_| "--trust-block: base58 block hash")?;
            if h == 0 || h % btcf_node::chain::SNAPSHOT_EVERY != 0 {
                return Err(format!("--trust-block: snapshots exist every {} blocks", btcf_node::chain::SNAPSHOT_EVERY));
            }
            Some((h, hash))
        }
    };
    let handle = Node::spawn(Config {
        genesis,
        key: key.duplicate(),
        data_dir: Some(dir.join("data")),
        p2p: TcpListener::bind(p2p).map_err(|e| format!("--p2p {p2p}: {e}"))?,
        peers,
        rpc,
        web_dir: args.value("--web").map(PathBuf::from),
        timeouts: Timeouts::default(),
        block_ms,
        idle_block_ms: (idle > 0).then_some(idle),
        bridge: match args.value("--bridge") {
            Some(p) => Some(btcf_node::bridge::BridgeConfig::load(std::path::Path::new(&p))?),
            None => None,
        },
        storage: btcf_node::chain::Storage { snapshots: !archive, prune, ..Default::default() },
        trust,
    })
    .map_err(|e| e.to_string())?;
    let pq = if key.pq.is_some() { "ed25519 + ML-DSA-65" } else { "ed25519" };
    println!("node {} ({pq}) p2p {} rpc {:?}", key.pubkey(), handle.p2p_addr, handle.rpc_addr);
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
