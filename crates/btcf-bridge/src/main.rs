//! `btcf-bridge`: Bitcoin keys of a local federation and the per-validator bridge daemon.
//!
//! ```text
//! btcf-bridge init --dir .localnet [--network regtest] [--confirmations 2] [--min-deposit 10000] [--withdrawal-fee 1000] [--fee-rate 2] [--max-reserve-utxos N] [--start-height N]
//! btcf-bridge run --dir .localnet/v0 --config .localnet/bridge.json --node http://127.0.0.1:8899 [--node URL]... \
//!     --bitcoind http://127.0.0.1:18443 --rpcuser USER --rpcpassword PASS \
//!     --listen 127.0.0.1:9200 [--peer http://127.0.0.1:9201]... [--poll-ms 1000]
//! ```
//!
//! Bitcoin regtest or Signet only (the RPC client and the configuration both refuse other chains).

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use btcf_bitcoin::rpc::BitcoinRpc;
use btcf_bridge::Bridge;
use btcf_node::bridge::BridgeConfig;
use btcf_node::client::RpcClient;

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

    fn num(&self, name: &str, default: u64) -> Result<u64, String> {
        self.value(name).map_or(Ok(default), |v| v.parse().map_err(|_| format!("{name}: integer expected")))
    }
}

fn main() -> ExitCode {
    let args = Args(std::env::args().skip(1).collect());
    let r = match args.0.first().map(String::as_str) {
        Some("init") => (|| -> Result<(), String> {
            let dir = PathBuf::from(args.value("--dir").unwrap_or(".localnet".into()));
            let mut cfg = btcf_bridge::init(
                &dir,
                &args.value("--network").unwrap_or("regtest".into()),
                args.num("--confirmations", 2)?,
                args.num("--min-deposit", 10_000)?,
                args.num("--withdrawal-fee", 1_000)?,
            )?;
            // On Signet the bridges need not read the chain from its genesis.
            cfg.start_height = args.num("--start-height", 0)?;
            cfg.fee_rate_sat_vb = args.num("--fee-rate", cfg.fee_rate_sat_vb)?;
            cfg.max_reserve_utxos = args.num("--max-reserve-utxos", 0)?;
            std::fs::write(dir.join("bridge.json"), serde_json::to_vec_pretty(&cfg).unwrap()).map_err(|e| e.to_string())?;
            println!("federation {}-of-{} on {}: reserve {} (keys recorded in genesis.json)", cfg.threshold, cfg.bitcoin_keys.len(), cfg.network, cfg.reserve_address()?);
            Ok(())
        })(),
        Some("run") => (|| -> Result<(), String> {
            let dir = PathBuf::from(args.need("--dir")?);
            let cfg = BridgeConfig::load(&PathBuf::from(args.need("--config")?))?;
            let btc = BitcoinRpc::new(&args.need("--bitcoind")?, &args.need("--rpcuser")?, &args.need("--rpcpassword")?).map_err(|e| e.to_string())?;
            let nodes = args.values("--node").iter().map(|u| RpcClient::new(u)).collect::<Result<Vec<_>, _>>()?;
            if nodes.is_empty() {
                return Err("at least one --node".into());
            }
            let peers = args.values("--peer").iter().map(|u| RpcClient::new(u)).collect::<Result<Vec<_>, _>>()?;
            let mut bridge = Bridge::new(cfg, &dir, btc, nodes, peers)?;
            let listen = args.need("--listen")?;
            let addr = bridge.serve(TcpListener::bind(&listen).map_err(|e| format!("--listen {listen}: {e}"))?)?;
            println!("bridge for validator {} listening on {addr}", btcf_runtime::Signer::pubkey(&bridge.shared.validator));
            let poll = Duration::from_millis(args.num("--poll-ms", 1_000)?);
            loop {
                bridge.step();
                bridge.log.clear();
                std::thread::sleep(poll);
            }
        })(),
        _ => Err("usage: btcf-bridge init --dir DIR | btcf-bridge run --dir DIR --config FILE --node URL --bitcoind URL --rpcuser U --rpcpassword P --listen ADDR [--peer URL]...".into()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
