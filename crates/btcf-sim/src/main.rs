use std::process::ExitCode;

use btcf_sim::{simulate, Scenario};

fn usage() -> String {
    let mut out = String::from(
        "btcf-sim: economic simulator driving the real BTCf monetary engine\n\n\
         usage: btcf-sim [--<parameter> <value>]... [--csv <file>]\n\n\
         parameters:\n",
    );
    let default = Scenario::default();
    for (key, help) in Scenario::KEYS {
        out.push_str(&format!("  --{key:<24} {help}\n"));
    }
    out.push_str(&format!("\ndefaults: {default:?}\n"));
    out
}

fn run() -> Result<(), String> {
    let mut scenario = Scenario::default();
    let mut csv = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            print!("{}", usage());
            return Ok(());
        }
        let key = arg.strip_prefix("--").ok_or_else(|| format!("unexpected argument: {arg}"))?;
        let value = args.next().ok_or_else(|| format!("missing value for --{key}"))?;
        if key == "csv" {
            csv = Some(value);
        } else {
            scenario.set(key, &value)?;
        }
    }
    let report = simulate(&scenario)?;
    print!("{}", report.summary());
    if let Some(path) = csv {
        std::fs::write(&path, report.to_csv()).map_err(|e| format!("cannot write {path}: {e}"))?;
        println!("\nMonthly series written to {path}");
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
