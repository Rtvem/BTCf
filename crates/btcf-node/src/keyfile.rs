//! Keypair files in the Solana CLI format: a JSON array of the 64 secret+public key bytes.
//! These are **test** keys for local networks; they are written with owner-only permissions where
//! the platform supports it and must stay out of the repository (`.localnet/` is git-ignored).

use std::path::Path;

use btcf_runtime::pq::PqKeypair;
use btcf_runtime::Keypair;

use crate::types::Identity;

pub fn read(path: &Path) -> Result<Keypair, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes: Vec<u8> = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    Keypair::try_from(bytes.as_slice()).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn write(path: &Path, key: &Keypair) -> Result<(), String> {
    write_secret(path, &serde_json::to_string(&key.to_bytes().to_vec()).expect("bytes encode"))
}

fn write_secret(path: &Path, json: &str) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::write(path, json).map_err(|e| format!("{}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Where the ML-DSA-65 seed of the key at `path` lives: `x.json` → `x.pq.json`.
pub fn pq_path(path: &Path) -> std::path::PathBuf {
    let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    path.with_file_name(format!("{stem}.pq.json"))
}

/// The post-quantum key paired with the key file at `path`, if one was created.
pub fn read_pq(path: &Path) -> Result<Option<PqKeypair>, String> {
    let p = pq_path(path);
    if !p.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    let seed: Vec<u8> = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
    let seed: [u8; 32] = seed.try_into().map_err(|_| format!("{}: expected a 32-byte ML-DSA seed", p.display()))?;
    Ok(Some(PqKeypair::from_seed(seed)))
}

/// Writes the ML-DSA seed beside the key file at `path` (owner-only, like the key itself).
pub fn write_pq(path: &Path, key: &PqKeypair) -> Result<(), String> {
    write_secret(&pq_path(path), &serde_json::to_string(&key.seed().to_vec()).expect("bytes encode"))
}

/// A key file and its post-quantum companion: the signing identity of a node or a bridge.
pub fn read_identity(path: &Path) -> Result<Identity, String> {
    Ok(Identity::new(read(path)?, read_pq(path)?))
}

/// Parses a BTCf amount written in decimal (`"0.5"`, `"12"`, `"0.00000001"`) into fsat, exactly.
pub fn parse_amount(s: &str) -> Result<u64, String> {
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    if int.is_empty() && frac.is_empty() || frac.len() > 8 || !int.chars().chain(frac.chars()).all(|c| c.is_ascii_digit()) {
        return Err(format!("invalid amount {s:?}: up to 8 decimals"));
    }
    let int: u64 = if int.is_empty() { 0 } else { int.parse().map_err(|_| format!("amount too large: {s}"))? };
    let frac: u64 = format!("{frac:0<8}").parse().unwrap_or(0);
    int.checked_mul(btcf_core::UNIT).and_then(|x| x.checked_add(frac)).ok_or_else(|| format!("amount too large: {s}"))
}

/// Formats fsat as a decimal BTCf amount with 8 decimals.
pub fn format_amount(fsat: u64) -> String {
    format!("{}.{:08}", fsat / btcf_core::UNIT, fsat % btcf_core::UNIT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts_round_trip_exactly() {
        assert_eq!(parse_amount("1").unwrap(), 100_000_000);
        assert_eq!(parse_amount("0.5").unwrap(), 50_000_000);
        assert_eq!(parse_amount(".00000001").unwrap(), 1);
        assert_eq!(parse_amount("21000000.12345678").unwrap(), 2_100_000_012_345_678);
        assert!(parse_amount("0.000000001").is_err());
        assert!(parse_amount("1e8").is_err());
        assert!(parse_amount("-1").is_err());
        assert!(parse_amount("").is_err());
        assert!(parse_amount("184467440738").is_err());
        assert_eq!(format_amount(123_456_789), "1.23456789");
        assert_eq!(parse_amount(&format_amount(987_654_321)).unwrap(), 987_654_321);
    }

    #[test]
    fn keyfiles_round_trip() {
        let k = Keypair::new_from_array([7; 32]);
        let p = std::env::temp_dir().join(format!("btcf-key-{}.json", std::process::id()));
        write(&p, &k).unwrap();
        assert_eq!(read(&p).unwrap().to_bytes(), k.to_bytes());
        assert!(read_pq(&p).unwrap().is_none());
        let pq = PqKeypair::from_seed([8; 32]);
        write_pq(&p, &pq).unwrap();
        assert!(pq_path(&p).to_string_lossy().ends_with(".pq.json"));
        assert_eq!(read_identity(&p).unwrap().pq.unwrap().public_key(), pq.public_key());
        let _ = std::fs::remove_file(pq_path(&p));
        let _ = std::fs::remove_file(p);
    }
}
