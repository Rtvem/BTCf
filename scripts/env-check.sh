#!/usr/bin/env bash
# Reports the toolchain available in the build environment (WSL/Linux).
export PATH="$HOME/.cargo/bin:$HOME/.local/share/solana/install/active_release/bin:$HOME/.local/bin:$PATH"
echo "USER=$(whoami) HOME=$HOME"
lsb_release -ds 2>/dev/null
echo "cpus=$(nproc)"
free -g | sed -n 2p
df -h "$HOME" | tail -1
for c in git rustc cargo node npm pnpm solana solana-test-validator cargo-build-sbf anchor avm bitcoind bitcoin-cli gcc pkg-config docker python3 curl; do
  printf '%s -> ' "$c"
  command -v "$c" || echo MISSING
done
rustc --version 2>/dev/null
solana --version 2>/dev/null
anchor --version 2>/dev/null
bitcoind --version 2>/dev/null | head -1
curl -sS -m 15 -o /dev/null -w 'net-rust:%{http_code}\n' https://static.rust-lang.org/dist/channel-rust-stable.toml.sha256
curl -sS -m 15 -o /dev/null -w 'net-crates:%{http_code}\n' https://index.crates.io/config.json
curl -sS -m 15 -o /dev/null -w 'net-github:%{http_code}\n' https://github.com
if sudo -n true 2>/dev/null; then echo SUDO_OK; else echo SUDO_NEEDS_PW; fi
