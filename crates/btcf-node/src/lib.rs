//! BTCf validator node.
//!
//! - [`types`]: blocks, votes, proposals, commit certificates.
//! - [`consensus`]: Tendermint BFT state machine, pure and deterministic.
//! - [`chain`]: runtime state, finalized blocks, mempool, append-only block log.
//! - [`net`]: TCP mesh between nodes.
//! - [`node`]: the core event loop tying them together.
//! - [`rpc`]: JSON-RPC over HTTP (docs/RPC.md), optional static web app.
//! - [`bridge`]: federation Bitcoin keys and per-recipient deposit addresses (regtest/Signet).
//! - [`client`]: minimal JSON-RPC client (wallet CLI, bridge, tests).

pub mod bridge;
pub mod chain;
pub mod client;
pub mod consensus;
pub mod keyfile;
pub mod net;
pub mod node;
pub mod rpc;
pub mod types;