//! BTCf validator node.
//!
//! - [`types`]: blocks, votes, proposals, commit certificates.
//! - [`consensus`]: Tendermint BFT state machine, pure and deterministic.

pub mod consensus;
pub mod types;
