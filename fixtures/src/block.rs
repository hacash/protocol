//! Real block fixture: documented absence.
//!
//! The acceptance suite (spec section 13, "block hash and merkle root use
//! real block comparison" row) wanted a real serialized mainnet block with a
//! known hash. **None exists in the old repo beyond the genesis**, and this
//! module records the search so the acceptance design can rely on the
//! documented fallback: a synthetic block built by the new `BlockBuilder`,
//! cross-checked against [`crate::genesis::GENESIS_BLOCK_HEX`] /
//! [`crate::genesis::GENESIS_HASH_HEX`] (the genesis intro also carries the
//! only locked merkle-root vector, [`crate::genesis::GENESIS_MRKL_ROOT_HEX`]).
//!
//! Search of the legacy full node source (December 2026):
//!
//! - every Rust string literal of 160+ hex chars across all crates: only the
//!   genesis body (`old/mint/src/consensus/genesis.rs:25`) and the three
//!   transaction vectors (`old/protocol/src/codec/tx.rs:1048,1072,1097`)
//!   matched;
//! - every literal matching a block-hash shape (`"0000…"` with 50+ hex
//!   chars): only the genesis hash constant and x16rs known-answer-test
//!   vectors (unrelated mining kernel data);
//! - block-hash-like and base64 literals in `chain`, `api`, `testkit`,
//!   `simcore`, `db`, `app`, `node`, `mint` tests: nothing;
//! - data files (`*.json`, `*.bin`, `*.blk`, `*.dat`) outside build output
//!   and vendored OpenCL/bench binaries: no block payloads;
//! - `dist/`, `doc/`, `docs.loc/`: release binaries and planning documents
//!   only.
//!
//! The old repo's tests build synthetic blocks programmatically (e.g.
//! `old/chain/src/test_engine.rs`) and never pin a full real block's bytes,
//! so there is nothing to extract. If a real block vector is needed later, it
//! must be exported from a synced mainnet node database, not from this repo.

/// Machine-readable absence note (kept as a const so acceptance docs can
/// quote it directly).
pub const MAINNET_BLOCK_FIXTURE_ABSENCE_NOTE: &str = "No real serialized mainnet block \
with a known hash exists in the old implementation repo; the only locked block-level \
vector is the genesis (fixtures::genesis). Acceptance must use the genesis vector plus \
a synthetic block built by the new BlockBuilder, and verify merkle roots against \
fixtures::genesis::GENESIS_MRKL_ROOT_HEX.";
