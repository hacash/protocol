//! Object-safe views used by fork choice, validation and transaction admission.

use crate::types::BlockHeader;
use field::Hash;
use sys::Bytes;

/// Read view of a transaction package (pinned contract #6): the two
/// hashes, fee purity and wire bytes. Object safe on purpose — base
/// mempool/consensus consume `&dyn TxPkgView`.
pub trait TxPkgView: Send + Sync {
    /// Identity hash (basic mirror, spec §7.5 usage table).
    fn id(&self) -> Hash;
    /// Merkle-leaf hash (`hash`, spec §7.5).
    fn hash(&self) -> Hash;
    /// Fee purity in u232 per billing byte, saturated (spec §5.3).
    fn fee_purity(&self) -> u64;
    /// The sealed wire bytes.
    fn bytes(&self) -> Bytes;
}

/// Read view of a block BODY (pinned contract #6): header plus the
/// transaction hashes in Merkle order. Object safe; typed tx access
/// stays on the concrete `Block<A, T0>` (leaf aliases).
pub trait BlockView: Send + Sync {
    /// The header (intro fields).
    fn header(&self) -> &BlockHeader;
    /// Transaction hashes in block order — the merkle leaf list (each
    /// tx's `hash`, spec §7.4).
    fn tx_hashes(&self) -> Vec<Hash>;
}

/// Pkg-backed block view: adds the block hash and the sealed wire
/// bytes (spec §9).
pub trait BlockPkgView: BlockView {
    /// Block identity: `hasher(height, intro)` (spec §7.3).
    fn hash(&self) -> Hash;
    /// The sealed wire bytes (intro || tx bytes, spec §9.2).
    fn bytes(&self) -> Bytes;
}
