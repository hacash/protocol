//! Mint limits, branch history and fork choice shared by chain implementations.
use crate::types::{BlockPkgView, BlockView};
use std::sync::Arc;
use sys::Ret;

mod longest_height;
pub use longest_height::LongestHeightForkChoice;

/// Mining/consensus parameter shape (values are filled by each consensus;
/// the zeroed default is useless by design — a consensus must state them).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct MintParams {
    /// Maximum transactions per block.
    pub max_block_txs: usize,
    /// Maximum serialized block size.
    pub max_block_size: usize,
    /// Maximum serialized tx size in bytes. Zero is unlimited.
    pub max_tx_size: usize,
    /// Target block interval (seconds).
    pub each_block_target_time: u64,
    /// Difficulty adjustment window (blocks).
    pub difficulty_adjust_blocks: u64,
    /// Difficulty grouping window (blocks).
    pub difficulty_group_blocks: u64,
}

/// Canonical history view available to fork choice and validation.
pub trait BlockHistory: Send + Sync {
    /// Durable stable (root) height.
    fn stable_height(&self) -> Ret<u64>;

    /// Block at `height` on the branch being considered, as an erased pkg
    /// view. `Ok(None)` is the only not-found answer; storage or decode
    /// failures are errors and must never masquerade as a missing block.
    fn block_at_height(&self, height: u64) -> Ret<Option<Arc<dyn BlockPkgView>>>;
}

/// Fork choice ordering key. Keys compare lexicographically by bytes;
/// greater key wins and an equal key keeps the current head (deterministic
/// ties).
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct ForkChoiceKey(pub Vec<u8>);

impl ForkChoiceKey {
    /// Build a key from raw priority bytes.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Encode a block height as an 8-byte big-endian priority key.
    pub fn from_height(height: u64) -> Self {
        Self(height.to_be_bytes().to_vec())
    }

    /// Raw priority bytes, in comparison order.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Branch-aware fork-choice scoring. This runs before the tree write lock is
/// acquired; the tree only compares the returned immutable keys (greater key
/// wins; an equal key keeps the current head). Implementations may consult
/// the parent key, the header fields and the supplied history (for example a
/// header-field tiebreak or a cumulative parent-derived score); the default
/// rule is Hacash's longest height. Rules that need the BLOCK HASH must
/// require `&dyn BlockPkgView` on their own concrete side — this trait stays
/// on the hash-free [`BlockView`] surface.
pub trait ForkChoice: Send + Sync {
    /// Fork-choice key of `block` given its parent's key and canonical or
    /// branch history.
    fn fork_choice_key(
        &self,
        block: &dyn BlockView,
        _parent_key: &ForkChoiceKey,
        _history: &dyn BlockHistory,
    ) -> Ret<ForkChoiceKey> {
        Ok(ForkChoiceKey::from_height(block.header().height))
    }
}
