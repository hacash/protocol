//! Chain-specific policy consulted during transaction preparation.

use field::Hash;

/// Read-only location of the transaction being prepared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxRuleContext {
    pub chain_id: u32,
    pub block_hash: Hash,
    pub height: u64,
    /// Zero-based position, including the prelude. Absent outside block execution.
    pub tx_index: Option<usize>,
}

/// Chain rules consulted during full preparation of a standard transaction.
pub trait TxRules: Send + Sync {
    /// Decide if a transaction with an existing marker can execute again.
    /// `seen_height` is the height stored in that marker.
    fn allow_duplicate(&self, context: &TxRuleContext, tx_id: &Hash, seen_height: u64) -> bool;
}
