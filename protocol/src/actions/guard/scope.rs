//! Restrict a transaction to allowed chains or an inclusive height interval.

use field::{BlockHeight, ChainIDList};
use sys::Rerr;

/// Restrict the transaction to a set of chain ids (kind 0x0411).
#[action_derive::action(
    kind = 0x0411,
    tx_min = 2,
    scope = GUARD,
    name = "ChainAllow",
    ctor = none,
    chain_id_guard = ChainAllow::check_chain_id,
)]
pub struct ChainAllow {
    /// Allowed chain ids.
    pub chains: ChainIDList,
}

impl ChainAllow {
    /// Plain constructor.
    pub fn new(chains: ChainIDList) -> Self {
        ChainAllow { chains }
    }

    fn check_chain_id(&self, cid: u32) -> Rerr {
        self.check_chain_id_revertible(cid)
            .map_err(sys::Error::into_fault)
    }

    pub(super) fn check_chain_id_revertible(&self, cid: u32) -> Rerr {
        if self.chains.as_list().is_empty() {
            return Err(sys::errf!("ChainAllow requires at least one chain id"));
        }
        if !self.chains.as_list().iter().any(|id| id.uint() == cid) {
            let cids = self
                .chains
                .as_list()
                .iter()
                .map(|id| id.uint().to_string())
                .collect::<Vec<_>>()
                .join(",");
            return Err(sys::revertf!(
                "transaction must belong to chains {} but on chain {}",
                cids,
                cid
            ));
        }
        Ok(())
    }
}

// --- HeightScope (GUARD) -----------------------------------------------------

/// Restrict the valid height range of the transaction (kind 0x0412); `end`
/// 0 = unlimited.
#[action_derive::action(
    kind = 0x0412,
    tx_min = 2,
    scope = GUARD,
    name = "HeightScope",
    ctor = none,
)]
pub struct HeightScope {
    /// First valid height.
    pub start: BlockHeight,
    /// Last valid height (0 = unlimited).
    pub end: BlockHeight,
}

impl HeightScope {
    /// Plain constructor.
    pub fn new(start: BlockHeight, end: BlockHeight) -> Self {
        HeightScope { start, end }
    }
}

/// Height-range predicate of `HeightScope`: `end == 0` means unlimited,
/// `start > end` (non-zero `end`) is never in range. Old
/// `guard::height_in_range` (single copy shared by review and execute).
pub fn height_in_range(start: u64, end: u64, height: u64) -> bool {
    if start > end && end != 0 {
        return false;
    }
    height >= start && (end == 0 || height <= end)
}
