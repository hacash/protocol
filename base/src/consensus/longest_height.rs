use super::{BlockHistory, ForkChoice, ForkChoiceKey};
use crate::types::BlockView;
use sys::Ret;

/// Hacash longest-height fork choice: the block height is the priority key,
/// so the greatest height wins and equal heights keep the current head.
#[derive(Clone, Copy, Debug, Default)]
pub struct LongestHeightForkChoice;

impl ForkChoice for LongestHeightForkChoice {
    fn fork_choice_key(
        &self,
        block: &dyn BlockView,
        _parent_key: &ForkChoiceKey,
        _history: &dyn BlockHistory,
    ) -> Ret<ForkChoiceKey> {
        Ok(ForkChoiceKey::from_height(block.header().height))
    }
}
