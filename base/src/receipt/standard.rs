//! Cross-protocol producers used by the shared action runtime, ledger and
//! asset accounting. Protocol-specific schemas live with their producers.
use super::{codec::*, EventKind, Record, Selector};
use crate::{action::TransferAsset, tx_view::LogEntry};
use field::{Address, Encode};

/// Namespace zero is reserved for envelope metadata and generic topic logs.
pub const GAS: &[Selector] = &[Selector::new(0, 0)];
pub const LOG_KIND: EventKind = EventKind::new(0, 1, 1);
pub const LOG: &[Selector] = &[LOG_KIND.selector()];
pub const BURN_KIND: EventKind = EventKind::new(1, 5, 1);
pub const AST_IF: EventKind = EventKind::new(3, 1, 1);
pub const AST_SELECT: EventKind = EventKind::new(3, 2, 1);
pub const BURN: &[Selector] = &[BURN_KIND.selector()];
pub const AST: &[Selector] = &[AST_IF.selector(), AST_SELECT.selector()];
pub const BURN_FEE_CREDIT_KIND: u16 = 0xffff;
pub const BURN_REWARD_KIND: u16 = 0xfffe;
pub const BURN_LEGACY_FEE_KIND: u16 = 0xfffd;
pub const BURN_GAS_FEE_KIND: u16 = 0xfffc;
pub const BURN_MINER_PRECISION_KIND: u16 = 0xfffb;

pub enum CoreEvent {
    AstIf {
        condition: bool,
    },
    AstSelect {
        count: u32,
        selected: Vec<u8>,
    },
    Log(LogEntry),
    Burn {
        owner: Address,
        asset: TransferAsset,
        kind: u16,
    },
}

impl From<CoreEvent> for Record {
    fn from(value: CoreEvent) -> Self {
        let mut data = Vec::new();
        let kind = match value {
            CoreEvent::Log(entry) => {
                put_bytes(&mut data, entry.topic.as_bytes());
                put_bytes(&mut data, &entry.data);
                LOG_KIND
            }
            CoreEvent::AstIf { condition } => {
                data.push(u8::from(condition));
                AST_IF
            }
            CoreEvent::AstSelect { count, selected } => {
                if count < 255 {
                    data.push(count as u8);
                } else {
                    data.push(255);
                    put_var(&mut data, u64::from(count - 255));
                }
                data.extend_from_slice(&selected);
                AST_SELECT
            }
            CoreEvent::Burn { owner, asset, kind } => {
                owner.encode_to(&mut data);
                put_asset(&mut data, &asset);
                put_var(&mut data, u64::from(kind));
                BURN_KIND
            }
        };
        Self { kind, data }
    }
}
