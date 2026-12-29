//! Mint-specific persistent state: totals, channel records and HACD bid-burn.
//! Shared registry, balance and counter operations use `base::corestate`.
//!
//! Mint-only key table (numeric keys = `prefix byte ‖ Encode(suffix)`):
//!
//! | table                    | key                                   | value codec            |
//! |--------------------------|---------------------------------------|------------------------|
//! | mint totals              | `"_mint.total"`                       | [`MintTotal`]          |
//! | HACD bid-burn accumulator| `"_mint.hacd_bid_burn"`               | `field::Uint12`        |
//! | channel record           | `0x0C ‖ channel_id (16)`              | `field::ChannelSto`    |
//!
//! The shared tables (composite balance `0x0B ‖ addr(21)`, diamond `0x0D`,
//! name-by-number `0x0E`, smelt `0x0F`, owned form `0x10`, asset smelt
//! `0x11`, latest diamond `0x02`, base totals `0x01`) are owned by
//! `base::corestate` — see that module for the byte-exact layout and the
//! consensus legs over them.

mod balances;
mod read;
mod totals_codec;
mod write;

pub use balances::*;
pub use read::MintStateRead;
pub use write::MintState;

use base::corestate::{hac_add as core_hac_add, sat_add as core_sat_add};
use field::{ChannelId, DiamondNumber, Uint12, Uint8};

/// Statistics maintained by mint consensus actions. Field order is part of
/// the state codec and must remain append-only (old `MintTotal`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MintTotal {
    pub minted_diamond: DiamondNumber,
    pub hacd_bid_burn_238: Uint12,
    pub opening_channel: Uint8,
    pub channel_deposit_238: Uint12,
    pub channel_deposit_sat: Uint8,
    pub channel_interest_238: Uint8,
    pub created_asset: Uint8,
    pub asset_issue_burn_238: Uint12,
    pub diamond_engraved: Uint8,
    pub diamond_insc_burn_238: Uint12,
    pub dia_insc_push: Uint8,
    pub dia_insc_clean: Uint8,
    pub dia_insc_edit: Uint8,
    pub dia_insc_move: Uint8,
    pub dia_insc_drop: Uint8,
    pub dia_insc_live_diamond: Uint8,
    pub channel_open_total: Uint8,
    pub channel_close_total: Uint8,
    pub channel_closed_hac_volume_238: Uint12,
}

/// The mint-only channel-table namespace byte (`0x0C ‖ channel_id`; the
/// shared numeric namespaces live in `base::corestate`).
pub const KEY_CHANNEL: u8 = 0x0C;

/// Key of a channel record: `0x0C ‖ channel_id` (mint-only table).
pub fn channel_key(id: &ChannelId) -> [u8; 1 + ChannelId::SIZE] {
    base::corestate::numeric_state_key(KEY_CHANNEL, id)
        .try_into()
        .expect("channel id suffix is exactly 16 bytes")
}
