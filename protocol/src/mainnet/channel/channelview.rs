//! Channel open/close record view (D23, E-T4): the read/write surface over
//! the byte-exact mint-side channel table `0x0C ‖ channel_id` (old
//! the historical `mint-core/src/state.rs` `numeric_state_prefix(0x0c)` namespace; see
//! [`crate::mainnet::state`] for the full key table). Values are the ported
//! `field::ChannelSto` codec (status, reuse version, heights, both
//! `AddrBalance` bills); open reads filter on
//! [`CHANNEL_STATUS_OPENING`].

use field::{
    AddrBalance, Balance, ChannelId, ChannelSto, Decode, Encode, CHANNEL_STATUS_AGREEMENT_CLOSED,
    CHANNEL_STATUS_OPENING,
};
use sys::{codes, errc, Ret};

use crate::mainnet::state::channel_key;
use base::state::StateLayer;

/// Ledger namespace prefix byte of the channel table: `0x0C`
/// (byte-exact to the old chain).
pub const CHANNEL_KEY_PREFIX: u8 = crate::mainnet::state::KEY_CHANNEL;

/// Read/write access to channel records over a state layer.
pub struct ChannelView<'a> {
    layer: &'a mut dyn StateLayer,
}

impl<'a> ChannelView<'a> {
    /// New view over a state layer.
    pub fn new(layer: &'a mut dyn StateLayer) -> Self {
        ChannelView { layer }
    }

    /// `0x0C || channel id`.
    pub fn key(id: &ChannelId) -> [u8; 1 + ChannelId::SIZE] {
        channel_key(id)
    }

    /// Any-status channel record (opening, challenging, closed).
    pub fn get(&self, id: &ChannelId) -> Ret<Option<ChannelSto>> {
        let Some(raw) = self.layer.get(&Self::key(id))? else {
            return Ok(None);
        };
        let (sto, used) = ChannelSto::decode(&raw, self.layer.decode_context())
            .map_err(|e| decode_failed(id, raw.len(), &e.msg))?;
        if used != raw.len() {
            return Err(decode_failed(id, raw.len(), "trailing bytes"));
        }
        Ok(Some(sto))
    }

    /// Open record. Closed and absent are `None`.
    pub fn get_open(&self, id: &ChannelId) -> Ret<Option<ChannelSto>> {
        Ok(self
            .get(id)?
            .filter(|sto| sto.status == CHANNEL_STATUS_OPENING))
    }

    /// Store a channel record as given (open or closed).
    pub fn set(&mut self, id: &ChannelId, record: &ChannelSto) -> Ret<()> {
        self.layer.set(&Self::key(id), record.encode());
        Ok(())
    }

    /// Mark the channel agreement-closed at `close_height`. The lock amounts
    /// stay in the record; the caller credits them back. The closed record
    /// carries the default distribution data (both bills unchanged) — the
    /// `ChannelSto` codec rejects closed statuses without it.
    pub fn set_closed(&mut self, id: &ChannelId, mut record: ChannelSto, close_height: u64) {
        record.status = CHANNEL_STATUS_AGREEMENT_CLOSED;
        record.close_height = field::BlockHeight::from(close_height);
        record.if_distribution =
            field::ClosedDistributionDataOptional::must(field::ClosedDistributionData {
                left_bill: record.left_bill.balance.clone(),
                right_bill: record.right_bill.balance.clone(),
            });
        self.layer.set(&Self::key(id), record.encode());
    }
}

fn decode_failed(id: &ChannelId, len: usize, why: &str) -> sys::Error {
    errc(
        codes::STATE_DECODE_FAILED,
        format!(
            "channel record {:?} ({} bytes) failed decode: {}",
            id, len, why
        ),
    )
}

/// Convenience constructor for an opening channel record with both HAC
/// locks (everything else at its default: heights from the arguments,
/// arbitration lock 5000, default interest attribution). `reuse_version`
/// comes from the open path: a FIRST open carries 1, a RE-open of a
/// closed channel with the same two bills carries the closed record's
/// version + 1 (old `channel_open`).
pub fn opening_channel(
    left: (field::Address, field::Amount),
    right: (field::Address, field::Amount),
    open_height: u64,
    reuse_version: field::Uint4,
) -> ChannelSto {
    ChannelSto {
        status: CHANNEL_STATUS_OPENING,
        reuse_version,
        open_height: field::BlockHeight::from(open_height),
        close_height: field::BlockHeight::from(0),
        arbitration_lock_block: field::Uint2::from(5000),
        interest_attribution: field::CHANNEL_INTEREST_ATTRIBUTION_TYPE_DEFAULT,
        left_bill: AddrBalance {
            address: left.0,
            balance: Balance::hac(left.1),
        },
        right_bill: AddrBalance {
            address: right.0,
            balance: Balance::hac(right.1),
        },
        if_challenging: Default::default(),
        if_distribution: Default::default(),
    }
}
