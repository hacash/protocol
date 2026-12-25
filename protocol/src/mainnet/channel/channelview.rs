//! Channel open/close record view (D23, E-T4): the read/write surface over
//! the byte-exact mint-side channel table `0x0C ‖ channel_id` (old
//! the historical `mint-core/src/state.rs` `numeric_state_prefix(0x0c)` namespace; see
//! [`crate::mainnet::state`] for the full key table). Values are the ported
//! `field::ChannelSto` codec (status, reuse version, heights, both
//! `AddrBalance` bills); open reads filter on
//! [`CHANNEL_STATUS_OPENING`].

use field::{
    AddrBalance, Balance, ChannelId, ChannelSto, CHANNEL_STATUS_AGREEMENT_CLOSED,
    CHANNEL_STATUS_OPENING, Decode, Encode,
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
        let (sto, used) =
            ChannelSto::decode(&raw).map_err(|e| decode_failed(id, raw.len(), &e.msg))?;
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
        format!("channel record {:?} ({} bytes) failed decode: {}", id, len, why),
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
        left_bill: AddrBalance { address: left.0, balance: Balance::hac(left.1) },
        right_bill: AddrBalance { address: right.0, balance: Balance::hac(right.1) },
        if_challenging: Default::default(),
        if_distribution: Default::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mainnet::state::{MintState, MintStateRead};
    use base::state::{LayeredState, MemState, StateRead as _};
    use std::sync::Arc;

    fn addr(n: u8) -> field::Address {
        let mut bytes = [0u8; 21];
        bytes[0] = 1;
        bytes[20] = n;
        field::Address::from(bytes)
    }

    fn record(left_amount: u64, right_amount: u64) -> ChannelSto {
        opening_channel(
            (addr(1), field::Amount::mei(left_amount)),
            (addr(2), field::Amount::mei(right_amount)),
            7,
            field::Uint4::from(1),
        )
    }

    /// The channel key prefix byte is 0x0C (byte-exact old namespace).
    #[test]
    fn channel_key_prefix_is_0x0c() {
        let id = ChannelId::from([1u8; 16]);
        let key = ChannelView::key(&id);
        assert_eq!(key[0], 0x0C);
        assert_eq!(key.len(), 17);
        assert_eq!(CHANNEL_KEY_PREFIX, 0x0C);
        // The state module writes the same key.
        let mut st = LayeredState::new(Arc::new(MemState::new()));
        ChannelView::new(&mut st).set(&id, &record(4, 0)).unwrap();
        assert!(st.get(&channel_key(&id)).unwrap().is_some());
        assert_eq!(
            MintStateRead::wrap(&st).channel(&id).unwrap().unwrap(),
            record(4, 0)
        );
    }

    #[test]
    fn open_then_closed_hides_the_record() {
        let mut st = LayeredState::new(Arc::new(MemState::new()));
        let id = ChannelId::from([1u8; 16]);
        let record = record(4, 0);
        {
            let mut view = ChannelView::new(&mut st);
            assert_eq!(view.get_open(&id).unwrap(), None);
            view.set(&id, &record).unwrap();
            assert_eq!(view.get_open(&id).unwrap(), Some(record.clone()));
            assert_eq!(view.get(&id).unwrap(), Some(record.clone()));
            view.set_closed(&id, record.clone(), 9);
            assert_eq!(view.get_open(&id).unwrap(), None);
        }
        // The closed record survives with its status and close height.
        let raw = st.get(&ChannelView::key(&id)).unwrap().unwrap();
        let (closed, used) = ChannelSto::decode(&raw).unwrap();
        assert_eq!(used, raw.len());
        assert_eq!(closed.status, CHANNEL_STATUS_AGREEMENT_CLOSED);
        assert_eq!(closed.close_height.uint(), 9);
        assert_eq!(closed.left_bill.balance.hacash, field::Amount::mei(4));
        // Visible through the mint state read half too.
        assert_eq!(
            MintStateRead::wrap(&st).channel(&id).unwrap(),
            Some(closed)
        );
    }

    #[test]
    fn short_record_is_state_decode_failed() {
        let mut st = LayeredState::new(Arc::new(MemState::new()));
        let id = ChannelId::from([2u8; 16]);
        st.set(&ChannelView::key(&id), vec![0u8; 5]);
        let e = ChannelView::new(&mut st).get_open(&id).unwrap_err();
        assert!(e.is(codes::STATE_DECODE_FAILED), "got {:?}", e);
        // Deletion empties the table slot.
        MintState::wrap(&mut st).channel_del(&id);
        assert!(ChannelView::new(&mut st).get(&id).unwrap().is_none());
    }
}
