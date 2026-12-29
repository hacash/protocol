//! A channel open (kind 2) carries an ID and two address/amount pairs.
//! A close (kind 3) carries only the ID. Both report the exact bytes read.
//!
//! With `execute`, opening locks HAC and checks the previous record before
//! reusing an ID. Closing applies [`interest`] and settles the balances.
//! See [`channelview`] for the persisted channel record.

pub mod channelview;
pub mod interest;

use field::{AddrHac, Address, ChannelId};
use sys::{codes, errc, Ret};

#[cfg(feature = "execute")]
mod execute;

/// Open a channel (kind 2, `TOP`, tx type 2 minimum). Both bill addresses
/// must sign the carrying transaction.
#[action_derive::action(
    kind = 2,
    tx_min = 2,
    scope = TOP,
    name = "channel_open",
    req_sign = |this: &ChannelOpen, _addrs: &[Address]| -> Ret<Vec<Address>> {
        Ok(vec![this.left_bill.address, this.right_bill.address])
    },
    description = |this: &ChannelOpen| -> String {
        format!(
            "Open channel {}: {} locks {}, {} locks {}",
            field::descfmt::hex_preview(this.channel_id.as_bytes(), 16),
            this.left_bill.address.to_readable(),
            this.left_bill.amount.to_unit_string("mei"),
            this.right_bill.address.to_readable(),
            this.right_bill.amount.to_unit_string("mei"),
        )
    },
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelOpen {
    /// 16-byte channel id (first and last byte non-zero, checked at
    /// execution like the old `check_channel_id`).
    pub channel_id: ChannelId,
    /// Left address + HAC lock.
    pub left_bill: AddrHac,
    /// Right address + HAC lock.
    pub right_bill: AddrHac,
}

/// Close a channel (kind 3, `TOP`, tx type 2 minimum). The close body
/// checks BOTH STORED bills' signatures (old `channel_close`); the type
/// itself declares no extra signers.
#[action_derive::action(
    kind = 3,
    tx_min = 2,
    scope = TOP,
    name = "channel_close",
    description = |this: &ChannelClose| -> String {
        format!(
            "Close channel {}",
            field::descfmt::hex_preview(this.channel_id.as_bytes(), 16),
        )
    },
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelClose {
    /// 16-byte channel id.
    pub channel_id: ChannelId,
}

/// The old channel-id format rule: first and last byte must be non-zero.
pub fn check_channel_id(id: &ChannelId) -> sys::Rerr {
    let key = id.as_bytes();
    if key[0] == 0 || key[ChannelId::SIZE - 1] == 0 {
        return Err(errc(codes::LEDGER_RULE, "channel id format failed"));
    }
    Ok(())
}
