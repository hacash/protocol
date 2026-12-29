//! Exact HAC flows, independent of optional receipts and statistical counters.
//! Block issuance is derived from the reward schedule at the audited height.
use crate::state::{StateLayer, StateRead};
use field::{Amount, Encode};
use sys::Ret;

#[derive(Clone, Debug, PartialEq, Eq, field::FieldCodec)]
pub struct HacReconciliation {
    pub channel_interest: Amount,
    /// Legacy fee discounts, net gas, inscriptions, asset and contract costs.
    pub protocol_burn: Amount,
    pub blackhole_burn: Amount,
    pub miner_precision_burn: Amount,
}

impl HacReconciliation {
    pub const KEY: &'static [u8] = b"_hac.reconcile";

    pub fn read(state: &dyn StateRead) -> Ret<Self> {
        Ok(super::read_typed(state, Self::KEY)?.unwrap_or_default())
    }

    pub fn record_interest(layer: &mut dyn StateLayer, amount: &Amount) -> Ret<()> {
        Self::credit(layer, amount, |r| &mut r.channel_interest)
    }

    /// Use for burns already deducted through fee settlement or gas escrow.
    pub fn record_protocol_burn(layer: &mut dyn StateLayer, amount: &Amount) -> Ret<()> {
        Self::credit(layer, amount, |r| &mut r.protocol_burn)
    }

    pub(super) fn credit(
        layer: &mut dyn StateLayer,
        amount: &Amount,
        select: fn(&mut Self) -> &mut Amount,
    ) -> Ret<()> {
        if amount.is_zero() {
            return Ok(());
        }
        let mut record = Self::read(layer)?;
        let current = select(&mut record);
        *current = current.add_exact(amount)?;
        layer.set(Self::KEY, record.encode());
        Ok(())
    }
}
