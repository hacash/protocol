//! Write mint records to the current ledger layer.

use super::{channel_key, MintStateRead, MintTotal};
use base::corestate::{total_add_u12, BaseTotal, CoreState};
use base::state::StateLayer;
use field::{
    Address, AssetSmelt, Balance, ChannelId, ChannelSto, DiamondName, DiamondNumber, Encode, Uint12,
};
use sys::Ret;

/// Write half of the mint tables over a mutable state layer.
pub struct MintState<'a>(pub &'a mut dyn StateLayer);

impl<'a> MintState<'a> {
    /// Textual key of the mint-total record.
    pub const TOTAL_KEY: &'static [u8] = MintStateRead::TOTAL_KEY;
    /// Consensus accumulator for diamond bid-fee HAC burned (238 units).
    /// `MintTotal.hacd_bid_burn_238` is a display copy of this value, not a
    /// second increment. Missing reads as 0.
    pub const HACD_BID_BURN_KEY: &'static [u8] = MintStateRead::HACD_BID_BURN_KEY;

    pub fn wrap(layer: &'a mut dyn StateLayer) -> Self {
        Self(layer)
    }

    /// Read half over the same layer.
    pub fn read(&self) -> MintStateRead<'_> {
        MintStateRead(self.0)
    }

    pub fn channel_set(&mut self, id: &ChannelId, v: &ChannelSto) {
        self.0.set(&channel_key(id), v.encode());
    }

    pub fn channel_del(&mut self, id: &ChannelId) {
        self.0.del(&channel_key(id));
    }

    pub fn set_mint_total(&mut self, total: &MintTotal) {
        self.0.set(Self::TOTAL_KEY, total.encode());
    }

    pub fn set_hacd_bid_burn_238(&mut self, burn: &Uint12) {
        self.0.set(Self::HACD_BID_BURN_KEY, burn.encode());
    }

    /// Add to the consensus accumulator. Zero is a no-op (key stays absent).
    /// Callers copy the returned value into `MintTotal` for display
    /// (old `add_hacd_bid_burn`).
    pub fn add_hacd_bid_burn(&mut self, burn_238: u128) -> Ret<Uint12> {
        let mut acc = self.read().get_hacd_bid_burn_238()?;
        if burn_238 != 0 {
            total_add_u12(&mut acc, burn_238, "hacd_bid_burn")?;
            self.set_hacd_bid_burn_238(&acc);
        }
        Ok(acc)
    }

    pub fn diamond_set(&mut self, name: &DiamondName, v: &field::DiamondSto) {
        CoreState::wrap(&mut *self.0).diamond_set(name, v);
    }

    pub fn diamond_del(&mut self, name: &DiamondName) {
        CoreState::wrap(&mut *self.0).diamond_del(name);
    }

    pub fn diamond_name_set(&mut self, number: DiamondNumber, v: &DiamondName) {
        CoreState::wrap(&mut *self.0).diamond_name_set(&number, v);
    }

    pub fn diamond_smelt_set(&mut self, name: &DiamondName, v: &field::DiamondSmelt) {
        CoreState::wrap(&mut *self.0).diamond_smelt_set(name, v);
    }

    pub fn diamond_owned_set(&mut self, addr: &field::Address, v: &field::DiamondOwnedForm) {
        CoreState::wrap(&mut *self.0).diamond_owned_set(addr, v);
    }

    pub fn diamond_owned_del(&mut self, addr: &field::Address) {
        CoreState::wrap(&mut *self.0).diamond_owned_del(addr);
    }

    pub fn asset_set(&mut self, serial: &field::Fold64, v: &AssetSmelt) {
        CoreState::wrap(&mut *self.0).asset_set(serial, v);
    }

    pub fn asset_del(&mut self, serial: &field::Fold64) {
        CoreState::wrap(&mut *self.0).asset_del(serial);
    }

    pub fn latest_diamond_set(&mut self, v: &field::DiamondSmelt) {
        CoreState::wrap(&mut *self.0).latest_diamond_set(v);
    }

    pub fn latest_diamond_del(&mut self) {
        CoreState::wrap(&mut *self.0).latest_diamond_del();
    }

    pub fn balance_set(&mut self, addr: &Address, v: &Balance) -> Ret<()> {
        CoreState::wrap(&mut *self.0).balance_set(addr, v)
    }

    pub fn balance_del(&mut self, addr: &Address) {
        CoreState::wrap(&mut *self.0).balance_del(addr);
    }

    pub fn set_base_total(&mut self, total: &BaseTotal) {
        CoreState::wrap(&mut *self.0).set_base_total(total);
    }
}
