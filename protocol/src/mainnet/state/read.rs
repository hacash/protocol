//! Read mint-only records and the shared core ledger.

use super::{channel_key, MintTotal};
use base::corestate::{diamond_owned_key, BaseTotal, CoreStateRead};
use base::state::StateRead;
use field::{
    Address, AssetSmelt, Balance, ChannelId, ChannelSto, DiamondName, DiamondNumber, Uint12,
};
use sys::Ret;

/// Read half of the mint tables over a shared state read.
pub struct MintStateRead<'a>(pub &'a dyn StateRead);

impl MintStateRead<'_> {
    /// Textual key of the mint-total record.
    pub const TOTAL_KEY: &'static [u8] = b"_mint.total";
    /// Consensus accumulator for diamond bid-fee HAC burned (238 units).
    /// `MintTotal.hacd_bid_burn_238` is a display copy of this value, not a
    /// second increment. Missing reads as 0.
    pub const HACD_BID_BURN_KEY: &'static [u8] = b"_mint.hacd_bid_burn";
}

impl<'a> MintStateRead<'a> {
    pub fn wrap(read: &'a dyn StateRead) -> Self {
        Self(read)
    }

    /// Channel record (any status).
    pub fn channel(&self, id: &ChannelId) -> Ret<Option<ChannelSto>> {
        base::corestate::read_typed(self.0, &channel_key(id))
    }

    /// Mint totals; missing reads as the default (all zeros).
    pub fn get_mint_total(&self) -> Ret<MintTotal> {
        Ok(base::corestate::read_typed::<MintTotal>(self.0, Self::TOTAL_KEY)?.unwrap_or_default())
    }

    /// HACD bid-burn accumulator; missing reads as zero.
    pub fn get_hacd_bid_burn_238(&self) -> Ret<Uint12> {
        Ok(
            base::corestate::read_typed::<Uint12>(self.0, Self::HACD_BID_BURN_KEY)?
                .unwrap_or_default(),
        )
    }

    /// Diamond record (status/owner/inscriptions/prev engrave height).
    pub fn diamond(&self, name: &DiamondName) -> Ret<Option<field::DiamondSto>> {
        CoreStateRead::wrap(self.0).diamond(name)
    }

    /// Diamond name by mint number.
    pub fn diamond_name(&self, number: DiamondNumber) -> Ret<Option<DiamondName>> {
        CoreStateRead::wrap(self.0).diamond_name(&number)
    }

    /// Diamond smelt (genes/fees of the mint).
    pub fn diamond_smelt(&self, name: &DiamondName) -> Ret<Option<field::DiamondSmelt>> {
        CoreStateRead::wrap(self.0).diamond_smelt(name)
    }

    /// Owned-diamond name list of an address.
    pub fn diamond_owned(&self, addr: &field::Address) -> Ret<Option<field::DiamondOwnedForm>> {
        CoreStateRead::wrap(self.0).diamond_owned(addr)
    }

    /// Whether an owned-diamond record exists (old `diamond_owned_exist`).
    pub fn diamond_owned_exist(&self, addr: &field::Address) -> Ret<bool> {
        Ok(self.0.get(&diamond_owned_key(addr))?.is_some())
    }

    /// Asset smelt of a serial.
    pub fn asset(&self, serial: &field::Fold64) -> Ret<Option<AssetSmelt>> {
        CoreStateRead::wrap(self.0).asset(serial)
    }

    /// The latest minted diamond's smelt record (`0x02` empty key).
    pub fn latest_diamond(&self) -> Ret<Option<field::DiamondSmelt>> {
        CoreStateRead::wrap(self.0).latest_diamond()
    }

    /// Composite balance record of an address.
    pub fn balance(&self, addr: &Address) -> Ret<Option<Balance>> {
        CoreStateRead::wrap(self.0).balance(addr)
    }

    /// The HAC segment of a balance; absent reads as zero.
    pub fn balance_hac(&self, addr: &Address) -> Ret<field::Amount> {
        CoreStateRead::wrap(self.0).balance_hac(addr)
    }

    /// Base-totals record; missing reads as the default.
    pub fn get_base_total(&self) -> Ret<BaseTotal> {
        CoreStateRead::wrap(self.0).get_base_total()
    }
}
