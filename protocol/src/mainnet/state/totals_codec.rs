//! Encode and decode the mint statistics in consensus wire order.

use super::MintTotal;
use field::{Decode, Encode};
use sys::Ret;

impl Encode for MintTotal {
    fn size(&self) -> usize {
        self.minted_diamond.size()
            + self.hacd_bid_burn_238.size()
            + self.opening_channel.size()
            + self.channel_deposit_238.size()
            + self.channel_deposit_sat.size()
            + self.channel_interest_238.size()
            + self.created_asset.size()
            + self.asset_issue_burn_238.size()
            + self.diamond_engraved.size()
            + self.diamond_insc_burn_238.size()
            + self.dia_insc_push.size()
            + self.dia_insc_clean.size()
            + self.dia_insc_edit.size()
            + self.dia_insc_move.size()
            + self.dia_insc_drop.size()
            + self.dia_insc_live_diamond.size()
            + self.channel_open_total.size()
            + self.channel_close_total.size()
            + self.channel_closed_hac_volume_238.size()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        self.minted_diamond.encode_to(out);
        self.hacd_bid_burn_238.encode_to(out);
        self.opening_channel.encode_to(out);
        self.channel_deposit_238.encode_to(out);
        self.channel_deposit_sat.encode_to(out);
        self.channel_interest_238.encode_to(out);
        self.created_asset.encode_to(out);
        self.asset_issue_burn_238.encode_to(out);
        self.diamond_engraved.encode_to(out);
        self.diamond_insc_burn_238.encode_to(out);
        self.dia_insc_push.encode_to(out);
        self.dia_insc_clean.encode_to(out);
        self.dia_insc_edit.encode_to(out);
        self.dia_insc_move.encode_to(out);
        self.dia_insc_drop.encode_to(out);
        self.dia_insc_live_diamond.encode_to(out);
        self.channel_open_total.encode_to(out);
        self.channel_close_total.encode_to(out);
        self.channel_closed_hac_volume_238.encode_to(out);
    }
}

impl<C: Copy> Decode<C> for MintTotal {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Ok(())
    }
    fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        let mut reader = field::Reader::new(buf, ());
        let total = Self {
            minted_diamond: reader.read()?,
            hacd_bid_burn_238: reader.read()?,
            opening_channel: reader.read()?,
            channel_deposit_238: reader.read()?,
            channel_deposit_sat: reader.read()?,
            channel_interest_238: reader.read()?,
            created_asset: reader.read()?,
            asset_issue_burn_238: reader.read()?,
            diamond_engraved: reader.read()?,
            diamond_insc_burn_238: reader.read()?,
            dia_insc_push: reader.read()?,
            dia_insc_clean: reader.read()?,
            dia_insc_edit: reader.read()?,
            dia_insc_move: reader.read()?,
            dia_insc_drop: reader.read()?,
            dia_insc_live_diamond: reader.read()?,
            channel_open_total: reader.read()?,
            channel_close_total: reader.read()?,
            channel_closed_hac_volume_238: reader.read()?,
        };
        Ok((total, reader.used()))
    }
}
