use super::{check_channel_id, ChannelClose, ChannelOpen};
use sys::Ret;

use super::channelview::{opening_channel, ChannelView};
use super::interest::calculate_interest_of_height;
use crate::mainnet::state::{
    balance_hac_add, balance_sat_add, hac_sub, with_mint_total, MintState,
};

use base::action::{ActOut, ActionExec};
use base::corestate::{total_add_u12, total_add_u8, total_sub_u12, total_sub_u8};
use base::ledger::Ledger;
use field::{ClosedDistributionData, ClosedDistributionDataOptional, Encode};

fn gas_out<T: Encode>(act: &T) -> ActOut {
    ActOut {
        gas: Encode::size(act) as u32,
        ret: Vec::new(),
        op: None,
    }
}

impl ActionExec for ChannelOpen {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        check_channel_id(&self.channel_id)?;
        let left_addr = &self.left_bill.address;
        let right_addr = &self.right_bill.address;
        let left_amt = &self.left_bill.amount;
        let right_amt = &self.right_bill.amount;
        if !ctx.env().address_policy.is_signer(&left_addr)
            || !ctx.env().address_policy.is_signer(&right_addr)
        {
            return Err(sys::errf!("channel address must be PRIVAKEY type"));
        }
        if left_addr == right_addr {
            return Err(sys::errf!("left address cannot be equal to right address"));
        }
        if left_amt.size() > 6 {
            return Err(sys::errf!("left amount bytes too long"));
        }
        if right_amt.size() > 6 {
            return Err(sys::errf!("right amount bytes too long"));
        }
        if left_amt.is_negative()
            || right_amt.is_negative()
            || (left_amt.is_zero() && right_amt.is_zero())
        {
            return Err(sys::errf!(
                "left or right amount must be positive, or both are empty"
            ));
        }
        if left_amt.not_zero() {
            hac_sub(ctx, left_addr, left_amt)?;
        }
        if right_amt.not_zero() {
            hac_sub(ctx, right_addr, right_amt)?;
        }
        let lock_total = left_amt.add_mode_u64(right_amt)?;
        let lock_total_238 = lock_total.to_238_u64()? as u128;

        // Reuse: an existing record must be agreement-closed with the SAME
        // two bills; the re-open carries reuse_version + 1.
        let mut reuse_version = field::Uint4::from(1);
        {
            let existing = ChannelView::new(ctx.layer()).get(&self.channel_id)?;
            if let Some(chan) = existing {
                let samebothaddr =
                    *left_addr == chan.left_bill.address && *right_addr == chan.right_bill.address;
                if !samebothaddr || chan.status != field::CHANNEL_STATUS_AGREEMENT_CLOSED {
                    return Err(sys::errf!("channel is opening or cannot be reused"));
                }
                let Some(next_version) = chan.reuse_version.uint().checked_add(1) else {
                    return Err(sys::errf!("channel reuse_version overflow"));
                };
                reuse_version = field::Uint4::from(next_version);
            }
        }

        let channel = opening_channel(
            (*left_addr, left_amt.clone()),
            (*right_addr, right_amt.clone()),
            ctx.env().height,
            reuse_version,
        );
        ChannelView::new(ctx.layer()).set(&self.channel_id, &channel)?;
        with_mint_total(&mut MintState::wrap(ctx.layer()), |ttcount| {
            total_add_u8(&mut ttcount.opening_channel, 1, "opening_channel")?;
            total_add_u12(
                &mut ttcount.channel_deposit_238,
                lock_total_238,
                "channel_deposit_238",
            )?;
            total_add_u8(&mut ttcount.channel_open_total, 1, "channel_open_total")?;
            Ok(())
        })?;
        if ctx.receipt_features().any(crate::mainnet::receipt::CHANNEL) {
            ctx.record_event(
                crate::mainnet::receipt::MainnetEvent::ChannelOpened(
                    crate::mainnet::receipt::ChannelOpened { reuse_version },
                )
                .into_event(),
            );
        }
        Ok(gas_out(self))
    }
}

impl ActionExec for ChannelClose {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        check_channel_id(&self.channel_id)?;
        let pending_height = ctx.env().height;
        let chan = ChannelView::new(ctx.layer())
            .get(&self.channel_id)?
            .ok_or_else(|| sys::errf!("channel not found"))?;
        if !ctx.env().address_policy.is_signer(&chan.left_bill.address)
            || !ctx.env().address_policy.is_signer(&chan.right_bill.address)
        {
            return Err(sys::errf!("channel address must be PRIVAKEY type"));
        }
        ctx.check_sign(&chan.left_bill.address)?;
        ctx.check_sign(&chan.right_bill.address)?;

        if chan.status != field::CHANNEL_STATUS_OPENING {
            return Err(sys::errf!("channel is not open"));
        }
        let left_addr = &chan.left_bill.address;
        let right_addr = &chan.right_bill.address;
        let left_amt = &chan.left_bill.balance.hacash;
        let right_amt = &chan.right_bill.balance.hacash;
        if left_amt.is_negative() || right_amt.is_negative() {
            return Err(sys::errf!("channel distribution amount cannot be negative"));
        }
        let locked_hac = chan
            .left_bill
            .balance
            .hacash
            .add_mode_u64(&chan.right_bill.balance.hacash)?;
        if left_amt.add_mode_u64(right_amt)? != locked_hac {
            return Err(sys::errf!("HAC distribution amount must match lock-in"));
        }
        let locked_hac_238 = locked_hac.to_238_u64()? as u128;
        let locked_sat = chan
            .left_bill
            .balance
            .satoshi
            .uint()
            .checked_add(chan.right_bill.balance.satoshi.uint())
            .ok_or_else(|| sys::Error::fault("channel satoshi overflow"))?;
        let dist_sat = chan
            .left_bill
            .balance
            .satoshi
            .uint()
            .checked_add(chan.right_bill.balance.satoshi.uint())
            .ok_or_else(|| sys::Error::fault("channel satoshi overflow"))?;
        if dist_sat != locked_sat {
            return Err(sys::errf!("BTC distribution amount must match lock-in"));
        }

        let mut interest_add_238: u64 = 0;
        let mut deposit_sat_sub: u64 = 0;
        let mut left_paid = field::Amount::zero();
        let mut right_paid = field::Amount::zero();
        {
            let mut state = MintState::wrap(ctx.layer());
            if locked_hac.is_positive() {
                let (new_left, new_right) = calculate_interest_of_height(
                    pending_height,
                    chan.open_height.uint(),
                    chan.interest_attribution,
                    left_amt,
                    right_amt,
                )?;
                let new_total = new_left.add_mode_u64(&new_right)?;
                if new_total < locked_hac {
                    return Err(sys::errf!("interest calculation failed"));
                }
                let interest = new_total.sub_mode_u64(&locked_hac)?;
                interest_add_238 = interest.to_238_u64()?;
                if new_left.is_positive() {
                    balance_hac_add(&mut state, left_addr, &new_left)?;
                }
                if new_right.is_positive() {
                    balance_hac_add(&mut state, right_addr, &new_right)?;
                }
                left_paid = new_left;
                right_paid = new_right;
            }
            if locked_sat > 0 {
                deposit_sat_sub = locked_sat;
                if chan.left_bill.balance.satoshi.uint() > 0 {
                    balance_sat_add(
                        &mut state,
                        left_addr,
                        &chan.left_bill.balance.satoshi.to_satoshi(),
                    )?;
                }
                if chan.right_bill.balance.satoshi.uint() > 0 {
                    balance_sat_add(
                        &mut state,
                        right_addr,
                        &chan.right_bill.balance.satoshi.to_satoshi(),
                    )?;
                }
            }
        }

        let mut save = chan.clone();
        save.status = field::CHANNEL_STATUS_AGREEMENT_CLOSED;
        save.close_height = field::BlockHeight::from(pending_height);
        save.if_distribution = ClosedDistributionDataOptional::must(ClosedDistributionData {
            left_bill: chan.left_bill.balance.clone(),
            right_bill: chan.right_bill.balance.clone(),
        });
        ChannelView::new(ctx.layer()).set(&self.channel_id, &save)?;
        with_mint_total(&mut MintState::wrap(ctx.layer()), |ttcount| {
            total_sub_u8(&mut ttcount.opening_channel, 1, "opening_channel")?;
            total_add_u8(&mut ttcount.channel_close_total, 1, "channel_close_total")?;
            total_add_u8(
                &mut ttcount.channel_interest_238,
                interest_add_238,
                "channel_interest_238",
            )?;
            total_sub_u12(
                &mut ttcount.channel_deposit_238,
                locked_hac_238,
                "channel_deposit_238",
            )?;
            total_add_u12(
                &mut ttcount.channel_closed_hac_volume_238,
                locked_hac_238,
                "channel_closed_hac_volume_238",
            )?;
            total_sub_u8(
                &mut ttcount.channel_deposit_sat,
                deposit_sat_sub,
                "channel_deposit_sat",
            )?;
            Ok(())
        })?;
        let features = ctx.receipt_features();
        if features.any(crate::receipt::BURN) {
            for (owner, hac, sat) in [
                (
                    *left_addr,
                    &left_paid,
                    chan.left_bill.balance.satoshi.to_satoshi(),
                ),
                (
                    *right_addr,
                    &right_paid,
                    chan.right_bill.balance.satoshi.to_satoshi(),
                ),
            ] {
                if owner != base::BLACKHOLE_ADDR {
                    continue;
                }
                if hac.is_positive() {
                    ctx.record_event(
                        crate::receipt::EventData::Burn {
                            owner,
                            asset: base::TransferAsset::Hac(hac.clone()),
                            kind: 3,
                        }
                        .into(),
                    );
                }
                if sat.uint() > 0 {
                    ctx.record_event(
                        crate::receipt::EventData::Burn {
                            owner,
                            asset: base::TransferAsset::Sat(sat),
                            kind: 3,
                        }
                        .into(),
                    );
                }
            }
        }
        if features.any(crate::mainnet::receipt::CHANNEL) {
            ctx.record_event(
                crate::mainnet::receipt::MainnetEvent::ChannelClosed(
                    crate::mainnet::receipt::ChannelClosed {
                        reuse_version: chan.reuse_version,
                        left: *left_addr,
                        left_locked: left_amt.clone(),
                        left_paid,
                        left_sat: chan.left_bill.balance.satoshi.to_satoshi(),
                        right: *right_addr,
                        right_locked: right_amt.clone(),
                        right_paid,
                        right_sat: chan.right_bill.balance.satoshi.to_satoshi(),
                        interest_238: field::Uint8::from(interest_add_238),
                    },
                )
                .into_event(),
            );
        }
        Ok(gas_out(self))
    }
}
