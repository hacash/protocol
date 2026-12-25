//! Channel open (kind 2) and close (kind 3) — CORE-TYPES port of old
//! mint-core/src/action/channel.rs + exec/channel.rs.
//!
//! Wire matches the fullnode field order with the u16 BE kind prefix the
//! action layer writes: `ChannelOpen` is
//! `kind ‖ channel_id(Fixed16) ‖ left_bill(AddrHac) ‖ right_bill(AddrHac)`
//! (`AddrHac` = address(21) ‖ HAC `Amount`), `ChannelClose` is
//! `kind ‖ channel_id`. Both decode with exact consumed-length reporting.
//!
//! Execution (feature `execute`) ports the old bodies: privkey/bill checks,
//! HAC locks through the byte-exact composite balance store
//! (`0x0B ‖ address`, [`crate::mainnet::state`]), the channel-reuse rule
//! (same bills + agreement-closed record bumps `reuse_version`), the
//! interest settlement on close (old `mint-core/src/interest.rs`, ported
//! in [`interest`]), and the `_mint.total` counters.

pub mod channelview;
pub mod interest;

use field::{AddrHac, Address, ChannelId};
use sys::{codes, errc, Ret};

#[cfg(feature = "execute")]
use self::channelview::{opening_channel, ChannelView};
#[cfg(feature = "execute")]
use self::interest::calculate_interest_of_height;
#[cfg(feature = "execute")]
use crate::mainnet::state::{
    balance_hac_add, balance_sat_add, hac_sub, with_mint_total, MintState,
};

#[cfg(feature = "execute")]
use base::corestate::{total_add_u12, total_add_u8, total_sub_u12, total_sub_u8};
#[cfg(feature = "execute")]
use base::action::{judge_hooks, ActionConf as _, ActionExec, ActOut};
#[cfg(feature = "execute")]
use base::ledger::Ledger;
#[cfg(feature = "execute")]
use field::{ClosedDistributionData, ClosedDistributionDataOptional, Encode};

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

#[cfg(feature = "execute")]
fn gas_out<T: Encode>(act: &T, hooks: base::action::HookList) -> ActOut {
    ActOut { gas: Encode::size(act) as u32, ret: Vec::new(), hooks }
}

#[cfg(feature = "execute")]
impl ActionExec for ChannelOpen {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        check_channel_id(&self.channel_id)?;
        let left_addr = &self.left_bill.address;
        let right_addr = &self.right_bill.address;
        let left_amt = &self.left_bill.amount;
        let right_amt = &self.right_bill.amount;
        if !left_addr.is_privkey() || !right_addr.is_privkey() {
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
                let samebothaddr = *left_addr == chan.left_bill.address
                    && *right_addr == chan.right_bill.address;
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
            total_add_u12(&mut ttcount.channel_deposit_238, lock_total_238, "channel_deposit_238")?;
            total_add_u8(&mut ttcount.channel_open_total, 1, "channel_open_total")?;
            Ok(())
        })?;
        if ctx.receipt_features() & crate::mainnet::receipt::CHANNEL != 0 {
            ctx.record_event(crate::mainnet::receipt::MainnetEvent::ChannelOpened(
                crate::mainnet::receipt::ChannelOpened {
                    reuse_version,
                },
            ).into_event());
        }
        let mut hooks = judge_hooks(self.declared_intent().as_ref(), ctx)?;
        hooks.set_action_kind(<Self as base::action::ActionConf>::KIND);
        Ok(gas_out(self, hooks))
    }
}

#[cfg(feature = "execute")]
impl ActionExec for ChannelClose {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        check_channel_id(&self.channel_id)?;
        let pending_height = ctx.env().height;
        let chan = ChannelView::new(ctx.layer())
            .get(&self.channel_id)?
            .ok_or_else(|| sys::errf!("channel not found"))?;
        if !chan.left_bill.address.is_privkey() || !chan.right_bill.address.is_privkey() {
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
                    balance_sat_add(&mut state, left_addr, &chan.left_bill.balance.satoshi.to_satoshi())?;
                }
                if chan.right_bill.balance.satoshi.uint() > 0 {
                    balance_sat_add(&mut state, right_addr, &chan.right_bill.balance.satoshi.to_satoshi())?;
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
            total_add_u8(&mut ttcount.channel_interest_238, interest_add_238, "channel_interest_238")?;
            total_sub_u12(&mut ttcount.channel_deposit_238, locked_hac_238, "channel_deposit_238")?;
            total_add_u12(
                &mut ttcount.channel_closed_hac_volume_238,
                locked_hac_238,
                "channel_closed_hac_volume_238",
            )?;
            total_sub_u8(&mut ttcount.channel_deposit_sat, deposit_sat_sub, "channel_deposit_sat")?;
            Ok(())
        })?;
        let features = ctx.receipt_features();
        if features & base::receipt::BURN != 0 {
            for (owner, hac, sat) in [
                (*left_addr, &left_paid, chan.left_bill.balance.satoshi.to_satoshi()),
                (*right_addr, &right_paid, chan.right_bill.balance.satoshi.to_satoshi()),
            ] {
                if owner != base::BLACKHOLE_ADDR {
                    continue;
                }
                if hac.is_positive() {
                    ctx.record_event(base::receipt::EventData::Burn {
                        owner, asset: base::TransferAsset::Hac(hac.clone()), kind: 3,
                    });
                }
                if sat.uint() > 0 {
                    ctx.record_event(base::receipt::EventData::Burn {
                        owner, asset: base::TransferAsset::Sat(sat), kind: 3,
                    });
                }
            }
        }
        if features & crate::mainnet::receipt::CHANNEL != 0 {
            ctx.record_event(crate::mainnet::receipt::MainnetEvent::ChannelClosed(
                crate::mainnet::receipt::ChannelClosed {
                    reuse_version: chan.reuse_version,
                    left: *left_addr, left_locked: left_amt.clone(),
                    left_paid, left_sat: chan.left_bill.balance.satoshi.to_satoshi(),
                    right: *right_addr, right_locked: right_amt.clone(),
                    right_paid, right_sat: chan.right_bill.balance.satoshi.to_satoshi(),
                    interest_238: field::Uint8::from(interest_add_238),
                },
            ).into_event());
        }
        let mut hooks = judge_hooks(self.declared_intent().as_ref(), ctx)?;
        hooks.set_action_kind(<Self as base::action::ActionConf>::KIND);
        Ok(gas_out(self, hooks))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::ActionDescribe as _;
    use field::{Amount, Decode, Encode};

    fn addr(n: u8) -> Address {
        let mut bytes = [0u8; 21];
        bytes[0] = 0;
        bytes[20] = n;
        Address::from(bytes)
    }

    fn open(id_byte: u8) -> ChannelOpen {
        ChannelOpen::new(
            ChannelId::from([id_byte; 16]),
            AddrHac { address: addr(1), amount: Amount::mei(500) },
            AddrHac { address: addr(2), amount: Amount::zero() },
        )
    }

    /// Wire: u16 BE kind prefix, then id, then the two address‖amount
    /// bills; decode validates the kind and consumes exactly the buffer.
    #[test]
    fn open_wire_is_kind_then_id_then_two_bills() {
        let act = open(1);
        let bytes = Encode::encode(&act);
        assert_eq!(act.size(), bytes.len());
        assert_eq!(&bytes[..2], &[0u8, 2], "u16 BE kind prefix");
        assert_eq!(&bytes[2..18], &[1u8; 16]);
        assert_eq!(&bytes[18..39], addr(1).as_bytes());
        assert_eq!(&bytes[39..],
            &[Amount::mei(500).encode().as_slice(), addr(2).as_bytes(), Amount::zero().encode().as_slice()].concat());
        let (back, used) = ChannelOpen::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(back, act);
        assert_eq!(ChannelOpen::KIND, 2);
        assert_eq!(ChannelOpen::MIN_TX_TYPE, 2);
        assert_eq!(<ChannelOpen as base::ActionWire>::NAME, "channel_open");
        assert_eq!(<ChannelOpen as base::ActionConf>::SCOPE, base::ActScope::TOP);

        let close = ChannelClose::new(ChannelId::from([3u8; 16]));
        let cb = Encode::encode(&close);
        assert_eq!(&cb[..2], &[0u8, 3]);
        assert_eq!(&cb[2..], &[3u8; 16]);
        let (close_back, used) = ChannelClose::decode(&cb).unwrap();
        assert_eq!(used, cb.len());
        assert_eq!(close_back, close);
        assert_eq!(ChannelClose::MIN_TX_TYPE, 2);
    }

    /// Wrong kind rejected by decode; trailing bytes are reported as
    /// UNCONSUMED (the action codec returns the consumed length; exact
    /// consumption is the tx/Ref layer's rule, spec 9.1).
    #[test]
    fn decode_validates_kind_and_length() {
        let mut bytes = Encode::encode(&open(2));
        bytes[1] = 9;
        assert!(ChannelOpen::decode(&bytes).is_err());

        let mut extra = Encode::encode(&open(2));
        extra.push(0);
        let (_, used) = ChannelOpen::decode(&extra).unwrap();
        assert_eq!(used, extra.len() - 1, "the extra byte stays unconsumed");

        let mut cb = Encode::encode(&ChannelClose::new(ChannelId::from([4u8; 16])));
        cb.push(7);
        let (_, used) = ChannelClose::decode(&cb).unwrap();
        assert_eq!(used, cb.len() - 1);
    }

    /// req_sign: both bill addresses, in field order.
    #[test]
    fn open_req_sign_is_both_bills() {
        let act = open(5);
        let signers = <ChannelOpen as base::ActionConf>::req_sign(&act, &[]).unwrap();
        assert_eq!(signers, vec![addr(1), addr(2)]);
        // ChannelClose declares no EXTRA signers: its stored bills sign,
        // and the executor checks them from the record at execute time.
        assert!(
            <ChannelClose as base::ActionConf>::req_sign(&ChannelClose::new(ChannelId::from([6u8; 16])), &[])
                .unwrap()
                .is_empty()
        );
    }

    /// JSON: kind as a number or the quoted NAME, roundtrip both ways.
    #[test]
    fn json_roundtrip_accepts_number_and_name_kind() {
        let act = open(7);
        let json = {
            let mut out = field::Json::new();
            base::ActionDescribe::to_json(&act, &mut out);
            out.into_string()
        };
        assert!(json.starts_with("{\"kind\":2,\"channel_id\":"), "got {json}");
        let back = ChannelOpen::from_json(&json, 0).unwrap();
        assert_eq!(back, act);

        let named = json.replacen("\"kind\":2", "\"kind\":\"channel_open\"", 1);
        assert_eq!(ChannelOpen::from_json(&named, 0).unwrap(), act);

        let close = ChannelClose::new(ChannelId::from([8u8; 16]));
        let cjson = {
            let mut out = field::Json::new();
            base::ActionDescribe::to_json(&close, &mut out);
            out.into_string()
        };
        assert_eq!(ChannelClose::from_json(&cjson, 0).unwrap(), close);
        // kind mismatch is an error.
        let wrong = cjson.replacen("\"kind\":3", "\"kind\":2", 1);
        assert!(ChannelClose::from_json(&wrong, 0).is_err());
        // Missing field is an error (strict), unknown fields are skipped.
        let no_id = "{\"kind\":3}";
        assert!(ChannelClose::from_json(&no_id, 0).is_err());
        let extra_field = format!(
            "{{\"bogus\":1,\"channel_id\":\"0x{}\",\"kind\":3}}",
            "08".repeat(16)
        );
        assert_eq!(ChannelClose::from_json(&extra_field, 0).unwrap(), close);
    }

    /// Execution (feature `execute`): open locks balances, a second open
    /// fails, close returns them with interest after a compounding window,
    /// and the mint totals follow.
    #[cfg(all(test, feature = "execute"))]
    mod exec_tests {
        use super::*;
        use crate::mainnet::state::MintStateRead;
        use base::context::TestContext;

        fn stub_sign() -> field::Sign {
            field::Sign {
                publickey: field::Fixed::from([0u8; 33]),
                signature: field::Fixed::from([0u8; 64]),
            }
        }

        fn ctx_with(height: u64) -> base::context::TestContext<'static> {
            let mut ctx = TestContext::new();
            ctx.env.height = height;
            ctx.sign = Some(stub_sign());
            ctx
        }

        #[test]
        fn open_locks_and_close_returns() {
            let mut ctx = ctx_with(10);
            let left = addr(1);
            let right = addr(2);
            crate::mainnet::state::balance_hac_set(&mut ctx.state, &left, &Amount::mei(2_000));
            crate::mainnet::state::balance_hac_set(&mut ctx.state, &right, &Amount::mei(50));
            let id = ChannelId::from([9u8; 16]);
            let act = ChannelOpen::new(
                id,
                AddrHac { address: left, amount: Amount::mei(500) },
                AddrHac { address: right, amount: Amount::zero() },
            );
            let out = act.execute(&mut ctx).unwrap_or_else(|e| panic!("open failed: {:?}", e));
            assert_eq!(out.gas as usize, Encode::size(&act));
            {
                let view = |a: &Address| crate::mainnet::state::MintStateRead::wrap(&ctx.state).balance_hac(a).unwrap();
                assert_eq!(view(&left), Amount::mei(1_500), "500 of 2000 locked");
                assert_eq!(view(&right), Amount::mei(50), "zero lock debits nothing");
            }
            let chan = ChannelView::new(&mut ctx.state)
                .get(&id)
                .unwrap()
                .expect("channel record");
            assert_eq!(chan.status, field::CHANNEL_STATUS_OPENING);
            assert_eq!(chan.reuse_version.uint(), 1);
            assert_eq!(chan.open_height.uint(), 10);
            let tt = MintStateRead::wrap(&ctx.state).get_mint_total().unwrap();
            assert_eq!(tt.opening_channel.uint(), 1);
            assert_eq!(tt.channel_open_total.uint(), 1);
            assert_eq!(
                tt.channel_deposit_238.uint(),
                Amount::mei(500).to_238_u64().unwrap() as u128
            );

            // Re-opening an OPEN channel fails (old body order: the locks
            // are debited BEFORE the reuse check — a real executor discards
            // them with the tx rollback; the bare action context shows the
            // pre-revert balances).
            let e = act.execute(&mut ctx).unwrap_err();
            assert!(e.msg.contains("cannot be reused"), "got {:?}", e);
            assert_eq!(
                MintStateRead::wrap(&ctx.state).balance_hac(&left).unwrap(),
                Amount::mei(1_000),
                "the second lock debit landed before the reuse rejection"
            );

            // A different id opens fine.
            let other = ChannelOpen::new(
                ChannelId::from([11u8; 16]),
                AddrHac { address: left, amount: Amount::mei(1) },
                AddrHac { address: right, amount: Amount::mei(2) },
            );
            other.execute(&mut ctx).unwrap();
            assert_eq!(
                MintStateRead::wrap(&ctx.state).get_mint_total().unwrap().opening_channel.uint(),
                2
            );

            // Close: no interest within the same compounding window.
            ChannelClose::new(id).execute(&mut ctx).unwrap();
            {
                let view = |a: &Address| crate::mainnet::state::MintStateRead::wrap(&ctx.state).balance_hac(a).unwrap();
                assert_eq!(view(&left), Amount::mei(1_499), "999 left after the other-id open, plus the 500 lock back");
                assert_eq!(view(&right), Amount::mei(48), "48 after the other-id 2 mei lock");
            }
            let tt = MintStateRead::wrap(&ctx.state).get_mint_total().unwrap();
            assert_eq!(tt.opening_channel.uint(), 1);
            assert_eq!(tt.channel_close_total.uint(), 1);
            assert_eq!(tt.channel_interest_238.uint(), 0);
            assert_eq!(
                tt.channel_closed_hac_volume_238.uint(),
                Amount::mei(500).to_238_u64().unwrap() as u128
            );
            let closed = ChannelView::new(&mut ctx.state).get(&id).unwrap().unwrap();
            assert_eq!(closed.status, field::CHANNEL_STATUS_AGREEMENT_CLOSED);
            assert_eq!(closed.close_height.uint(), 10);

            // Double close fails.
            let e = ChannelClose::new(id).execute(&mut ctx).unwrap_err();
            assert!(e.msg.contains("channel is not open"), "got {:?}", e);

            // RE-OPEN the closed channel with the same bills: reuse_version
            // bumps to 2.
            act.execute(&mut ctx).unwrap();
            let chan = ChannelView::new(&mut ctx.state).get(&id).unwrap().unwrap();
            assert_eq!(chan.reuse_version.uint(), 2);
            assert_eq!(chan.status, field::CHANNEL_STATUS_OPENING);
        }

        /// Close after three full compounding windows: (40_000 - 10_000)
        /// / 10_000 = 3 loops of (10_010 / 10_000); the truncated integer
        /// mantissa lands at exactly 1.003003 HAC.
        #[test]
        fn close_after_full_window_accrues_interest() {
            let mut ctx = ctx_with(10_000);
            let left = addr(3);
            let right = addr(4);
            crate::mainnet::state::balance_hac_set(&mut ctx.state, &left, &Amount::mei(2));
            let id = ChannelId::from([12u8; 16]);
            ChannelOpen::new(
                id,
                AddrHac { address: left, amount: Amount::mei(1) },
                AddrHac { address: right, amount: Amount::zero() },
            )
            .execute(&mut ctx)
            .unwrap();
            ctx.env.height = 40_000;
            ChannelClose::new(id).execute(&mut ctx).unwrap();
            // 1 unlocked HAC + 1 HAC * 1.001^3 (= 1003003:242 =
            // 10_030_030_000 u238) = 2.003003 HAC = 20_030_030_000 u238.
            let got = MintStateRead::wrap(&ctx.state).balance_hac(&left).unwrap();
            assert_eq!(got.to_238_u64().unwrap(), 20_030_030_000);
            let tt = MintStateRead::wrap(&ctx.state).get_mint_total().unwrap();
            assert_eq!(tt.channel_interest_238.uint(), 30_030_000);
        }

        #[test]
        fn open_rejects_bad_ids_same_addrs_and_empty_locks() {
            let mut ctx = ctx_with(10);
            let a = addr(1);
            // id with a zero boundary byte
            let bad_id = ChannelOpen::new(
                ChannelId::from([0u8; 16]),
                AddrHac { address: a, amount: Amount::mei(1) },
                AddrHac { address: addr(2), amount: Amount::zero() },
            );
            let e = bad_id.execute(&mut ctx).unwrap_err();
            assert!(e.msg.contains("channel id format failed"), "got {:?}", e);
            // Non-privkey addresses
            let contract = {
                let mut b = [0u8; 21];
                b[0] = 1;
                Address::from(b)
            };
            let nonpriv = ChannelOpen::new(
                ChannelId::from([2u8; 16]),
                AddrHac { address: contract, amount: Amount::mei(1) },
                AddrHac { address: addr(2), amount: Amount::zero() },
            );
            let e = nonpriv.execute(&mut ctx).unwrap_err();
            assert!(e.msg.contains("PRIVAKEY type"), "got {:?}", e);
            // same addresses
            let same = ChannelOpen::new(
                ChannelId::from([3u8; 16]),
                AddrHac { address: a, amount: Amount::mei(1) },
                AddrHac { address: a, amount: Amount::zero() },
            );
            assert!(same.execute(&mut ctx).is_err());
            // both locks empty
            let empty = ChannelOpen::new(
                ChannelId::from([4u8; 16]),
                AddrHac { address: a, amount: Amount::zero() },
                AddrHac { address: addr(2), amount: Amount::zero() },
            );
            assert!(empty.execute(&mut ctx).is_err());
            // amount wider than 6 bytes (u64::MAX mantissa)
            let wide = Amount::coin(u64::MAX, 248);
            assert!(wide.size() > 6, "size {}", wide.size());
            let too_wide = ChannelOpen::new(
                ChannelId::from([13u8; 16]),
                AddrHac { address: a, amount: wide },
                AddrHac { address: addr(2), amount: Amount::zero() },
            );
            let e = too_wide.execute(&mut ctx).unwrap_err();
            assert!(e.msg.contains("amount bytes too long"), "got {:?}", e);
            // insufficient balance (a REVERT, old hac_sub class)
            let poor = ChannelOpen::new(
                ChannelId::from([5u8; 16]),
                AddrHac { address: a, amount: Amount::mei(9_999) },
                AddrHac { address: addr(2), amount: Amount::zero() },
            );
            let e = poor.execute(&mut ctx).unwrap_err();
            assert!(e.is_revert(), "got {:?}", e);

            // Close of an unknown id.
            let e = ChannelClose::new(ChannelId::from([6u8; 16])).execute(&mut ctx).unwrap_err();
            assert!(e.msg.contains("channel not found"), "got {:?}", e);
        }
    }
}
