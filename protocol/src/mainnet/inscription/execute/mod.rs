//! Shared burn receipts and action results for inscription operations.

use super::records::{
    add_dia_insc_u8, add_diamond_insc_burn_count, check_inscription_cooldown,
    check_inscription_index, create_diamond_inscript, diamond_readable, engraved_clean_one_diamond,
    engraved_one_diamond, load_diamond_average_bid_burn_mei, load_diamond_for_inscription,
    load_diamond_owner_for_inscription_index, saturating_sub_dia_insc_live_diamond,
};
use super::{
    check_inscription_content_with_rules, check_protocol_cost, HacdInscClean, HacdInscDrop,
    HacdInscEdit, HacdInscMove,
};
use base::{ActOut, ActionConf, Ledger};
use field::Amount;
use sys::Ret;

fn record_inscription_burn(ctx: &mut dyn Ledger, payer: field::Address, cost: &Amount, kind: u16) {
    if cost.is_positive() && ctx.receipt_features().any(crate::receipt::BURN) {
        ctx.record_event(
            crate::receipt::EventData::Burn {
                owner: payer,
                asset: base::TransferAsset::Hac(cost.clone()),
                kind,
            }
            .into(),
        );
    }
}

pub(super) fn insc_act_out<T: ActionConf>(this: &T, _ctx: &mut dyn Ledger) -> Ret<ActOut> {
    Ok(ActOut {
        gas: field::Encode::size(this) as u32,
        ret: Vec::new(),
        op: None,
    })
}

mod clean;
mod drop;
mod edit;
mod push;
mod transfer;
pub(super) use push::diamond_inscription_push;
