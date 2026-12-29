//! Validate and apply the inscription push operation, including its burn and receipt.

use super::{
    add_dia_insc_u8, add_diamond_insc_burn_count, check_inscription_content_with_rules,
    check_protocol_cost, engraved_one_diamond, load_diamond_for_inscription,
    record_inscription_burn,
};
use crate::mainnet::params::InscriptionRules;
use crate::mainnet::state::MintState;
use base::Ledger;
use field::{Amount, BytesW1, DiamondNameListMax200};
use sys::Rerr;

pub(in crate::mainnet::inscription) fn diamond_inscription_push(
    diamonds: &DiamondNameListMax200,
    pfee: &Amount,
    engraved_type: u8,
    engraved_content: &BytesW1,
    ctx: &mut dyn Ledger,
) -> Rerr {
    let rules = ctx.params().get_shared::<InscriptionRules>()?;
    let env = ctx.env().clone();
    let main_addr = env.tx.main;
    check_protocol_cost(pfee)?;
    ctx.check_sign(&main_addr)?;
    diamonds.check()?;
    check_inscription_content_with_rules(
        rules.readable_type_max,
        rules.content_max_bytes,
        engraved_type,
        engraved_content,
    )?;

    let mut ttcost = Amount::zero();
    let mut live_diamond_add = 0u64;
    {
        let mut state = MintState::wrap(ctx.layer());
        for dia in diamonds.as_list() {
            let prev_len = load_diamond_for_inscription(&mut state, dia, &env.address_policy)?
                .inscripts
                .length();
            let cc = engraved_one_diamond(
                &rules,
                env.height,
                &mut state,
                &main_addr,
                dia,
                engraved_type,
                engraved_content,
                &env.address_policy,
            )?;
            ttcost = ttcost.add_mode_u64(&cc)?;
            if prev_len == 0 {
                live_diamond_add += 1;
            }
        }
        if *pfee < ttcost {
            return Err(sys::errf!(
                "diamond inscription cost expected {:?} but got {:?}",
                ttcost,
                pfee
            ));
        }
        add_dia_insc_u8(
            &mut state,
            |t| &mut t.diamond_engraved,
            1,
            "diamond_engraved",
        )?;
        add_dia_insc_u8(
            &mut state,
            |t| &mut t.dia_insc_push,
            diamonds.length() as u64,
            "dia_insc_push",
        )?;
        add_diamond_insc_burn_count(&mut state, pfee)?;
        add_dia_insc_u8(
            &mut state,
            |t| &mut t.dia_insc_live_diamond,
            live_diamond_add,
            "dia_insc_live_diamond",
        )?;
    }
    if pfee.is_positive() {
        base::corestate::hac_protocol_burn(ctx.layer(), &main_addr, pfee)?;
    }
    record_inscription_burn(ctx, main_addr, pfee, 32);
    if ctx
        .receipt_features()
        .any(crate::mainnet::receipt::INSCRIPTION)
    {
        ctx.record_event(crate::mainnet::receipt::MainnetEvent::InscriptionPush.into_event());
    }
    Ok(())
}
