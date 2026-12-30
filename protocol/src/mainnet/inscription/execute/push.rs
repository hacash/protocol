//! Validate and apply the inscription push operation, including its burn and receipt.

use super::{
    add_dia_insc_u8, add_diamond_insc_burn_count, check_inscription_content_with_rules,
    check_inscription_cooldown, check_protocol_cost, create_diamond_inscript, prepare_inscriptions,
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

    let mut live_diamond_add = 0u64;
    {
        let mut state = MintState::wrap(ctx.layer());
        let prepared = prepare_inscriptions(
            &state,
            &main_addr,
            diamonds,
            &env.address_policy,
            pfee,
            |dia, item, average| {
                check_inscription_cooldown(
                    &rules,
                    item.prev_engraved_height.uint(),
                    env.height,
                    dia,
                )?;
                let len = item.inscripts.length();
                if len >= rules.max_per_diamond {
                    return Err(sys::errf!(
                        "maximum inscriptions for one diamond is {}",
                        rules.max_per_diamond
                    ));
                }
                if len == 0 {
                    live_diamond_add += 1;
                }
                item.prev_engraved_height = field::BlockHeight::from(env.height);
                item.inscripts
                    .push(create_diamond_inscript(engraved_type, engraved_content))?;
                Ok(rules.append_cost(len, average))
            },
        )?;
        for (dia, item) in diamonds.as_list().iter().zip(prepared) {
            state.diamond_set(dia, &item);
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
