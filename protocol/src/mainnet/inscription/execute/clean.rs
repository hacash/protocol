//! Validate and apply the inscription clean operation, including its burn and receipt.

use super::{
    add_dia_insc_u8, add_diamond_insc_burn_count, check_protocol_cost, engraved_clean_one_diamond,
    insc_act_out, load_diamond_for_inscription, record_inscription_burn,
    saturating_sub_dia_insc_live_diamond, HacdInscClean,
};
use crate::mainnet::state::MintState;
use base::{ActOut, ActionExec, Ledger};
use field::Amount;
use sys::{Rerr, Ret};

fn diamond_inscription_clean(this: &HacdInscClean, ctx: &mut dyn Ledger) -> Rerr {
    let env = ctx.env().clone();
    let main_addr = env.tx.main;
    let pfee = &this.protocol_cost;
    check_protocol_cost(pfee)?;
    ctx.check_sign(&main_addr)?;
    this.diamonds.check()?;

    let mut ttcost = Amount::zero();
    let mut cleared_entries = 0u64;
    let mut cleared_diamonds = 0u64;
    {
        let mut state = MintState::wrap(ctx.layer());
        for dia in this.diamonds.as_list() {
            let prev_len = load_diamond_for_inscription(&mut state, dia, &env.address_policy)?
                .inscripts
                .length();
            let cc = engraved_clean_one_diamond(&mut state, &main_addr, dia, &env.address_policy)?;
            ttcost = ttcost.add_mode_u64(&cc)?;
            cleared_entries += prev_len as u64;
            if prev_len > 0 {
                cleared_diamonds += 1;
            }
        }
        if *pfee < ttcost {
            return Err(sys::errf!(
                "diamond inscription cost expected {:?} but got {:?}",
                ttcost,
                pfee
            ));
        }
        add_diamond_insc_burn_count(&mut state, pfee)?;
        add_dia_insc_u8(&mut state, |t| &mut t.dia_insc_clean, 1, "dia_insc_clean")?;
        add_dia_insc_u8(
            &mut state,
            |t| &mut t.dia_insc_drop,
            cleared_entries,
            "dia_insc_drop",
        )?;
        saturating_sub_dia_insc_live_diamond(&mut state, cleared_diamonds)?;
    }
    if pfee.is_positive() {
        base::corestate::hac_protocol_burn(ctx.layer(), &main_addr, pfee)?;
    }
    record_inscription_burn(ctx, main_addr, pfee, 33);
    if ctx
        .receipt_features()
        .any(crate::mainnet::receipt::INSCRIPTION)
    {
        ctx.record_event(
            crate::mainnet::receipt::MainnetEvent::InscriptionClean(
                crate::mainnet::receipt::InscriptionClean {
                    removed: field::Uint8::from(cleared_entries),
                },
            )
            .into_event(),
        );
    }
    Ok(())
}

impl ActionExec for HacdInscClean {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        diamond_inscription_clean(self, ctx)?;
        insc_act_out(self, ctx)
    }
}
