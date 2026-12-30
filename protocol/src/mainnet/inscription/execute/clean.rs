//! Validate and apply the inscription clean operation, including its burn and receipt.

use super::{
    add_dia_insc_u8, add_diamond_insc_burn_count, check_protocol_cost, diamond_readable,
    insc_act_out, prepare_inscriptions, record_inscription_burn,
    saturating_sub_dia_insc_live_diamond, HacdInscClean,
};
use crate::mainnet::inscription::clean_protocol_cost;
use crate::mainnet::state::MintState;
use base::{ActOut, ActionExec, Ledger};
use sys::{Rerr, Ret};

fn diamond_inscription_clean(this: &HacdInscClean, ctx: &mut dyn Ledger) -> Rerr {
    let env = ctx.env().clone();
    let main_addr = env.tx.main;
    let pfee = &this.protocol_cost;
    check_protocol_cost(pfee)?;
    ctx.check_sign(&main_addr)?;
    this.diamonds.check()?;

    let mut cleared_entries = 0u64;
    let mut cleared_diamonds = 0u64;
    {
        let mut state = MintState::wrap(ctx.layer());
        let prepared = prepare_inscriptions(
            &state,
            &main_addr,
            &this.diamonds,
            &env.address_policy,
            pfee,
            |dia, item, average| {
                let len = item.inscripts.length();
                if len == 0 {
                    return Err(sys::errf!(
                        "cannot find any inscriptions in HACD {}",
                        diamond_readable(dia)
                    ));
                }
                cleared_entries += len as u64;
                cleared_diamonds += 1;
                item.prev_engraved_height = field::BlockHeight::from(0);
                item.inscripts = Default::default();
                Ok(clean_protocol_cost(average))
            },
        )?;
        for (dia, item) in this.diamonds.as_list().iter().zip(prepared) {
            state.diamond_set(dia, &item);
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
