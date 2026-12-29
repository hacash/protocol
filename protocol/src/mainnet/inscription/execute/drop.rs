//! Validate and apply the inscription drop operation, including its burn and receipt.

use super::{
    add_dia_insc_u8, add_diamond_insc_burn_count, check_protocol_cost, insc_act_out,
    load_diamond_average_bid_burn_mei, load_diamond_owner_for_inscription_index,
    record_inscription_burn, saturating_sub_dia_insc_live_diamond, HacdInscDrop,
};
use crate::mainnet::params::InscriptionRules;
use crate::mainnet::state::MintState;
use base::{ActOut, ActionExec, Ledger};
use field::BlockHeight;
use sys::{Rerr, Ret};

fn diamond_inscription_drop(this: &HacdInscDrop, ctx: &mut dyn Ledger) -> Rerr {
    let rules = ctx.params().get_shared::<InscriptionRules>()?;
    let env = ctx.env().clone();
    let main_addr = env.tx.main;
    let pfee = &this.protocol_cost;
    check_protocol_cost(pfee)?;
    ctx.check_sign(&main_addr)?;
    let idx = this.index.uint() as usize;
    let (mut diasto, owner) = {
        let mut state = MintState::wrap(ctx.layer());
        load_diamond_owner_for_inscription_index(
            &rules,
            &mut state,
            &this.diamond,
            idx,
            env.height,
            &env.address_policy,
        )?
    };
    ctx.check_sign(&owner)?;
    {
        let mut state = MintState::wrap(ctx.layer());
        let avg_bid_burn_mei = load_diamond_average_bid_burn_mei(&mut state, &this.diamond)?;
        let prev_len = diasto.inscripts.length();
        let cost = rules.drop_cost(avg_bid_burn_mei);
        if *pfee < cost {
            return Err(sys::errf!(
                "inscription drop cost expected {:?} but got {:?}",
                cost,
                pfee
            ));
        }
        diasto.inscripts.drop(idx)?;
        diasto.prev_engraved_height = BlockHeight::from(env.height);
        state.diamond_set(&this.diamond, &diasto);
        add_diamond_insc_burn_count(&mut state, pfee)?;
        add_dia_insc_u8(&mut state, |t| &mut t.dia_insc_drop, 1, "dia_insc_drop")?;
        if prev_len == 1 {
            saturating_sub_dia_insc_live_diamond(&mut state, 1)?;
        }
    }
    if pfee.is_positive() {
        base::corestate::hac_protocol_burn(ctx.layer(), &main_addr, pfee)?;
    }
    record_inscription_burn(ctx, main_addr, pfee, 36);
    if ctx
        .receipt_features()
        .any(crate::mainnet::receipt::INSCRIPTION)
    {
        ctx.record_event(
            crate::mainnet::receipt::MainnetEvent::InscriptionDrop(
                crate::mainnet::receipt::InscriptionDrop { owner },
            )
            .into_event(),
        );
    }
    Ok(())
}

impl ActionExec for HacdInscDrop {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        diamond_inscription_drop(self, ctx)?;
        insc_act_out(self, ctx)
    }
}
