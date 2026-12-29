//! Validate and apply the inscription transfer operation, including its burn and
//! receipt.

use super::{
    add_dia_insc_u8, add_diamond_insc_burn_count, check_inscription_cooldown,
    check_inscription_index, check_protocol_cost, diamond_readable, insc_act_out,
    load_diamond_average_bid_burn_mei, load_diamond_for_inscription, record_inscription_burn,
    saturating_sub_dia_insc_live_diamond, HacdInscMove,
};
use crate::mainnet::params::InscriptionRules;
use crate::mainnet::state::MintState;
use base::{ActOut, ActionExec, Ledger};
use field::BlockHeight;
use sys::{Rerr, Ret};

fn diamond_inscription_move(this: &HacdInscMove, ctx: &mut dyn Ledger) -> Rerr {
    let rules = ctx.params().get_shared::<InscriptionRules>()?;
    let env = ctx.env().clone();
    let main_addr = env.tx.main;
    let pfee = &this.protocol_cost;
    check_protocol_cost(pfee)?;
    let idx = this.index.uint() as usize;
    if this.from_diamond == this.to_diamond {
        return Err(sys::errf!("source and target HACD cannot be the same"));
    }
    let (mut from_sto, mut to_sto, from_owner, to_owner, move_cost, from_len, to_len) = {
        let mut state = MintState::wrap(ctx.layer());
        let from_sto =
            load_diamond_for_inscription(&mut state, &this.from_diamond, &env.address_policy)?;
        let from_owner = from_sto.address;
        let from_len = from_sto.inscripts.length();
        check_inscription_index(&this.from_diamond, idx, from_len, "source ")?;
        check_inscription_cooldown(
            &rules,
            from_sto.prev_engraved_height.uint(),
            env.height,
            &this.from_diamond,
        )?;
        let to_sto =
            load_diamond_for_inscription(&mut state, &this.to_diamond, &env.address_policy)?;
        let to_owner = to_sto.address;
        check_inscription_cooldown(
            &rules,
            to_sto.prev_engraved_height.uint(),
            env.height,
            &this.to_diamond,
        )?;
        if to_sto.inscripts.length() >= rules.max_per_diamond {
            return Err(sys::errf!(
                "target HACD {} inscriptions full (max {})",
                diamond_readable(&this.to_diamond),
                rules.max_per_diamond
            ));
        }
        let to_len = to_sto.inscripts.length();
        let avg_bid_burn_mei = load_diamond_average_bid_burn_mei(&mut state, &this.to_diamond)?;
        let move_cost = rules.append_cost(to_len, avg_bid_burn_mei);
        (
            from_sto, to_sto, from_owner, to_owner, move_cost, from_len, to_len,
        )
    };
    ctx.check_sign(&from_owner)?;
    ctx.check_sign(&to_owner)?;
    if *pfee < move_cost {
        return Err(sys::errf!(
            "inscription move cost expected {:?} but got {:?}",
            move_cost,
            pfee
        ));
    }
    {
        let inscript = from_sto.inscripts.as_list()[idx].clone();
        from_sto.inscripts.drop(idx)?;
        from_sto.prev_engraved_height = BlockHeight::from(env.height);
        let mut state = MintState::wrap(ctx.layer());
        state.diamond_set(&this.from_diamond, &from_sto);
        to_sto.inscripts.push(inscript)?;
        to_sto.prev_engraved_height = BlockHeight::from(env.height);
        state.diamond_set(&this.to_diamond, &to_sto);
        add_diamond_insc_burn_count(&mut state, pfee)?;
        add_dia_insc_u8(&mut state, |t| &mut t.dia_insc_move, 1, "dia_insc_move")?;
        if from_len == 1 {
            saturating_sub_dia_insc_live_diamond(&mut state, 1)?;
        }
        if to_len == 0 {
            add_dia_insc_u8(
                &mut state,
                |t| &mut t.dia_insc_live_diamond,
                1,
                "dia_insc_live_diamond",
            )?;
        }
    }
    if pfee.is_positive() {
        base::corestate::hac_protocol_burn(ctx.layer(), &main_addr, pfee)?;
    }
    record_inscription_burn(ctx, main_addr, pfee, 35);
    if ctx
        .receipt_features()
        .any(crate::mainnet::receipt::INSCRIPTION)
    {
        ctx.record_event(
            crate::mainnet::receipt::MainnetEvent::InscriptionMove(
                crate::mainnet::receipt::InscriptionMove {
                    from_owner,
                    to_owner,
                    target_index: field::Uint4::from(to_len as u32),
                    inscription: to_sto.inscripts.as_list()[to_len].clone(),
                },
            )
            .into_event(),
        );
    }
    Ok(())
}

impl ActionExec for HacdInscMove {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        diamond_inscription_move(self, ctx)?;
        insc_act_out(self, ctx)
    }
}
