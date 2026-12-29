//! Validate and apply the inscription edit operation, including its burn and receipt.

use super::{
    add_dia_insc_u8, add_diamond_insc_burn_count, check_inscription_content_with_rules,
    check_protocol_cost, create_diamond_inscript, insc_act_out, load_diamond_average_bid_burn_mei,
    load_diamond_owner_for_inscription_index, record_inscription_burn, HacdInscEdit,
};
use crate::mainnet::params::InscriptionRules;
use crate::mainnet::state::MintState;
use base::{ActOut, ActionExec, Ledger};
use field::BlockHeight;
use sys::{Rerr, Ret};

fn diamond_inscription_edit(this: &HacdInscEdit, ctx: &mut dyn Ledger) -> Rerr {
    let rules = ctx.params().get_shared::<InscriptionRules>()?;
    let env = ctx.env().clone();
    let main_addr = env.tx.main;
    let pfee = &this.protocol_cost;
    check_protocol_cost(pfee)?;
    ctx.check_sign(&main_addr)?;
    check_inscription_content_with_rules(
        rules.readable_type_max,
        rules.content_max_bytes,
        this.engraved_type.uint(),
        &this.engraved_content,
    )?;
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
        let cost = rules.edit_cost(avg_bid_burn_mei);
        if *pfee < cost {
            return Err(sys::errf!(
                "inscription edit cost expected {:?} but got {:?}",
                cost,
                pfee
            ));
        }
        diasto.inscripts.as_mut()[idx] =
            create_diamond_inscript(this.engraved_type.uint(), &this.engraved_content);
        diasto.prev_engraved_height = BlockHeight::from(env.height);
        state.diamond_set(&this.diamond, &diasto);
        add_diamond_insc_burn_count(&mut state, pfee)?;
        add_dia_insc_u8(&mut state, |t| &mut t.dia_insc_edit, 1, "dia_insc_edit")?;
    }
    if pfee.is_positive() {
        base::corestate::hac_protocol_burn(ctx.layer(), &main_addr, pfee)?;
    }
    record_inscription_burn(ctx, main_addr, pfee, 34);
    if ctx
        .receipt_features()
        .any(crate::mainnet::receipt::INSCRIPTION)
    {
        ctx.record_event(
            crate::mainnet::receipt::MainnetEvent::InscriptionEdit(
                crate::mainnet::receipt::InscriptionEdit {
                    payer: main_addr,
                    owner,
                    cost: pfee.clone(),
                    diamond: this.diamond,
                    index: this.index,
                    inscription: create_diamond_inscript(
                        this.engraved_type.uint(),
                        &this.engraved_content,
                    ),
                },
            )
            .into_event(),
        );
    }
    Ok(())
}

impl ActionExec for HacdInscEdit {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        diamond_inscription_edit(self, ctx)?;
        insc_act_out(self, ctx)
    }
}
