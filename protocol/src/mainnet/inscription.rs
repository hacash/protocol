//! HACD inscription actions (kinds 32-36) — CORE-TYPES port of old
//! mint-core/src/inscription.rs. All tx_min 2, all `extra9` (gas x 9).
//! Scopes per the old table: Push/Clean/Drop `TOP`, Edit `CALL`, Move
//! `AST`.
//!
//! Mainnet's `HacdInscPush` retains the raw protocol fee bytes so
//! historical transaction hashes remain stable. Other chains can select
//! `CanonicalHacdInscPush`, whose fee uses the same `Amount` codec as
//! the other inscription actions.
//!
//! The execution bodies (feature `execute`) port the old
//! `mint-core/src/exec/inscription.rs` against the byte-exact registry
//! views in [`crate::mainnet::state`]; the check helpers below are the shared
//! validation surface the executor and API layers reuse.

use field::descfmt::user_text;
use field::{Amount, BytesW1, DiamondName, DiamondNameListMax200, Uint1, WireAmount};
#[cfg(feature = "execute")]
use sys::Ret;
use sys::{codes, errc, Rerr};

// The encoded-width reads (`check_protocol_cost`) go through the trait in
// the wire-only build; the execute build reaches it via `ActionConf`.
#[cfg(not(feature = "execute"))]
use field::Encode as _;

#[cfg(feature = "execute")]
use base::action::{judge_hooks, ActOut, ActionConf, ActionExec};
#[cfg(feature = "execute")]
use base::ledger::Ledger;
#[cfg(feature = "execute")]
use field::{BlockHeight, DiamondInscript, DiamondSto};

#[cfg(feature = "execute")]
use crate::mainnet::params::InscriptionRules;
#[cfg(feature = "execute")]
use base::corestate::{total_add_amount_238, total_add_u8};
#[cfg(feature = "execute")]
use crate::mainnet::state::{hac_sub, with_mint_total, MintState};

/// The five inscription execute bodies (old `mint-core/src/exec/
/// inscription.rs`), ported against the byte-exact registry views in
/// [`crate::mainnet::state`] and the HAC leg through the byte-exact composite
/// balance store (the
/// composite balance store is the protocol crate's leg, E-T3).

#[cfg(feature = "execute")]
fn create_diamond_inscript(engraved_type: u8, content: &BytesW1) -> DiamondInscript {
    DiamondInscript {
        engraved_type: Uint1::from(engraved_type),
        content: content.clone(),
    }
}

#[cfg(feature = "execute")]
fn diamond_readable(diamond: &DiamondName) -> String {
    String::from_utf8_lossy(diamond.as_ref()).to_string()
}

#[cfg(feature = "execute")]
fn check_inscription_owner_privakey(owner: &field::Address, diamond: &DiamondName) -> Rerr {
    if !owner.is_privkey() {
        return Err(sys::errf!(
            "diamond {} owner {:?} must be privakey address",
            diamond_readable(diamond),
            owner
        ));
    }
    Ok(())
}

#[cfg(feature = "execute")]
fn check_diamond_status(
    state: &mut MintState,
    owner: &field::Address,
    diamond: &DiamondName,
) -> Ret<DiamondSto> {
    check_inscription_owner_privakey(owner, diamond)?;
    let Some(diaitem) = state.read().diamond(diamond)? else {
        return Err(sys::errf!(
            "diamond status {} not found",
            diamond_readable(diamond)
        ));
    };
    if diaitem.status != field::Uint1::from(1) {
        return Err(sys::revertf!(
            "diamond {} has been mortgaged and cannot be transferred",
            diamond_readable(diamond)
        ));
    }
    if *owner != diaitem.address {
        return Err(sys::revertf!(
            "diamond {} does not belong to address {}",
            diamond_readable(diamond),
            owner.to_readable()
        ));
    }
    Ok(diaitem)
}

#[cfg(feature = "execute")]
fn check_diamond_status_for_inscription(
    state: &mut MintState,
    owner: &field::Address,
    diamond: &DiamondName,
) -> Ret<DiamondSto> {
    check_inscription_owner_privakey(owner, diamond)?;
    check_diamond_status(state, owner, diamond)
}

#[cfg(feature = "execute")]
fn load_diamond_for_inscription(state: &mut MintState, diamond: &DiamondName) -> Ret<DiamondSto> {
    let Some(diasto) = state.read().diamond(diamond)? else {
        return Err(sys::errf!(
            "diamond status {} not found",
            diamond_readable(diamond)
        ));
    };
    check_inscription_owner_privakey(&diasto.address, diamond)?;
    if diasto.status != field::Uint1::from(1) {
        return Err(sys::errf!(
            "diamond {} has been mortgaged and cannot operate inscription",
            diamond_readable(diamond)
        ));
    }
    Ok(diasto)
}

#[cfg(feature = "execute")]
fn check_inscription_cooldown(
    rules: &InscriptionRules,
    prev_engraved_height: u64,
    pending_height: u64,
    diamond: &DiamondName,
) -> Rerr {
    let next_height = prev_engraved_height.saturating_add(rules.cooldown_blocks);
    if next_height > pending_height {
        return Err(sys::errf!(
            "HACD {} inscription cooldown not met, need {} blocks",
            diamond_readable(diamond),
            rules.cooldown_blocks
        ));
    }
    Ok(())
}

#[cfg(feature = "execute")]
fn load_diamond_average_bid_burn_mei(state: &mut MintState, diamond: &DiamondName) -> Ret<u16> {
    let Some(diaslt) = state.read().diamond_smelt(diamond)? else {
        return Err(sys::errf!(
            "diamond {} not found",
            diamond_readable(diamond)
        ));
    };
    Ok(diaslt.average_bid_burn.uint())
}

#[cfg(feature = "execute")]
fn check_inscription_index(
    diamond: &DiamondName,
    idx: usize,
    insc_len: usize,
    role_prefix: &str,
) -> Rerr {
    if insc_len == 0 {
        if role_prefix.is_empty() {
            return Err(sys::errf!(
                "no inscriptions in diamond {}",
                diamond_readable(diamond)
            ));
        }
        return Err(sys::errf!(
            "no inscriptions in {} HACD {}",
            role_prefix,
            diamond_readable(diamond)
        ));
    }
    if idx >= insc_len {
        return Err(sys::errf!(
            "inscription index {} out of range, HACD {} has {} inscriptions",
            idx,
            diamond_readable(diamond),
            insc_len
        ));
    }
    Ok(())
}

#[cfg(feature = "execute")]
fn load_diamond_owner_for_inscription_index(
    rules: &InscriptionRules,
    state: &mut MintState,
    diamond: &DiamondName,
    idx: usize,
    pending_height: u64,
) -> Ret<(DiamondSto, field::Address)> {
    let diasto = load_diamond_for_inscription(state, diamond)?;
    let owner = diasto.address;
    let insc_len = diasto.inscripts.length();
    check_inscription_index(diamond, idx, insc_len, "")?;
    check_inscription_cooldown(
        rules,
        diasto.prev_engraved_height.uint(),
        pending_height,
        diamond,
    )?;
    Ok((diasto, owner))
}

#[cfg(feature = "execute")]
fn add_dia_insc_u8(
    state: &mut MintState,
    field_pick: fn(&mut crate::mainnet::state::MintTotal) -> &mut field::Uint8,
    add: u64,
    name: &str,
) -> Rerr {
    if add == 0 {
        return Ok(());
    }
    with_mint_total(state, |ttcount| {
        total_add_u8(field_pick(ttcount), add, name)
    })
}

#[cfg(feature = "execute")]
fn add_diamond_insc_burn_count(state: &mut MintState, pfee: &Amount) -> Rerr {
    if !pfee.is_positive() {
        return Ok(());
    }
    with_mint_total(state, |ttcount| {
        total_add_amount_238(
            &mut ttcount.diamond_insc_burn_238,
            pfee,
            "diamond_insc_burn_238",
        )
    })
}

#[cfg(feature = "execute")]
fn saturating_sub_dia_insc_live_diamond(state: &mut MintState, sub: u64) -> Rerr {
    if sub == 0 {
        return Ok(());
    }
    with_mint_total(state, |ttcount| {
        let next = ttcount.dia_insc_live_diamond.uint().saturating_sub(sub);
        ttcount.dia_insc_live_diamond = field::Uint8::from_checked(next)
            .ok_or_else(|| sys::Error::fault("dia_insc_live_diamond overflow"))?;
        Ok(())
    })
}

#[cfg(feature = "execute")]
fn engraved_one_diamond(
    rules: &InscriptionRules,
    pending_height: u64,
    state: &mut MintState,
    addr: &field::Address,
    diamond: &DiamondName,
    engraved_type: u8,
    content: &BytesW1,
) -> Ret<Amount> {
    let mut diasto = check_diamond_status_for_inscription(state, addr, diamond)?;
    check_inscription_cooldown(
        rules,
        diasto.prev_engraved_height.uint(),
        pending_height,
        diamond,
    )?;
    let haveng = diasto.inscripts.length();
    if haveng >= rules.max_per_diamond {
        return Err(sys::errf!(
            "maximum inscriptions for one diamond is {}",
            rules.max_per_diamond
        ));
    }
    let Some(diaslt) = state.read().diamond_smelt(diamond)? else {
        return Err(sys::errf!(
            "diamond {} not found",
            diamond_readable(diamond)
        ));
    };
    let cost = rules.append_cost(haveng, diaslt.average_bid_burn.uint());
    diasto.prev_engraved_height = BlockHeight::from(pending_height);
    diasto
        .inscripts
        .push(create_diamond_inscript(engraved_type, content))?;
    state.diamond_set(diamond, &diasto);
    Ok(cost)
}

pub fn clean_protocol_cost(average_bid_burn: u16) -> Amount {
    Amount::mei(u64::from(average_bid_burn))
}

#[cfg(feature = "execute")]
fn engraved_clean_one_diamond(
    state: &mut MintState,
    addr: &field::Address,
    diamond: &DiamondName,
) -> Ret<Amount> {
    let mut diasto = check_diamond_status_for_inscription(state, addr, diamond)?;
    let Some(diaslt) = state.read().diamond_smelt(diamond)? else {
        return Err(sys::errf!(
            "diamond {} not found",
            diamond_readable(diamond)
        ));
    };
    if diasto.inscripts.length() == 0 {
        return Err(sys::errf!(
            "cannot find any inscriptions in HACD {}",
            diamond_readable(diamond)
        ));
    }
    let cost = clean_protocol_cost(diaslt.average_bid_burn.uint());
    diasto.prev_engraved_height = BlockHeight::from(0);
    diasto.inscripts = Default::default();
    state.diamond_set(diamond, &diasto);
    Ok(cost)
}

#[cfg(feature = "execute")]
fn record_inscription_burn(ctx: &mut dyn Ledger, payer: field::Address, cost: &Amount, kind: u16) {
    if cost.is_positive() && ctx.receipt_features() & base::receipt::BURN != 0 {
        ctx.record_event(base::receipt::EventData::Burn {
            owner: payer, asset: base::TransferAsset::Hac(cost.clone()), kind,
        });
    }
}

#[cfg(feature = "execute")]
fn diamond_inscription_push(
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
            let prev_len = load_diamond_for_inscription(&mut state, dia)?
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
        hac_sub(ctx, &main_addr, pfee)?;
    }
    record_inscription_burn(ctx, main_addr, pfee, 32);
    if ctx.receipt_features() & crate::mainnet::receipt::INSCRIPTION != 0 {
        ctx.record_event(crate::mainnet::receipt::MainnetEvent::InscriptionPush.into_event());
    }
    Ok(())
}

#[cfg(feature = "execute")]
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
            let prev_len = load_diamond_for_inscription(&mut state, dia)?
                .inscripts
                .length();
            let cc = engraved_clean_one_diamond(&mut state, &main_addr, dia)?;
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
        hac_sub(ctx, &main_addr, pfee)?;
    }
    record_inscription_burn(ctx, main_addr, pfee, 33);
    if ctx.receipt_features() & crate::mainnet::receipt::INSCRIPTION != 0 {
        ctx.record_event(crate::mainnet::receipt::MainnetEvent::InscriptionClean(
            crate::mainnet::receipt::InscriptionClean {
                removed: field::Uint8::from(cleared_entries),
            },
        ).into_event());
    }
    Ok(())
}

#[cfg(feature = "execute")]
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
        hac_sub(ctx, &main_addr, pfee)?;
    }
    record_inscription_burn(ctx, main_addr, pfee, 34);
    if ctx.receipt_features() & crate::mainnet::receipt::INSCRIPTION != 0 {
        ctx.record_event(crate::mainnet::receipt::MainnetEvent::InscriptionEdit(
            crate::mainnet::receipt::InscriptionEdit {
                payer: main_addr, owner, cost: pfee.clone(), diamond: this.diamond,
                index: this.index,
                inscription: create_diamond_inscript(this.engraved_type.uint(), &this.engraved_content),
            },
        ).into_event());
    }
    Ok(())
}

#[cfg(feature = "execute")]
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
        let from_sto = load_diamond_for_inscription(&mut state, &this.from_diamond)?;
        let from_owner = from_sto.address;
        let from_len = from_sto.inscripts.length();
        check_inscription_index(&this.from_diamond, idx, from_len, "source ")?;
        check_inscription_cooldown(
            &rules,
            from_sto.prev_engraved_height.uint(),
            env.height,
            &this.from_diamond,
        )?;
        let to_sto = load_diamond_for_inscription(&mut state, &this.to_diamond)?;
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
        hac_sub(ctx, &main_addr, pfee)?;
    }
    record_inscription_burn(ctx, main_addr, pfee, 35);
    if ctx.receipt_features() & crate::mainnet::receipt::INSCRIPTION != 0 {
        ctx.record_event(crate::mainnet::receipt::MainnetEvent::InscriptionMove(
            crate::mainnet::receipt::InscriptionMove {
                from_owner, to_owner,
                target_index: field::Uint4::from(to_len as u32),
                inscription: to_sto.inscripts.as_list()[to_len].clone(),
            },
        ).into_event());
    }
    Ok(())
}

#[cfg(feature = "execute")]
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
        hac_sub(ctx, &main_addr, pfee)?;
    }
    record_inscription_burn(ctx, main_addr, pfee, 36);
    if ctx.receipt_features() & crate::mainnet::receipt::INSCRIPTION != 0 {
        ctx.record_event(crate::mainnet::receipt::MainnetEvent::InscriptionDrop(
            crate::mainnet::receipt::InscriptionDrop { owner },
        ).into_event());
    }
    Ok(())
}

#[cfg(feature = "execute")]
use field::Encode;

#[cfg(feature = "execute")]
fn insc_act_out<T: ActionConf>(this: &T, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let mut hooks = judge_hooks(this.declared_intent().as_ref(), ctx)?;
    hooks.set_action_kind(T::KIND);
    Ok(ActOut {
        gas: field::Encode::size(this) as u32,
        ret: Vec::new(),
        hooks,
    })
}

#[cfg(feature = "execute")]
impl ActionExec for HacdInscClean {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        diamond_inscription_clean(self, ctx)?;
        insc_act_out(self, ctx)
    }
}

#[cfg(feature = "execute")]
impl ActionExec for HacdInscEdit {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        diamond_inscription_edit(self, ctx)?;
        insc_act_out(self, ctx)
    }
}

#[cfg(feature = "execute")]
impl ActionExec for HacdInscMove {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        diamond_inscription_move(self, ctx)?;
        insc_act_out(self, ctx)
    }
}

#[cfg(feature = "execute")]
impl ActionExec for HacdInscDrop {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        diamond_inscription_drop(self, ctx)?;
        insc_act_out(self, ctx)
    }
}

use crate::mainnet::consts::{
    INSCRIPTION_CONTENT_MAX_BYTES, INSCRIPTION_MAX_PER_DIAMOND, INSCRIPTION_READABLE_TYPE_MAX,
};

/// Shared protocol-fee segment: the fee is only mentioned when it is
/// actually charged — a zero cost imposes no burn, so rendering it would
/// claim a payment that does not happen.
fn protocol_fee_segment(protocol_cost: &Amount) -> String {
    if protocol_cost.is_positive() {
        format!(
            "; pay {} HAC protocol fee",
            protocol_cost.to_unit_string("mei")
        )
    } else {
        String::new()
    }
}

macro_rules! inscription_push_action {
    ($(#[$doc:meta])* $name:ident, $fee:ty) => {
        $(#[$doc])*
        #[action_derive::action(
            kind = 32,
            tx_min = 2,
            scope = TOP,
            name = "hacd_insc_push",
            extra9 = true,
            description = |this: &$name| -> String {
                format!(
                    "Append inscription type {} {} to {} HACD ({}){}",
                    this.engraved_type.uint(),
                    user_text(this.engraved_content.as_ref()),
                    this.diamonds.length(),
                    this.diamonds.splitstr(),
                    protocol_fee_segment(&this.protocol_cost)
                )
            },
        )]
        #[derive(Clone, Debug, PartialEq, Eq, Default)]
        pub struct $name {
            /// Diamonds to engrave (at most 200 names).
            pub diamonds: DiamondNameListMax200,
            /// Protocol fee.
            pub protocol_cost: $fee,
            /// Engraving type code.
            pub engraved_type: Uint1,
            /// Engraved content bytes.
            pub engraved_content: BytesW1,
        }

        #[cfg(feature = "execute")]
        impl ActionExec for $name {
            fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
                diamond_inscription_push(
                    &self.diamonds,
                    &self.protocol_cost,
                    self.engraved_type.uint(),
                    &self.engraved_content,
                    ctx,
                )?;
                insc_act_out(self, ctx)
            }
        }
    };
}

inscription_push_action! {
    /// Mainnet kind 32, preserving historical protocol fee encodings.
    HacdInscPush, WireAmount
}

inscription_push_action! {
    /// Kind 32 with a canonical protocol fee.
    CanonicalHacdInscPush, Amount
}

/// Remove all inscriptions from diamonds (kind 33, `TOP`).
#[action_derive::action(
    kind = 33,
    tx_min = 2,
    scope = TOP,
    name = "hacd_insc_clean",
    extra9 = true,
    description = |this: &HacdInscClean| -> String {
        format!(
            "Remove all inscriptions from {} HACD ({}){}",
            this.diamonds.length(),
            this.diamonds.splitstr(),
            protocol_fee_segment(&this.protocol_cost)
        )
    },
)]
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct HacdInscClean {
    /// Diamonds to clean.
    pub diamonds: DiamondNameListMax200,
    /// Protocol fee.
    pub protocol_cost: Amount,
}

/// Replace one inscription of a diamond by index (kind 34, `CALL`).
#[action_derive::action(
    kind = 34,
    tx_min = 2,
    scope = CALL,
    name = "hacd_insc_edit",
    extra9 = true,
    description = |this: &HacdInscEdit| -> String {
        format!(
            "Replace inscription at index {} (0-based) of HACD {} with type {} {}{}",
            this.index.uint(),
            this.diamond.to_readable(),
            this.engraved_type.uint(),
            user_text(this.engraved_content.as_ref()),
            protocol_fee_segment(&this.protocol_cost)
        )
    },
)]
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct HacdInscEdit {
    /// Target diamond.
    pub diamond: DiamondName,
    /// 0-based inscription index.
    pub index: Uint1,
    /// Protocol fee.
    pub protocol_cost: Amount,
    /// Engraving type code.
    pub engraved_type: Uint1,
    /// Engraved content bytes.
    pub engraved_content: BytesW1,
}

/// Move an inscription between diamonds (kind 35, `AST`).
#[action_derive::action(
    kind = 35,
    tx_min = 2,
    scope = AST,
    name = "hacd_insc_move",
    extra9 = true,
    description = |this: &HacdInscMove| -> String {
        format!(
            "Move inscription at index {} (0-based) from HACD {} to HACD {}{}",
            this.index.uint(),
            this.from_diamond.to_readable(),
            this.to_diamond.to_readable(),
            protocol_fee_segment(&this.protocol_cost)
        )
    },
)]
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct HacdInscMove {
    /// Source diamond.
    pub from_diamond: DiamondName,
    /// Target diamond.
    pub to_diamond: DiamondName,
    /// 0-based inscription index.
    pub index: Uint1,
    /// Protocol fee.
    pub protocol_cost: Amount,
}

/// Delete one inscription of a diamond by index (kind 36, `TOP`).
#[action_derive::action(
    kind = 36,
    tx_min = 2,
    scope = TOP,
    name = "hacd_insc_drop",
    extra9 = true,
    description = |this: &HacdInscDrop| -> String {
        format!(
            "Delete inscription at index {} (0-based) from HACD {}{}",
            this.index.uint(),
            this.diamond.to_readable(),
            protocol_fee_segment(&this.protocol_cost)
        )
    },
)]
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct HacdInscDrop {
    /// Target diamond.
    pub diamond: DiamondName,
    /// 0-based inscription index.
    pub index: Uint1,
    /// Protocol fee.
    pub protocol_cost: Amount,
}

/// The protocol fee must be non-negative and at most 4 bytes of mantissa
/// (old `check_protocol_cost`).
pub fn check_protocol_cost(pfee: &Amount) -> Rerr {
    if pfee.is_negative() {
        return Err(errc(codes::LEDGER_RULE, "protocol cost cannot be negative"));
    }
    if pfee.size() > 4 {
        return Err(errc(
            codes::LEDGER_RULE,
            "protocol cost amount size cannot exceed 4 bytes",
        ));
    }
    Ok(())
}

/// Validate an engraved (type, content) pair against the mainnet rule
/// constants (old `check_inscription_content`); see
/// [`check_inscription_content_with_rules`] for the parameterized form.
pub fn check_inscription_content(engraved_type: u8, content: &BytesW1) -> Rerr {
    check_inscription_content_with_rules(
        INSCRIPTION_READABLE_TYPE_MAX,
        INSCRIPTION_CONTENT_MAX_BYTES,
        engraved_type,
        content,
    )
}

/// Parameterized validation of an engraved pair: non-empty, within the
/// content cap, and readable-text-only for readable types (old
/// `check_inscription_content_with_rules`).
pub fn check_inscription_content_with_rules(
    readable_type_max: u8,
    content_max_bytes: usize,
    engraved_type: u8,
    content: &BytesW1,
) -> Rerr {
    let insc_len = content.length();
    if insc_len == 0 {
        return Err(errc(codes::LEDGER_RULE, "engraved content cannot be empty"));
    }
    if insc_len > content_max_bytes {
        return Err(errc(
            codes::LEDGER_RULE,
            format!(
                "engraved content size cannot exceed {} bytes",
                content_max_bytes
            ),
        ));
    }
    if engraved_type <= readable_type_max && !sys::check_readable_string(content.as_ref()) {
        return Err(errc(
            codes::LEDGER_RULE,
            "engraved content must be a readable string",
        ));
    }
    Ok(())
}

/// Build-time index range check for edit/move/drop: enforces only the
/// protocol maximum; the executor validates against the diamond's live
/// list (old `check_inscription_index_max`).
pub fn check_inscription_index_max(index: u8) -> Rerr {
    if index as usize >= INSCRIPTION_MAX_PER_DIAMOND {
        return Err(errc(
            codes::LEDGER_RULE,
            format!(
                "inscription index out of range, max per diamond is {}",
                INSCRIPTION_MAX_PER_DIAMOND
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::ActionDescribe as _;
    use field::{Decode, DiamondName, Encode};

    fn name(s: &str) -> DiamondName {
        DiamondName::from_readable(s).unwrap()
    }

    fn two_names() -> DiamondNameListMax200 {
        DiamondNameListMax200::from(vec![name("WTYUIA"), name("HYXYHY")]).unwrap()
    }

    fn content(bytes: &[u8]) -> BytesW1 {
        BytesW1::from(bytes.to_vec()).unwrap()
    }

    fn push(protocol_cost: WireAmount) -> HacdInscPush {
        HacdInscPush {
            diamonds: two_names(),
            protocol_cost,
            engraved_type: Uint1::from(1),
            engraved_content: content(b"hello"),
        }
    }

    /// Wire roundtrips for all five actions; the kind prefix is u16 BE;
    /// decode validates kind and consumed length.
    #[test]
    fn all_five_wire_roundtrips() {
        let push = push(WireAmount::from_amount(Amount::mei(3)));
        let bytes = Encode::encode(&push);
        assert_eq!(&bytes[..2], &32u16.to_be_bytes());
        let (back, used) = HacdInscPush::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(back, push);

        let clean = HacdInscClean {
            diamonds: two_names(),
            protocol_cost: Amount::mei(2),
        };
        let bytes = Encode::encode(&clean);
        assert_eq!(&bytes[..2], &33u16.to_be_bytes());
        let (back, used) = HacdInscClean::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(back, clean);

        let edit = HacdInscEdit {
            diamond: name("WTYUIA"),
            index: Uint1::from(0),
            protocol_cost: Amount::mei(1),
            engraved_type: Uint1::from(101),
            engraved_content: content(&[0xff, 0xfe]),
        };
        let bytes = Encode::encode(&edit);
        assert_eq!(&bytes[..2], &34u16.to_be_bytes());
        let (back, used) = HacdInscEdit::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(back, edit);

        let mv = HacdInscMove {
            from_diamond: name("WTYUIA"),
            to_diamond: name("HYXYHY"),
            index: Uint1::from(1),
            protocol_cost: Amount::mei(1),
        };
        let bytes = Encode::encode(&mv);
        assert_eq!(&bytes[..2], &35u16.to_be_bytes());
        let (back, used) = HacdInscMove::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(back, mv);

        let drop = HacdInscDrop {
            diamond: name("WTYUIA"),
            index: Uint1::from(2),
            protocol_cost: Amount::mei(1),
        };
        let bytes = Encode::encode(&drop);
        assert_eq!(&bytes[..2], &36u16.to_be_bytes());
        let (back, used) = HacdInscDrop::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(back, drop);

        // Wrong kind rejected; trailing bytes stay unconsumed (spec 9.1).
        let mut wrong = Encode::encode(&drop);
        wrong[1] = 37;
        assert!(HacdInscDrop::decode(&wrong).is_err());
        let mut extra = Encode::encode(&clean);
        extra.push(0);
        let (_, used) = HacdInscClean::decode(&extra).unwrap();
        assert_eq!(used, extra.len() - 1);
    }

    /// Scopes, tx_min and the extra9 flag on all five kinds.
    #[test]
    fn scopes_tx_min_and_extra9() {
        use base::{ActScope, ActionConf};
        assert_eq!(<HacdInscPush as ActionConf>::SCOPE, ActScope::TOP);
        assert_eq!(<HacdInscClean as ActionConf>::SCOPE, ActScope::TOP);
        assert_eq!(<HacdInscEdit as ActionConf>::SCOPE, ActScope::CALL);
        assert_eq!(<HacdInscMove as ActionConf>::SCOPE, ActScope::AST);
        assert_eq!(<HacdInscDrop as ActionConf>::SCOPE, ActScope::TOP);
        for tx_min in [
            HacdInscPush::MIN_TX_TYPE,
            HacdInscClean::MIN_TX_TYPE,
            HacdInscEdit::MIN_TX_TYPE,
            HacdInscMove::MIN_TX_TYPE,
            HacdInscDrop::MIN_TX_TYPE,
        ] {
            assert_eq!(tx_min, 2);
        }
        assert!(push(WireAmount::default()).extra9());
        assert!(HacdInscClean::default().extra9());
        assert!(HacdInscEdit::default().extra9());
        assert!(HacdInscMove::default().extra9());
        assert!(HacdInscDrop::default().extra9());
    }

    /// HacdInscPush.protocol_cost keeps a NON-CANONICAL semantic zero on
    /// re-encode (fixtures-locked bytes): decode accepts the raw image,
    /// reports it non-canonical, and re-encoding reproduces the original
    /// bytes — the historical-hash preservation property (spec §3).
    #[test]
    fn push_preserves_non_canonical_wire_amount() {
        for hex_case in [
            fixtures::wire_amount::WIRE_AMOUNT_SEMANTIC_ZERO_UNIT_ONLY_HEX,
            fixtures::wire_amount::WIRE_AMOUNT_SEMANTIC_ZERO_PADDED_MANTISSA_HEX,
            "000100",
            "00ff00",
            fixtures::wire_amount::WIRE_AMOUNT_CANONICAL_ONE_HAC_HEX,
        ] {
            let raw = fixtures::hex_decode(hex_case);
            let declared = fixtures::wire_amount::amount_wire_declared_len(hex_case).unwrap();
            // Build the push image piecewise: kind, diamonds, the RAW fee
            // image, then the engraved pair.
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&32u16.to_be_bytes());
            Encode::encode_to(&two_names(), &mut bytes);
            bytes.extend_from_slice(&raw);
            Encode::encode_to(&Uint1::from(1), &mut bytes);
            Encode::encode_to(&content(b"hello"), &mut bytes);

            let (decoded, used) = HacdInscPush::decode(&bytes).unwrap();
            assert_eq!(used, bytes.len());
            assert_eq!(
                decoded.protocol_cost.wire(),
                &raw[..declared],
                "case {hex_case}"
            );
            if hex_case == fixtures::wire_amount::WIRE_AMOUNT_CANONICAL_ONE_HAC_HEX {
                assert!(decoded.protocol_cost.is_canonical_wire());
            } else {
                assert!(
                    !decoded.protocol_cost.is_canonical_wire(),
                    "semantic zero case {hex_case} must be flagged non-canonical"
                );
                assert!(decoded.protocol_cost.is_zero(), "still semantically zero");
            }
            assert_eq!(decoded.encode(), bytes, "re-encode preserves the raw wire");
        }
    }

    #[test]
    fn push_rejects_invalid_and_truncated_protocol_costs() {
        use fixtures::wire_amount::*;

        let mut prefix = 32u16.to_be_bytes().to_vec();
        two_names().encode_to(&mut prefix);
        for hex in ["00", "0001", "00ff"] {
            let mut bytes = prefix.clone();
            bytes.extend(fixtures::hex_decode(hex));
            assert!(HacdInscPush::decode(&bytes).is_err(), "fee {hex}");
            assert!(CanonicalHacdInscPush::decode(&bytes).is_err(), "fee {hex}");
        }
        for hex in [
            WIRE_AMOUNT_REJECT_LEADING_ZERO_HEX,
            WIRE_AMOUNT_REJECT_MULTIBYTE_ALL_ZERO_HEX,
            WIRE_AMOUNT_REJECT_DIST_MIN_HEX,
        ] {
            let mut bytes = prefix.clone();
            bytes.extend(fixtures::hex_decode(hex));
            Uint1::from(1).encode_to(&mut bytes);
            content(b"hello").encode_to(&mut bytes);
            assert!(HacdInscPush::decode(&bytes).is_err(), "fee {hex}");
            assert!(CanonicalHacdInscPush::decode(&bytes).is_err(), "fee {hex}");
        }
    }

    /// The push semantic-zero wire also round-trips through the JSON
    /// layer at the Amount level (JSON carries the semantic value, wire
    /// carries the raw image).
    #[test]
    fn push_json_roundtrip_and_description() {
        let push = push(WireAmount::from_amount(Amount::mei(3)));
        let json = {
            let mut out = field::Json::new();
            base::ActionDescribe::to_json(&push, &mut out);
            out.into_string()
        };
        assert!(json.starts_with("{\"kind\":32,\"diamonds\":"), "got {json}");
        assert_eq!(HacdInscPush::from_json(&json, 0).unwrap(), push);
        let named = json.replacen("\"kind\":32", "\"kind\":\"hacd_insc_push\"", 1);
        assert_eq!(HacdInscPush::from_json(&named, 0).unwrap(), push);

        let desc = push.description();
        assert!(
            desc.starts_with("Append inscription type 1 \"hello\" to 2 HACD"),
            "got {desc}"
        );
        assert!(desc.contains("; pay 3 HAC protocol fee"), "got {desc}");
        let free = HacdInscClean {
            diamonds: two_names(),
            protocol_cost: Amount::zero(),
        };
        assert!(
            free.description().ends_with("(WTYUIA,HYXYHY)"),
            "got {}",
            free.description()
        );
    }

    /// The check helpers: cost size cap, content rules, index bound.
    #[test]
    fn check_helpers() {
        assert!(check_protocol_cost(&Amount::mei(1)).is_ok());
        assert!(check_protocol_cost(&Amount::zero()).is_ok());
        // A mantissa that cannot normalize into a short image (unit
        // cannot rise: mantissa not divisible by 10) needs 3 mantissa
        // bytes => 5-byte encoding > the 4-byte cap.
        assert!(
            check_protocol_cost(&Amount::coin_u128(1_000_003, 232)).is_err(),
            "4+ byte mantissa rejected"
        );
        assert!(
            check_inscription_content(1, &content(b"")).is_err(),
            "empty content"
        );
        assert!(
            check_inscription_content(1, &content(&[0u8; 65])).is_err(),
            "over cap"
        );
        assert!(check_inscription_content(1, &content(b"ok")).is_ok());
        assert!(
            check_inscription_content(1, &content(&[0xff])).is_err(),
            "readable types only"
        );
        assert!(
            check_inscription_content(101, &content(&[0xff])).is_ok(),
            "non-readable type free"
        );
        assert!(check_inscription_index_max(199).is_ok());
        assert!(check_inscription_index_max(200).is_err());
    }
}

/// Execute-layer tests (feature `execute`): the five bodies against the
/// byte-exact registry views, mainnet rule values, and the HAC leg through
/// the byte-exact composite balance store.
#[cfg(all(test, feature = "execute"))]
mod exec_tests {
    use super::*;
    use crate::mainnet::params::MAINNET_INSCRIPTION_RULES;
    use crate::mainnet::state::{MintState, MintStateRead, MintTotal};
    use base::context::TestContext;
    use base::params::ParamTable;
    use field::{Address, BlockHeight, DiamondSmelt, Fixed8, Hash, Uint2, Uint3};

    const HEIGHT: u64 = 10_000;

    fn addr(n: u8) -> Address {
        let mut bytes = [0u8; 21];
        bytes[0] = 0;
        bytes[20] = n;
        Address::from(bytes)
    }

    fn name(s: &str) -> DiamondName {
        DiamondName::from_readable(s).unwrap()
    }

    fn content(bytes: &[u8]) -> BytesW1 {
        BytesW1::from(bytes.to_vec()).unwrap()
    }

    fn insc(ty: u8, text: &[u8]) -> DiamondInscript {
        create_diamond_inscript(ty, &content(text))
    }

    fn rules_table() -> ParamTable {
        let mut t = ParamTable::new();
        t.put(MAINNET_INSCRIPTION_RULES).unwrap();
        t
    }

    fn stub_sign() -> field::Sign {
        field::Sign {
            publickey: field::Fixed::from([0u8; 33]),
            signature: field::Fixed::from([0u8; 64]),
        }
    }

    /// Seed one diamond record + smelt through the byte-exact views.
    fn seed_diamond(
        ctx: &mut TestContext,
        dia: &DiamondName,
        owner: &Address,
        avg_bid_burn: u16,
        prev_engraved: u64,
        inscripts: Vec<DiamondInscript>,
    ) {
        let mut st = MintState::wrap(&mut ctx.state);
        st.diamond_set(
            dia,
            &DiamondSto {
                status: Uint1::from(1),
                address: *owner,
                prev_engraved_height: BlockHeight::from(prev_engraved),
                inscripts: field::Inscripts::from(inscripts).unwrap(),
            },
        );
        st.diamond_smelt_set(
            dia,
            &DiamondSmelt {
                diamond: *dia,
                number: Uint3::from(9),
                born_height: BlockHeight::from(0),
                born_hash: Hash::from([1u8; 32]),
                prev_hash: Hash::from([2u8; 32]),
                miner_address: *owner,
                bid_fee: Amount::mei(1),
                nonce: Fixed8::from([3u8; 8]),
                average_bid_burn: Uint2::from(avg_bid_burn),
                life_gene: Hash::from([4u8; 32]),
            },
        );
    }

    fn ctx_with(main: &Address, balance_mei: u64) -> base::context::TestContext<'static> {
        let mut ctx = TestContext::new();
        ctx.params = rules_table();
        ctx.env.height = HEIGHT;
        ctx.env.tx.main = *main;
        ctx.sign = Some(stub_sign());
        crate::mainnet::state::balance_hac_set(&mut ctx.state, main, &Amount::mei(balance_mei));
        ctx
    }

    fn totals(ctx: &mut TestContext) -> MintTotal {
        MintStateRead::wrap(&ctx.state).get_mint_total().unwrap()
    }

    fn diamond_of(ctx: &mut TestContext, dia: &DiamondName) -> DiamondSto {
        MintStateRead::wrap(&ctx.state)
            .diamond(dia)
            .unwrap()
            .expect("seeded diamond")
    }

    fn push_action(dias: &[&str], pfee_mei: u64, ty: u8, text: &[u8]) -> HacdInscPush {
        HacdInscPush {
            diamonds: DiamondNameListMax200::from(dias.iter().map(|s| name(s)).collect::<Vec<_>>())
                .unwrap(),
            protocol_cost: WireAmount::from_amount(Amount::mei(pfee_mei)),
            engraved_type: Uint1::from(ty),
            engraved_content: content(text),
        }
    }

    /// Fresh-diamond push: free tier (avg burn 10, index 0), the fee is
    /// still debited, the record and totals move, gas is the encoded size.
    #[test]
    fn push_appends_and_counts() {
        let main = addr(1);
        let mut ctx = ctx_with(&main, 1_000);
        seed_diamond(&mut ctx, &name("WTYUIA"), &main, 10, 0, vec![]);

        let act = push_action(&["WTYUIA"], 3, 1, b"hello");
        let out = act.execute(&mut ctx).expect("push ok");
        assert_eq!(out.gas as usize, field::Encode::size(&act));
        assert!(out.hooks.is_empty());

        let sto = diamond_of(&mut ctx, &name("WTYUIA"));
        assert_eq!(sto.inscripts.length(), 1);
        assert_eq!(sto.prev_engraved_height.uint(), HEIGHT);
        assert_eq!(
            crate::mainnet::state::MintStateRead::wrap(&ctx.state)
                .balance_hac(&main)
                .unwrap(),
            Amount::mei(997),
            "the protocol fee is burned from the tx main"
        );
        let tt = totals(&mut ctx);
        assert_eq!(tt.diamond_engraved.uint(), 1);
        assert_eq!(tt.dia_insc_push.uint(), 1);
        assert_eq!(tt.dia_insc_live_diamond.uint(), 1);
        assert_eq!(tt.diamond_insc_burn_238.uint(), 3 * 10_000_000_000);

        // Multi-name push: the fresh second diamond engraved in the same
        // block (the first is now in cooldown — one engrave per block).
        seed_diamond(&mut ctx, &name("HYXYHY"), &main, 10, 0, vec![]);
        let act2 = push_action(&["HYXYHY"], 3, 1, b"more");
        act2.execute(&mut ctx).unwrap();
        let tt = totals(&mut ctx);
        assert_eq!(tt.dia_insc_push.uint(), 2);
        assert_eq!(tt.dia_insc_live_diamond.uint(), 2);
        assert_eq!(diamond_of(&mut ctx, &name("WTYUIA")).inscripts.length(), 1);

        // Re-pushing the SAME diamond in the same block hits the cooldown.
        let again = push_action(&["HYXYHY"], 3, 1, b"x");
        let e = again.execute(&mut ctx).unwrap_err();
        assert!(e.msg.contains("cooldown not met"), "got {e:?}");
    }

    /// Tiered append cost: a diamond past the free tier charges
    /// 2 x average bid burn; a shortfall fails without any write.
    #[test]
    fn push_cost_tier_and_shortfall() {
        let main = addr(1);
        let mut ctx = ctx_with(&main, 1_000);
        // 10 inscriptions: index 10 is past append_free_max (10), below
        // tier1 max (40): multiplier 2. The average bid burn counts in
        // 10^-2 HAC coins (unit 246): 2 x 5000 = 100 HAC total.
        let pre: Vec<DiamondInscript> = (0..10).map(|i| insc(1, &[b'a' + i as u8])).collect();
        seed_diamond(&mut ctx, &name("WTYUIA"), &main, 5000, 0, pre);

        let short = push_action(&["WTYUIA"], 19, 1, b"x");
        let e = short.execute(&mut ctx).unwrap_err();
        assert!(
            e.msg.contains("diamond inscription cost expected"),
            "got {e:?}"
        );
        // Old body order: the loop writes the diamonds BEFORE the cost
        // comparison (a failing tx discards them; the bare action context
        // shows the pre-revert state). The totals come after the compare,
        // so they stay empty, and no fee was debited.
        assert_eq!(diamond_of(&mut ctx, &name("WTYUIA")).inscripts.length(), 11);
        assert_eq!(totals(&mut ctx), MintTotal::default());
        assert_eq!(
            crate::mainnet::state::MintStateRead::wrap(&ctx.state)
                .balance_hac(&main)
                .unwrap(),
            Amount::mei(1_000)
        );

        // The shortfall push started the cooldown; advance a cooldown
        // window before the paid push.
        ctx.env.height += MAINNET_INSCRIPTION_RULES.cooldown_blocks;
        let ok = push_action(&["WTYUIA"], 200, 1, b"x");
        ok.execute(&mut ctx).unwrap();
        assert_eq!(diamond_of(&mut ctx, &name("WTYUIA")).inscripts.length(), 12);
        assert_eq!(
            crate::mainnet::state::MintStateRead::wrap(&ctx.state)
                .balance_hac(&main)
                .unwrap(),
            Amount::mei(800)
        );
    }

    /// The push guard rails: cooldown, cap, mortgaged, wrong owner (a
    /// REVERT), non-privkey owner, and the content rules.
    #[test]
    fn push_guard_rails() {
        let main = addr(1);
        let mut ctx = ctx_with(&main, 1_000);

        // Cooldown: engraved 100 blocks ago, need 200.
        seed_diamond(&mut ctx, &name("WTYUIA"), &main, 10, HEIGHT - 100, vec![]);
        let e = push_action(&["WTYUIA"], 5, 1, b"hi")
            .execute(&mut ctx)
            .unwrap_err();
        assert!(e.msg.contains("cooldown not met"), "got {e:?}");

        // Cap at max_per_diamond.
        let full: Vec<DiamondInscript> = (0..200)
            .map(|i| insc(1, &[b'a' + (i % 20) as u8]))
            .collect();
        seed_diamond(&mut ctx, &name("HYXYHY"), &main, 10, 0, full);
        let e = push_action(&["HYXYHY"], 5, 1, b"hi")
            .execute(&mut ctx)
            .unwrap_err();
        assert!(e.msg.contains("maximum inscriptions"), "got {e:?}");

        // Mortgaged (status 2) — plain error from the loader.
        seed_diamond(&mut ctx, &name("MEKBSZ"), &main, 10, 0, vec![]);
        let mut st = MintState::wrap(&mut ctx.state);
        let mut sto = st.read().diamond(&name("MEKBSZ")).unwrap().unwrap();
        sto.status = Uint1::from(2);
        st.diamond_set(&name("MEKBSZ"), &sto);
        drop(st);
        let e = push_action(&["MEKBSZ"], 5, 1, b"hi")
            .execute(&mut ctx)
            .unwrap_err();
        assert!(e.msg.contains("cannot operate inscription"), "got {e:?}");

        // Non-privkey owner.
        let contract = {
            let mut b = [0u8; 21];
            b[0] = 1;
            Address::from(b)
        };
        seed_diamond(&mut ctx, &name("VMEKBS"), &contract, 10, 0, vec![]);
        let e = push_action(&["VMEKBS"], 5, 1, b"hi")
            .execute(&mut ctx)
            .unwrap_err();
        assert!(e.msg.contains("must be privakey"), "got {e:?}");

        // Wrong (privkey) owner -> REVERT class (AstSelect may skip it).
        let other = addr(9);
        seed_diamond(&mut ctx, &name("ZNWTYU"), &other, 10, 0, vec![]);
        let e = push_action(&["ZNWTYU"], 5, 1, b"hi")
            .execute(&mut ctx)
            .unwrap_err();
        assert!(e.is_revert(), "ownership mismatch is a revert: {e:?}");

        // Content rules: empty and over-cap content, non-readable type.
        seed_diamond(&mut ctx, &name("IAHXVM"), &main, 10, 0, vec![]);
        for bad in [
            push_action(&["IAHXVM"], 5, 1, b""),
            push_action(&["IAHXVM"], 5, 1, &[0u8; 65]),
            push_action(&["IAHXVM"], 5, 1, &[0xff]),
        ] {
            let e = bad.execute(&mut ctx).unwrap_err();
            assert!(!e.is_revert(), "content rules are plain errors: {e:?}");
        }
    }

    /// Insufficient balance for the protocol fee is a REVERT (old
    /// `hac_sub` revert class) and leaves the diamond untouched.
    #[test]
    fn insufficient_fee_is_revert() {
        let main = addr(1);
        let mut ctx = ctx_with(&main, 2);
        seed_diamond(&mut ctx, &name("WTYUIA"), &main, 10, 0, vec![]);
        let act = push_action(&["WTYUIA"], 3, 1, b"hello");
        let e = act.execute(&mut ctx).unwrap_err();
        assert!(e.is_revert(), "got {e:?}");
        assert!(e.msg.contains("is insufficient"), "got {e:?}");
        // The old body order writes the diamond + totals BEFORE the final
        // hac_sub — a debit failure is the tx-level revert that discards
        // them (an executor rolls the tx scope back; the bare action-level
        // context shows the pre-revert state, which is exactly the old
        // order: state first, debit last).
        assert_eq!(diamond_of(&mut ctx, &name("WTYUIA")).inscripts.length(), 1);
        assert_eq!(totals(&mut ctx).dia_insc_push.uint(), 1);
        assert_eq!(
            crate::mainnet::state::MintStateRead::wrap(&ctx.state)
                .balance_hac(&main)
                .unwrap(),
            Amount::mei(2),
            "no partial debit"
        );
    }

    /// Clean: removes every inscription, resets the engrave height, pays
    /// the average bid burn, and updates the clean/drop/live totals.
    #[test]
    fn clean_clears_and_counts() {
        let main = addr(1);
        let mut ctx = ctx_with(&main, 1_000);
        seed_diamond(
            &mut ctx,
            &name("WTYUIA"),
            &main,
            10,
            HEIGHT - 500,
            vec![insc(1, b"one"), insc(2, b"two")],
        );
        // Live count of 1 from an earlier push (simulated).
        with_mint_total(&mut MintState::wrap(&mut ctx.state), |t| {
            total_add_u8(&mut t.dia_insc_live_diamond, 1, "live")
        })
        .unwrap();

        let act = HacdInscClean {
            diamonds: DiamondNameListMax200::from(vec![name("WTYUIA")]).unwrap(),
            protocol_cost: Amount::mei(10),
        };
        let out = act.execute(&mut ctx).unwrap();
        assert_eq!(out.gas as usize, field::Encode::size(&act));
        let sto = diamond_of(&mut ctx, &name("WTYUIA"));
        assert_eq!(sto.inscripts.length(), 0);
        assert_eq!(
            sto.prev_engraved_height.uint(),
            0,
            "clean resets the height"
        );
        let tt = totals(&mut ctx);
        assert_eq!(tt.dia_insc_clean.uint(), 1);
        assert_eq!(tt.dia_insc_drop.uint(), 2);
        assert_eq!(tt.dia_insc_live_diamond.uint(), 0);
        assert_eq!(tt.diamond_insc_burn_238.uint(), 10 * 10_000_000_000);

        // A second clean fails: nothing left.
        let e = act.execute(&mut ctx).unwrap_err();
        assert!(e.msg.contains("cannot find any inscriptions"), "got {e:?}");

        // Shortfall: with avg burn 5000 the clean costs 50 HAC; fee 1 HAC
        // fails.
        seed_diamond(
            &mut ctx,
            &name("HYXYHY"),
            &main,
            5000,
            0,
            vec![insc(1, b"a"), insc(1, b"b")],
        );
        let short = HacdInscClean {
            diamonds: DiamondNameListMax200::from(vec![name("HYXYHY")]).unwrap(),
            protocol_cost: Amount::mei(1),
        };
        assert!(short
            .execute(&mut ctx)
            .unwrap_err()
            .msg
            .contains("cost expected"));
    }

    /// Edit: replaces by index (owner signature required), costs the
    /// average bid burn once.
    #[test]
    fn edit_replaces_one_inscription() {
        let main = addr(1);
        let mut ctx = ctx_with(&main, 1_000);
        seed_diamond(
            &mut ctx,
            &name("WTYUIA"),
            &main,
            10,
            0,
            vec![insc(1, b"old0"), insc(2, b"old1")],
        );

        let act = HacdInscEdit {
            diamond: name("WTYUIA"),
            index: Uint1::from(1),
            protocol_cost: Amount::mei(10),
            engraved_type: Uint1::from(5),
            engraved_content: content(b"new"),
        };
        act.execute(&mut ctx).unwrap();
        let sto = diamond_of(&mut ctx, &name("WTYUIA"));
        assert_eq!(sto.inscripts.length(), 2);
        assert_eq!(sto.inscripts.as_list()[1].engraved_type.uint(), 5);
        assert_eq!(sto.inscripts.as_list()[1].content.as_ref(), b"new");
        assert_eq!(sto.prev_engraved_height.uint(), HEIGHT);
        assert_eq!(totals(&mut ctx).dia_insc_edit.uint(), 1);

        // Index out of range.
        let bad = HacdInscEdit {
            index: Uint1::from(5),
            ..act.clone()
        };
        let e = bad.execute(&mut ctx).unwrap_err();
        assert!(e.msg.contains("out of range"), "got {e:?}");

        // Cost shortfall (edit costs the average bid burn: 10 x 10^-2 HAC;
        // a zero fee cannot cover it). The height bump clears the cooldown
        // the first edit started.
        ctx.env.height += MAINNET_INSCRIPTION_RULES.cooldown_blocks;
        let short = HacdInscEdit {
            protocol_cost: Amount::zero(),
            ..act.clone()
        };
        assert!(short
            .execute(&mut ctx)
            .unwrap_err()
            .msg
            .contains("cost expected"));
    }

    /// Move: between two diamonds of one owner, with the live-diamond
    /// counters following the source/target lengths.
    #[test]
    fn move_between_diamonds_counts_live() {
        let main = addr(1);
        let mut ctx = ctx_with(&main, 1_000);
        seed_diamond(
            &mut ctx,
            &name("WTYUIA"),
            &main,
            10,
            0,
            vec![insc(1, b"m0"), insc(1, b"m1")],
        );
        seed_diamond(&mut ctx, &name("HYXYHY"), &main, 10, 0, vec![]);

        let act = HacdInscMove {
            from_diamond: name("WTYUIA"),
            to_diamond: name("HYXYHY"),
            index: Uint1::from(0),
            protocol_cost: Amount::mei(10),
        };
        act.execute(&mut ctx).unwrap();
        let from = diamond_of(&mut ctx, &name("WTYUIA"));
        let to = diamond_of(&mut ctx, &name("HYXYHY"));
        assert_eq!(from.inscripts.length(), 1);
        assert_eq!(to.inscripts.length(), 1);
        assert_eq!(to.inscripts.as_list()[0].content.as_ref(), b"m0");
        assert_eq!(to.prev_engraved_height.uint(), HEIGHT);
        let tt = totals(&mut ctx);
        assert_eq!(tt.dia_insc_move.uint(), 1);
        // from_len was 2 (no live sub), to_len was 0 (live add).
        assert_eq!(tt.dia_insc_live_diamond.uint(), 1);

        // Moving the LAST source inscription drops the live count. The
        // height bump clears the cooldown the first move started.
        ctx.env.height += MAINNET_INSCRIPTION_RULES.cooldown_blocks;
        let act2 = HacdInscMove {
            index: Uint1::from(0),
            ..act.clone()
        };
        act2.execute(&mut ctx).unwrap();
        assert_eq!(diamond_of(&mut ctx, &name("WTYUIA")).inscripts.length(), 0);
        let tt = totals(&mut ctx);
        assert_eq!(tt.dia_insc_move.uint(), 2);
        // act2: from went 1 -> 0 (live sub), to went 1 -> 2 (no add).
        assert_eq!(tt.dia_insc_live_diamond.uint(), 0);

        // Same source and target.
        let same = HacdInscMove {
            from_diamond: name("HYXYHY"),
            to_diamond: name("HYXYHY"),
            ..act.clone()
        };
        let e = same.execute(&mut ctx).unwrap_err();
        assert!(e.msg.contains("cannot be the same"), "got {e:?}");

        // Empty source index.
        let empty_idx = HacdInscMove {
            from_diamond: name("WTYUIA"),
            to_diamond: name("HYXYHY"),
            index: Uint1::from(0),
            ..act.clone()
        };
        let e = empty_idx.execute(&mut ctx).unwrap_err();
        assert!(e.msg.contains("no inscriptions in source "), "got {e:?}");
    }

    /// Drop: deletes by index; the live counter follows a 1->0 removal.
    #[test]
    fn drop_removes_one_inscription() {
        let main = addr(1);
        let mut ctx = ctx_with(&main, 1_000);
        seed_diamond(
            &mut ctx,
            &name("WTYUIA"),
            &main,
            10,
            0,
            vec![insc(1, b"d0"), insc(7, b"d1")],
        );

        let act = HacdInscDrop {
            diamond: name("WTYUIA"),
            index: Uint1::from(0),
            protocol_cost: Amount::mei(20),
        };
        act.execute(&mut ctx).unwrap();
        let sto = diamond_of(&mut ctx, &name("WTYUIA"));
        assert_eq!(sto.inscripts.length(), 1);
        assert_eq!(sto.inscripts.as_list()[0].content.as_ref(), b"d1");
        assert_eq!(totals(&mut ctx).dia_insc_drop.uint(), 1);

        // Dropping the last one (2x avg burn cost). The height bump clears
        // the cooldown the first drop started.
        ctx.env.height += MAINNET_INSCRIPTION_RULES.cooldown_blocks;
        act.execute(&mut ctx).unwrap();
        assert_eq!(diamond_of(&mut ctx, &name("WTYUIA")).inscripts.length(), 0);
        let tt = totals(&mut ctx);
        assert_eq!(tt.dia_insc_drop.uint(), 2);
        assert_eq!(tt.dia_insc_live_diamond.uint(), 0, "1 -> 0 sub once");
        assert_eq!(
            crate::mainnet::state::MintStateRead::wrap(&ctx.state)
                .balance_hac(&main)
                .unwrap(),
            Amount::mei(960)
        );

        // Nothing left to drop.
        let e = act.execute(&mut ctx).unwrap_err();
        assert!(e.msg.contains("no inscriptions in diamond"), "got {e:?}");
    }
}
