//! Read and update individual diamond records and validate ownership, cooldown and indexes.

use crate::mainnet::params::InscriptionRules;
use crate::mainnet::state::{with_mint_total, MintState};
use base::corestate::{
    check_diamond_owner_revertible, load_diamond, total_add_amount_238, total_add_u8, DiamondBatch,
};
use field::{Amount, BytesW1, DiamondInscript, DiamondName, DiamondSto, Uint1};
use sys::{Rerr, Ret};

pub(super) fn create_diamond_inscript(engraved_type: u8, content: &BytesW1) -> DiamondInscript {
    DiamondInscript {
        engraved_type: Uint1::from(engraved_type),
        content: content.clone(),
    }
}

pub(super) fn diamond_readable(diamond: &DiamondName) -> String {
    String::from_utf8_lossy(diamond.as_ref()).to_string()
}

fn check_inscription_owner_privakey(
    owner: &field::Address,
    diamond: &DiamondName,
    policy: &chain_policy::ChainPolicy,
) -> Rerr {
    if !policy.is_signer(&owner) {
        return Err(sys::errf!(
            "diamond {} owner {:?} must be privakey address",
            diamond_readable(diamond),
            owner
        ));
    }
    Ok(())
}

pub(super) fn load_diamond_for_inscription(
    state: &MintState,
    diamond: &DiamondName,
    policy: &chain_policy::ChainPolicy,
) -> Ret<DiamondSto> {
    let item = load_diamond(state.0, diamond)?;
    check_inscription_owner_privakey(&item.address, diamond, policy)?;
    Ok(item)
}

/// Push and clean require the main address to own the entire batch.
/// Stage the modified records and price before updating the ledger.
pub(super) fn prepare_inscriptions(
    state: &MintState,
    owner: &field::Address,
    diamonds: &field::DiamondNameListMax200,
    policy: &chain_policy::ChainPolicy,
    fee: &Amount,
    mut prepare: impl FnMut(&DiamondName, &mut DiamondSto, u16) -> Ret<Amount>,
) -> Ret<Vec<DiamondSto>> {
    let mut batch = DiamondBatch::default();
    let mut prepared = Vec::with_capacity(diamonds.length());
    let mut cost = Amount::zero();
    for name in diamonds.as_list() {
        let Some(mut item) = batch.inspect(load_diamond_for_inscription(state, name, policy))?
        else {
            continue;
        };
        batch.inspect(check_diamond_owner_revertible(&item, owner, name))?;
        let average = load_diamond_average_bid_burn_mei(state, name)?;
        cost = cost.add_mode_u64(&prepare(name, &mut item, average)?)?;
        prepared.push(item);
    }
    if *fee < cost {
        return Err(sys::errf!(
            "diamond inscription cost expected {:?} but got {:?}",
            cost,
            fee
        ));
    }
    batch.finish()?;
    Ok(prepared)
}

pub(super) fn check_inscription_cooldown(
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

pub(super) fn load_diamond_average_bid_burn_mei(
    state: &MintState,
    diamond: &DiamondName,
) -> Ret<u16> {
    let Some(diaslt) = state.read().diamond_smelt(diamond)? else {
        return Err(sys::errf!(
            "diamond {} not found",
            diamond_readable(diamond)
        ));
    };
    Ok(diaslt.average_bid_burn.uint())
}

pub(super) fn check_inscription_index(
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

pub(super) fn load_diamond_owner_for_inscription_index(
    rules: &InscriptionRules,
    state: &mut MintState,
    diamond: &DiamondName,
    idx: usize,
    pending_height: u64,
    policy: &chain_policy::ChainPolicy,
) -> Ret<(DiamondSto, field::Address)> {
    let diasto = load_diamond_for_inscription(state, diamond, policy)?;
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

pub(super) fn add_dia_insc_u8(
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

pub(super) fn add_diamond_insc_burn_count(state: &mut MintState, pfee: &Amount) -> Rerr {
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

pub(super) fn saturating_sub_dia_insc_live_diamond(state: &mut MintState, sub: u64) -> Rerr {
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
