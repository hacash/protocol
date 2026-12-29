//! Read and update individual diamond records and validate ownership, cooldown and indexes.

use super::clean_protocol_cost;
use crate::mainnet::params::InscriptionRules;
use crate::mainnet::state::{with_mint_total, MintState};
use base::corestate::{total_add_amount_238, total_add_u8};
use field::{Amount, BlockHeight, BytesW1, DiamondInscript, DiamondName, DiamondSto, Uint1};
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

fn check_diamond_status(
    state: &mut MintState,
    owner: &field::Address,
    diamond: &DiamondName,
    policy: &chain_policy::ChainPolicy,
) -> Ret<DiamondSto> {
    check_inscription_owner_privakey(owner, diamond, policy)?;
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

fn check_diamond_status_for_inscription(
    state: &mut MintState,
    owner: &field::Address,
    diamond: &DiamondName,
    policy: &chain_policy::ChainPolicy,
) -> Ret<DiamondSto> {
    check_inscription_owner_privakey(owner, diamond, policy)?;
    check_diamond_status(state, owner, diamond, policy)
}

pub(super) fn load_diamond_for_inscription(
    state: &mut MintState,
    diamond: &DiamondName,
    policy: &chain_policy::ChainPolicy,
) -> Ret<DiamondSto> {
    let Some(diasto) = state.read().diamond(diamond)? else {
        return Err(sys::errf!(
            "diamond status {} not found",
            diamond_readable(diamond)
        ));
    };
    check_inscription_owner_privakey(&diasto.address, diamond, policy)?;
    if diasto.status != field::Uint1::from(1) {
        return Err(sys::errf!(
            "diamond {} has been mortgaged and cannot operate inscription",
            diamond_readable(diamond)
        ));
    }
    Ok(diasto)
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
    state: &mut MintState,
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

pub(super) fn engraved_one_diamond(
    rules: &InscriptionRules,
    pending_height: u64,
    state: &mut MintState,
    addr: &field::Address,
    diamond: &DiamondName,
    engraved_type: u8,
    content: &BytesW1,
    policy: &chain_policy::ChainPolicy,
) -> Ret<Amount> {
    let mut diasto = check_diamond_status_for_inscription(state, addr, diamond, policy)?;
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

pub(super) fn engraved_clean_one_diamond(
    state: &mut MintState,
    addr: &field::Address,
    diamond: &DiamondName,
    policy: &chain_policy::ChainPolicy,
) -> Ret<Amount> {
    let mut diasto = check_diamond_status_for_inscription(state, addr, diamond, policy)?;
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
