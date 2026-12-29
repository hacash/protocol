//! Diamond ownership, per-account counts and the optional ownership index.

use super::{
    blackhole_engulf, check_supported_address, diamond_key, total_record_blackhole_hacd, CoreState,
};
use crate::state::StateLayer;

use field::{
    Address, DiamondName, DiamondNameListMax200, DiamondNameListMax60000, DiamondNumber,
    DiamondNumberAuto, DiamondSto, Encode, ToJSON, Uint1,
};
use sys::{errf, revertf, Ret};

pub const DIAMOND_STATUS_NORMAL: Uint1 = Uint1::from(1);

pub fn hacd_add(
    layer: &mut dyn StateLayer,
    addr: &Address,
    hacd: &DiamondNumber,
) -> Ret<DiamondNumber> {
    check_supported_address(layer.decode_context(), addr)?;
    let mut state = CoreState::wrap(layer);
    let mut balance = state.balance(addr)?.unwrap_or_default();
    let old = balance.diamond.to_diamond()?;
    let sum = old
        .uint()
        .checked_add(hacd.uint())
        .ok_or_else(|| sys::Error::fault("diamond add overflow"))?;
    let next = DiamondNumber::from(sum);
    balance.diamond = DiamondNumberAuto::from_diamond(&next);
    state.balance_set(addr, &balance);
    if blackhole_engulf(&mut state, addr)? {
        total_record_blackhole_hacd(&mut state)?;
    }
    Ok(next)
}

pub fn hacd_sub(
    layer: &mut dyn StateLayer,
    addr: &Address,
    hacd: &DiamondNumber,
) -> Ret<DiamondNumber> {
    check_supported_address(layer.decode_context(), addr)?;
    let mut state = CoreState::wrap(layer);
    let mut balance = state.balance(addr)?.unwrap_or_default();
    let old = balance.diamond.to_diamond()?;
    if old < *hacd {
        return Err(revertf!(
            "address {} diamond {} is insufficient, at least {}",
            addr.to_json(),
            old.uint(),
            hacd.uint()
        ));
    }
    let next = DiamondNumber::from(old.uint() - hacd.uint());
    balance.diamond = DiamondNumberAuto::from_diamond(&next);
    state.balance_set(addr, &balance);
    Ok(next)
}

fn check_move_endpoints(layer: &dyn StateLayer, from: &Address, to: &Address) -> Ret<()> {
    check_supported_address(layer.decode_context(), from)?;
    check_supported_address(layer.decode_context(), to)?;
    if from == to {
        return Err(errf!("cannot transfer to self"));
    }
    Ok(())
}

/// Check-only ownership query: every named diamond must exist, be unmortgaged
/// and belong to `owner`. Moves nothing.
pub fn check_diamonds_ownership(
    layer: &mut dyn StateLayer,
    owner: &Address,
    diamonds: &DiamondNameListMax200,
) -> Ret<()> {
    for name in diamonds.as_list() {
        check_diamond_status(layer, owner, name)?;
    }
    Ok(())
}

/// Named diamond transfer: per-name ownership, optional owned-list, then
/// count. The recipient guard (no system addresses) lives in the protocol
/// apply path (old `protocol::exec::apply::diamonds_transfer`).
pub fn hacd_transfer(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    diamonds: &DiamondNameListMax200,
    diamond_form: bool,
) -> Ret<Vec<u8>> {
    let dianum = diamonds.check()?;
    // A checked list is nonempty. Keep endpoint errors before the first
    // read, then check and write each diamond in the original order.
    check_move_endpoints(layer, from, to)?;
    for name in diamonds.as_list() {
        move_between_checked_endpoints(layer, from, to, name)?;
    }
    if diamond_form {
        diamond_owned_move(layer, from, to, diamonds)?;
    }
    let count = DiamondNumber::from(dianum as u32);
    hacd_sub(layer, from, &count)?;
    hacd_add(layer, to, &count)?;
    Ok(vec![])
}

pub fn check_diamond_status(
    layer: &mut dyn StateLayer,
    addr_from: &Address,
    hacd_name: &DiamondName,
) -> Ret<DiamondSto> {
    check_supported_address(layer.decode_context(), addr_from)?;
    let item = CoreState::wrap(layer).diamond(hacd_name)?;
    validate_owned_diamond(item, addr_from, hacd_name)
}

fn validate_owned_diamond(
    item: Option<DiamondSto>,
    addr_from: &Address,
    hacd_name: &DiamondName,
) -> Ret<DiamondSto> {
    let Some(diaitem) = item else {
        return Err(errf!(
            "diamond status {} not found",
            String::from_utf8_lossy(hacd_name.as_ref())
        ));
    };
    if diaitem.status != DIAMOND_STATUS_NORMAL {
        return Err(revertf!(
            "diamond {} has been mortgaged and cannot be transferred",
            String::from_utf8_lossy(hacd_name.as_ref())
        ));
    }
    if *addr_from != diaitem.address {
        return Err(revertf!(
            "diamond {} does not belong to address {}",
            String::from_utf8_lossy(hacd_name.as_ref()),
            addr_from.to_readable()
        ));
    }
    Ok(diaitem)
}

pub fn hacd_move_one_diamond(
    layer: &mut dyn StateLayer,
    addr_from: &Address,
    addr_to: &Address,
    hacd_name: &DiamondName,
) -> Ret<()> {
    check_move_endpoints(layer, addr_from, addr_to)?;
    move_between_checked_endpoints(layer, addr_from, addr_to, hacd_name)
}

fn move_between_checked_endpoints(
    layer: &mut dyn StateLayer,
    addr_from: &Address,
    addr_to: &Address,
    hacd_name: &DiamondName,
) -> Ret<()> {
    let key = diamond_key(hacd_name);
    let raw = layer.get(&key)?;
    let item = raw
        .as_deref()
        .map(|b| super::keys::decode_value(b, layer.decode_context()))
        .transpose()?;
    let mut diaitem = validate_owned_diamond(item, addr_from, hacd_name)?;
    diaitem.address = *addr_to;

    // Always encode the complete record, including height and inscriptions.
    // Let the typed setter handle trailing bytes or a differently sized buffer.
    let size = diaitem.size();
    if let Some(mut bytes) = raw.filter(|v| v.len() == size && v.capacity() == size) {
        bytes.clear();
        diaitem.encode_to(&mut bytes);
        layer.set(&key, bytes);
    } else {
        CoreState::wrap(layer).diamond_set(hacd_name, &diaitem);
    }
    Ok(())
}

pub fn diamond_owned_push_one(
    layer: &mut dyn StateLayer,
    address: &Address,
    name: &DiamondName,
) -> Ret<()> {
    check_supported_address(layer.decode_context(), address)?;
    let mut state = CoreState::wrap(layer);
    let mut owned = state.diamond_owned_for_append(address, 1)?;
    owned.push_one(name)?;
    state.put_diamond_owned(address, owned);
    Ok(())
}

pub fn diamond_owned_append(
    layer: &mut dyn StateLayer,
    address: &Address,
    list: DiamondNameListMax60000,
) -> Ret<()> {
    check_supported_address(layer.decode_context(), address)?;
    let mut state = CoreState::wrap(layer);
    let mut owned = state.diamond_owned_for_append(address, list.length())?;
    owned.push_many(&list)?;
    state.put_diamond_owned(address, owned);
    Ok(())
}

pub fn diamond_owned_move(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    list: &DiamondNameListMax200,
) -> Ret<()> {
    check_supported_address(layer.decode_context(), from)?;
    check_supported_address(layer.decode_context(), to)?;
    if from == to {
        return Err(errf!("cannot transfer to self"));
    }
    let mut state = CoreState::wrap(layer);
    let Some(mut from_owned) = state.diamond_owned_for_update(from)? else {
        return Err(errf!("diamond owner record not found"));
    };
    from_owned.remove(list)?;
    if !from_owned.is_empty() {
        state.put_diamond_owned(from, from_owned);
    } else {
        state.diamond_owned_del(from);
    }

    let mut to_owned = state.diamond_owned_for_append(to, list.length())?;
    to_owned.push(list)?;
    state.put_diamond_owned(to, to_owned);
    Ok(())
}
