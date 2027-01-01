//! Balance checks and debits/credits for HAC, satoshis and issued assets.

use super::{
    balance_key, blackhole_engulf, check_supported_address, check_transfer_recipient_allowed,
    total_record_blackhole_asset, total_record_blackhole_hac, total_record_blackhole_sat,
    CoreState,
};
use crate::state::StateLayer;
use field::{Address, Amount, AssetAmt, Balance, Encode, Satoshi, SatoshiAuto, ToJSON};
use sys::{errf, revertf, Ret};

fn check_amount_is_positive(amt: &Amount) -> Ret<()> {
    if !amt.is_positive() {
        return Err(errf!(
            "amount {} value is not positive",
            amt.to_fin_string()
        ));
    }
    Ok(())
}

fn update_hac(
    state: &mut CoreState,
    addr: &Address,
    change: impl FnOnce(Amount) -> Ret<Amount>,
) -> Ret<()> {
    check_supported_address(state.0.decode_context(), addr)?;
    let key = balance_key(addr);
    let raw = state.0.get(&key)?;
    let mut balance: Balance = raw
        .as_deref()
        .map(|bytes| super::keys::decode_value(bytes, state.0.decode_context()))
        .transpose()?
        .unwrap_or_default();
    let old_width = balance.hacash.size();
    let new_hac = change(balance.hacash)?;
    Balance::check_hac_amount(&new_hac)?;
    new_hac.check_store_long()?;
    balance.hacash = new_hac;

    // The full decode above validates all assets and canonical Fold64 fields.
    // Only an exact row with an unchanged HAC width can retain that suffix.
    let size = balance.size();
    let mut bytes = raw
        .filter(|v| v.capacity() == size)
        .unwrap_or_else(|| Vec::with_capacity(size));
    if bytes.len() != size || !balance.hacash.overwrite_encoding(&mut bytes[..old_width]) {
        // Includes absent rows, trailing bytes, resized amounts and spare capacity.
        bytes.clear();
        balance.encode_to(&mut bytes);
    }
    state.0.set(&key, bytes);
    Ok(())
}

// The caller has already checked that the amount is positive.
fn do_hac_add(state: &mut CoreState, addr: &Address, amt: &Amount) -> Ret<()> {
    update_hac(state, addr, |old| old.add_owned_u128(amt))?;
    if blackhole_engulf(state, addr)? {
        super::HacReconciliation::credit(state.0, amt, |r| &mut r.blackhole_burn)?;
        total_record_blackhole_hac(state, amt)?;
    }
    Ok(())
}

pub fn hac_check(layer: &mut dyn StateLayer, addr: &Address, amt: &Amount) -> Ret<Amount> {
    hac_check_revertible(layer, addr, amt).map_err(sys::Error::into_fault)
}

pub fn hac_check_revertible(
    layer: &mut dyn StateLayer,
    addr: &Address,
    amt: &Amount,
) -> Ret<Amount> {
    check_amount_is_positive(amt)?;
    check_supported_address(layer.decode_context(), addr)?;
    let state = CoreState::wrap(layer);
    if let Some(balance) = state.balance(addr)? {
        if balance.hacash >= *amt {
            return Ok(balance.hacash);
        }
    }
    Err(revertf!(
        "address {} balance is insufficient, at least {}",
        addr.to_json(),
        amt.to_fin_string()
    ))
}

/// Add HAC through the composite balance record (a blackhole credit burns
/// through the engulf rule; old `hac_add` / `hac_add_state`).
pub fn hac_add(layer: &mut dyn StateLayer, addr: &Address, amt: &Amount) -> Ret<Vec<u8>> {
    check_amount_is_positive(amt)?;
    let mut state = CoreState::wrap(layer);
    do_hac_add(&mut state, addr, amt)?;
    Ok(vec![])
}

/// Credit scheduled rewards or aggregate block fees. The returned loss is
/// solely precision burn. A blackhole receiver burns the gross credit once.
pub fn hac_miner_credit(layer: &mut dyn StateLayer, addr: &Address, amt: &Amount) -> Ret<Amount> {
    check_amount_is_positive(amt)?;
    let mut state = CoreState::wrap(layer);
    if *addr == super::BLACKHOLE_ADDR {
        check_supported_address(state.0.decode_context(), addr)?;
        blackhole_engulf(&mut state, addr)?;
        super::HacReconciliation::credit(state.0, amt, |r| &mut r.blackhole_burn)?;
        total_record_blackhole_hac(&mut state, amt)?;
        return Ok(Amount::zero());
    }
    let mut loss = Amount::zero();
    update_hac(&mut state, addr, |old| {
        let gross = old.add_exact(amt)?;
        if gross.size() <= Amount::AMOUNT_STORE_MAX_SIZE {
            return Ok(gross);
        }
        let stored = gross.floor_to_store()?;
        if stored < old {
            return Err(errf!("miner credit would reduce existing balance"));
        }
        loss = gross.sub_exact(&stored)?;
        Ok(stored)
    })?;
    super::HacReconciliation::credit(state.0, &loss, |t| &mut t.miner_precision_burn)?;
    Ok(loss)
}

/// Debit an explicit protocol cost and account for it on the same overlay.
pub fn hac_protocol_burn(layer: &mut dyn StateLayer, addr: &Address, amt: &Amount) -> Ret<()> {
    hac_sub(layer, addr, amt)?;
    super::HacReconciliation::record_protocol_burn(layer, amt)
}

pub fn hac_sub(layer: &mut dyn StateLayer, addr: &Address, amt: &Amount) -> Ret<Vec<u8>> {
    hac_sub_revertible(layer, addr, amt).map_err(sys::Error::into_fault)
}

pub fn hac_sub_revertible(
    layer: &mut dyn StateLayer,
    addr: &Address,
    amt: &Amount,
) -> Ret<Vec<u8>> {
    check_amount_is_positive(amt)?;
    let mut state = CoreState::wrap(layer);
    update_hac(&mut state, addr, |old| {
        if &old < amt {
            return Err(revertf!(
                "address {} balance {} is insufficient, at least {}",
                addr.to_json(),
                old.to_fin_string(),
                amt.to_fin_string()
            ));
        }
        old.sub_owned_u128(amt)
    })?;
    Ok(vec![])
}

/// HAC transfer over the composite balance record. A chain may waive the
/// balance check for a self-transfer while replaying its history.
pub fn hac_transfer(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    amt: &Amount,
    skip_self_transfer_balance_check: bool,
) -> Ret<Vec<u8>> {
    hac_transfer_revertible(layer, from, to, amt, skip_self_transfer_balance_check)
        .map_err(sys::Error::into_fault)
}

pub fn hac_transfer_revertible(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    amt: &Amount,
    skip_self_transfer_balance_check: bool,
) -> Ret<Vec<u8>> {
    check_transfer_recipient_allowed(to, layer.decode_context().address_policy)?;
    if from == to {
        if !layer.decode_context().address_policy.is_signer(&from) {
            return Err(errf!("non-privkey address cannot transfer HAC to self"));
        }
        if !skip_self_transfer_balance_check {
            hac_check_revertible(layer, from, amt)?;
        }
        return Ok(vec![]);
    }
    hac_sub_revertible(layer, from, amt)?;
    do_hac_add(&mut CoreState::wrap(layer), to, amt)?;
    Ok(vec![])
}

fn check_satoshi_nonzero(sat: &Satoshi, what: &str) -> Ret<()> {
    if sat.uint() == 0 {
        return Err(errf!("satoshi {} amount cannot be empty", what));
    }
    SatoshiAuto::check_satoshi(sat)
}

pub fn sat_add(layer: &mut dyn StateLayer, addr: &Address, sat: &Satoshi) -> Ret<Satoshi> {
    check_satoshi_nonzero(sat, "add")?;
    check_supported_address(layer.decode_context(), addr)?;
    let mut state = CoreState::wrap(layer);
    let mut balance = state.balance(addr)?.unwrap_or_default();
    let old = balance.satoshi.to_satoshi();
    let sum = old
        .uint()
        .checked_add(sat.uint())
        .ok_or_else(|| sys::Error::fault("satoshi add overflow"))?;
    let next = Satoshi::from(sum);
    balance.satoshi = SatoshiAuto::from_satoshi(&next)?;
    state.balance_set(addr, &balance)?;
    if blackhole_engulf(&mut state, addr)? {
        total_record_blackhole_sat(&mut state, sat)?;
    }
    Ok(next)
}

pub fn sat_sub(layer: &mut dyn StateLayer, addr: &Address, sat: &Satoshi) -> Ret<Satoshi> {
    sat_sub_revertible(layer, addr, sat).map_err(sys::Error::into_fault)
}

pub fn sat_sub_revertible(
    layer: &mut dyn StateLayer,
    addr: &Address,
    sat: &Satoshi,
) -> Ret<Satoshi> {
    check_satoshi_nonzero(sat, "sub")?;
    check_supported_address(layer.decode_context(), addr)?;
    let mut state = CoreState::wrap(layer);
    let mut balance = state.balance(addr)?.unwrap_or_default();
    let old = balance.satoshi.to_satoshi();
    if old < *sat {
        return Err(revertf!(
            "address {} satoshi {} is insufficient, at least {}",
            addr.to_json(),
            old.uint(),
            sat.uint()
        ));
    }
    let next = Satoshi::from(old.uint() - sat.uint());
    balance.satoshi = SatoshiAuto::from_satoshi(&next)?;
    state.balance_set(addr, &balance)?;
    Ok(next)
}

pub fn sat_check(layer: &mut dyn StateLayer, addr: &Address, sat: &Satoshi) -> Ret<Satoshi> {
    sat_check_revertible(layer, addr, sat).map_err(sys::Error::into_fault)
}

pub fn sat_check_revertible(
    layer: &mut dyn StateLayer,
    addr: &Address,
    sat: &Satoshi,
) -> Ret<Satoshi> {
    check_satoshi_nonzero(sat, "check")?;
    check_supported_address(layer.decode_context(), addr)?;
    let state = CoreState::wrap(layer);
    if let Some(balance) = state.balance(addr)? {
        let old = balance.satoshi.to_satoshi();
        if old >= *sat {
            return Ok(old);
        }
    }
    Err(revertf!(
        "address {} satoshi is insufficient",
        addr.to_json()
    ))
}

pub fn sat_transfer(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    sat: &Satoshi,
) -> Ret<Vec<u8>> {
    sat_transfer_revertible(layer, from, to, sat).map_err(sys::Error::into_fault)
}

pub fn sat_transfer_revertible(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    sat: &Satoshi,
) -> Ret<Vec<u8>> {
    check_transfer_recipient_allowed(to, layer.decode_context().address_policy)?;
    if from == to {
        return Err(errf!("cannot transfer to self"));
    }
    sat_sub_revertible(layer, from, sat)?;
    sat_add(layer, to, sat)?;
    Ok(vec![])
}

/// Require an issued serial for payment. BalanceFloor is a quantity query.
pub fn check_asset_issued(layer: &dyn crate::state::StateRead, serial: field::Fold64) -> Ret<()> {
    if serial.is_zero() {
        return Err(errf!("asset serial cannot be zero"));
    }
    let Some(record) = super::CoreStateRead::wrap(layer).asset(&serial)? else {
        return Err(errf!("asset <{}> does not exist", serial.uint()));
    };
    if record.serial != serial {
        return Err(errf!("asset <{}> issuance serial mismatch", serial.uint()));
    }
    Ok(())
}

fn check_asset_nonzero(asset: &AssetAmt, what: &str) -> Ret<()> {
    if asset.amount.is_zero() {
        return Err(errf!("asset {} amount cannot be empty", what));
    }
    Ok(())
}

pub fn asset_add(layer: &mut dyn StateLayer, addr: &Address, asset: &AssetAmt) -> Ret<AssetAmt> {
    check_asset_nonzero(asset, "add")?;
    check_supported_address(layer.decode_context(), addr)?;
    let mut state = CoreState::wrap(layer);
    let mut balance = state.balance(addr)?.unwrap_or_default();
    let old = balance.asset_must(asset.serial)?;
    let next = old.checked_add(asset)?;
    balance.asset_set(next.clone())?;
    state.balance_set(addr, &balance)?;
    if blackhole_engulf(&mut state, addr)? {
        total_record_blackhole_asset(&mut state)?;
    }
    Ok(next)
}

pub fn asset_sub(layer: &mut dyn StateLayer, addr: &Address, asset: &AssetAmt) -> Ret<AssetAmt> {
    asset_sub_revertible(layer, addr, asset).map_err(sys::Error::into_fault)
}

pub fn asset_sub_revertible(
    layer: &mut dyn StateLayer,
    addr: &Address,
    asset: &AssetAmt,
) -> Ret<AssetAmt> {
    check_asset_nonzero(asset, "sub")?;
    check_supported_address(layer.decode_context(), addr)?;
    check_asset_issued(layer, asset.serial)?;
    let mut state = CoreState::wrap(layer);
    let mut balance = state.balance(addr)?.unwrap_or_default();
    let old = balance.asset_must(asset.serial)?;
    if old < *asset {
        return Err(revertf!(
            "address {} asset is insufficient, at least {}",
            addr.to_json(),
            asset.amount.uint()
        ));
    }
    let next = old.checked_sub(asset)?;
    balance.asset_set(next.clone())?;
    state.balance_set(addr, &balance)?;
    Ok(next)
}

pub fn asset_check(layer: &mut dyn StateLayer, addr: &Address, asset: &AssetAmt) -> Ret<AssetAmt> {
    asset_check_revertible(layer, addr, asset).map_err(sys::Error::into_fault)
}

pub fn asset_check_revertible(
    layer: &mut dyn StateLayer,
    addr: &Address,
    asset: &AssetAmt,
) -> Ret<AssetAmt> {
    check_asset_nonzero(asset, "check")?;
    check_supported_address(layer.decode_context(), addr)?;
    check_asset_issued(layer, asset.serial)?;
    let state = CoreState::wrap(layer);
    if let Some(balance) = state.balance(addr)? {
        if let Some(old) = balance.asset(asset.serial) {
            if old >= *asset {
                return Ok(old);
            }
        }
    }
    Err(revertf!("address {} asset is insufficient", addr.to_json()))
}

pub fn asset_transfer(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    asset: &AssetAmt,
) -> Ret<Vec<u8>> {
    asset_transfer_revertible(layer, from, to, asset).map_err(sys::Error::into_fault)
}

pub fn asset_transfer_revertible(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    asset: &AssetAmt,
) -> Ret<Vec<u8>> {
    check_transfer_recipient_allowed(to, layer.decode_context().address_policy)?;
    if from == to {
        return Err(errf!("cannot transfer to self"));
    }
    asset_sub_revertible(layer, from, asset)?;
    asset_add(layer, to, asset)?;
    Ok(vec![])
}
