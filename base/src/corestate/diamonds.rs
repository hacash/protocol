//! Diamond ownership, per-account counts and the optional ownership index.

use super::{
    blackhole_engulf, check_supported_address, total_record_blackhole_hacd, CoreState,
    CoreStateRead,
};
use crate::state::{StateLayer, StateRead};

use field::{
    Address, Balance, DiamondName, DiamondNameListMax200, DiamondNameListMax60000, DiamondNumber,
    DiamondNumberAuto, DiamondOwnedFrame, DiamondSto, ToJSON, Uint1,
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
    let next = DiamondNumber::from_checked(sum)
        .ok_or_else(|| sys::Error::fault("diamond add overflow"))?;
    balance.diamond = DiamondNumberAuto::from_diamond(&next);
    state.balance_set(addr, &balance)?;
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
    hacd_sub_revertible(layer, addr, hacd).map_err(sys::Error::into_fault)
}

pub fn hacd_sub_revertible(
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
    state.balance_set(addr, &balance)?;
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

/// An unminted name is a not-found fault. A mint record without a
/// corresponding primary record is a state inconsistency.
pub fn load_diamond(layer: &dyn StateRead, name: &DiamondName) -> Ret<DiamondSto> {
    DiamondName::check_bytes(name.as_ref())?;
    let state = CoreStateRead::wrap(layer);
    let Some(item) = state.diamond(name)? else {
        if state.diamond_smelt(name)?.is_some() {
            return Err(errf!(
                "minted diamond {} has no ownership record",
                name.to_readable()
            ));
        }
        return Err(sys::errfc!(
            sys::codes::NOT_FOUND,
            "diamond status {} not found",
            name.to_readable()
        ));
    };
    // There is currently no defined mortgage or other lock code.
    if item.status != DIAMOND_STATUS_NORMAL {
        return Err(errf!(
            "diamond {} has unknown status {}",
            name.to_readable(),
            item.status.uint()
        ));
    }
    Ok(item)
}

pub fn check_diamond_owner(item: &DiamondSto, owner: &Address, name: &DiamondName) -> Ret<()> {
    check_diamond_owner_revertible(item, owner, name).map_err(sys::Error::into_fault)
}

pub fn check_diamond_owner_revertible(
    item: &DiamondSto,
    owner: &Address,
    name: &DiamondName,
) -> Ret<()> {
    if item.address != *owner {
        return Err(revertf!(
            "diamond {} does not belong to address {}",
            name.to_readable(),
            owner.to_readable()
        ));
    }
    Ok(())
}

/// Keep inspecting after a missing name so storage and consistency errors
/// remain visible. A missing name takes priority over an ownership revert.
#[derive(Default)]
#[must_use]
pub struct DiamondBatch {
    rejection: Option<sys::Error>,
}

impl DiamondBatch {
    pub fn inspect<T>(&mut self, result: Ret<T>) -> Ret<Option<T>> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.is_revert() => {
                self.rejection.get_or_insert(error);
                Ok(None)
            }
            Err(error) if error.is(sys::codes::NOT_FOUND) && !error.is_fatal() => {
                if self.rejection.as_ref().is_none_or(sys::Error::is_revert) {
                    self.rejection = Some(error);
                }
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Preserve inspection priority, then harden the selected error for top-level uses.
    pub fn finish(self) -> Ret<()> {
        self.finish_revertible().map_err(sys::Error::into_fault)
    }

    pub fn finish_revertible(self) -> Ret<()> {
        self.rejection.map_or(Ok(()), Err)
    }
}

pub fn check_diamond_status(
    layer: &mut dyn StateLayer,
    addr_from: &Address,
    hacd_name: &DiamondName,
) -> Ret<DiamondSto> {
    check_diamond_status_revertible(layer, addr_from, hacd_name).map_err(sys::Error::into_fault)
}

pub fn check_diamond_status_revertible(
    layer: &mut dyn StateLayer,
    addr_from: &Address,
    hacd_name: &DiamondName,
) -> Ret<DiamondSto> {
    check_supported_address(layer.decode_context(), addr_from)?;
    let item = load_diamond(layer, hacd_name)?;
    check_diamond_owner_revertible(&item, addr_from, hacd_name)?;
    Ok(item)
}

fn inspect_payment(
    layer: &dyn StateRead,
    owner: &Address,
    names: &[DiamondName],
) -> Ret<(DiamondBatch, Vec<Option<DiamondSto>>)> {
    let mut batch = DiamondBatch::default();
    let mut records = Vec::with_capacity(names.len());
    for name in names {
        let item = batch.inspect(load_diamond(layer, name))?;
        if let Some(item) = &item {
            batch.inspect(check_diamond_owner_revertible(item, owner, name))?;
        }
        records.push(item);
    }
    Ok((batch, records))
}

struct DiamondAccount {
    balance: Balance,
    count: u32,
    owned: Option<DiamondOwnedFrame>,
}

impl DiamondAccount {
    fn read(
        state: &CoreState,
        addr: &Address,
        names: &[DiamondName],
        records: &[Option<DiamondSto>],
        form: bool,
    ) -> Ret<Self> {
        let balance = state.balance(addr)?.unwrap_or_default();
        let count = balance.diamond.to_diamond()?.uint();
        // A wrong-owner name does not consume the payer's count.
        let belongs = |i: usize| {
            records[i]
                .as_ref()
                .is_some_and(|item| item.address == *addr)
        };
        let matched = (0..names.len()).filter(|&i| belongs(i)).count();
        if matched > count as usize {
            return Err(errf!(
                "diamond balance inconsistent with confirmed ownership"
            ));
        }
        let owned = if form {
            let frame = state.diamond_owned_for_append(addr, names.len())?;
            frame.check_batch(count as usize, names, belongs)?;
            Some(frame)
        } else {
            None
        };
        Ok(Self {
            balance,
            count,
            owned,
        })
    }

    fn set_count(&mut self, count: u32) -> Ret<()> {
        let number = DiamondNumber::from_checked(count)
            .ok_or_else(|| sys::Error::fault("diamond count overflow"))?;
        self.balance.diamond = DiamondNumberAuto::from_diamond(&number);
        Ok(())
    }

    fn write_index(&mut self, state: &mut CoreState, addr: &Address) {
        if let Some(frame) = self.owned.take() {
            if frame.is_empty() {
                state.diamond_owned_del(addr);
            } else {
                state.put_diamond_owned(addr, frame);
            }
        }
    }
}

/// Ownership-only callers have no index policy. Ledger payments also check
/// the payer's count and, when enabled, its named ownership index.
pub fn check_diamonds_ownership(
    layer: &mut dyn StateLayer,
    owner: &Address,
    diamonds: &DiamondNameListMax200,
) -> Ret<()> {
    check_diamonds_ownership_revertible(layer, owner, diamonds).map_err(sys::Error::into_fault)
}

pub fn check_diamonds_ownership_revertible(
    layer: &mut dyn StateLayer,
    owner: &Address,
    diamonds: &DiamondNameListMax200,
) -> Ret<()> {
    diamonds.check()?;
    check_supported_address(layer.decode_context(), owner)?;
    let (batch, _) = inspect_payment(layer, owner, diamonds.as_list())?;
    batch.finish_revertible()
}

pub fn check_diamond_payment(
    layer: &mut dyn StateLayer,
    owner: &Address,
    diamonds: &DiamondNameListMax200,
    form: bool,
) -> Ret<()> {
    check_diamond_payment_revertible(layer, owner, diamonds, form).map_err(sys::Error::into_fault)
}

pub fn check_diamond_payment_revertible(
    layer: &mut dyn StateLayer,
    owner: &Address,
    diamonds: &DiamondNameListMax200,
    form: bool,
) -> Ret<()> {
    diamonds.check()?;
    check_supported_address(layer.decode_context(), owner)?;
    let names = diamonds.as_list();
    let (batch, records) = inspect_payment(layer, owner, names)?;
    DiamondAccount::read(&CoreState::wrap(layer), owner, names, &records, form)?;
    batch.finish_revertible()
}

/// TEX may split a single payment into multiple FIFO segments. The
/// read-only pass validates the same two accounts as the final transfer.
pub fn check_diamond_delivery(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    diamonds: &DiamondNameListMax200,
    form: bool,
) -> Ret<()> {
    check_diamond_delivery_revertible(layer, from, to, diamonds, form)
        .map_err(sys::Error::into_fault)
}

pub fn check_diamond_delivery_revertible(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    diamonds: &DiamondNameListMax200,
    form: bool,
) -> Ret<()> {
    if from == to {
        return check_diamond_payment_revertible(layer, from, diamonds, form);
    }
    inspect_transfer_revertible(layer, from, to, diamonds, form).map(|_| ())
}

fn inspect_transfer_revertible(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    diamonds: &DiamondNameListMax200,
    diamond_form: bool,
) -> Ret<(Vec<DiamondSto>, DiamondAccount, DiamondAccount)> {
    let n = diamonds.check()? as u32;
    check_move_endpoints(layer, from, to)?;
    if layer.decode_context().address_policy.is_unknown(to) {
        return Err(errf!(
            "cannot transfer diamond to system address {}",
            to.to_readable()
        ));
    }
    let names = diamonds.as_list();
    let (batch, records) = inspect_payment(layer, from, names)?;
    let state = CoreState::wrap(layer);
    let mut payer = DiamondAccount::read(&state, from, names, &records, diamond_form)?;
    let mut recipient = DiamondAccount::read(&state, to, names, &records, diamond_form)?;
    batch.finish_revertible()?;

    let records = records
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| errf!("incomplete diamond transfer"))?;
    payer.set_count(payer.count - n)?;
    recipient.set_count(recipient.count + n)?;
    Ok((records, payer, recipient))
}

/// Prepare the entire transfer before writing any record. Preserve the
/// sender's swap removal and the recipient's original request order.
pub fn hacd_transfer(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    diamonds: &DiamondNameListMax200,
    diamond_form: bool,
) -> Ret<Vec<u8>> {
    hacd_transfer_revertible(layer, from, to, diamonds, diamond_form)
        .map_err(sys::Error::into_fault)
}

pub fn hacd_transfer_revertible(
    layer: &mut dyn StateLayer,
    from: &Address,
    to: &Address,
    diamonds: &DiamondNameListMax200,
    diamond_form: bool,
) -> Ret<Vec<u8>> {
    let (records, mut payer, mut recipient) =
        inspect_transfer_revertible(layer, from, to, diamonds, diamond_form)?;
    if let Some(index) = &mut payer.owned {
        index.remove(diamonds)?;
    }
    if let Some(index) = &mut recipient.owned {
        index.push(diamonds)?;
    }
    let mut state = CoreState::wrap(layer);
    for (name, mut item) in diamonds.as_list().iter().zip(records) {
        item.address = *to;
        state.diamond_set(name, &item);
    }
    payer.write_index(&mut state, from);
    recipient.write_index(&mut state, to);
    state.balance_set(from, &payer.balance)?;
    state.balance_set(to, &recipient.balance)?;
    Ok(vec![])
}

pub fn hacd_move_one_diamond(
    layer: &mut dyn StateLayer,
    addr_from: &Address,
    addr_to: &Address,
    hacd_name: &DiamondName,
) -> Ret<()> {
    hacd_move_one_diamond_revertible(layer, addr_from, addr_to, hacd_name)
        .map_err(sys::Error::into_fault)
}

pub fn hacd_move_one_diamond_revertible(
    layer: &mut dyn StateLayer,
    addr_from: &Address,
    addr_to: &Address,
    hacd_name: &DiamondName,
) -> Ret<()> {
    check_move_endpoints(layer, addr_from, addr_to)?;
    let mut item = check_diamond_status_revertible(layer, addr_from, hacd_name)?;
    item.address = *addr_to;
    CoreState::wrap(layer).diamond_set(hacd_name, &item);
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
