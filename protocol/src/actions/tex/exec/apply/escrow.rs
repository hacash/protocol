//! Charge or credit the authorizer and book the opposite change in the TEX ledger.

use super::{protocol_params_of, tex_check_asset_serial, CELL_ZHU_MAX};
use base::corestate::{
    asset_add, asset_sub, check_diamond_payment, hac_add, hac_sub, sat_add, sat_sub,
};
use base::Ledger;
use field::{Address, Fold64};
use field::{AssetAmt, DiamondNameListMax200};
use sys::Rerr;

pub(super) fn zhu_pay(ctx: &mut dyn Ledger, authorizer: &Address, haczhu: &Fold64) -> Rerr {
    let zhu = haczhu.uint();
    if zhu > CELL_ZHU_MAX {
        return Err(sys::errf!("cell zhu too large"));
    }
    hac_sub(ctx.layer(), authorizer, &field::Amount::zhu(zhu))?;
    let escrow = ctx.tex_ledger_mut_top()?;
    escrow.zhu = escrow
        .zhu
        .checked_add(zhu as i64)
        .ok_or_else(|| sys::errf!("cell state coin zhu overflow"))?;
    Ok(())
}

pub(super) fn zhu_get(ctx: &mut dyn Ledger, authorizer: &Address, haczhu: &Fold64) -> Rerr {
    let zhu = haczhu.uint();
    if zhu > CELL_ZHU_MAX {
        return Err(sys::errf!("cell zhu too large"));
    }
    hac_add(ctx.layer(), authorizer, &field::Amount::zhu(zhu))?;
    let escrow = ctx.tex_ledger_mut_top()?;
    escrow.zhu = escrow
        .zhu
        .checked_sub(zhu as i64)
        .ok_or_else(|| sys::errf!("cell state coin zhu overflow"))?;
    Ok(())
}

pub(super) fn sat_pay(ctx: &mut dyn Ledger, authorizer: &Address, satnum: &Fold64) -> Rerr {
    let n = satnum.uint();
    if n > i64::MAX as u64 {
        return Err(sys::errf!("cell sat too large"));
    }
    sat_sub(ctx.layer(), authorizer, &field::Satoshi::from(n))?;
    let escrow = ctx.tex_ledger_mut_top()?;
    escrow.sat = escrow
        .sat
        .checked_add(n as i64)
        .ok_or_else(|| sys::errf!("cell state coin sat overflow"))?;
    Ok(())
}

pub(super) fn sat_get(ctx: &mut dyn Ledger, authorizer: &Address, satnum: &Fold64) -> Rerr {
    let n = satnum.uint();
    if n > i64::MAX as u64 {
        return Err(sys::errf!("cell sat too large"));
    }
    sat_add(ctx.layer(), authorizer, &field::Satoshi::from(n))?;
    let escrow = ctx.tex_ledger_mut_top()?;
    escrow.sat = escrow
        .sat
        .checked_sub(n as i64)
        .ok_or_else(|| sys::errf!("cell state coin sat overflow"))?;
    Ok(())
}

pub(super) fn dia_pay(
    ctx: &mut dyn Ledger,
    authorizer: &Address,
    diamonds: &DiamondNameListMax200,
) -> Rerr {
    // Deferred clearing: nothing moves here. The authorizer must
    // currently own every named diamond (check-only ownership
    // query on the layer), then the booking joins the FIFO
    // pay-records; settlement delivers the diamonds.
    let params = protocol_params_of(ctx)?;
    let max = params.tex_diamond_pay_max as usize;
    ctx.tex_ledger_mut_top()?.check_diamond_pay(diamonds, max)?;
    let form = crate::transfer::diamond_form(ctx)?;
    check_diamond_payment(ctx.layer(), authorizer, diamonds, form)?;
    let table = ctx.tex_ledger_mut_top()?;
    base::tex_ledger::book_diamond_pay(table, authorizer, diamonds, max)
}

pub(super) fn dia_get(ctx: &mut dyn Ledger, authorizer: &Address, dianum: &u32) -> Rerr {
    if *dianum == 0 {
        return Err(sys::errf!("cell diamond get: number cannot be zero"));
    }
    let params = protocol_params_of(ctx)?;
    let table = ctx.tex_ledger_mut_top()?;
    table.ensure_open()?;
    table.record_diamond_get(
        *authorizer,
        *dianum as usize,
        params.tex_diamond_get_max as usize,
        params.tex_diamond_get_max_per_tx as usize,
    )
}

pub(super) fn asset_pay(ctx: &mut dyn Ledger, authorizer: &Address, asset: &AssetAmt) -> Rerr {
    asset_sub(ctx.layer(), authorizer, asset)?;
    let table = ctx.tex_ledger_mut_top()?;
    table.ensure_open()?;
    table.record_asset_pay(asset)
}

pub(super) fn asset_get(ctx: &mut dyn Ledger, authorizer: &Address, asset: &AssetAmt) -> Rerr {
    tex_check_asset_serial(ctx, asset.serial)?;
    asset_add(ctx.layer(), authorizer, asset)?;
    let table = ctx.tex_ledger_mut_top()?;
    table.ensure_open()?;
    table.record_asset_get(*authorizer, asset)
}
