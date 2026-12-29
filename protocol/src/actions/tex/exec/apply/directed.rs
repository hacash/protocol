//! Resolve directed transfer endpoints and record the pair for the receipt.

use super::{tex_check_asset_serial, CELL_ZHU_MAX};
use crate::transfer::diamonds_transfer;
use base::corestate::{asset_add, asset_sub, hac_add, hac_sub, sat_add, sat_sub};
use base::Ledger;
use field::{AddrOrPtr, Address, Fold64};
use field::{AssetAmt, DiamondNameListMax200};
use sys::Rerr;

/// Directed cells move value outside the TEX escrow, so the endpoint
/// they name must be an ordinary user address (old
/// `check_direct_endpoint`).
fn check_direct_endpoint(
    authorizer: &Address,
    addr: &Address,
    policy: &chain_policy::ChainPolicy,
) -> Rerr {
    if *addr == *authorizer {
        return Err(sys::errf!(
            "directed cell endpoint cannot be the authorizer itself: {}",
            addr.to_readable()
        ));
    }
    if let Err(e) = policy.must_signer(&addr) {
        return Err(sys::errf!(
            "direct cell endpoint must be a privkey user address: {}",
            e.msg
        ));
    }
    if *addr == crate::params::SETTLEMENT_ADDR {
        return Err(sys::errf!(
            "direct cell cannot involve the tex settlement address {}",
            addr.to_readable()
        ));
    }
    if policy.is_unknown(&addr) {
        return Err(sys::errf!(
            "direct cell cannot involve system address {} (privkey unknown)",
            addr.to_readable()
        ));
    }
    Ok(())
}

/// A directed PAY recipient must be pinned by the authorizer's
/// signature: the transaction main (`Ptr(0)`) or an explicit static
/// address (old `check_direct_pay_form`).
fn check_direct_pay_form(to: &AddrOrPtr) -> Rerr {
    match to {
        AddrOrPtr::Addr(_) | AddrOrPtr::Ptr(0) => Ok(()),
        AddrOrPtr::Ptr(_) => Err(sys::errf!(
            "direct pay target must be the transaction main (ptr 0) or an explicit static address, not a free pointer"
        )),
    }
}

/// A directed get source must be the transaction main (`Ptr(0)`) (old
/// `check_direct_get_form`).
fn check_direct_get_form(from: &AddrOrPtr) -> Rerr {
    match from {
        AddrOrPtr::Ptr(0) => Ok(()),
        _ => Err(sys::errf!(
            "direct get source must be the transaction main (ptr 0)"
        )),
    }
}

pub(super) fn zhu_pay(
    ctx: &mut dyn Ledger,
    authorizer: &Address,
    direct: &mut Option<(Address, Address)>,
    to: &AddrOrPtr,
    haczhu: &Fold64,
) -> Rerr {
    check_direct_pay_form(to)?;
    let target = ctx.resolve(to)?;
    check_direct_endpoint(authorizer, &target, &ctx.env().address_policy)?;
    *direct = Some((*authorizer, target));
    let zhu = haczhu.uint();
    if zhu > CELL_ZHU_MAX {
        return Err(sys::errf!("cell zhu too large"));
    }
    let amt = field::Amount::zhu(zhu);
    hac_sub(ctx.layer(), authorizer, &amt)?;
    hac_add(ctx.layer(), &target, &amt)?;
    Ok(())
}

pub(super) fn zhu_get(
    ctx: &mut dyn Ledger,
    authorizer: &Address,
    direct: &mut Option<(Address, Address)>,
    from: &AddrOrPtr,
    haczhu: &Fold64,
) -> Rerr {
    check_direct_get_form(from)?;
    let source = ctx.resolve(from)?;
    check_direct_endpoint(authorizer, &source, &ctx.env().address_policy)?;
    *direct = Some((source, *authorizer));
    let zhu = haczhu.uint();
    if zhu > CELL_ZHU_MAX {
        return Err(sys::errf!("cell zhu too large"));
    }
    let amt = field::Amount::zhu(zhu);
    hac_sub(ctx.layer(), &source, &amt)?;
    hac_add(ctx.layer(), authorizer, &amt)?;
    Ok(())
}

pub(super) fn sat_pay(
    ctx: &mut dyn Ledger,
    authorizer: &Address,
    direct: &mut Option<(Address, Address)>,
    to: &AddrOrPtr,
    satnum: &Fold64,
) -> Rerr {
    check_direct_pay_form(to)?;
    let target = ctx.resolve(to)?;
    check_direct_endpoint(authorizer, &target, &ctx.env().address_policy)?;
    *direct = Some((*authorizer, target));
    let sat = field::Satoshi::from(satnum.uint());
    sat_sub(ctx.layer(), authorizer, &sat)?;
    sat_add(ctx.layer(), &target, &sat)?;
    Ok(())
}

pub(super) fn sat_get(
    ctx: &mut dyn Ledger,
    authorizer: &Address,
    direct: &mut Option<(Address, Address)>,
    from: &AddrOrPtr,
    satnum: &Fold64,
) -> Rerr {
    check_direct_get_form(from)?;
    let source = ctx.resolve(from)?;
    check_direct_endpoint(authorizer, &source, &ctx.env().address_policy)?;
    *direct = Some((source, *authorizer));
    let sat = field::Satoshi::from(satnum.uint());
    sat_sub(ctx.layer(), &source, &sat)?;
    sat_add(ctx.layer(), authorizer, &sat)?;
    Ok(())
}

pub(super) fn dia_pay(
    ctx: &mut dyn Ledger,
    authorizer: &Address,
    direct: &mut Option<(Address, Address)>,
    to: &AddrOrPtr,
    diamonds: &DiamondNameListMax200,
) -> Rerr {
    check_direct_pay_form(to)?;
    let target = ctx.resolve(to)?;
    check_direct_endpoint(authorizer, &target, &ctx.env().address_policy)?;
    *direct = Some((*authorizer, target));
    diamonds_transfer(ctx, authorizer, &target, diamonds)?;
    Ok(())
}

pub(super) fn dia_get(
    ctx: &mut dyn Ledger,
    authorizer: &Address,
    direct: &mut Option<(Address, Address)>,
    from: &AddrOrPtr,
    diamonds: &DiamondNameListMax200,
) -> Rerr {
    check_direct_get_form(from)?;
    let source = ctx.resolve(from)?;
    check_direct_endpoint(authorizer, &source, &ctx.env().address_policy)?;
    *direct = Some((source, *authorizer));
    diamonds_transfer(ctx, &source, authorizer, diamonds)?;
    Ok(())
}

pub(super) fn asset_pay(
    ctx: &mut dyn Ledger,
    authorizer: &Address,
    direct: &mut Option<(Address, Address)>,
    to: &AddrOrPtr,
    asset: &AssetAmt,
) -> Rerr {
    check_direct_pay_form(to)?;
    let target = ctx.resolve(to)?;
    check_direct_endpoint(authorizer, &target, &ctx.env().address_policy)?;
    *direct = Some((*authorizer, target));
    tex_check_asset_serial(ctx, asset.serial)?;
    asset_sub(ctx.layer(), authorizer, asset)?;
    asset_add(ctx.layer(), &target, asset)?;
    Ok(())
}

pub(super) fn asset_get(
    ctx: &mut dyn Ledger,
    authorizer: &Address,
    direct: &mut Option<(Address, Address)>,
    from: &AddrOrPtr,
    asset: &AssetAmt,
) -> Rerr {
    check_direct_get_form(from)?;
    let source = ctx.resolve(from)?;
    check_direct_endpoint(authorizer, &source, &ctx.env().address_policy)?;
    *direct = Some((source, *authorizer));
    tex_check_asset_serial(ctx, asset.serial)?;
    asset_sub(ctx.layer(), &source, asset)?;
    asset_add(ctx.layer(), authorizer, asset)?;
    Ok(())
}
