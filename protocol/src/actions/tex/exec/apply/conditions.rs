//! Check balances, projected diamond counts, block height and chain identity.

use super::tex_check_asset_serial;
use base::corestate::CoreState;
use base::tex_ledger::TexLedger;
use base::Ledger;
use field::{Address, Fold64};
use field::{AssetAmt, BlockHeight, Uint4};
use sys::{Rerr, Ret};

/// Read the composite balance of `addr` (old
/// `CoreState::wrap(ctx.layer()).balance(..)`).
fn balance_of(ctx: &mut dyn Ledger, addr: &Address) -> Ret<field::Balance> {
    let state = CoreState::wrap(ctx.layer());
    Ok(state.balance(addr)?.unwrap_or_default())
}

/// HACD count the bundle authorizer is *projected* to hold after the
/// pending deferred clearing in this transaction settles: the settled
/// `Balance.diamond` count minus the names this authorizer committed
/// with `DiaPay`, plus the counts it is due through `DiaGet` (old
/// `projected_diamond_count`). Computed on demand, never written.
fn projected_diamond_count(actual_count: u64, tex: &TexLedger, authorizer: &Address) -> Ret<i128> {
    let actual = actual_count as i128;
    let pay_pending = tex.dia_pay_pending.get(authorizer).copied().unwrap_or(0);
    let get_pending = tex.dia_get_pending.get(authorizer).copied().unwrap_or(0);
    let Some(projected) = actual
        .checked_sub(pay_pending as i128)
        .and_then(|value| value.checked_add(get_pending as i128))
    else {
        return Err(sys::errf!("tex projected diamond count overflow"));
    };
    Ok(projected)
}

pub(super) fn zhu_at_most(ctx: &mut dyn Ledger, authorizer: &Address, haczhu: &Fold64) -> Rerr {
    let balance = balance_of(ctx, authorizer)?;
    if field::Amount::zhu(haczhu.uint()) >= balance.hacash {
        Ok(())
    } else {
        Err(sys::errf!("cell condition zhu check failed"))
    }
}

pub(super) fn zhu_at_least(ctx: &mut dyn Ledger, authorizer: &Address, haczhu: &Fold64) -> Rerr {
    let balance = balance_of(ctx, authorizer)?;
    if field::Amount::zhu(haczhu.uint()) <= balance.hacash {
        Ok(())
    } else {
        Err(sys::errf!("cell condition zhu check failed"))
    }
}

pub(super) fn zhu_eq(ctx: &mut dyn Ledger, authorizer: &Address, haczhu: &Fold64) -> Rerr {
    let balance = balance_of(ctx, authorizer)?;
    let target = field::Amount::zhu(haczhu.uint());
    // Amount equality compares encodings. Use the same numeric order as the bounds.
    if target.cmp(&balance.hacash).is_eq() {
        Ok(())
    } else {
        Err(sys::errf!("cell condition zhu check failed"))
    }
}

pub(super) fn sat_at_most(ctx: &mut dyn Ledger, authorizer: &Address, satoshi: &Fold64) -> Rerr {
    let sat = balance_of(ctx, authorizer)?.satoshi.uint();
    if satoshi.uint() >= sat {
        Ok(())
    } else {
        Err(sys::errf!("cell condition sat check failed"))
    }
}

pub(super) fn sat_at_least(ctx: &mut dyn Ledger, authorizer: &Address, satoshi: &Fold64) -> Rerr {
    let sat = balance_of(ctx, authorizer)?.satoshi.uint();
    if satoshi.uint() <= sat {
        Ok(())
    } else {
        Err(sys::errf!("cell condition sat check failed"))
    }
}

pub(super) fn sat_eq(ctx: &mut dyn Ledger, authorizer: &Address, satoshi: &Fold64) -> Rerr {
    let sat = balance_of(ctx, authorizer)?.satoshi.uint();
    if satoshi.uint() == sat {
        Ok(())
    } else {
        Err(sys::errf!("cell condition sat check failed"))
    }
}

pub(super) fn dia_actual_at_most(
    ctx: &mut dyn Ledger,
    authorizer: &Address,
    diamond: &Fold64,
) -> Rerr {
    let diamond_count = balance_of(ctx, authorizer)?.diamond.uint();
    if diamond.uint() >= diamond_count {
        Ok(())
    } else {
        Err(sys::errf!("cell condition actual dia check failed"))
    }
}

pub(super) fn dia_actual_at_least(
    ctx: &mut dyn Ledger,
    authorizer: &Address,
    diamond: &Fold64,
) -> Rerr {
    let diamond_count = balance_of(ctx, authorizer)?.diamond.uint();
    if diamond.uint() <= diamond_count {
        Ok(())
    } else {
        Err(sys::errf!("cell condition actual dia check failed"))
    }
}

pub(super) fn dia_actual_eq(ctx: &mut dyn Ledger, authorizer: &Address, diamond: &Fold64) -> Rerr {
    let diamond_count = balance_of(ctx, authorizer)?.diamond.uint();
    if diamond.uint() == diamond_count {
        Ok(())
    } else {
        Err(sys::errf!("cell condition actual dia check failed"))
    }
}

pub(super) fn dia_projected_at_most(
    ctx: &mut dyn Ledger,
    authorizer: &Address,
    diamond: &Fold64,
) -> Rerr {
    let actual = balance_of(ctx, authorizer)?.diamond.uint();
    let table = ctx.tex_ledger_mut_top()?;
    let diamond_count = projected_diamond_count(actual, table, authorizer)?;
    if diamond.uint() as i128 >= diamond_count {
        Ok(())
    } else {
        Err(sys::errf!("cell condition projected dia check failed"))
    }
}

pub(super) fn dia_projected_at_least(
    ctx: &mut dyn Ledger,
    authorizer: &Address,
    diamond: &Fold64,
) -> Rerr {
    let actual = balance_of(ctx, authorizer)?.diamond.uint();
    let table = ctx.tex_ledger_mut_top()?;
    let diamond_count = projected_diamond_count(actual, table, authorizer)?;
    if diamond.uint() as i128 <= diamond_count {
        Ok(())
    } else {
        Err(sys::errf!("cell condition projected dia check failed"))
    }
}

pub(super) fn dia_projected_eq(
    ctx: &mut dyn Ledger,
    authorizer: &Address,
    diamond: &Fold64,
) -> Rerr {
    let actual = balance_of(ctx, authorizer)?.diamond.uint();
    let table = ctx.tex_ledger_mut_top()?;
    let diamond_count = projected_diamond_count(actual, table, authorizer)?;
    if diamond.uint() as i128 == diamond_count {
        Ok(())
    } else {
        Err(sys::errf!("cell condition projected dia check failed"))
    }
}

pub(super) fn asset_at_most(ctx: &mut dyn Ledger, authorizer: &Address, asset: &AssetAmt) -> Rerr {
    tex_check_asset_serial(ctx, asset.serial)?;
    let balance = balance_of(ctx, authorizer)?;
    let holding = balance.asset_must(asset.serial)?;
    if asset.amount.uint() >= holding.amount.uint() {
        Ok(())
    } else {
        Err(sys::errf!(
            "cell condition asset <{}> check failed",
            asset.serial.uint()
        ))
    }
}

pub(super) fn asset_at_least(ctx: &mut dyn Ledger, authorizer: &Address, asset: &AssetAmt) -> Rerr {
    tex_check_asset_serial(ctx, asset.serial)?;
    let balance = balance_of(ctx, authorizer)?;
    let holding = balance.asset_must(asset.serial)?;
    if asset.amount.uint() <= holding.amount.uint() {
        Ok(())
    } else {
        Err(sys::errf!(
            "cell condition asset <{}> check failed",
            asset.serial.uint()
        ))
    }
}

pub(super) fn asset_eq(ctx: &mut dyn Ledger, authorizer: &Address, asset: &AssetAmt) -> Rerr {
    tex_check_asset_serial(ctx, asset.serial)?;
    let balance = balance_of(ctx, authorizer)?;
    let holding = balance.asset_must(asset.serial)?;
    if asset.amount.uint() == holding.amount.uint() {
        Ok(())
    } else {
        Err(sys::errf!(
            "cell condition asset <{}> check failed",
            asset.serial.uint()
        ))
    }
}

pub(super) fn height_at_most(ctx: &mut dyn Ledger, height: &BlockHeight) -> Rerr {
    if height.uint() >= ctx.env().height {
        Ok(())
    } else {
        Err(sys::errf!("cell condition check failed"))
    }
}

pub(super) fn height_at_least(ctx: &mut dyn Ledger, height: &BlockHeight) -> Rerr {
    if height.uint() <= ctx.env().height {
        Ok(())
    } else {
        Err(sys::errf!("cell condition check failed"))
    }
}

pub(super) fn chain_id_eq(ctx: &mut dyn Ledger, chainid: &Uint4) -> Rerr {
    if ctx.env().chain_id == chainid.uint() {
        Ok(())
    } else {
        Err(sys::errf!("cell condition chain id check failed"))
    }
}
