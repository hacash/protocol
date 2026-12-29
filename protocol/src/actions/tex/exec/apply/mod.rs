//! Match the signed cell against the ledger and transaction-local escrow.

use super::protocol_params_of;
use crate::tex::TexCell;
use base::corestate::CoreState;
use base::Ledger;
use field::{Address, Fold64};
use sys::{Rerr, Ret};

mod conditions;
mod directed;
mod escrow;

/// Escrow zhu cap of one coin cell (old `TexCell::execute` zhu guard).
const CELL_ZHU_MAX: u64 = 10_000_000_000_000_000;

/// Apply one signed operation. Escrow entries update the account before
/// booking the opposite delta. Directed transfers record the resolved pair
/// for the receipt. Conditions inspect the current or projected balance.
pub(super) fn apply_cell(
    cell: &TexCell,
    authorizer: &Address,
    ctx: &mut dyn Ledger,
    direct: &mut Option<(Address, Address)>,
) -> Ret<()> {
    match cell {
        TexCell::ZhuPay { haczhu } => escrow::zhu_pay(ctx, authorizer, haczhu),
        TexCell::ZhuGet { haczhu } => escrow::zhu_get(ctx, authorizer, haczhu),
        TexCell::SatPay { satnum } => escrow::sat_pay(ctx, authorizer, satnum),
        TexCell::SatGet { satnum } => escrow::sat_get(ctx, authorizer, satnum),
        TexCell::DiaPay { diamonds } => escrow::dia_pay(ctx, authorizer, diamonds),
        TexCell::DiaGet { dianum } => escrow::dia_get(ctx, authorizer, dianum),
        TexCell::AssetPay { asset } => escrow::asset_pay(ctx, authorizer, asset),
        TexCell::AssetGet { asset } => escrow::asset_get(ctx, authorizer, asset),
        TexCell::DirectedZhuPay { to, haczhu } => {
            directed::zhu_pay(ctx, authorizer, direct, to, haczhu)
        }
        TexCell::DirectedZhuGet { from, haczhu } => {
            directed::zhu_get(ctx, authorizer, direct, from, haczhu)
        }
        TexCell::DirectedSatPay { to, satnum } => {
            directed::sat_pay(ctx, authorizer, direct, to, satnum)
        }
        TexCell::DirectedSatGet { from, satnum } => {
            directed::sat_get(ctx, authorizer, direct, from, satnum)
        }
        TexCell::DirectedDiaPay { to, diamonds } => {
            directed::dia_pay(ctx, authorizer, direct, to, diamonds)
        }
        TexCell::DirectedDiaGet { from, diamonds } => {
            directed::dia_get(ctx, authorizer, direct, from, diamonds)
        }
        TexCell::DirectedAssetPay { to, asset } => {
            directed::asset_pay(ctx, authorizer, direct, to, asset)
        }
        TexCell::DirectedAssetGet { from, asset } => {
            directed::asset_get(ctx, authorizer, direct, from, asset)
        }
        TexCell::CondZhuAtMost { haczhu } => conditions::zhu_at_most(ctx, authorizer, haczhu),
        TexCell::CondZhuAtLeast { haczhu } => conditions::zhu_at_least(ctx, authorizer, haczhu),
        TexCell::CondZhuEq { haczhu } => conditions::zhu_eq(ctx, authorizer, haczhu),
        TexCell::CondSatAtMost { satoshi } => conditions::sat_at_most(ctx, authorizer, satoshi),
        TexCell::CondSatAtLeast { satoshi } => conditions::sat_at_least(ctx, authorizer, satoshi),
        TexCell::CondSatEq { satoshi } => conditions::sat_eq(ctx, authorizer, satoshi),
        TexCell::CondDiaActualAtMost { diamond } => {
            conditions::dia_actual_at_most(ctx, authorizer, diamond)
        }
        TexCell::CondDiaActualAtLeast { diamond } => {
            conditions::dia_actual_at_least(ctx, authorizer, diamond)
        }
        TexCell::CondDiaActualEq { diamond } => conditions::dia_actual_eq(ctx, authorizer, diamond),
        TexCell::CondDiaProjectedAtMost { diamond } => {
            conditions::dia_projected_at_most(ctx, authorizer, diamond)
        }
        TexCell::CondDiaProjectedAtLeast { diamond } => {
            conditions::dia_projected_at_least(ctx, authorizer, diamond)
        }
        TexCell::CondDiaProjectedEq { diamond } => {
            conditions::dia_projected_eq(ctx, authorizer, diamond)
        }
        TexCell::CondAssetAtMost { asset } => conditions::asset_at_most(ctx, authorizer, asset),
        TexCell::CondAssetAtLeast { asset } => conditions::asset_at_least(ctx, authorizer, asset),
        TexCell::CondAssetEq { asset } => conditions::asset_eq(ctx, authorizer, asset),
        TexCell::CondHeightAtMost { height } => conditions::height_at_most(ctx, height),
        TexCell::CondHeightAtLeast { height } => conditions::height_at_least(ctx, height),
        TexCell::CondChainIdEq { chainid } => conditions::chain_id_eq(ctx, chainid),
    }
}

/// The asset-serial existence check, memoized per transaction (old
/// `tex_check_asset_serial`). The memo, the state read and the mark run
/// in disjoint borrows.
fn tex_check_asset_serial(ctx: &mut dyn Ledger, serial: Fold64) -> Rerr {
    if serial.is_zero() {
        return Err(sys::errf!("tex asset serial cannot be zero"));
    }
    let checked = {
        let table = ctx.tex_ledger_mut_top()?;
        table.asset_is_checked(serial.uint())
    };
    if checked {
        return Ok(());
    }
    let exist = {
        let state = CoreState::wrap(ctx.layer());
        state.asset(&serial)?.is_some()
    };
    if !exist {
        return Err(sys::errf!("tex asset <{}> does not exist", serial.uint()));
    }
    ctx.tex_ledger_mut_top()?.mark_asset_checked(serial.uint());
    Ok(())
}
