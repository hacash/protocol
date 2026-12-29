//! Verify a bundle, apply each cell, then emit its receipt in execution order.

mod apply;
mod settlement;
use apply::apply_cell;
pub(crate) use settlement::do_settlement;

use super::{
    check_repeat_action_caps, tex_bundle_sign_stuff, validate_repeat_bundle, TexCell,
    TexCellExecute, TexCellRepeat,
};
use crate::receipt::{EventData, TexValue};
use base::{ActOut, ActionExec, ExecFrom, Ledger, TransferAsset};
use field::{Address, Amount, Encode, Satoshi, Sign};
use sys::{Rerr, Ret};

/// Read the protocol params section off a ledger (never a default).
fn protocol_params_of(ctx: &dyn Ledger) -> Ret<std::sync::Arc<crate::params::ProtocolParams>> {
    ctx.params().get_shared::<crate::params::ProtocolParams>()
}

/// `DiaGet` draws down the diamonds `DiaPay` recorded in the same
/// segment, and the per-tx cap is a cumulative scan inside `TexLedger`
/// that a repeat's `times × Σ dianum` can blow past mid-loop. Precheck
/// the per-action share up front (old `check_repeat_dia_get_budget`).
pub(crate) fn check_repeat_dia_get_budget(
    action: &TexCellRepeat,
    params: &crate::params::ProtocolParams,
) -> Rerr {
    let mut want: u64 = 0;
    for cell in action.cells.as_list() {
        if let TexCell::DiaGet { dianum } = cell {
            want = want.saturating_add(*dianum as u64);
        }
    }
    if want == 0 {
        return Ok(());
    }
    let total = want.saturating_mul(action.times.uint() as u64);
    if total > params.tex_diamond_get_max_per_tx as u64 {
        return Err(sys::errf!(
            "TexCellRepeat DiaGet total {} exceeds per-tx cap {}",
            total,
            params.tex_diamond_get_max_per_tx
        ));
    }
    Ok(())
}

/// Record successful movements from the exact endpoints resolved during execution.
fn record_cell(
    ctx: &mut dyn Ledger,
    cell: &TexCell,
    owner: Address,
    kind: u16,
    repeat: u32,
    index: u32,
    direct: Option<(Address, Address)>,
) {
    use TransferAsset::{Asset, Diamond, Hac, Sat};
    let collect = ctx.receipt_features().any(crate::receipt::TEX);
    let burn = ctx.receipt_features().any(crate::receipt::BURN);
    if let Some((from, to)) = direct {
        if !collect && !(burn && to == base::BLACKHOLE_ADDR) {
            return;
        }
        let asset =
            match cell {
                TexCell::DirectedZhuPay { haczhu, .. } | TexCell::DirectedZhuGet { haczhu, .. } => {
                    Hac(Amount::zhu(haczhu.uint()))
                }
                TexCell::DirectedSatPay { satnum, .. } | TexCell::DirectedSatGet { satnum, .. } => {
                    Sat(Satoshi::from(satnum.uint()))
                }
                TexCell::DirectedDiaPay { diamonds, .. }
                | TexCell::DirectedDiaGet { diamonds, .. } => Diamond(diamonds.clone()),
                TexCell::DirectedAssetPay { asset, .. }
                | TexCell::DirectedAssetGet { asset, .. } => Asset(asset.clone()),
                _ => return,
            };
        if burn && to == base::BLACKHOLE_ADDR {
            ctx.record_event(
                EventData::Burn {
                    owner: from,
                    asset: asset.clone(),
                    kind,
                }
                .into(),
            );
        }
        if collect {
            ctx.record_event(
                EventData::TexDirected {
                    kind,
                    repeat,
                    cell: index,
                    from,
                    to,
                    asset,
                }
                .into(),
            );
        }
        return;
    }
    if !collect && !(burn && owner == base::BLACKHOLE_ADDR) {
        return;
    }
    let (pay, value) = match cell {
        TexCell::ZhuPay { haczhu } => (true, TexValue::Asset(Hac(Amount::zhu(haczhu.uint())))),
        TexCell::ZhuGet { haczhu } => (false, TexValue::Asset(Hac(Amount::zhu(haczhu.uint())))),
        TexCell::SatPay { satnum } => (true, TexValue::Asset(Sat(Satoshi::from(satnum.uint())))),
        TexCell::SatGet { satnum } => (false, TexValue::Asset(Sat(Satoshi::from(satnum.uint())))),
        TexCell::DiaPay { diamonds } => (true, TexValue::Asset(Diamond(diamonds.clone()))),
        TexCell::DiaGet { dianum } => (false, TexValue::DiamondCount(*dianum)),
        TexCell::AssetPay { asset } => (true, TexValue::Asset(Asset(asset.clone()))),
        TexCell::AssetGet { asset } => (false, TexValue::Asset(Asset(asset.clone()))),
        _ => return,
    };
    // Diamond escrow gets only book a count. Named ownership transfers
    // execute later and explicitly reject unknown-privkey recipients.
    if burn && !pay && owner == base::BLACKHOLE_ADDR {
        if let TexValue::Asset(asset) = &value {
            ctx.record_event(
                EventData::Burn {
                    owner,
                    asset: asset.clone(),
                    kind,
                }
                .into(),
            );
        }
    }
    if collect {
        ctx.record_event(
            EventData::TexEscrow {
                kind,
                repeat,
                cell: index,
                owner,
                pay,
                value,
            }
            .into(),
        );
    }
}

/// Shared execute body of kind 22 and kind 23: bundle-signature
/// verification, the directed-get form guard, then the per-cell applies
/// (repeated `times` times for kind 23). Kind 23 pre-charges its gas
/// here (old `TexCellRepeat::execute`); the ActOut gas the caller
/// settles is `act_size` (0 for the pre-paying repeat).
pub(crate) fn execute_bundle(
    addr: &Address,
    cells: &[TexCell],
    sign: &Sign,
    times: u64,
    act_size: usize,
    ctx: &mut dyn Ledger,
) -> Ret<ActOut> {
    let digest = tex_bundle_sign_stuff(addr, cells);
    ctx.check_bundle_sign(&digest, addr, sign)?;
    // The escrow ledger must still be open (no Dia* after settlement).
    ctx.tex_ledger_mut_top()?.ensure_open()?;
    let features = ctx.receipt_features();
    let collect = features.any(crate::receipt::TEX) || features.any(crate::receipt::BURN);
    let kind = if times == 1 {
        TexCellExecute::KIND
    } else {
        TexCellRepeat::KIND
    };
    for repeat in 0..times {
        for (index, cell) in cells.iter().enumerate() {
            let mut direct = None;
            apply_cell(cell, addr, ctx, &mut direct)?;
            if collect {
                record_cell(ctx, cell, *addr, kind, repeat as u32, index as u32, direct);
            }
        }
    }
    Ok(ActOut {
        // Spec §8.4: TexCellRepeat returns gas 0 (pre-charged); kind 22
        // settles like any top action, so its caller multiplies by the
        // extra9 tier — the ActOut carries the encoded size.
        gas: act_size as u32,
        ret: Vec::new(),
        op: None,
    })
}

impl ActionExec for TexCellExecute {
    fn execute(&self, ctx: &mut dyn Ledger) -> Ret<ActOut> {
        if ctx.exec_from() != ExecFrom::Top {
            return Err(sys::errf!(
                "TexCellExecute can only run in TOP context, got {}",
                ctx.exec_from()
            ));
        }
        ctx.env().address_policy.must_signer(&self.addr)?;
        execute_bundle(
            &self.addr,
            self.cells.as_list(),
            &self.sign,
            1,
            field::Encode::size(self),
            ctx,
        )
    }
}

/// Repeated cells must charge the entire bundle before checking its signature.
pub fn execute_repeat(
    action: &TexCellRepeat,
    ctx: &mut dyn Ledger,
    mut meter: base::Gas<'_>,
) -> Ret<ActOut> {
    let height = ctx.env().height;
    let params = protocol_params_of(ctx)?;
    if !params.tex_repeat_enabled_at(height) {
        return Err(sys::errf!(
            "TexCellRepeat not enabled at height {height} (refused on [{}, {}))",
            params.tex_repeat_disabled_from_height,
            params.tex_repeat_disabled_until_height
        ));
    }
    if ctx.exec_from() != ExecFrom::Top {
        return Err(sys::errf!(
            "TexCellRepeat can only run in TOP context, got {}",
            ctx.exec_from()
        ));
    }
    let content_ok = ctx.env().address_policy.must_signer(&action.addr);
    content_ok?;
    validate_repeat_bundle(action)?;
    check_repeat_action_caps(&params, action)?;
    check_repeat_dia_get_budget(action, &params)?;
    // Gas (F = kind + addr + sign = 120B, P = cells.size()): asset
    // cells keep the 9× asset tax — `9F + times × 9P`; non-asset
    // cells bill only the extra repetitions, `(times − 1) × P`.
    // Charging up front means an underfunded budget fails before
    // any cell runs (old `TexCellRepeat::execute`).
    let envelope = (field::Uint2::from(TexCellRepeat::KIND).size()
        + action.addr.size()
        + action.sign.size()) as i64;
    let payload = action.cells.size() as i64;
    let times = action.times.uint() as i64;
    let gas = if action.cells.as_list().iter().any(|c| c.is_asset_transfer()) {
        9 * envelope + times * 9 * payload
    } else {
        (times - 1) * payload
    };
    meter.charge(gas)?;
    execute_bundle(
        &action.addr,
        action.cells.as_list(),
        &action.sign,
        action.times.uint() as u64,
        0,
        ctx,
    )
}
