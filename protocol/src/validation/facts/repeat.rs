//! Ledger-independent TEX rules shared by node admission and offline review.
use crate::params::ProtocolParams;
use base::action::RepeatShape;
use sys::Rerr;

/// Check whether repeats are disabled at this height.
pub fn check_tex_repeat_window(
    height: u64,
    params: &ProtocolParams,
    actions_repeat_present: bool,
) -> Rerr {
    if !actions_repeat_present {
        return Ok(());
    }
    if params.tex_repeat_enabled_at(height) {
        return Ok(());
    }
    Err(sys::errf!(
        "TexCellRepeat not enabled at height {height} (refused on [{}, {}))",
        params.tex_repeat_disabled_from_height,
        params.tex_repeat_disabled_until_height
    ))
}

/// Per-action ceilings + tx-wide sums (old `check_tex_repeat_caps`): the
/// expanded-cell cap sums repeat actions only — kind-22 cells are not
/// counted, so historical transactions stay valid after activation.
pub fn check_tex_repeat_caps(params: &ProtocolParams, shapes: &[Option<RepeatShape>]) -> Rerr {
    let mut expanded_actions: usize = 0;
    let mut expanded_cells: usize = 0;
    for shape in shapes {
        let Some(shape) = shape else {
            expanded_actions += 1;
            continue;
        };
        let times = shape.repeats as usize;
        if times > params.tex_repeat_times_max as usize {
            return Err(sys::errf!(
                "TexCellRepeat times {} exceeds max {}",
                times,
                params.tex_repeat_times_max
            ));
        }
        let expanded = times.saturating_mul(shape.cells as usize);
        if expanded > params.tex_repeat_cells_max as usize {
            return Err(sys::errf!(
                "TexCellRepeat expands to {} cell executions per action, exceeding max {}",
                expanded,
                params.tex_repeat_cells_max
            ));
        }
        expanded_actions += times;
        expanded_cells = expanded_cells.saturating_add(expanded);
    }
    check_expanded_action_count(params, expanded_actions)?;
    if expanded_cells > params.tex_repeat_cells_max_per_tx as usize {
        return Err(sys::errf!(
            "tx repeat cells exceed limit {} > {}",
            expanded_cells,
            params.tex_repeat_cells_max_per_tx
        ));
    }
    Ok(())
}

pub(crate) fn check_expanded_action_count(
    params: &ProtocolParams,
    expanded_actions: usize,
) -> Rerr {
    if expanded_actions > params.tx_actions_max as usize {
        return Err(sys::errf!(
            "tx expanded actions exceed limit {} > {}",
            expanded_actions,
            params.tx_actions_max
        ));
    }
    Ok(())
}

/// A `TexCellRepeat` always charges gas (times ≥ 2 bills at least one extra
/// payload), so a type-3 envelope with `gas_max = 0` can never run one
/// (old `check_tex_repeat_gas`).
pub fn check_tex_repeat_gas(
    gas_max_byte: Option<u8>,
    params: &ProtocolParams,
    ty: u8,
    repeat_present: bool,
) -> Rerr {
    if !repeat_present {
        return Ok(());
    }
    let budget = match gas_max_byte {
        Some(byte) => params.effective_tx_gas_budget(byte),
        None => return Err(sys::errf!("tx type {} gas_max must exist", ty)),
    };
    if budget <= 0 {
        return Err(sys::errf!(
            "transaction carrying TexCellRepeat (kind {}) requires gas_max > 0",
            crate::tex::TexCellRepeat::KIND
        ));
    }
    Ok(())
}
