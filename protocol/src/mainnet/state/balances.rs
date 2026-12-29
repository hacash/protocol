//! Apply mint balance changes and account for burned HAC.

use super::{core_hac_add, core_sat_add, MintState, MintTotal};
use base::corestate::CoreState;
use base::state::StateLayer;
use field::{Address, Balance, DiamondNumber, Satoshi};
use sys::Ret;

/// Convenience: write a balance record carrying ONLY the `hacash` segment
/// (genesis rows and test setups; the consensus paths use
/// [`balance_hac_add`] and `base::corestate::hac_sub`).
pub fn balance_hac_set(layer: &mut dyn StateLayer, addr: &Address, hac: &field::Amount) {
    CoreState::wrap(layer).balance_set(
        addr,
        &Balance {
            hacash: hac.clone(),
            ..Default::default()
        },
    );
}

/// Credit HAC (old `hac_add` balance leg): a positive amount onto the
/// composite record's `hacash` segment; a blackhole credit engulfs the
/// record and records the burn. Thin delegation to
/// `base::corestate::hac_add` (the shared implementation; identical bytes
/// and error classes).
pub fn balance_hac_add(state: &mut MintState, addr: &Address, amt: &field::Amount) -> Ret<()> {
    core_hac_add(&mut *state.0, addr, amt).map(|_| ())
}

/// Credit satoshi (old `sat_add` balance leg): a non-zero amount onto the
/// composite record's `satoshi` segment; a blackhole credit engulfs the
/// record and records the burn. Thin delegation to `base::corestate::sat_add`.
pub fn balance_sat_add(state: &mut MintState, addr: &Address, sat: &Satoshi) -> Ret<()> {
    core_sat_add(&mut *state.0, addr, sat).map(|_| ())
}

/// Credit diamonds to the count segment (old `hacd_add` balance leg); a
/// blackhole credit engulfs the record and records the burn count. Thin
/// delegation to `base::corestate::hacd_add`.
pub fn balance_hacd_add(state: &mut MintState, addr: &Address, hacd: &DiamondNumber) -> Ret<()> {
    base::corestate::hacd_add(&mut *state.0, addr, hacd).map(|_| ())
}

/// Load, mutate, store the mint totals (old `with_mint_total`).
pub fn with_mint_total<R>(
    state: &mut MintState,
    apply: impl FnOnce(&mut MintTotal) -> Ret<R>,
) -> Ret<R> {
    let mut total = state.read().get_mint_total()?;
    let result = apply(&mut total)?;
    state.set_mint_total(&total);
    Ok(result)
}

/// Debit HAC from an address through the executing ledger (old
/// `base::hac_sub`): the amount must be positive and sufficient; an
/// insufficient balance is a REVERT (old `revertf!` semantics — an
/// `AstSelect` may skip the candidate). Writes the composite record at
/// `0x0B ‖ address` (BYTE-EXACT mainnet layout).
#[cfg(feature = "execute")]
pub(crate) fn hac_sub(
    ctx: &mut dyn base::ledger::Ledger,
    addr: &field::Address,
    amt: &field::Amount,
) -> Ret<()> {
    base::corestate::hac_sub(ctx.layer(), addr, amt).map(|_| ())
}
