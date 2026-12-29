//! The existence marker is stored at prefix 0x0a. Fee totals live in
//! the aggregate record at 0x01 and use settlement units (u238).

use base::corestate::{total_add_amount_238, total_add_u12, with_base_total, CoreState};
use base::types::{StandardTx, TxProtocol};
use base::Ledger;
use field::{Amount, Hash};
use sys::Ret;

/// Mark the transaction as existing at `height` (§8.6 step 3, old
/// `mark_tx_exist`).
pub(super) fn mark_tx_exist(ledger: &mut dyn Ledger, tx_id: &Hash, height: u64) -> Ret<()> {
    let mut state = CoreState::wrap(ledger.layer());
    state.tx_exist_set(tx_id, &field::BlockHeight::from(height));
    Ok(())
}

/// Read the height a transaction was marked at, if any (old `tx_exist`).
pub(super) fn tx_exist(ledger: &mut dyn Ledger, tx_id: &Hash) -> Ret<Option<u64>> {
    let state = CoreState::wrap(ledger.layer());
    Ok(state.tx_exist(tx_id)?.map(|h| h.uint()))
}

/// Record the fee pay/got totals (§8.6 step 3, old `record_tx_fee_totals`):
/// both sides convert to the u238 settlement unit and accumulate checked.
pub(super) fn record_tx_fee_totals<A: base::ActionConf>(
    ledger: &mut dyn Ledger,
    tx: &StandardTx<A>,
) -> Ret<()> {
    let fee_pay = tx.fee().to_238_u64()? as u128;
    let fee_got = tx.fee_got_view().to_238_u64()? as u128;
    let mut state = CoreState::wrap(ledger.layer());
    with_base_total(&mut state, |total| {
        total_add_u12(
            &mut total.tx_fee_pay_total_238,
            fee_pay,
            "tx_fee_pay_total_238",
        )?;
        total_add_u12(
            &mut total.tx_fee_got_total_238,
            fee_got,
            "tx_fee_got_total_238",
        )
    })
}

/// Legacy extra9 discount books as a burn total for non-type-3 (old
/// `record_legacy_extra9_burn`): burn = fee − fee_got.
pub(super) fn record_legacy_extra9_burn(
    ledger: &mut dyn Ledger,
    fee: &Amount,
    fee_got: &Amount,
) -> Ret<()> {
    let burn = fee.sub_exact(fee_got)?;
    if !burn.is_positive() {
        return Ok(());
    }
    base::corestate::HacReconciliation::record_protocol_burn(ledger.layer(), &burn)?;
    let mut state = CoreState::wrap(ledger.layer());
    with_base_total(&mut state, |total| {
        total_add_amount_238(
            &mut total.tx_fee_burn90_238,
            &burn,
            "legacy_tx_extra9_burn_238",
        )
    })?;
    if ledger.receipt_features().any(crate::receipt::BURN) {
        let owner = ledger.env().tx.main;
        ledger.record_event(
            crate::receipt::EventData::Burn {
                owner,
                asset: base::TransferAsset::Hac(burn),
                kind: crate::receipt::BURN_LEGACY_FEE_KIND,
            }
            .into(),
        );
    }
    Ok(())
}

/// Bookkeeping read for tests/engines: the u238 totals of the old
/// `BaseTotal` record (pay, got, legacy extra9 burn, gas burn).
pub fn totals_of(ledger: &mut dyn Ledger) -> Ret<[u128; 4]> {
    let state = CoreState::wrap(ledger.layer());
    let total = state.get_base_total()?;
    Ok([
        total.tx_fee_pay_total_238.uint(),
        total.tx_fee_got_total_238.uint(),
        total.tx_fee_burn90_238.uint(),
        total.ast_vm_gas_burn_238.uint(),
    ])
}

/// Read the tx-existence record (used by engines and tests).
pub fn tx_height_of(ledger: &mut dyn Ledger, tx_id: &Hash) -> Ret<Option<u64>> {
    tx_exist(ledger, tx_id)
}
