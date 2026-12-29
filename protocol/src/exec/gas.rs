//! Price the maximum burn in u232, debit the escrow in u238, then refund
//! the unused part. The meter itself is owned by base::GasMeter.

use base::corestate::{hac_add, hac_sub, total_add_u12, with_base_total, CoreState};
use base::exec_session::ExecSession;
use base::ledger::Ledger;
use field::Amount;
use sys::Ret;

use crate::params::{calc_burn_amount_238, ProtocolParams, FEE_PRICING_UNIT};

/// Gas unit price of one transaction: `purity_fee = max(raw_fee, floor ×
/// purity_size)`, all figures in the u232 pricing unit (old `GasPrice`).
#[derive(Clone, Copy)]
struct GasPrice {
    purity_fee: i128,
    purity_size: i128,
}

impl GasPrice {
    /// Pure core (old `GasPrice::from_parts`).
    fn from_parts(raw_fee: u128, purity_size: u128, floor: u128) -> Ret<Self> {
        let floor_fee = floor
            .checked_mul(purity_size)
            .ok_or_else(|| sys::Error::fault("tx gas price invalid"))?;
        let purity_fee = raw_fee.max(floor_fee);
        if purity_fee > i128::MAX as u128 || purity_size > i128::MAX as u128 {
            return Err(sys::errf!("tx gas price invalid"));
        }
        let purity_fee = purity_fee as i128;
        let purity_size = purity_size as i128;
        if purity_fee <= 0 || purity_size <= 0 {
            return Err(sys::errf!("tx gas price invalid"));
        }
        Ok(GasPrice {
            purity_fee,
            purity_size,
        })
    }

    /// Price from the ledger surface (old `GasPrice::from_context`): the
    /// declared fee reads directly in the pricing unit (a fee mantissa
    /// below 238 is preserved, not truncated), the size is the billing
    /// size, the floor comes from the caller-passed params at the env
    /// height.
    fn from_ledger<T: base::types::TxProtocol>(
        ledger: &dyn Ledger,
        params: &ProtocolParams,
        tx: &T,
    ) -> Ret<Self> {
        let raw_fee = tx
            .fee_got()
            .to_unit_u128(FEE_PRICING_UNIT)
            .map_err(|e| sys::Error::fault(format!("tx gas price invalid: {}", e)))?;
        let purity_size = tx.billing_size(&ledger.env().address_policy)? as u128;
        let floor = params.floor_fee_purity_at(ledger.env().height) as u128;
        Self::from_parts(raw_fee, purity_size, floor)
    }
}

/// Max burn of `budget` gas units under `price` (u238, ceiled).
fn burn_of(cost: i64, price: &GasPrice) -> Ret<Amount> {
    calc_burn_amount_238(cost, price.purity_fee, price.purity_size)
}

/// §8.6 step 4 — type-3 gas init (old `tx_gas_initialize` +
/// `gas_initialize_on`). Returns `Ok(None)` when the budget is 0 (skip),
/// `Ok(Some(escrow))` with the debited max burn otherwise.
pub fn tx_gas_initialize<T: base::types::TxProtocol>(
    session: &mut ExecSession<'_, impl base::TxExtension>,
    tx: &T,
    params: &ProtocolParams,
) -> Ret<Option<Amount>> {
    let txty = tx.ty();
    let Some(gas_max_byte) = tx.gas_max_byte() else {
        return Err(sys::errf!("tx type {} gas_max must exist", txty));
    };
    let budget = params.effective_tx_gas_budget(gas_max_byte);
    if budget <= 0 {
        return Ok(None);
    }
    let price = GasPrice::from_ledger(session.ledger(), params, tx)?;
    let max_burn_amt = burn_of(budget, &price)?;
    let main = session.ledger().env().tx.main;
    hac_sub(session.ledger_mut().layer(), &main, &max_burn_amt)?;
    session.initialize_gas(budget)?;
    Ok(Some(max_burn_amt))
}

/// §8.6 step 6 refund half (old `gas_refund_on`): settle the meter, credit
/// the unused escrow back to main, book the used burn into the
/// `ast_vm_gas_burn_238` accumulator analogue. `escrow` is the amount the
/// init step debited.
pub(super) fn gas_refund_on<T: base::types::TxProtocol>(
    session: &mut ExecSession<'_, impl base::TxExtension>,
    params: &ProtocolParams,
    tx: &T,
    escrow: Amount,
) -> Ret<()> {
    let price = GasPrice::from_ledger(session.ledger(), params, tx)?;
    let used_net = session.settle_gas()?;
    let used_charge = if used_net <= 0 {
        Amount::zero()
    } else {
        burn_of(used_net, &price)?
    };
    let refund = escrow.sub_mode_u128(&used_charge)?;
    if refund.is_positive() {
        let main = session.ledger().env().tx.main;
        hac_add(session.ledger_mut().layer(), &main, &refund)?;
    }
    if used_charge.is_positive() {
        base::corestate::HacReconciliation::record_protocol_burn(
            session.ledger_mut().layer(),
            &used_charge,
        )?;
        let used_238 = used_charge.to_238_u64()? as u128;
        if used_238 != 0 {
            let mut state = CoreState::wrap(session.ledger_mut().layer());
            with_base_total(&mut state, |total| {
                total_add_u12(
                    &mut total.ast_vm_gas_burn_238,
                    used_238,
                    "ast_vm_gas_burn_238",
                )
            })?;
        }
    }
    let features = session.ledger().receipt_features();
    if features.any(crate::receipt::BURN) && used_charge.is_positive() {
        let owner = session.ledger().env().tx.main;
        session.ledger_mut().record_event(
            crate::receipt::EventData::Burn {
                owner,
                asset: base::TransferAsset::Hac(used_charge.clone()),
                kind: crate::receipt::BURN_GAS_FEE_KIND,
            }
            .into(),
        );
    }
    if features.any(crate::receipt::GAS_FEE) {
        let payer = session.ledger().env().tx.main;
        session.ledger_mut().record_event(
            crate::receipt::EventData::GasFee {
                payer,
                escrow,
                refund,
                burned: used_charge,
            }
            .into(),
        );
    }
    Ok(())
}
