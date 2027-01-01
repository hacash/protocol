//! Execute a standard transaction. All entry points converge on execute_standard_inner
//! for the ordered checks, accounting and settlement.

use super::accounting::{mark_tx_exist, record_legacy_extra9_burn, record_tx_fee_totals, tx_exist};
use super::actions::execute_actions;
use super::admission::check_execution_caps;
use super::gas::gas_refund_on;

use base::action::ActionDispatch;
use base::corestate::hac_sub;
use base::exec_session::ExecSession;

use base::tx_view::ExecMode;
use base::types::{SealedStandardTx, StandardTx, TxProtocol, TxSign, TX_TYPE_3};
use field::{Amount, Encode as _};
use sys::Rerr;

use crate::facts;
use crate::params::ProtocolParams;

use super::{precheck_tx, tx_gas_initialize, RejectDuplicateTxs, TxRuleContext, TxRules};

/// The §8.6 flow over a standard transaction (old
/// `impl TransactionExecute for StdTransaction`). Step order per spec:
/// precheck → prepare → accounting → type-3 gas init → action loop →
/// type-3 close (extension finalization, then refund) → fee deduct (+ legacy
/// extra9 burn for non-type-3).
///
/// Uses ordinary transaction uniqueness. The configured engine calls
/// [`execute_sealed_standard_with_rules`] with its configured rules and block position.
///
pub fn execute_standard<A: ActionDispatch>(
    tx: &StandardTx<A>,
    session: &mut ExecSession<'_, A::TxExt>,
) -> Rerr {
    execute_standard_with_rules(tx, session, &RejectDuplicateTxs, None)
}

/// Execute a standard transaction using the chain's configured rules.
pub fn execute_standard_with_rules<A: ActionDispatch>(
    tx: &StandardTx<A>,
    session: &mut ExecSession<'_, A::TxExt>,
    rules: &dyn TxRules,
    tx_index: Option<usize>,
) -> Rerr {
    execute_standard_inner(StandardTxInput::Bare(tx), session, rules, tx_index, false)
}

/// Execute a sealed standard transaction using the chain's rules and the package's digests.
pub fn execute_sealed_standard_with_rules<A: ActionDispatch>(
    tx: SealedStandardTx<'_, A>,
    session: &mut ExecSession<'_, A::TxExt>,
    rules: &dyn TxRules,
    tx_index: Option<usize>,
) -> Rerr {
    execute_standard_inner(StandardTxInput::Sealed(tx), session, rules, tx_index, false)
}

/// Execute a pre-authorized canonical body. Only admission is bypassed:
/// action semantics (including contract-visible signature data), fees,
/// duplicate markers and accounting still execute.
pub fn execute_trusted_standard<A: ActionDispatch>(
    tx: SealedStandardTx<'_, A>,
    session: &mut ExecSession<'_, A::TxExt>,
) -> Rerr {
    execute_standard_inner(
        StandardTxInput::Sealed(tx),
        session,
        &RejectDuplicateTxs,
        None,
        true,
    )
}

enum StandardTxInput<'a, A> {
    Bare(&'a StandardTx<A>),
    Sealed(SealedStandardTx<'a, A>),
}

fn execute_standard_inner<A: ActionDispatch>(
    input: StandardTxInput<'_, A>,
    session: &mut ExecSession<'_, A::TxExt>,
    rules: &dyn TxRules,
    tx_index: Option<usize>,
    trusted_body: bool,
) -> Rerr {
    // Only an enclosing AST may recover a rejection. No such scope remains
    // at the transaction boundary, including finalization and trusted replay.
    execute_standard_steps(input, session, rules, tx_index, trusted_body)
        .map_err(sys::Error::into_fault)
}

fn execute_standard_steps<A: ActionDispatch>(
    input: StandardTxInput<'_, A>,
    session: &mut ExecSession<'_, A::TxExt>,
    rules: &dyn TxRules,
    tx_index: Option<usize>,
    trusted_body: bool,
) -> Rerr {
    let tx = match &input {
        StandardTxInput::Bare(tx) => tx,
        StandardTxInput::Sealed(view) => view.tx(),
    };
    let params = session.ledger().params().get_shared::<ProtocolParams>()?;
    let env = session.ledger().env();
    let policy = &env.address_policy;
    let height = env.height;
    let is_type3 = tx.ty() == TX_TYPE_3;
    let fast_sync = env.mode == ExecMode::Sync;

    // ---- §8.6 step 1: precheck.
    if !trusted_body || !fast_sync {
        precheck_tx(tx, &params, env)?;
    } else {
        check_execution_caps(tx, &params, env)?;
    }

    // ---- §8.6 step 2: prepare (skipped under fast sync).
    let tx_id = match &input {
        StandardTxInput::Bare(_) => tx.id(),
        StandardTxInput::Sealed(view) => view.id(),
    };
    let main = tx.main();
    let fee = tx.fee();

    if !fast_sync {
        if let Some(note) = facts::main_address_findings(main, &policy)
            .into_iter()
            .next()
        {
            return Err(sys::errf!("{}", note));
        }
        if let Some(note) = facts::addr_version_findings(tx.address_slice(), &env.address_policy)
            .into_iter()
            .next()
        {
            return Err(sys::errf!("{}", note));
        }
        if let Some(note) = facts::fee_size_finding(&params, fee.size(), height) {
            return Err(sys::errf!("{}", note));
        }
        if let Some(note) = facts::type1_deprecated_finding(&params, tx.ty(), height) {
            return Err(sys::errf!("{}", note));
        }
        match &input {
            StandardTxInput::Bare(_) => tx.verify_signature(&policy),
            StandardTxInput::Sealed(view) => view.verify_signature(&policy),
        }?;
        let context = TxRuleContext {
            chain_id: env.chain_id,
            block_hash: env.block_hash,
            height,
            tx_index,
        };
        if let Some(seen_height) = tx_exist(session.ledger_mut(), &tx_id)? {
            if !rules.allow_duplicate(&context, &tx_id, seen_height) {
                return Err(sys::errf!(
                    "tx {} already exists in height {}",
                    sys::ToHex::to_hex(tx_id.as_ref()),
                    seen_height
                ));
            }
        }
    }

    // The non-type-3 AST rejection is a prepare-stage fact of the old flow
    // (exec/tx.rs:297-302); fast sync skips it with the rest of prepare.
    if !fast_sync && !is_type3 && tx.actions().iter().any(|a| a.nested().is_some()) {
        return Err(sys::errf!(
            "tx type {} cannot include AST control-flow actions; requires at least type 3",
            tx.ty()
        ));
    }
    if !fast_sync {
        if let Some(note) = facts::ano_mark_finding(tx.ty(), tx.ano_mark_byte().unwrap_or(0)) {
            return Err(sys::errf!("{}", note));
        }
        if let Some(note) = facts::gas_max_finding(&params, tx.ty(), tx.gas_max_byte().unwrap_or(0))
        {
            return Err(sys::errf!("{}", note));
        }
    }

    // ---- §8.6 step 3: accounting.
    mark_tx_exist(session.ledger_mut(), &tx_id, height)?;
    record_tx_fee_totals(session.ledger_mut(), tx)?;

    // ---- §8.6 step 4: type-3 gas init (escrow the max burn).
    let mut escrow = Amount::zero();
    let mut gas_initialized = false;
    if is_type3 {
        if let Some(e) = tx_gas_initialize(session, tx, &params)? {
            escrow = e;
            gas_initialized = true;
        }
    }

    // ---- §8.6 step 5: the action loop (TEX segment settles once).
    execute_actions(session, tx, &params, is_type3)?;

    // ---- §8.6 step 6: type-3 close — extension finalization, then the
    // refund of the unused escrow (burn stays booked).
    if is_type3 {
        session.after_actions()?;
        if gas_initialized {
            gas_refund_on(session, &params, tx, escrow)?;
        }
    }

    // ---- §8.6 step 7: fee deduct from main (+ the legacy extra9 burn
    // record for non-type-3: fee − fee_got as a burn total).
    hac_sub(session.ledger_mut().layer(), &main, fee)?;
    if !is_type3 {
        record_legacy_extra9_burn(session.ledger_mut(), fee, &tx.fee_got_view())?;
    }
    let features = session.ledger().receipt_features();
    if features.any(crate::receipt::FEE) {
        session.ledger_mut().record_event(
            crate::receipt::EventData::Fee {
                payer: main,
                paid: fee.clone(),
                received: tx.fee_got(),
            }
            .into(),
        );
    }
    Ok(())
}
