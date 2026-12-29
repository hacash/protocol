//! Dispatch top-level actions and settle each transaction's contiguous TEX segment.

use super::admission::TexRepeats;
use crate::level::TEX_SEGMENT_KINDS;
use crate::params::ProtocolParams;
use base::action::ActionDispatch;
use base::exec_session::ExecSession;
use base::types::{StandardTx, TxProtocol};
use sys::Rerr;

/// Run top-level actions in order. Settle a TEX segment at the first
/// non-TEX action or at the end of the list. A second segment is invalid.
/// Dispatch includes admission and account callbacks. Charge the type-3 surcharge
/// only after successful execution.
pub(super) fn execute_actions<A: ActionDispatch>(
    session: &mut ExecSession<'_, A::TxExt>,
    tx: &StandardTx<A>,
    params: &ProtocolParams,
    is_type3: bool,
) -> Rerr {
    let actions = tx.actions();
    let addrs = tx.address_slice();
    // Mandatory even in fast sync, where precheck stops early.
    TexRepeats::collect(actions).check(tx, params, session.ledger().env())?;

    let mut in_tex = false;
    let mut settled = false;
    for (index, act) in actions.iter().enumerate() {
        let kind = act.kind();
        let is_tex = TEX_SEGMENT_KINDS.contains(&kind);
        if in_tex && !is_tex {
            crate::tex::exec::do_settlement(session.ledger_mut())?;
            in_tex = false;
            settled = true;
        }
        if is_tex && settled {
            return Err(sys::errf!(
                "tex settlement can only run once per transaction"
            ));
        }
        if is_tex {
            in_tex = true;
        }
        let collect = !session.ledger().receipt_features().is_empty();
        if collect {
            session.ledger_mut().push_action_path(index as u32);
        }
        let result = base::action_runtime::top(session, act, addrs);
        if collect {
            session.ledger_mut().pop_action_path();
        }
        let out = result?;
        // Only type 3 pays the extra9 surcharge, after a successful action.
        if is_type3 {
            if let Some(gas) = base::action_runtime::extra_gas(act, out.gas) {
                session.gas().charge(i64::from(gas))?;
            }
        }
    }
    // The segment runs through the last action, so the loop never saw a
    // non-TEX boundary. A segment already closed, or a transaction with no
    // TEX, does not settle here.
    if in_tex {
        crate::tex::exec::do_settlement(session.ledger_mut())?;
    }
    Ok(())
}
