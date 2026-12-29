//! Shared execution policy for generated action sets. The generated enum
//! dispatches to the concrete action. Admission, metering and AST control
//! flow stay here so every chain uses the same transaction semantics.

use crate::action::{ActOut, ActionConf, ActionDispatch, ExecFrom};
use crate::exec_session::{ExecSession, TxExtension};
use crate::ledger::Ledger;
use crate::runtime::Dispatcher;
use field::Address;
use sys::{Error, ErrorKind, Ret};

fn run<A: ActionDispatch>(
    session: &mut ExecSession<'_, A::TxExt>,
    action: &A,
    from: ExecFrom,
    signers: &[Address],
) -> Ret<ActOut> {
    Dispatcher::admit(
        session.ledger_mut(),
        action.scope(),
        action.min_tx_type(),
        action.required_flags(),
        signers,
        from,
    )?;
    let prev = session.ledger().exec_from();
    session.ledger_mut().set_exec_from(from);
    let result = action.dispatch(session);
    session.ledger_mut().set_exec_from(prev);
    let mut out = result?;
    if let Some(op) = out.op.take() {
        let (ledger, gas, ext) = session.split();
        ext.on_account_op(ledger, gas, &op)?;
    }
    Ok(out)
}

/// Run a top-level action and its account callback. The transaction settles extra gas.
pub fn top<A: ActionDispatch>(
    session: &mut ExecSession<'_, A::TxExt>,
    action: &A,
    addrs: &[Address],
) -> Ret<ActOut> {
    run(session, action, ExecFrom::Top, &action.req_sign(addrs)?)
}

/// The surcharge is computed after execution. Only the caller decides when to charge it.
pub fn extra_gas(action: &impl ActionConf, gas: u32) -> Option<u32> {
    action.extra9().then(|| gas.saturating_mul(9))
}

/// Host calls return the additional burn to the interpreter.
pub fn host<A: ActionConf>(
    ctx: &mut dyn Ledger,
    action: &A,
    execute: impl FnOnce(&A, &mut dyn Ledger) -> Ret<ActOut>,
) -> Ret<ActOut> {
    let signers = action.req_sign(&ctx.env().tx.addrs)?;
    let mut out = Dispatcher::with_admission(
        ctx,
        action.scope(),
        action.min_tx_type(),
        action.required_flags(),
        &signers,
        ExecFrom::Call,
        |ledger| execute(action, ledger),
    )?;
    out.gas = extra_gas(action, out.gas).unwrap_or(0);
    Ok(out)
}

/// Already inside an AST rollback boundary. Extra gas belongs to this child.
pub fn ast<A: ActionDispatch>(session: &mut ExecSession<'_, A::TxExt>, action: &A) -> Ret<ActOut> {
    let signers = action.req_sign(&session.ledger().env().tx.addrs)?;
    let out = run(session, action, ExecFrom::Ast, &signers)?;
    if let Some(gas) = extra_gas(action, out.gas) {
        session.gas().charge(i64::from(gas))?;
    }
    Ok(out)
}

fn child<A: ActionDispatch>(
    session: &mut ExecSession<'_, A::TxExt>,
    action: &A,
    snapshot_gas: i64,
    index: u32,
) -> Ret<ActOut> {
    session.gas().charge(snapshot_gas)?;
    let collect = !session.ledger().receipt_features().is_empty();
    if collect {
        session.ledger_mut().push_action_path(index);
    }
    let result = session.run_ast(|s| ast(s, action));
    if collect {
        session.ledger_mut().pop_action_path();
    }
    result
}

fn output(ret: Vec<u8>) -> ActOut {
    ActOut {
        gas: 0,
        ret,
        op: None,
    }
}

/// Skip only reverts. Any other failure aborts the enclosing transaction.
pub fn select<A: ActionDispatch>(
    session: &mut ExecSession<'_, A::TxExt>,
    actions: &[A],
    min: u8,
    max: u8,
    limit: usize,
    snapshot_gas: i64,
) -> Ret<ActOut> {
    let (min, max) = (usize::from(min), usize::from(max));
    if min > max {
        return Err(Error::new(
            ErrorKind::Fault,
            "action ast select max cannot be less than min",
        ));
    }
    if max > actions.len() {
        return Err(Error::new(
            ErrorKind::Fault,
            "action ast select max cannot exceed list num",
        ));
    }
    if actions.len() > limit {
        return Err(Error::new(
            ErrorKind::Fault,
            format!("action ast select num cannot exceed {limit}"),
        ));
    }
    let mut ok = 0;
    let mut last = Vec::new();
    let collect = session.ledger().receipt_features().any(crate::receipt::AST);
    let mut selected = if collect {
        vec![0u8; actions.len().div_ceil(8)]
    } else {
        Vec::new()
    };
    for (index, action) in actions.iter().enumerate() {
        if ok == max {
            break;
        }
        match child(session, action, snapshot_gas, index as u32) {
            Ok(out) => {
                ok += 1;
                if collect {
                    selected[index / 8] |= 1 << (index % 8);
                }
                last = out.ret;
            }
            Err(e) if e.is_revert() => {}
            Err(e) => return Err(e),
        }
    }
    if ok < min {
        return Err(Error::new(
            ErrorKind::Revert,
            format!("action ast select must succeed at least {min} but only {ok}"),
        ));
    }
    if collect {
        session.ledger_mut().record_event(
            crate::receipt::CoreEvent::AstSelect {
                count: actions.len() as u32,
                selected,
            }
            .into(),
        );
    }
    Ok(output(last))
}

/// Borrow the selected branch directly. Wrapping it in a new enum would
/// clone every nested action before running the condition and branch.
pub fn branch<A: ActionDispatch>(
    session: &mut ExecSession<'_, A::TxExt>,
    cond: &A,
    yes: &A,
    no: &A,
    snapshot_gas: i64,
) -> Ret<ActOut> {
    let condition = match child(session, cond, snapshot_gas, 0) {
        Ok(_) => true,
        Err(e) if e.is_revert() => false,
        Err(e) => return Err(e),
    };
    let (taken, index) = if condition { (yes, 1) } else { (no, 2) };
    let ret = child(session, taken, snapshot_gas, index)?.ret;
    if session.ledger().receipt_features().any(crate::receipt::AST) {
        session
            .ledger_mut()
            .record_event(crate::receipt::CoreEvent::AstIf { condition }.into());
    }
    Ok(output(ret))
}
