//! AST runtime (spec §8.5), ported from old protocol/src/exec/action/ast.rs:
//! the select validation with the old error strings, and THE generic
//! callback runner `run_ast_select` — the leaf enum's `run_ast` supplies the
//! per-child closure (admission + execution + extra9 settlement inside the
//! child chunk), protocol owns the boundaries (snapshot pre-charge, chunk,
//! revert law, exe_min/exe_max accounting).
//!
//! The baseline_types! macro emits the same semantics inline for the leaf
//! enum (see CTc7 seam notes); this module is the single protocol-owned
//! copy that generic code and the tests exercise.

use base::exec_session::ExecSession;
use sys::{Ret, Rerr};

/// Select validation, old strings verbatim (old `validate_ast_select`).
/// Called with `(min, max, child count, tx_actions_max)`; a violation is a
/// FAULT (the whole transaction fails), matching the old `errf!`.
pub fn validate_ast_select(min: usize, max: usize, num: usize, max_actions: usize) -> Rerr {
    if min > max {
        return Err(sys::errf!("action ast select max cannot be less than min"));
    }
    if max > num {
        return Err(sys::errf!("action ast select max cannot exceed list num"));
    }
    if num > max_actions {
        return Err(sys::errf!("action ast select num cannot exceed {}", max_actions));
    }
    Ok(())
}

/// Charge the per-child snapshot fee BEFORE the child runs (spec §8.5 step
/// 1; old `run_ast_child`'s `gas_charge(ast_snapshot_try_gas)`).
pub fn charge_ast_snapshot_gas(session: &mut ExecSession<'_, '_>, snapshot_gas: i64) -> Rerr {
    session.ledger_mut().gas().charge(snapshot_gas)
}

/// The generic AstSelect runner (old `AstSelect::execute` body with the
/// child run delegated to `run_child`):
///
/// - `exe_min ≤ exe_max ≤ children ≤ tx_actions_max` is validated first
///   (fault on violation);
/// - children run in order through `run_child`, stopping once `exe_max`
///   successes are in; a REVERT skips the child (state chunk discarded by
///   the session's run_ast law), any other error fails the whole
///   transaction;
/// - fewer than `exe_min` successes reverts the container;
/// - the return is the last successful child's `ret` bytes (container gas
///   is 0 — the caller settles the container itself).
pub fn run_ast_select<E, C>(
    session: &mut ExecSession<'_, '_>,
    exe_min: u8,
    exe_max: u8,
    children: &[C],
    tx_actions_max: usize,
    mut run_child: impl FnMut(&mut ExecSession<'_, '_>, &C) -> Ret<E>,
) -> Ret<Vec<u8>>
where
    E: AsRef<[u8]>,
{
    let min = exe_min as usize;
    let max = exe_max as usize;
    let num = children.len();
    validate_ast_select(min, max, num, tx_actions_max)?;
    let mut ok = 0usize;
    let mut last: Vec<u8> = Vec::new();
    for child in children {
        if ok >= max {
            break;
        }
        match run_child(session, child) {
            Ok(out) => {
                ok += 1;
                last = out.as_ref().to_vec();
            }
            Err(e) if e.is_revert() => {}
            Err(e) => return Err(e),
        }
    }
    if ok < min {
        return Err(sys::revertf!(
            "action ast select must succeed at least {} but only {}",
            min,
            ok
        ));
    }
    Ok(last)
}

/// The AstIf runner (old `AstIf::execute` body): run the condition select
/// through `run_select` (revert = false), then the chosen branch, returning
/// its ret bytes. A branch failure propagates (the whole transaction
/// fails).
pub fn run_ast_if<C>(
    session: &mut ExecSession<'_, '_>,
    cond: &C,
    br_if: &C,
    br_else: &C,
    run_select: impl Fn(&mut ExecSession<'_, '_>, &C) -> Ret<Vec<u8>>,
) -> Ret<Vec<u8>> {
    let cond_ok = match run_select(session, cond) {
        Ok(_) => true,
        Err(e) if e.is_revert() => false,
        Err(e) => return Err(e),
    };
    let branch = if cond_ok { br_if } else { br_else };
    run_select(session, branch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::context::TestContext;
    use sys::codes;

    /// The validation triples (old strings).
    #[test]
    fn validate_ast_select_rules() {
        assert!(validate_ast_select(1, 3, 5, 200).is_ok());
        let e = validate_ast_select(4, 3, 5, 200).unwrap_err();
        assert_eq!(e.msg, "action ast select max cannot be less than min");
        let e = validate_ast_select(1, 6, 5, 200).unwrap_err();
        assert_eq!(e.msg, "action ast select max cannot exceed list num");
        let e = validate_ast_select(1, 5, 201, 200).unwrap_err();
        assert_eq!(e.msg, "action ast select num cannot exceed 200");
    }

    /// Select semantics against a real session: reverts skip, other errors
    /// propagate, exe_min shortfall reverts, ret is the last success.
    #[test]
    fn run_ast_select_semantics() {
        use base::tx_view::GasMeter;

        let mut ctx = TestContext::new();
        ctx.gas = GasMeter::new(10_000);

        // Child plan: index 0 ok, 1 revert, 2 ok, 3 FAULT, 4 ok.
        let plan = [0u8, 1, 2, 3, 4];
        let run = |session: &mut ExecSession<'_, '_>, child: &u8| -> Ret<Vec<u8>> {
            charge_ast_snapshot_gas(session, 1)?;
            session.run_ast(|_s| match *child {
                1 => Err(sys::Error::revert("child revert")),
                3 => Err(sys::errc(codes::LEDGER_RULE, "hard failure")),
                other => Ok(vec![other]),
            })
        };

        // exe 1..3: revert skipped, ok at 2 successes (capped at max=3 but
        // only 2 non-revert before the fault).
        let mut ctx = TestContext::new();
        ctx.gas = GasMeter::new(10_000);
        {
            let mut session = ctx.session();
            let ret = run_ast_select(&mut session, 1, 3, &plan[..3], 200, run).unwrap();
            assert_eq!(ret, vec![2u8], "last successful child's ret wins");
        }

        // exe_min shortfall reverts.
        let mut ctx = TestContext::new();
        ctx.gas = GasMeter::new(10_000);
        {
            let mut session = ctx.session();
            let e = run_ast_select(&mut session, 3, 3, &plan[..3], 200, run).unwrap_err();
            assert!(e.is_revert());
            assert!(
                e.msg.contains("must succeed at least 3 but only 2"),
                "{}",
                e.msg
            );
        }

        // A non-revert child error propagates (whole tx fails).
        let mut ctx = TestContext::new();
        ctx.gas = GasMeter::new(10_000);
        {
            let mut session = ctx.session();
            let e = run_ast_select(&mut session, 1, 4, &plan, 200, run).unwrap_err();
            assert!(!e.is_revert());
            assert_eq!(e.msg, "hard failure");
        }

        // Snapshot gas charged per attempted child (4 attempts above: 3 runs
        // + the faulting one), so the meter saw the pre-charges.
        assert_eq!(ctx.gas().used(), 4, "one snapshot charge per attempted child");
    }

    /// AstIf: revert of the condition selects the else branch. The runner
    /// re-runs `run_select` on the CHOSEN branch, so the closure distinguishes
    /// the condition probe (`false` reverts -> the revert-as-false law) from
    /// the branch executions (both succeed with their own ret).
    #[test]
    fn run_ast_if_branch_selection() {
        use base::tx_view::GasMeter;

        // 0 = condition probe (reverts), 1 = if branch, 2 = else branch.
        let mut ctx = TestContext::new();
        ctx.gas = GasMeter::new(10_000);
        {
            let mut session = ctx.session();
            let run_select = |session: &mut ExecSession<'_, '_>, which: &u8| -> Ret<Vec<u8>> {
                charge_ast_snapshot_gas(session, 1)?;
                session.run_ast(|_s| match *which {
                    0 => Err(sys::Error::revert("cond false")),
                    1 => Ok(vec![1]),
                    other => Ok(vec![other]),
                })
            };
            // The condition probe reverts -> treated as false -> else branch runs.
            let ret = run_ast_if(&mut session, &0u8, &1u8, &2u8, run_select).unwrap();
            assert_eq!(ret, vec![2], "reverted condition takes the else branch");

            // A non-revert condition result takes the if branch.
            let ret = run_ast_if(&mut session, &1u8, &1u8, &2u8, run_select).unwrap();
            assert_eq!(ret, vec![1], "true condition takes the if branch");
        }
    }
}
