//! Restore the previous execution origin on every return path, including faults.

use crate::{ExecFrom, Ledger};

/// RAII guard setting [`ExecFrom`] on a ledger for a scope, restoring the
/// previous value on drop (old `ExecFromGuard`). Check 5 of the admission
/// sequence: the guard is entered after checks 1–4 pass and dropped after
/// the execute, so the restore happens even when the execute returns `Err`.
pub struct ExecFromGuard<'a> {
    ctx: &'a mut dyn Ledger,
    prev: ExecFrom,
}

impl<'a> ExecFromGuard<'a> {
    /// Save the current origin, then set `from` (spec §8.2 check 5).
    pub fn enter(ctx: &'a mut dyn Ledger, from: ExecFrom) -> Self {
        let prev = ctx.exec_from();
        ctx.set_exec_from(from);
        ExecFromGuard { ctx, prev }
    }

    /// The guarded ledger.
    pub fn ctx(&mut self) -> &mut dyn Ledger {
        self.ctx
    }
}

impl Drop for ExecFromGuard<'_> {
    fn drop(&mut self) {
        self.ctx.set_exec_from(self.prev);
    }
}

/// Run `f` with the execution origin overridden, restoring the previous
/// origin afterwards (old `with_exec_from`). Errors propagate; the restore
/// is unconditional.
pub fn with_exec_from<R>(
    ctx: &mut dyn Ledger,
    from: ExecFrom,
    f: impl FnOnce(&mut dyn Ledger) -> R,
) -> R {
    let mut guard = ExecFromGuard::enter(ctx, from);
    f(guard.ctx())
}
