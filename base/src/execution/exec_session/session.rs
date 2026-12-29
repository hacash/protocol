use super::{Gas, TxExtension};
use crate::{GasMeter, Ledger};
use sys::{ErrorKind, Rerr, Ret};

/// Short-lived scheduler view. Business actions receive no extension type.
pub struct ExecSession<'a, E: TxExtension> {
    ledger: &'a mut dyn Ledger,
    meter: &'a mut GasMeter,
    ext: &'a mut E,
}

impl<'a, E: TxExtension> ExecSession<'a, E> {
    pub fn new(ledger: &'a mut dyn Ledger, meter: &'a mut GasMeter, ext: &'a mut E) -> Self {
        Self { ledger, meter, ext }
    }

    pub fn ledger(&self) -> &dyn Ledger {
        self.ledger
    }
    pub fn ledger_mut(&mut self) -> &mut dyn Ledger {
        self.ledger
    }
    pub fn split(&mut self) -> (&mut dyn Ledger, Gas<'_>, &mut E) {
        (self.ledger, Gas(self.meter), self.ext)
    }
    pub fn gas(&mut self) -> Gas<'_> {
        Gas(self.meter)
    }
    pub fn initialize_gas(&mut self, budget: i64) -> Rerr {
        self.meter.initialize(budget)
    }
    pub fn settle_gas(&mut self) -> Ret<i64> {
        self.meter.settle()
    }
    pub fn after_actions(&mut self) -> Rerr {
        self.ext.after_actions(self.ledger, Gas(self.meter))
    }

    /// State child only: spawn an AST chunk, run `f`, commit on `Ok` and
    /// discard on `Err`. Extension and rebate handling belong to the outer scope.
    fn with_ast<T>(&mut self, f: impl FnOnce(&mut Self) -> Ret<T>) -> Ret<T> {
        self.ledger.begin_ast()?;
        let result = f(self);
        let commit = result.is_ok();
        if let Err(end) = self.ledger.end_ast(commit) {
            return match result {
                Ok(_) => Err(end),
                Err(e) => Err(e.merge_upgrade(end)),
            };
        }
        result
    }

    /// Successful begin and end always pair, including when opening
    /// or closing the ledger child fails.
    pub fn run_ast<T>(&mut self, f: impl FnOnce(&mut Self) -> Ret<T>) -> Ret<T> {
        let rebate = self.meter.rebated_checkpoint();
        self.ext.begin_scope()?;
        let result = self.with_ast(f);
        let exit = result.as_ref().map(|_| ()).map_err(|err| err.kind);
        let end = self.ext.end_scope(exit);
        if exit == Err(ErrorKind::Revert) {
            self.meter.restore_rebated(rebate);
        }
        match (result, end) {
            (Err(err), Err(other)) => Err(err.merge_upgrade(other)),
            (Ok(_), Err(mut err)) => {
                // The ledger already committed. Select must not swallow this failure.
                err.kind = ErrorKind::Fault;
                Err(err)
            }
            (result, Ok(())) => result,
        }
    }
}
