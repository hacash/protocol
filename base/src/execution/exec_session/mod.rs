//! A transaction borrows the same ledger, meter and extension across nested actions.
use crate::{AccountOperation, GasMeter, Ledger};
use sys::{ErrorKind, Rerr};

mod session;
pub use session::ExecSession;

/// The four operations that cross the protocol/extension boundary.
pub trait TxExtension {
    fn on_account_op(
        &mut self,
        ledger: &mut dyn Ledger,
        gas: Gas<'_>,
        op: &AccountOperation,
    ) -> Rerr;
    fn begin_scope(&mut self) -> Rerr;
    fn end_scope(&mut self, exit: Result<(), ErrorKind>) -> Rerr;
    fn after_actions(&mut self, ledger: &mut dyn Ledger, gas: Gas<'_>) -> Rerr;
}

/// Chains without an extension cannot authorize a payment from an unsigned address.
impl TxExtension for () {
    fn on_account_op(
        &mut self,
        ledger: &mut dyn Ledger,
        _: Gas<'_>,
        op: &AccountOperation,
    ) -> Rerr {
        let AccountOperation::Transfer(t) = op;
        if !ledger.env().address_policy.is_signer(&t.from) {
            return Err(sys::errf!(
                "no payment authorizer for {}",
                t.from.to_readable()
            ));
        }
        Ok(())
    }
    fn begin_scope(&mut self) -> Rerr {
        Ok(())
    }
    fn end_scope(&mut self, _: Result<(), ErrorKind>) -> Rerr {
        Ok(())
    }
    fn after_actions(&mut self, _: &mut dyn Ledger, _: Gas<'_>) -> Rerr {
        Ok(())
    }
}

/// Temporary meter access without initialization, settlement or checkpoint authority.
pub struct Gas<'a>(&'a mut GasMeter);

impl<'a> Gas<'a> {
    pub fn new(meter: &'a mut GasMeter) -> Self {
        Self(meter)
    }
    pub fn reborrow(&mut self) -> Gas<'_> {
        Gas(self.0)
    }
    pub fn charge(&mut self, n: i64) -> Rerr {
        self.0.charge(n)
    }
    pub fn rebate(&mut self, n: i64) -> Rerr {
        self.0.rebate(n)
    }
    pub fn remaining(&self) -> i64 {
        self.0.remaining()
    }
    pub fn used(&self) -> i64 {
        self.0.used()
    }
}
