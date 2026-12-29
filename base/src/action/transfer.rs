//! Transfer intents describe the wire action. A successful transfer reports
//! its resolved addresses, asset and kind as one account operation.

use super::AddrOrPtr;
#[cfg(feature = "execute")]
use crate::ledger::Ledger;

use field::{Address, Amount, AssetAmt, DiamondNameListMax200, Satoshi};
use sys::{codes, errc, Ret};

/// Value moved by a declared transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferAsset {
    /// HAC value.
    Hac(Amount),
    /// Channel/satoshi value.
    Sat(Satoshi),
    /// A list of up to 200 named diamonds.
    Diamond(DiamondNameListMax200),
    /// A (serial, amount) asset bucket.
    Asset(AssetAmt),
}

/// Declared value-flow of an action (spec §4.1). `None` endpoints mean the
/// tx main address; `Some` endpoints are `AddrOrPtr` references resolved
/// against the tx address table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferIntent {
    /// Sender endpoint (`None` = tx main).
    pub from: Option<AddrOrPtr>,
    /// Receiver endpoint (`None` = tx main).
    pub to: Option<AddrOrPtr>,
    /// Asset moved by the action.
    pub asset: TransferAsset,
}

impl TransferIntent {
    /// Single endpoint rule: `None` is `main`, `Some` is handed to
    /// `resolve`. Execute wraps this as resolve-through-the-context; the
    /// offline scan passes the tx address list.
    pub fn resolve_with(
        &self,
        main: Address,
        resolve: impl Fn(&AddrOrPtr) -> Ret<Address>,
    ) -> Ret<(Address, Address)> {
        let from = match &self.from {
            Some(ptr) => resolve(ptr)?,
            None => main,
        };
        let to = match &self.to {
            Some(ptr) => resolve(ptr)?,
            None => main,
        };
        Ok((from, to))
    }

    /// Execute-path wrapper: resolve both endpoints against the tx main and
    /// the tx address table (spec §4.1: `None` = tx main).
    #[cfg(feature = "execute")]
    pub fn resolve_endpoints(&self, ctx: &dyn Ledger) -> Ret<(Address, Address)> {
        let env = ctx.env();
        intent_against(self, &env.tx.main, &env.tx.addrs)
    }
}

/// Resolve one `AddrOrPtr` against the tx address table. `Addr` passes
/// through; `Ptr` indexes the table and an out-of-range index is a
/// `not_found` error.
pub fn resolve_ptr(ptr: &AddrOrPtr, addrs: &[Address]) -> Ret<Address> {
    ptr.real(addrs).map_err(|_| {
        let idx = match ptr {
            AddrOrPtr::Ptr(i) => *i,
            AddrOrPtr::Addr(_) => 0,
        };
        errc(
            codes::NOT_FOUND,
            format!("addr ptr index {} out of range", idx),
        )
    })
}

/// Offline resolution of an intent against a transaction's main address and
/// address table, without a ledger (used by tests and host bridges).
pub fn intent_against(
    intent: &TransferIntent,
    main: &Address,
    addrs: &[Address],
) -> Ret<(Address, Address)> {
    intent.resolve_with(*main, |ptr| resolve_ptr(ptr, addrs))
}

/// Concrete endpoints, typed asset and originating action kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedTransfer {
    /// Sender (already resolved to a concrete address).
    pub from: Address,
    /// Receiver (already resolved to a concrete address).
    pub to: Address,
    /// Typed asset moved.
    pub asset: TransferAsset,
    /// Actual wire kind of the action responsible for the payment.
    pub action_kind: u16,
}

#[cfg(any(feature = "execute", feature = "test-context", test))]
/// An operation that has already been applied to the child ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountOperation {
    Transfer(ResolvedTransfer),
}

#[cfg(feature = "execute")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActOut {
    /// Extra gas for the caller to settle.
    pub gas: u32,
    pub ret: Vec<u8>,
    /// Consumed exactly once by the scheduler or the calling extension.
    pub op: Option<AccountOperation>,
}

#[cfg(feature = "execute")]
impl ActOut {
    pub fn none() -> Self {
        Self::default()
    }
}
