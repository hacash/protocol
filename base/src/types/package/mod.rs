//! Immutable packages pair a decoded value with its original bytes and cached identity.
//! Consumers that only inspect metadata can use the object-safe traits in views.

mod block;
mod transaction;
mod views;

pub use block::{BlockPkg, BlockRef};
pub use transaction::{SealedStandardTx, TransactionView, TxPkg, TxRef};
pub use views::{BlockPkgView, BlockView, TxPkgView};
