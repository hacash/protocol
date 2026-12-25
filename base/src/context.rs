//! Execution context types.

pub use crate::exec_session::ExecSession;
pub use crate::ledger::{SignCache, TexRow, TexTable};
pub use crate::tx_view::{Env, ExecMode, GasMeter, LogEntry, TxEnv, TxView};

#[cfg(any(test, feature = "test-context"))]
mod fixture;
#[cfg(any(test, feature = "test-context"))]
pub use fixture::{TestContext, TestLedger};
