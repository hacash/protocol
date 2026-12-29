//! Execution context types.

#[cfg(any(feature = "execute", feature = "test-context", test))]
pub use crate::exec_session::ExecSession;
pub use crate::tx_view::{Env, ExecMode, GasMeter, LogEntry, TxEnv, TxView};

#[cfg(any(test, feature = "test-context"))]
mod fixture;
#[cfg(any(test, feature = "test-context"))]
pub use fixture::{TestContext, TestLedger};
