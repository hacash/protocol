//! Execute a standard transaction through one ordered pipeline.
//!
//! [`execute_standard`] accepts a bare transaction. A block already owns a
//! sealed view with cached hashes, so engines use [`execute_sealed_standard_with_rules`].
//! Both enter `execute_standard_inner` in `standard.rs`. Keep the order of precheck,
//! preparation, accounting, gas escrow, action dispatch, refund and fees.
//!
//! Sync mode still enforces the signer and fee caps and chain authorization.
//! Only [`execute_trusted_standard`] accepts an already authorized body.

mod standard;
pub use standard::{
    execute_sealed_standard_with_rules, execute_standard, execute_standard_with_rules,
    execute_trusted_standard,
};

mod accounting;
mod actions;
mod admission;
mod gas;
mod rules;

pub use accounting::{totals_of, tx_height_of};
pub use admission::precheck_tx;
pub use gas::tx_gas_initialize;
pub use rules::{TxRuleContext, TxRules};

use base::corestate::hac_add;
use base::ledger::Ledger;

use field::Hash;
use sys::{Rerr, Ret};

use crate::params::ProtocolParams;

/// Ordinary transaction uniqueness. Every existing marker blocks a replay.
pub struct RejectDuplicateTxs;

impl TxRules for RejectDuplicateTxs {
    fn allow_duplicate(&self, _: &TxRuleContext, _: &Hash, _: u64) -> bool {
        false
    }
}

/// The per-execution parameter slice the macro-generated AST entries read
/// (`ExecParams { ast_snapshot_try_gas, tx_actions_max }` seam, see the
/// action-derive README). Read from the caller-passed table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecParams {
    /// Top-level action count cap.
    pub tx_actions_max: usize,
    /// Gas charged before every AST child run.
    pub ast_snapshot_try_gas: i64,
}

/// Read [`ExecParams`] off a ledger (the `exec_params:` seam path of
/// `baseline_types!`). A missing section is an error, never a default (D12).
pub fn exec_params(ledger: &dyn Ledger) -> Ret<ExecParams> {
    let params = ledger.params().get_shared::<ProtocolParams>()?;
    Ok(ExecParams {
        tx_actions_max: params.tx_actions_max as usize,
        ast_snapshot_try_gas: params.ast_snapshot_try_gas,
    })
}

/// Read the full protocol param section off a ledger.
pub fn protocol_params(ledger: &dyn Ledger) -> Ret<ProtocolParams> {
    ledger.params().get::<ProtocolParams>()
}

/// Execute a type-0 prelude body (§8.7): credit the reward to the address
/// (old `impl TransactionExecute for DefaultPreludeTx` — the composite
/// `hac_add` leg, so a genesis author address that is the blackhole burns
/// instead of accumulating). Mint's CoinbaseTx wires its own shape.
pub fn execute_prelude_default(
    t0: &crate::prelude::DefaultPreludeTx,
    ledger: &mut dyn Ledger,
) -> Rerr {
    hac_add(ledger.layer(), &t0.address, &t0.reward)?;
    Ok(())
}
