#![forbid(unsafe_code)]

//! The contracts shared by transaction producers and executing nodes.
//!
//! * Start at [`types`] for blocks, transactions and their sealed views.
//!   Each chain chooses its action enum and prelude through [`ProtocolTypes`].
//! * [`action`] describes a single action. [`TxView`] supplies read access,
//!   [`Ledger`] supplies writes, and `ExecSession` schedules execution.
//! * [`state`] describes raw reads and overlays. [`corestate`] maps those bytes
//!   to balances, assets and diamonds.
//!
//! The `execute` feature enables action execution and the shared dispatcher.

#[cfg(any(feature = "execute", feature = "test-context", test))]
pub use action::AccountOperation;
#[cfg(any(feature = "execute", feature = "test-context", test))]
pub use exec_session::{ExecSession, Gas, TxExtension};
#[cfg(any(feature = "execute", feature = "test-context", test))]
pub use execution::exec_session;
mod execution;
pub use execution::{context, ledger, runtime, tex_ledger, tx_view};
pub mod action;
#[cfg(feature = "execute")]
pub mod action_runtime;
mod chain_types;
pub mod consensus;

pub mod corestate;

pub mod params;

pub mod receipt;
pub mod registry;

pub mod state;

pub mod types;
pub mod upgrade;

// Stable root exports for state chunks, fork choice and durable store status.
pub use consensus::{BlockHistory, ForkChoice, ForkChoiceKey, LongestHeightForkChoice};
pub use types::BlockRef;

// Action, chain and transaction interfaces used by generic callers.
pub use action::{
    ActScope, ActionConf, ActionDescribe, ActionWire, ExecFrom, NestedActions, RepeatShape,
    ResolvedTransfer, TopRule, TransferAsset, TransferIntent,
};
pub use chain_types::{
    ActionOf, BlockOf, BlockPkgOf, BlockRefOf, PreludeOf, ProtocolTypes, StandardTxOf, TxOf,
    TxPkgOf, TxRefOf,
};
pub use ledger::{verify_standalone_sign, Ledger};
pub use registry::BlockHashFn;
pub use tx_view::{Env, ExecMode, GasMeter, TxEnv, TxView};

// Execution entry points.
#[cfg(feature = "execute")]
pub use action::{ActOut, ActionDispatch, ActionExec};
#[cfg(feature = "execute")]
pub use runtime::{with_exec_from, Dispatcher, ExecFromGuard};

// Operations over the persisted mainnet key space.
pub use corestate::{
    asset_add, asset_check, asset_check_revertible, asset_sub, asset_sub_revertible,
    asset_transfer, asset_transfer_revertible, blackhole_engulf, check_diamond_status,
    check_diamond_status_revertible, check_diamonds_ownership, check_diamonds_ownership_revertible,
    diamond_owned_append, diamond_owned_move, diamond_owned_push_one, hac_add, hac_check,
    hac_check_revertible, hac_sub, hac_sub_revertible, hac_transfer, hac_transfer_revertible,
    hacd_add, hacd_move_one_diamond, hacd_move_one_diamond_revertible, hacd_sub,
    hacd_sub_revertible, hacd_transfer, hacd_transfer_revertible, numeric_state_empty_key,
    numeric_state_key, numeric_state_prefix, read_typed, sat_add, sat_check, sat_check_revertible,
    sat_sub, sat_sub_revertible, sat_transfer, sat_transfer_revertible, total_add_amount_238,
    total_add_diamond_number, total_add_u12, total_add_u8, total_sub_u12, total_sub_u8,
    with_base_total, BaseTotal, ContractTotals, CoreState, CoreStateRead, BLACKHOLE_ADDR,
    DIAMOND_STATUS_NORMAL,
};

pub use chain_policy::{AddressPolicy, ChainPolicy, Cursor, DecodeContext, Signer, SignerPolicy};
