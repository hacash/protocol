#![forbid(unsafe_code)]


//! Shared transaction types, ledger operations, execution and VM interfaces.

pub mod action;
#[cfg(feature = "execute")]
pub mod action_runtime;
mod chain_types;
pub mod consensus;
pub mod context;
pub mod contract_vm;
pub mod corestate;
pub mod exec_session;
pub mod hostbridge;
pub mod ledger;
pub mod params;
pub mod port;
pub mod receipt;
pub mod registry;
pub mod runtime;
pub mod state;
pub mod tex_ledger;
pub mod tx_view;
pub mod types;
pub mod upgrade;

#[cfg(test)]
pub mod testutil;

// Stable root exports for state chunks, fork choice and durable store status.
pub use consensus::{BlockHistory, ForkChoice, ForkChoiceKey, LongestHeightForkChoice};
pub use types::BlockRef;

// CORE-TYPES action layer roots (spec §4.1/§4.4; contract 3/4 pins).
pub use action::{
    ActScope, ActionConf, ActionDescribe, ActionWire, ExecFrom, NestedActions, RepeatShape,
    ResolvedTransfer, TopRule, TransferAsset, TransferIntent,
};
pub use chain_types::{
    ActionOf, BlockOf, BlockPkgOf, BlockRefOf, PreludeOf, ProtocolTypes, StandardTxOf, TxOf, TxPkgOf,
    TxRefOf,
};
pub use ledger::{verify_standalone_sign, Ledger};
pub use registry::BlockHashFn;
pub use tx_view::{Env, ExecMode, GasMeter, TxEnv, TxView};

// Execution-surface roots (feature `execute`, as before).
#[cfg(feature = "execute")]
pub use action::{ActOut, ActionExec};
#[cfg(feature = "execute")]
pub use runtime::{with_exec_from, Dispatcher, ExecFromGuard};

// Old-mainnet core state legs (byte-exact namespace; see corestate.rs).
pub use corestate::{
    asset_add, asset_check, asset_sub, asset_transfer, blackhole_engulf, check_diamond_status,
    check_diamonds_ownership, diamond_owned_append, diamond_owned_move, diamond_owned_push_one,
    hac_add, hac_check, hac_sub, hac_transfer, hacd_add, hacd_move_one_diamond, hacd_sub,
    hacd_transfer, numeric_state_empty_key, numeric_state_key, numeric_state_prefix, read_typed,
    sat_add, sat_check, sat_sub, sat_transfer, total_add_amount_238, total_add_diamond_number,
    total_add_u12, total_add_u8, total_sub_u12, total_sub_u8, with_base_total, BaseTotal,
    CoreState, CoreStateRead, BLACKHOLE_ADDR, DIAMOND_STATUS_NORMAL,
};
