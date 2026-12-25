#![forbid(unsafe_code)]

//! protocol: layer 4 — the transaction-execution layer of CORE-TYPES
//! (spec §5.2, §8; progress: docs/progress/CTc7-protocol-exec.md).
//!
//! Owns: the protocol parameter section (inline standard values), the
//! chain-neutral type-0 prelude body (`DefaultPreludeTx`), the baseline
//! protocol actions (13 transfers, 4 guards, the 2 payload carriers, the
//! TEX pair, the 26 CALL_ONLY syscalls, the contract actions) as
//! `#[action]` types, the §4.4 topology precheck (`level`), the prepare
//! findings (`facts`), the §8.5 AST runtime (`ast`), the §8.6 seven-step
//! transaction execution flow (`exec`), the §8.4 gas escrow/settle math,
//! and chain identity types.
//!
//! Layer rule: depends only on `sys`, `field`, `vmwire` and `base`. Format
//! constants (action kinds, tx types) are owned HERE, never as chain
//! parameters (D12). Every chain value (params, hasher, vm ports) arrives
//! through base's injected surfaces — no default profile (D12/D15).
//!
//! The leaf central list is ONE `action_derive::baseline_types!` call over
//! these types (spec §4.2); this crate stays generic and names no enum.
//!
//! Feature surface: with default features the crate is wire-only (action
//! shapes, codecs, params, prelude shape, precheck facts). The `execute`
//! feature (forwarded to `base/execute`) adds the execution impls
//! (`ActionExec` bodies, the §8.6 flow, gas escrow/settle, the AST runner,
//! the TEX settlement slice).

pub mod action_sets;
pub mod ast;
pub mod chainid;
pub mod consts;
pub mod contract;
pub mod envfunc;
#[cfg(feature = "execute")]
pub mod exec;

pub mod facts;
pub mod guard;
#[cfg(all(test, feature = "execute"))]
mod hooks;
pub mod level;
pub mod mainnet;
pub mod params;
pub mod prelude;
pub mod tex;
pub mod transfer;

// Root re-exports: the names leaves and downstream crates consume
// unqualified. Keep in sync with the modules above.
pub use chainid::{ChainId, SignatureDomain, SIGN_DOMAIN_TX};
pub use consts::{
    KIND_CONTRACT_DEPLOY, KIND_CONTRACT_MAIN_CALL, KIND_CONTRACT_UPDATE, KIND_P2SH_SCRIPT_PROVE,
    KIND_TRANSFER_HACD_SINGLE_TO, KIND_TRANSFER_HAC_TO,
};
pub use params::{
    calc_burn_amount_238, fee_purity_floor_at, ProtocolParams, FEE_PRICING_UNIT,
    GAS_BUDGET_LOOKUP_1P07_FROM_138, GAS_SETTLEMENT_UNIT, SETTLEMENT_ADDR, SETTLEMENT_SCALE,
};
pub use prelude::{DefaultPreludeTx, PreludeNoAction};
pub use transfer::{
    addr_or_ptr_readable, TransferAssetFrom, TransferAssetFromTo, TransferAssetTo, TransferHacFrom,
    TransferHacFromTo, TransferHacTo, TransferHacdFrom, TransferHacdFromTo, TransferHacdSingleTo,
    TransferHacdTo, TransferSatFrom, TransferSatFromTo, TransferSatTo,
};

/// Re-export of the address-or-pointer wire type under the historical
/// spelling (the old `protocol::addr_or_ptr` shim module is GONE per spec
/// §12: `field::AddrOrPtr` is the type now).
pub use field::AddrOrPtr;

#[cfg(feature = "execute")]
pub use exec::{exec_params, ExecParams};
