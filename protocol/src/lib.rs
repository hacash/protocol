#![forbid(unsafe_code)]

//! Transaction rules and actions built on [`base`].
//!
//! Follow one transfer from [`transfer`] through [`level`] (action placement)
//! and [`facts`] (checks that need no ledger). A chain selects its action
//! groups in [`action_sets`] and supplies its own [`ProtocolParams`].
//!
//! With `execute`, start at `exec::execute_standard` for the ordered steps
//! that charge gas, dispatch actions and settle fees. The concrete chain
//! provides its VM and host calls. Codecs and inspection are available
//! without enabling execution.

mod actions;
pub use actions::{guard, tex, transfer};
mod validation;
pub use validation::{facts, level};
pub mod action_sets;

pub mod chainid;
pub mod consts;
pub mod receipt;

#[cfg(feature = "execute")]
pub mod exec;

#[cfg(feature = "mainnet")]
pub mod mainnet;
pub mod params;
pub mod prelude;

// Frequently used wire types and parameters.
pub use chainid::{ChainId, SignatureDomain, SIGN_DOMAIN_TX};
pub use consts::{KIND_TRANSFER_HACD_SINGLE_TO, KIND_TRANSFER_HAC_TO};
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

/// An inline address or a reference to the transaction address table.
pub use field::AddrOrPtr;

#[cfg(feature = "execute")]
pub use exec::{exec_params, ExecParams};
