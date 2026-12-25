//! Shared action groups assembled into a flat leaf enum.

#[doc(hidden)]
pub use action_derive::baseline_types as __baseline_types;

/// Build a flat action enum from reusable groups and leaf-specific actions.
///
/// The node profile uses the action types' execution impls with the consuming
/// crate's `execute` feature. `exec: { Variant = handler }` binds an external
/// execution function for a group action. `profile: sdk` creates a wire-only
/// enum and excludes actions declared `scope = CALL_ONLY`. Scope declarations
/// are checked against the types, and wire kinds must be unique across groups
/// and custom items.
///
/// ```
/// use protocol::{action_sets::{Guards, Transfers}, compose_actions};
///
/// compose_actions! {
///     groups: [Transfers, Guards],
///     enum: SidechainAction,
///     exec_params: protocol::exec::exec_params,
///     bindings: SidechainBinding,
/// }
/// ```
///
/// An action with a different Rust type still cannot reuse a group's wire kind.
///
/// ```compile_fail,E0080
/// use protocol::{action_sets::Transfers, compose_actions};
///
/// #[action_derive::action(kind = 1, tx_min = 1, scope = TOP)]
/// pub struct LocalAction {
///     pub marker: field::Uint1,
/// }
///
/// compose_actions! {
///     groups: [Transfers],
///     enum: SidechainAction,
///     profile: sdk,
///     items: { action LocalAction },
/// }
/// ```
///
/// A scope annotation must match even when it would exclude an SDK variant.
///
/// ```compile_fail,E0080
/// use protocol::{action_sets::Transfers, compose_actions};
///
/// #[action_derive::action(kind = 0x0A01, tx_min = 1, scope = TOP)]
/// pub struct LocalAction {
///     pub marker: field::Uint1,
/// }
///
/// compose_actions! {
///     groups: [Transfers],
///     enum: SidechainAction,
///     profile: sdk,
///     items: { action LocalAction scope = CALL_ONLY },
/// }
/// ```
#[macro_export]
macro_rules! compose_actions {
    (groups: [$($group:path),* $(,)?], $($settings:tt)*) => {
        $crate::__compose_action_groups! { [$($settings)*] [$($group,)*] {} }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __compose_action_groups {
    ([$($settings:tt)*] [] {$($items:tt)*}) => {
        $crate::action_sets::__baseline_types! {
            base: ::base,
            field: ::field,
            sys: ::sys,
            $($settings)*
            grouped_items: { $($items)* },
        }
    };
    ($settings:tt [$head:path, $($tail:path,)*] $items:tt) => {
        $head! { $crate::__compose_action_groups, $settings, [$($tail,)*], $items }
    };
}

/// HAC, HACD, SAT and Asset transfers.
#[macro_export]
macro_rules! __transfers_action_group {
    ($resume:path, $settings:tt, $tail:tt, {$($items:tt)*}) => {
        $resume! { $settings $tail {
            $($items)*
            action TransferHacTo = $crate::transfer::TransferHacTo scope = CALL,
            action TransferHacdSingleTo = $crate::transfer::TransferHacdSingleTo scope = CALL,
            action TransferHacdFromTo = $crate::transfer::TransferHacdFromTo scope = CALL,
            action TransferHacdTo = $crate::transfer::TransferHacdTo scope = CALL,
            action TransferHacdFrom = $crate::transfer::TransferHacdFrom scope = CALL,
            action TransferSatTo = $crate::transfer::TransferSatTo scope = CALL,
            action TransferSatFrom = $crate::transfer::TransferSatFrom scope = CALL,
            action TransferSatFromTo = $crate::transfer::TransferSatFromTo scope = CALL,
            action TransferHacFrom = $crate::transfer::TransferHacFrom scope = CALL,
            action TransferHacFromTo = $crate::transfer::TransferHacFromTo scope = CALL,
            action TransferAssetTo = $crate::transfer::TransferAssetTo scope = CALL,
            action TransferAssetFrom = $crate::transfer::TransferAssetFrom scope = CALL,
            action TransferAssetFromTo = $crate::transfer::TransferAssetFromTo scope = CALL,
        } }
    };
}

/// Transaction guards and payload carriers.
#[macro_export]
macro_rules! __guards_action_group {
    ($resume:path, $settings:tt, $tail:tt, {$($items:tt)*}) => {
        $resume! { $settings $tail {
            $($items)*
            action Message = $crate::guard::Message scope = GUARD,
            action Blob = $crate::guard::Blob scope = GUARD,
            action ChainAllow = $crate::guard::ChainAllow scope = GUARD,
            action HeightScope = $crate::guard::HeightScope scope = GUARD,
            action BalanceFloor = $crate::guard::BalanceFloor scope = GUARD,
            action RequiredSigners = $crate::guard::RequiredSigners scope = TOP_GUARD_UNIQUE,
        } }
    };
}

/// VM environment actions callable only from contracts.
#[macro_export]
macro_rules! __env_funcs_action_group {
    ($resume:path, $settings:tt, $tail:tt, {$($items:tt)*}) => {
        $resume! { $settings $tail {
            $($items)*
            action EnvHeight = $crate::envfunc::EnvHeight scope = CALL_ONLY,
            action TxMainAddr = $crate::envfunc::TxMainAddr scope = CALL_ONLY,
            action BlockAuthorAddr = $crate::envfunc::BlockAuthorAddr scope = CALL_ONLY,
            action TxMessageNum = $crate::envfunc::TxMessageNum scope = CALL_ONLY,
            action TxBlobNum = $crate::envfunc::TxBlobNum scope = CALL_ONLY,
            action BalanceCoin = $crate::envfunc::BalanceCoin scope = CALL_ONLY,
            action BalanceAsset = $crate::envfunc::BalanceAsset scope = CALL_ONLY,
            action BalanceFungible = $crate::envfunc::BalanceFungible scope = CALL_ONLY,
            action AssetMeta = $crate::envfunc::AssetMeta scope = CALL_ONLY,
            action BalanceTableCheck = $crate::envfunc::BalanceTableCheck scope = CALL_ONLY,
            action BalanceFungibleBatch = $crate::envfunc::BalanceFungibleBatch scope = CALL_ONLY,
            action CheckSignature = $crate::envfunc::CheckSignature scope = CALL_ONLY,
            action SigsetCount = $crate::envfunc::SigsetCount scope = CALL_ONLY,
            action SigsetAtLeast = $crate::envfunc::SigsetAtLeast scope = CALL_ONLY,
            action HacdInscNum = $crate::envfunc::HacdInscNum scope = CALL_ONLY,
            action HacdInscGet = $crate::envfunc::HacdInscGet scope = CALL_ONLY,
            action HacdNameList = $crate::envfunc::HacdNameList scope = CALL_ONLY,
            action HacdOwnerAddrs = $crate::envfunc::HacdOwnerAddrs scope = CALL_ONLY,
            action HacdSmelt = $crate::envfunc::HacdSmelt scope = CALL_ONLY,
            action HacdNumberBatch = $crate::envfunc::HacdNumberBatch scope = CALL_ONLY,
            action HacdVisualGeneBatch = $crate::envfunc::HacdVisualGeneBatch scope = CALL_ONLY,
            action HacdLifeGeneBatch = $crate::envfunc::HacdLifeGeneBatch scope = CALL_ONLY,
            action TxMessage = $crate::envfunc::TxMessage scope = CALL_ONLY,
            action TxMessageSingle = $crate::envfunc::TxMessageSingle scope = CALL_ONLY,
            action TxBlob = $crate::envfunc::TxBlob scope = CALL_ONLY,
            action TxBlobSize = $crate::envfunc::TxBlobSize scope = CALL_ONLY,
        } }
    };
}

/// Transaction exchange cell actions.
#[macro_export]
macro_rules! __tex_action_group {
    ($resume:path, $settings:tt, $tail:tt, {$($items:tt)*}) => {
        $resume! { $settings $tail {
            $($items)*
            action TexCellExecute = $crate::tex::TexCellExecute scope = TOP,
            action TexCellRepeat = $crate::tex::TexCellRepeat scope = TOP,
        } }
    };
}

/// Transaction action tree containers.
#[macro_export]
macro_rules! __ast_action_group {
    ($resume:path, $settings:tt, $tail:tt, {$($items:tt)*}) => {
        $resume! { $settings $tail {
            $($items)*
            ast AstSelect,
            ast AstIf,
        } }
    };
}

/// Contract and P2SH entry actions.
#[macro_export]
macro_rules! __contracts_action_group {
    ($resume:path, $settings:tt, $tail:tt, {$($items:tt)*}) => {
        $resume! { $settings $tail {
            $($items)*
            action ContractDeploy = $crate::contract::ContractDeploy scope = TOP,
            action ContractUpdate = $crate::contract::ContractUpdate scope = TOP_ONLY_CAN_WITH_GUARD,
            action ContractMainCall = $crate::contract::ContractMainCall scope = AST,
            action P2SHScriptProve = $crate::contract::P2SHScriptProve scope = TOP,
        } }
    };
}

#[macro_export]
macro_rules! __common_action_group {
    ($resume:path, $settings:tt, [$($tail:path,)*], $items:tt) => {
        $resume! {
            $settings
            [
                $crate::action_sets::Transfers,
                $crate::action_sets::Guards,
                $crate::action_sets::EnvFuncs,
                $crate::action_sets::Tex,
                $crate::action_sets::Ast,
                $crate::action_sets::Contracts,
                $($tail,)*
            ]
            $items
        }
    };
}

pub use crate::{
    __ast_action_group as Ast, __common_action_group as Common,
    __contracts_action_group as Contracts, __env_funcs_action_group as EnvFuncs,
    __guards_action_group as Guards, __tex_action_group as Tex,
    __transfers_action_group as Transfers,
};
