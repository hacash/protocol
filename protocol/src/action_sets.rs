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
/// Optional `bind: path` immediately after the groups selects an execution
/// mapping macro only when the leaf enables `execute`. It receives the same
/// continuation as a group and supplies `exec` or `extended` settings.
/// Set `host: true` to generate the chain's callable action table.
/// A `host_decode_error` mapper enables both standard and diagnostic tables.
/// The SDK profile never generates either table.
///
/// An action with a different Rust type still cannot reuse a group's wire kind.
///
/// A scope annotation must match even when it would exclude an SDK variant.
#[macro_export]
macro_rules! compose_actions {
    (groups: [$($group:path),* $(,)?], bind: $mapping:path, $($settings:tt)*) => {
        #[cfg(feature = "execute")]
        $crate::__compose_action_groups! { [$($settings)*] [$($group,)* $mapping,] {} }
        #[cfg(not(feature = "execute"))]
        $crate::__compose_action_groups! { [$($settings)*] [$($group,)*] {} }
    };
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

/// Transaction exchange cell actions.
#[macro_export]
macro_rules! __tex_action_group {
    ($resume:path, $settings:tt, $tail:tt, {$($items:tt)*}) => {
        $resume! { $settings $tail {
            $($items)*
            action TexCellExecute = $crate::tex::TexCellExecute scope = TOP,
            action TexCellRepeat = $crate::tex::TexCellRepeat scope = TOP metered = $crate::tex::execute_repeat,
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

#[macro_export]
macro_rules! __common_action_group {
    ($resume:path, $settings:tt, [$($tail:path,)*], $items:tt) => {
        $resume! {
            $settings
            [
                $crate::action_sets::Transfers,
                $crate::action_sets::Guards,
                $crate::action_sets::Tex,
                $crate::action_sets::Ast,
                $($tail,)*
            ]
            $items
        }
    };
}

pub use crate::{
    __ast_action_group as Ast, __common_action_group as Common, __guards_action_group as Guards,
    __tex_action_group as Tex, __transfers_action_group as Transfers,
};
