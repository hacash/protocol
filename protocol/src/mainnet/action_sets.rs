/// The 62 mainnet actions, including mint action wire types.
/// Mainnet nodes supply `exec: { HacdMint = mint::execute_hacd_mint }`.
/// SDK callers select `profile: sdk` without an execution binding.
#[macro_export]
macro_rules! mainnet_actions {
    ($($settings:tt)*) => {
        $crate::compose_actions! {
            groups: [
                $crate::action_sets::Common,
                $crate::mainnet::action_sets::Exclusive,
            ],
            $($settings)*
        }
    };
}

/// Mainnet HACD mint wire type. A node supplies the execution binding.
#[macro_export]
macro_rules! __hacd_mint_action_group {
    ($resume:path, $settings:tt, $tail:tt, {$($items:tt)*}) => {
        $resume! { $settings $tail {
            $($items)*
            action HacdMint = $crate::mainnet::hacd::HacdMint scope = TOP_ONLY,
        } }
    };
}

/// Channel open and close wire types.
#[macro_export]
macro_rules! __channels_action_group {
    ($resume:path, $settings:tt, $tail:tt, {$($items:tt)*}) => {
        $resume! { $settings $tail {
            $($items)*
            action ChannelOpen = $crate::mainnet::channel::ChannelOpen scope = TOP,
            action ChannelClose = $crate::mainnet::channel::ChannelClose scope = TOP,
        } }
    };
}

/// Asset creation wire type.
#[macro_export]
macro_rules! __asset_create_action_group {
    ($resume:path, $settings:tt, $tail:tt, {$($items:tt)*}) => {
        $resume! { $settings $tail {
            $($items)*
            action AssetCreate = $crate::mainnet::asset::AssetCreate scope = TOP_UNIQUE,
        } }
    };
}

/// HACD inscription wire types with canonical protocol fees.
#[macro_export]
macro_rules! __inscriptions_action_group {
    ($resume:path, $settings:tt, $tail:tt, $items:tt) => {
        $crate::__inscription_action_group_items! {
            $resume, $settings, $tail, $items, $crate::mainnet::inscription::CanonicalHacdInscPush
        }
    };
}

/// Mainnet inscriptions, including the historical kind 32 fee codec.
#[macro_export]
macro_rules! __mainnet_inscriptions_action_group {
    ($resume:path, $settings:tt, $tail:tt, $items:tt) => {
        $crate::__inscription_action_group_items! {
            $resume, $settings, $tail, $items, $crate::mainnet::inscription::HacdInscPush
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __inscription_action_group_items {
    ($resume:path, $settings:tt, $tail:tt, {$($items:tt)*}, $push:path) => {
        $resume! { $settings $tail {
            $($items)*
            action HacdInscPush = $push scope = TOP,
            action HacdInscClean = $crate::mainnet::inscription::HacdInscClean scope = TOP,
            action HacdInscEdit = $crate::mainnet::inscription::HacdInscEdit scope = CALL,
            action HacdInscMove = $crate::mainnet::inscription::HacdInscMove scope = AST,
            action HacdInscDrop = $crate::mainnet::inscription::HacdInscDrop scope = TOP,
        } }
    };
}

#[macro_export]
macro_rules! __exclusive_action_group {
    ($resume:path, $settings:tt, [$($tail:path,)*], $items:tt) => {
        $resume! {
            $settings
            [
                $crate::mainnet::action_sets::HacdMint,
                $crate::mainnet::action_sets::Channels,
                $crate::mainnet::action_sets::AssetCreate,
                $crate::mainnet::action_sets::MainnetInscriptions,
                $($tail,)*
            ]
            $items
        }
    };
}

pub use crate::{
    __asset_create_action_group as AssetCreate, __channels_action_group as Channels,
    __exclusive_action_group as Exclusive, __hacd_mint_action_group as HacdMint,
    __inscriptions_action_group as Inscriptions, __mainnet_inscriptions_action_group as MainnetInscriptions,
};
