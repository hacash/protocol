use crate::{types, ActionConf};

/// The wire types selected by a chain configuration.
pub trait ProtocolTypes {
    /// The chain's closed set of transaction actions.
    type Action: ActionConf + Clone + Send + Sync + 'static;
    /// The chain's type-0 block prelude.
    type Prelude: types::TxSign + Clone + Send + Sync + 'static;
}

/// The action set of configuration `T`.
pub type ActionOf<T> = <T as ProtocolTypes>::Action;
/// The block prelude of configuration `T`.
pub type PreludeOf<T> = <T as ProtocolTypes>::Prelude;
/// A transaction for configuration `T`.
pub type TxOf<T> = types::Transaction<ActionOf<T>, PreludeOf<T>>;
/// A standard transaction for configuration `T`.
pub type StandardTxOf<T> = types::StandardTx<ActionOf<T>>;
/// A shared transaction package for configuration `T`.
pub type TxRefOf<T> = types::TxRef<ActionOf<T>, PreludeOf<T>>;
/// A transaction package for configuration `T`.
pub type TxPkgOf<T> = types::TxPkg<ActionOf<T>, PreludeOf<T>>;
/// A block for configuration `T`.
pub type BlockOf<T> = types::Block<ActionOf<T>, PreludeOf<T>>;
/// A shared block package for configuration `T`.
pub type BlockRefOf<T> = types::BlockRef<ActionOf<T>, PreludeOf<T>>;
/// A block package for configuration `T`.
pub type BlockPkgOf<T> = types::BlockPkg<ActionOf<T>, PreludeOf<T>>;

/// Implement [`ProtocolTypes`] for a chain configuration and export its concrete aliases.
///
/// Define the action enum separately, then supply it and the prelude alongside
/// the configuration. The macro exports `Action`, `Prelude`, `Transaction`,
/// `StandardTx`, `TxRef`, `TxPkg`, `Block`, `BlockRef` and `BlockPkg`.
///
/// The optional `engine`, `chain` and `node` entries add `Engine`, `Chain` and
/// `Node` aliases using the corresponding crates in the caller's dependencies.
/// `engine` uses `config` as its type argument. `chain` and `node` each take
/// their own configuration type. These aliases use the caller's `execute`
/// feature by default. Use `node("txpool"): Config` to gate `Node` on `txpool`.
/// Explicit attributes on `engine`, `chain` or plain `node` entries override
/// the default gate.
///
/// ```ignore
/// base::chain_types! {
///     config: Mainnet,
///     action: MainnetAction,
///     prelude: mint::CoinbaseTx,
///     engine,
///     chain: MainnetChain,
///     node("txpool"): txpool::MainnetNetworkConfig,
/// }
/// ```
#[macro_export]
macro_rules! chain_types {
    (
        config: $config:ty,
        action: $action:ty,
        prelude: $prelude:ty
        $(, $(#[$attr:meta])* $component:ident $(($feature:literal))? $(: $component_config:ty)?)*
        $(,)?
    ) => {
        impl $crate::ProtocolTypes for $config {
            type Action = $action;
            type Prelude = $prelude;
        }

        pub type Action = $crate::ActionOf<$config>;
        pub type Prelude = $crate::PreludeOf<$config>;
        pub type Transaction = $crate::TxOf<$config>;
        pub type StandardTx = $crate::StandardTxOf<$config>;
        pub type TxRef = $crate::TxRefOf<$config>;
        pub type TxPkg = $crate::TxPkgOf<$config>;
        pub type Block = $crate::BlockOf<$config>;
        pub type BlockRef = $crate::BlockRefOf<$config>;
        pub type BlockPkg = $crate::BlockPkgOf<$config>;

        $(
            $crate::chain_types! {
                @alias [$config] $(#[$attr])* $component $(($feature))? $(: $component_config)?
            }
        )*
    };
    (@alias [$config:ty] $component:ident $(: $component_config:ty)?) => {
        $crate::chain_types! {
            @alias [$config] #[cfg(feature = "execute")] $component $(: $component_config)?
        }
    };
    (@alias [$config:ty] $(#[$attr:meta])* node($feature:literal): $node:ty) => {
        $crate::chain_types! {
            @alias [$config] #[cfg(feature = $feature)] $(#[$attr])* node: $node
        }
    };
    (@alias [$config:ty] $(#[$attr:meta])+ engine) => {
        $(#[$attr])+
        pub type Engine = ::engine::Engine<$config>;
    };
    (@alias [$config:ty] $(#[$attr:meta])+ chain: $chain:ty) => {
        $(#[$attr])+
        pub type Chain = ::chain::Chain<$chain>;
    };
    (@alias [$config:ty] $(#[$attr:meta])+ node: $node:ty) => {
        $(#[$attr])+
        pub type Node = ::node::Node<$node>;
    };
}
