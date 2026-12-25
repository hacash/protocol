use std::marker::PhantomData;

use base::{types, ProtocolTypes};
use field::{Decode as _, Encode as _};
use protocol::{action_sets::Guards, DefaultPreludeTx};

protocol::compose_actions! {
    groups: [Guards],
    enum: GuardAction,
    profile: sdk,
}

pub mod wire {
    pub struct Config;

    base::chain_types! {
        config: Config,
        action: super::GuardAction,
        prelude: protocol::DefaultPreludeTx,
    }
}

// Exercise caller-side crate resolution and cfg attributes without depending
// on the runtime crates from the protocol workspace.
#[cfg(any(feature = "execute", feature = "mainnet_wire"))]
extern crate self as chain;
#[cfg(feature = "execute")]
extern crate self as engine;
#[cfg(any(feature = "execute", feature = "mainnet_wire"))]
extern crate self as node;

#[cfg(any(feature = "execute", feature = "mainnet_wire"))]
pub struct Chain<C>(PhantomData<C>);
#[cfg(feature = "execute")]
pub struct Engine<C>(PhantomData<C>);
#[cfg(any(feature = "execute", feature = "mainnet_wire"))]
pub struct Node<C>(PhantomData<C>);

pub mod configured {
    pub struct Config;
    #[cfg(feature = "execute")]
    pub struct ChainConfig;
    #[cfg(feature = "execute")]
    pub struct NetworkConfig;

    base::chain_types! {
        config: Config,
        action: super::GuardAction,
        prelude: protocol::DefaultPreludeTx,
        engine,
        chain: ChainConfig,
        node: NetworkConfig,
    }
}

pub mod custom_gate {
    pub struct Config;
    #[cfg(feature = "mainnet_wire")]
    pub struct ChainConfig;
    #[cfg(feature = "mainnet_wire")]
    pub struct NetworkConfig;

    base::chain_types! {
        config: Config,
        action: super::GuardAction,
        prelude: protocol::DefaultPreludeTx,
        #[cfg(feature = "mainnet_wire")]
        chain: ChainConfig,
        node("mainnet_wire"): NetworkConfig,
    }
}

fn same_type<T>(_: PhantomData<T>, _: PhantomData<T>) {}

fn prelude_tx<T: ProtocolTypes>(prelude: base::PreludeOf<T>) -> base::TxOf<T> {
    types::Transaction::Prelude(prelude)
}

#[test]
fn wire_aliases_match_the_protocol_config() {
    same_type(PhantomData::<wire::Action>, PhantomData::<GuardAction>);
    same_type(
        PhantomData::<wire::Prelude>,
        PhantomData::<DefaultPreludeTx>,
    );
    same_type(
        PhantomData::<wire::StandardTx>,
        PhantomData::<types::StandardTx<GuardAction>>,
    );
    same_type(
        PhantomData::<wire::TxRef>,
        PhantomData::<types::TxRef<GuardAction, DefaultPreludeTx>>,
    );
    same_type(
        PhantomData::<wire::TxPkg>,
        PhantomData::<types::TxPkg<GuardAction, DefaultPreludeTx>>,
    );
    same_type(
        PhantomData::<wire::Block>,
        PhantomData::<types::Block<GuardAction, DefaultPreludeTx>>,
    );
    same_type(
        PhantomData::<wire::BlockRef>,
        PhantomData::<types::BlockRef<GuardAction, DefaultPreludeTx>>,
    );
    same_type(
        PhantomData::<wire::BlockPkg>,
        PhantomData::<types::BlockPkg<GuardAction, DefaultPreludeTx>>,
    );

    let message = protocol::guard::Message::new(field::BytesW1::from(b"hello".to_vec()).unwrap());
    let action: wire::Action = GuardAction::Message(message);
    assert!(matches!(action, wire::Action::Message(_)));

    let prelude = DefaultPreludeTx::default();
    let tx: wire::Transaction = prelude_tx::<wire::Config>(prelude.clone());
    let bytes = tx.encode();
    let (decoded, used) = wire::Transaction::decode(&bytes).unwrap();
    assert!(matches!(decoded, wire::Transaction::Prelude(body) if body == prelude));
    assert_eq!(used, bytes.len());
}

#[test]
fn configured_wire_aliases_are_available_with_runtime_entries() {
    same_type(
        PhantomData::<configured::Transaction>,
        PhantomData::<wire::Transaction>,
    );
}

#[cfg(feature = "execute")]
#[test]
fn runtime_aliases_use_their_configs() {
    same_type(
        PhantomData::<configured::Engine>,
        PhantomData::<Engine<configured::Config>>,
    );
    same_type(
        PhantomData::<configured::Chain>,
        PhantomData::<Chain<configured::ChainConfig>>,
    );
    same_type(
        PhantomData::<configured::Node>,
        PhantomData::<Node<configured::NetworkConfig>>,
    );
}

#[cfg(feature = "mainnet_wire")]
#[test]
fn explicit_runtime_features_can_enable_aliases() {
    same_type(
        PhantomData::<custom_gate::Chain>,
        PhantomData::<Chain<custom_gate::ChainConfig>>,
    );
    same_type(
        PhantomData::<custom_gate::Node>,
        PhantomData::<Node<custom_gate::NetworkConfig>>,
    );
}
