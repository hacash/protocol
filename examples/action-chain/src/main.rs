//! A standalone action set with no mainnet or VM actions.
use protocol::action_sets::{Guards, Transfers};

#[cfg(feature = "execute")]
protocol::compose_actions! {
    groups: [Transfers, Guards],
    enum: ChainAction,
    bindings: ChainBinding,
    exec_params: protocol::exec::exec_params,
}

#[cfg(not(feature = "execute"))]
protocol::compose_actions! {
    groups: [Transfers, Guards],
    enum: ChainAction,
    bindings: ChainBinding,
    profile: sdk,
}

fn main() {
    fn assert_wire<A: base::action::ActionDescribe>() {}
    assert_wire::<ChainAction>();
    #[cfg(feature = "execute")]
    {
        fn assert_dispatch<A: base::action::ActionDispatch<TxExt = ()>>() {}
        assert_dispatch::<ChainAction>();
    }
    assert!(!ChainAction::BINDINGS.is_empty());
    for action in ChainAction::BINDINGS {
        println!("{} {}", action.kind, action.name);
    }
}
