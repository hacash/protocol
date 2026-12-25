//! Negative compile test: duplicate kinds in the central list must fail the
//! build through the const-eval uniqueness check the list macro emits.
//!
//! The file is compiled only under an explicit cfg so the default test run
//! stays green. Verify by hand with:
//!
//! ```text
//! RUSTFLAGS='--cfg dup_kind_test' cargo check -p action-derive --offline --test dup_kind
//! ```
//!
//! Expected: compilation fails with an evaluation-of-const-expr error whose
//! note carries "duplicate action kind in central list Action".
#![cfg(dup_kind_test)]

use base::{ActionConf, ActionDescribe, ActionWire};
use field::{Address, Amount, Uint1};

#[action_derive::action(kind = 5, tx_min = 1, scope = TOP)]
pub struct CloneA {
    pub n: Uint1,
    pub to: Address,
    pub hacash: Amount,
}

/// Same kind as `CloneA`: the central list must reject this at compile time.
#[action_derive::action(kind = 5, tx_min = 1, scope = TOP)]
pub struct CloneB {
    pub n: Uint1,
}

action_derive::baseline_types! {
    base: base,
    field: field,
    sys: sys,
    enum: Action,
    items: {
        action CloneA,
        action CloneB,
    },
}

/// Keep the trait bounds referenced so the failure is precisely the
/// duplicate-kind check and nothing else.
const _: () = {
    const fn assert_wire<T: base::ActionWire>() {}
    let _ = assert_wire::<CloneA>;
    const fn assert_describe<T: base::ActionDescribe>() {}
    let _ = assert_describe::<CloneA>;
    const fn assert_conf<T: ActionConf>() {}
    let _ = assert_conf::<CloneA>;
};
