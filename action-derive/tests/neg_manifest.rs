//! Negative compile tests for the manifest-macro scope assertions (D2).
//! Compiled only under an explicit cfg; verify by hand with:
//!
//! ```text
//! RUSTFLAGS='--cfg neg_manifest_test' cargo check -p action-derive --offline --test neg_manifest
//! ```
//!
//! Expected errors (const-eval panics inside the expansion):
//! - a manifest `scope =` annotation that disagrees with the type's
//!   `ActionConf::SCOPE`;
//! - an UNANNOTATED manifest item whose type is CALL_ONLY (the
//!   "not silently CALL_ONLY" rule).
#![cfg(neg_manifest_test)]

use field::Uint1;

// --- a wrong annotation is a compile error -----------------------------------

#[action_derive::action(kind = 70, tx_min = 1, scope = TOP)]
pub struct ActuallyTop {
    pub n: Uint1,
}

mod wrong_annotation {
    action_derive::baseline_types_from_manifest! {
        path: "tests/data/neg_wrong_scope.list",
        enum: BadList,
    }
    // ERROR: the manifest annotates `scope = TOP_ONLY`, but the type's
    // ActionConf::SCOPE is TOP — the const-eval exact-scope assertion panics.
}

// --- an unannotated CALL_ONLY item is a compile error -------------------------

#[action_derive::action(kind = 71, tx_min = 3, scope = CALL_ONLY)]
pub struct SneakySyscall {
    pub n: Uint1,
}

mod unannotated_call_only {
    action_derive::baseline_types_from_manifest! {
        path: "tests/data/neg_missing_scope.list",
        enum: SneakyList,
    }
    // ERROR: the manifest carries NO `scope` annotation, but the type IS
    // CALL_ONLY — an SDK-includable action may not silently be CALL_ONLY.
}

/// Keep the types referenced so the only failure is the scope assertion.
const _: () = {
    const fn assert_conf<T: base::ActionConf>() {}
    let _ = assert_conf::<ActuallyTop>;
    let _ = assert_conf::<SneakySyscall>;
};
