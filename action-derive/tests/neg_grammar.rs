//! Negative compile tests for the list-macro grammar checks (each module is
//! expected to FAIL to compile). Compiled only under an explicit cfg; verify
//! by hand with:
//!
//! ```text
//! RUSTFLAGS='--cfg neg_grammar_test' cargo check -p action-derive --offline --test neg_grammar
//! ```
//!
//! Expected errors: containers listed without `ast`, an `ast AstIf` without
//! an `ast AstSelect`, and a duplicate item.
#![cfg(neg_grammar_test)]

use field::Uint1;

// --- containers may only be listed via `ast` --------------------------------

#[action_derive::action(kind = 30, tx_min = 3, scope = AST)]
pub struct AstSelect {
    pub n: Uint1,
}

action_derive::baseline_types! {
    base: base,
    field: field,
    sys: sys,
    enum: BadEnum,
    items: {
        // ERROR: AstSelect is a generated container; `action AstSelect` is refused.
        action AstSelect,
    },
}

// --- an `ast AstIf` requires an `ast AstSelect` ------------------------------

action_derive::baseline_types! {
    base: base,
    field: field,
    sys: sys,
    enum: OrphanIf,
    items: {
        // ERROR: AstIf children are AstSelect values; the select is missing.
        ast AstIf,
    },
}

// --- duplicate item ----------------------------------------------------------

#[action_derive::action(kind = 31, tx_min = 1, scope = TOP)]
pub struct Twice {
    pub n: Uint1,
}

action_derive::baseline_types! {
    base: base,
    field: field,
    sys: sys,
    enum: DupItem,
    items: {
        // ERROR: the same type listed twice.
        action Twice,
        action Twice,
    },
}
