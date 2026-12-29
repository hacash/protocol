//! Derive action codecs, metadata and optional execution bindings.
//!
//! The attribute macro defines one action. The list macro builds the closed
//! enum and its AST containers. Both use paths supplied by their callers, so
//! tests can expand them against the small crates in `tests/`.
//! The macro crate itself depends only on syn, quote and proc-macro2.
//!
//! # `#[action(...)]` attribute (one per action struct)
//!
//! The binary codec writes a big-endian u16 `KIND` prefix followed by the
//! named fields in declaration order. The struct itself carries no kind
//! field. The attribute also implements `ActionWire`, `ActionConf` and
//! `ActionDescribe` from `base::action`. An optional execution binding
//! generates `ActionExec` under the consuming crate's `execute` feature.
//!
//! ```text
//! #[base::action(
//!     kind = <u16 literal>,                    // required
//!     tx_min = <u8 literal>,                   // required
//!     scope = <path to an ActScope const>,     // required; a bare ident X
//!                                              // expands to <base>::action::ActScope::X
//!     name = "<NAME override>",                // default: the struct ident
//!     base = <path>, field = <path>, sys = <path>,   // default ::base, ::field, ::sys
//!     description = "<static text>" | <fn(&T) -> String>,
//!     req_sign = <field ident> | <fn(&T, &[Address]) -> Ret<Vec<Address>>>,
//!     extra9 = <bool literal> | <fn(&T) -> bool>,
//!     validate = <fn(&T) -> Ret<()>>,          // run after Decode and FromJSON
//!     schema = <path to a &'static ActionSchema>,    // default: schema() == None
//!     transfer = (
//!         to = <field ident | AddrOrPtr expr>?,
//!         from = <field ident | AddrOrPtr expr>?,
//!         payload = Hac(e) | Sat(e) | Asset(e) | Hacd(count, names),   // required
//!     ),
//!     ctor = auto | none,                      // default auto: emit new()
//!     wire = derived | manual,                 // default derived; manual skips
//!                                              // Encode/Decode generation
//!     exec = "own" | exec(ledger = <path>),
//! )]
//! ```
//!
//! - A field name in `req_sign` resolves the address through `self.field.real(addrs)`.
//!   Other expressions are callbacks invoked with `(self, addrs)`.
//! - `extra9` accepts a boolean literal or a callback invoked with `self`.
//! - `transfer` defines `ActionConf::declared_intent`. Each endpoint is an
//!   `AddrOrPtr` field or expression cloned into `Some`. Omitting an endpoint
//!   selects the transaction's main account (`None`). The payload determines
//!   the `TransferAsset` variant.
//! - `exec(ledger = ..)` binds `ActionExec::execute`.
//!   Use `exec = "own"` or omit the key for a handwritten implementation.
//! - `baseline_types!` generates `nested()` for the enum. The single-action
//!   attribute only describes its type and leaves list membership to the caller.
//!
//! # `baseline_types!` list macro (one per leaf)
//!
//! ```text
//! baseline_types! {
//!     base: <path>,                // path to the base crate (any token path)
//!     field: <path>,               // path to the field crate
//!     sys: <path>,                 // optional, defaults to ::sys
//!     enum: Action,                // generated pub enum Action { .. }
//!     items: {
//!         action TransferHacTo,            // type-owned execution
//!         fn HacdMint: path::to::exec_fn,  // fn(&T, &mut dyn Ledger) -> Ret<ActOut>
//!         ast AstSelect,                   // generate the container struct
//!         ast AstIf,
//!     },
//! }
//! ```
//!
//! Generates a closed enum, one variant per item, and delegates its binary
//! codecs and action traits to the selected variant. The `kind`, `scope`,
//! `min_tx_type` and `name` methods come from the traits. The inherent
//! `from_json(json)` starts decoding at depth zero. The generated AST
//! containers enforce a depth limit of 64 during binary and JSON decoding.
//!
//! With the execute feature, ActionDispatch binds a single transaction extension
//! to the enum. Top-level and AST calls reuse the transaction session. The
//! host table only includes ledger actions declared CALL or CALL_ONLY. Its
//! adapters decode the body directly and run the shared admission checks.
//!
//! Compile-time checks: duplicate kinds are a const-eval compile error;
//! `AstSelect`/`AstIf` may only be listed via `ast`; an `ast AstIf` requires
//! an `ast AstSelect` item.
//!
//! # Rust action groups
//!
//! `protocol::compose_actions!` assembles reusable action groups into the
//! same flat enum and dispatch. The chain selects one set of groups for
//! nodes and the SDK. The SDK omits execution bindings and CALL_ONLY actions.

use proc_macro::TokenStream;

mod attr;
mod list;

/// Attribute macro for one action struct; see the crate docs for the grammar.
#[proc_macro_attribute]
pub fn action(args: TokenStream, input: TokenStream) -> TokenStream {
    let item = syn::parse_macro_input!(input as syn::ItemStruct);
    match attr::expand_action(args.into(), item) {
        Ok(tokens) => tokens.into(),
        Err(error) => error.into_compile_error().into(),
    }
}

/// Central-list macro; see the crate docs for the grammar.
#[proc_macro]
pub fn baseline_types(input: TokenStream) -> TokenStream {
    match syn::parse2::<list::ListInput>(input.into()).and_then(list::expand_baseline) {
        Ok(tokens) => tokens.into(),
        Err(error) => error.into_compile_error().into(),
    }
}
