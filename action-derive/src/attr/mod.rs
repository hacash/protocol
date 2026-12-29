//! `#[action(...)]` attribute expansion: per-action `Encode`/`Decode`,
//! `ActionWire`/`ActionConf`/`ActionDescribe` and (only on request)
//! `ActionExec` impls. All crate paths come from the invocation.

use proc_macro2::TokenStream;
use quote::{quote, ToTokens};
use syn::ItemStruct;

mod configuration;
mod describe;
mod intent;
mod parse;

mod wire;

pub(crate) fn expand_action(args: TokenStream, item: ItemStruct) -> syn::Result<TokenStream> {
    let definition = parse::definition(args, item)?;
    let declaration = definition.declaration();
    let wire = definition.wire();
    let configuration = definition.configuration()?;
    let description = definition.describe();
    let execution = definition.execution();

    Ok(quote! {
        #declaration
        #wire
        #configuration
        #description
        #execution
    })
}

/// Inputs shared by the generated impls. Keep fields in declaration order
/// for the constructor and both the binary and JSON codecs.
struct ActionDefinition {
    item: ItemStruct,
    parsed: AttrArgs,
    base: TokenStream,
    field: TokenStream,
    sys: TokenStream,
    kind: syn::LitInt,
    tx_min: syn::LitInt,
    scope_expr: TokenStream,
    name_str: syn::LitStr,
    kind_str_lit: syn::LitStr,
    field_names: Vec<syn::Ident>,
    field_types: Vec<syn::Type>,
    field_name_lits: Vec<syn::LitStr>,
    field_list_lit: syn::LitStr,
}

impl ActionDefinition {
    /// Apply the same hook after binary and JSON decoding.
    fn validation(&self) -> TokenStream {
        match &self.parsed.validate {
            Some(validate) => quote! { (#validate)(&value)?; },
            None => quote! {},
        }
    }

    fn declaration(&self) -> TokenStream {
        let Self {
            item,
            parsed,
            base,
            kind,
            scope_expr,
            tx_min,
            name_str,
            field_names,
            field_types,
            ..
        } = self;
        let ident = &item.ident;
        let attrs = &item.attrs;
        let derive_list = attrs
            .iter()
            .filter(|a| a.path().is_ident("derive"))
            .map(|a| a.to_token_stream().to_string())
            .collect::<Vec<_>>()
            .join(" ");
        let has_debug = derive_list.contains("Debug");
        let has_clone = derive_list.contains("Clone");
        let mut derive_attr = TokenStream::new();
        if !has_debug || !has_clone {
            let missing = match (has_debug, has_clone) {
                (true, false) => quote! { Clone },
                (false, true) => quote! { Debug },
                (false, false) => quote! { Debug, Clone },
                _ => unreachable!(),
            };
            derive_attr = quote! { #[derive(#missing)] };
        }

        let ctor_tokens = if parsed.ctor.unwrap_or(true) {
            let params: Vec<_> = field_names
                .iter()
                .zip(field_types.iter())
                .map(|(f, t)| quote! { #f: #t })
                .collect();
            let values: Vec<_> = field_names.iter().map(|f| quote! { #f }).collect();
            quote! {
                impl #ident {
                    /// Plain field-order constructor (the kind lives on the wire only).
                    pub fn new(#(#params ,)*) -> Self {
                        Self { #(#values ,)* }
                    }
                }
            }
        } else {
            quote! {}
        };

        quote! {
            #derive_attr
            #item
            #ctor_tokens

            impl #ident {
                pub const KIND: u16 = #kind;
                pub const NAME: &'static str = #name_str;
                pub const SCOPE: #base::action::ActScope = #scope_expr;
                pub const MIN_TX_TYPE: u8 = #tx_min;
            }
        }
    }
}

#[derive(Clone)]
enum PayloadSpec {
    Hac(syn::Expr),
    Sat(syn::Expr),
    Asset(syn::Expr),
    /// Grammar-compatible port of the old `Hacd(count, names)` form: `count`
    /// is accepted but not emitted — the names expression already carries the
    /// codec-validated diamond list.
    Hacd(syn::Expr, syn::Expr),
}

#[derive(Clone, Default)]
struct TransferSpec {
    to: Option<syn::Expr>,
    from: Option<syn::Expr>,
    payload: Option<PayloadSpec>,
}

#[derive(Default)]
struct AttrArgs {
    base: Option<syn::Path>,
    field: Option<syn::Path>,
    sys: Option<syn::Path>,
    kind: Option<syn::LitInt>,
    tx_min: Option<syn::LitInt>,
    scope: Option<syn::Path>,
    name: Option<syn::LitStr>,
    description: Option<syn::Expr>,
    req_sign: Option<syn::Expr>,
    extra9: Option<syn::Expr>,
    validate: Option<syn::Expr>,
    schema: Option<syn::Path>,
    transfer: Option<TransferSpec>,
    ctor: Option<bool>,
    wire_manual: Option<bool>,
    exec: Option<syn::Path>,
    /// Instance-content readers emitted into the
    /// generated `ActionConf` impl as method overrides (each takes a fn
    /// path `fn(&T) -> ...`).
    message_bytes: Option<syn::Expr>,
    blob_bytes: Option<syn::Expr>,
    chain_id_guard: Option<syn::Expr>,
    extra_signers: Option<syn::Expr>,
    repeat_expand: Option<syn::Expr>,
}
