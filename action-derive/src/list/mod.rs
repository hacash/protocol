//! `baseline_types!` list-macro expansion: the closed action enum, the two
//! AST containers (spec §4.3), static match-forward trait impls, the
//! depth-64 guards, and the admitted execution entries (feature `execute`).
//!
//! `expand_baseline` emits compile-time checks
//! for the supplied items, filters SDK entries and builds the enum. Each
//! child module handles one part of the generated API.

mod ast_if;
mod ast_select;
mod checks;
mod codec;
mod describe;
mod execute;
mod parse;

use ast_if::{expand_ast_if, expand_ast_if_impls};
use ast_select::{expand_ast_select, expand_ast_select_impls};
use codec::expand_enum_codecs;
use describe::{expand_enum_describe, expand_enum_inherent};
use execute::expand_enum_exec;
use proc_macro2::TokenStream;
use quote::quote;
use syn::Ident;

const AST_MAX_DEPTH: u8 = 64;
const AST_SELECT_KIND: u16 = 25;
const AST_IF_KIND: u16 = 26;
const AST_TX_MIN: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Binding {
    Ledger,
    Metered,
    Extended,
}

pub(crate) struct ListInput {
    tx_ext: syn::Type,
    host: bool,
    host_decode_error: Option<syn::Path>,
    pub(crate) base: TokenStream,
    pub(crate) field: TokenStream,
    pub(crate) sys: TokenStream,
    pub(crate) enum_name: Ident,
    pub(crate) items: Vec<ListItem>,
    /// Optional ledger parameter reader used by generated AST actions.
    /// With no override the expansion calls session.ledger().exec_params().
    pub(crate) exec_params: Option<TokenStream>,
    /// The SDK profile omits `CALL_ONLY` variants and all execution impls.
    /// An externally bound action can still supply its wire type.
    pub(crate) sdk: bool,
    /// Check annotated scopes and reject unannotated `CALL_ONLY` actions.
    pub(crate) assert_scopes: bool,
    pub(crate) binding_name: Option<Ident>,
}

pub(crate) enum ListItem {
    /// Type-owned execution (`<T as ActionExec>`).
    Action {
        variant: Ident,
        ty: syn::Path,
        /// List annotation `scope = <SCOPE_CONST>`.
        scope: Option<Ident>,
    },
    /// External fn binding: `fn(&T, &mut dyn Ledger) -> Ret<ActOut>`.
    FnExec {
        variant: Ident,
        ty: syn::Path,
        fpath: syn::Path,
        binding: Binding,
        scope: Option<Ident>,
    },
    /// Container item; the macro generates the struct.
    Ast(Ident),
}

impl ListItem {
    /// The action type path or the generated container name.
    fn ty_tokens(&self) -> TokenStream {
        match self {
            ListItem::Action { ty, .. } => quote! { #ty },
            ListItem::FnExec { ty, .. } => quote! { #ty },
            ListItem::Ast(t) => quote! { #t },
        }
    }

    /// The enum variant may differ from the type's ActionWire name.
    fn variant(&self) -> &Ident {
        match self {
            ListItem::Action { variant, .. } => variant,
            ListItem::FnExec { variant, .. } => variant,
            ListItem::Ast(t) => t,
        }
    }

    /// Span of the type (grammar-error reporting).
    fn ty_span(&self) -> proc_macro2::Span {
        match self {
            ListItem::Action { ty, .. } => ty.segments.first().map(|s| s.ident.span()),
            ListItem::FnExec { ty, .. } => ty.segments.first().map(|s| s.ident.span()),
            ListItem::Ast(t) => Some(t.span()),
        }
        .unwrap_or_else(proc_macro2::Span::call_site)
    }

    /// The `scope = ...` list annotation (containers carry none).
    fn scope(&self) -> Option<&Ident> {
        match self {
            ListItem::Action { scope, .. } => scope.as_ref(),
            ListItem::FnExec { scope, .. } => scope.as_ref(),
            ListItem::Ast(_) => None,
        }
    }

    pub(crate) fn is_call_only(&self) -> bool {
        self.scope().is_some_and(|scope| scope == "CALL_ONLY")
    }
}

struct Expansion<'a> {
    base: &'a TokenStream,
    field: &'a TokenStream,
    sys: &'a TokenStream,
    enum_name: &'a Ident,
    exec_params: Option<&'a TokenStream>,
}

pub(crate) fn expand_baseline(input: ListInput) -> syn::Result<TokenStream> {
    let ListInput {
        base,
        field,
        sys,
        enum_name,
        mut items,
        tx_ext,
        host,
        host_decode_error,
        exec_params,
        sdk,
        assert_scopes,
        binding_name,
    } = input;
    let ctx = Expansion {
        base: &base,
        field: &field,
        sys: &sys,
        enum_name: &enum_name,
        exec_params: exec_params.as_ref(),
    };

    let mut out = checks::expand_checks(&ctx, &items, assert_scopes);

    if sdk {
        items.retain(|item| !item.is_call_only());
    }

    let variants = items.iter().map(|item| {
        let ty = item.ty_tokens();
        let variant = item.variant();
        quote! { #variant(#ty) }
    });
    out.extend(quote! {
        /// Closed action set, with each variant using its action type's wire codec.
        #[derive(Clone, Debug)]
        pub enum #enum_name {
            #(#variants,)*
        }
    });

    for item in &items {
        if let ListItem::Ast(name) = item {
            match name.to_string().as_str() {
                "AstSelect" => out.extend(expand_ast_select(&ctx)),
                "AstIf" => out.extend(expand_ast_if(&ctx)),
                _ => unreachable!("validated"),
            }
        }
    }
    if let Some(binding_name) = binding_name {
        out.extend(expand_bindings(&ctx, &items, &binding_name));
    }

    out.extend(expand_enum_codecs(&ctx, &items));
    out.extend(expand_enum_describe(&ctx, &items));
    out.extend(expand_enum_inherent(&ctx, &items));
    // Execution machinery is NODE-leaf only (D2: sdk never emits the
    // execute-gated impls, regardless of features).
    if !sdk {
        out.extend(expand_enum_exec(&ctx, &items, &tx_ext));
        if host || host_decode_error.is_some() {
            out.extend(execute::expand_hosts(
                &ctx,
                &items,
                host_decode_error.as_ref(),
            ));
        }
    }
    for item in &items {
        if let ListItem::Ast(t) = item {
            match t.to_string().as_str() {
                "AstSelect" => out.extend(expand_ast_select_impls(&ctx, sdk)),
                "AstIf" => out.extend(expand_ast_if_impls(&ctx, sdk)),
                _ => unreachable!("validated"),
            }
        }
    }
    Ok(out)
}

fn expand_bindings(ctx: &Expansion, items: &[ListItem], binding_name: &Ident) -> TokenStream {
    let Expansion {
        base, enum_name, ..
    } = ctx;
    let entries: Vec<_> = items
        .iter()
        .map(|item| {
            let ty = item.ty_tokens();
            quote! {
                #binding_name {
                    kind: <#ty as #base::action::ActionConf>::KIND,
                    name: <#ty as #base::action::ActionWire>::NAME,
                    scope: <#ty as #base::action::ActionConf>::SCOPE,
                }
            }
        })
        .collect();
    let variants = items.iter().map(ListItem::variant);
    quote! {
        /// Wire metadata for one action variant.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct #binding_name {
            /// Big-endian kind prefix.
            pub kind: u16,
            /// Name declared by the action wire codec.
            pub name: &'static str,
            /// Execution scope declared by the action type.
            pub scope: #base::action::ActScope,
        }

        impl #enum_name {
            /// Wire metadata for all variants in declaration order.
            pub const BINDINGS: &'static [#binding_name] = &[#(#entries,)*];

            /// Wire metadata for this variant.
            pub const fn binding(&self) -> #binding_name {
                match self {
                    #(Self::#variants(_) => #entries,)*
                }
            }
        }
    }
}
