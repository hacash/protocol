//! Forward configuration, signing requirements and JSON to each variant.

use super::{Expansion, ListItem};
use proc_macro2::TokenStream;
use quote::quote;

pub(super) fn expand_enum_describe(ctx: &Expansion, items: &[ListItem]) -> TokenStream {
    let Expansion {
        base,
        field,
        sys,
        enum_name,
        ..
    } = ctx;

    let conf_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionConf::declared_intent(x) }
        })
        .collect();
    let req_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionConf::req_sign(x, addrs) }
        })
        .collect();
    let extra9_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionConf::extra9(x) }
        })
        .collect();
    let flags_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionConf::required_flags(x) }
        })
        .collect();
    // The §8.8 typed downcast replacements forward per instance too — the
    // flow (repeat precheck, sibling reads, the type-3 signer set) reads
    // them off the enum, never off the concrete types.
    let repeat_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionConf::repeat_expand(x) }
        })
        .collect();
    let extra_signers_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionConf::extra_signers(x, addrs,policy) }
        })
        .collect();
    let message_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionConf::message_bytes(x) }
        })
        .collect();
    let blob_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionConf::blob_bytes(x) }
        })
        .collect();
    let chain_id_guard_forwards = items.iter().map(|item| {
        let v = item.variant();
        quote! { #enum_name::#v(x) => #base::action::ActionConf::chain_id_guard(x, chain_id) }
    });
    // Per-instance accessors (spec 4.2 table): the enum OVERRIDES the trait
    // defaults with static match forwards to each arm's consts.
    let kind_override_arms: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            let ty = item.ty_tokens();
            quote! { #enum_name::#v(_) => <#ty as #base::action::ActionConf>::KIND }
        })
        .collect();
    let scope_override_arms: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            let ty = item.ty_tokens();
            quote! { #enum_name::#v(_) => <#ty as #base::action::ActionConf>::SCOPE }
        })
        .collect();
    let min_override_arms: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            let ty = item.ty_tokens();
            quote! { #enum_name::#v(_) => <#ty as #base::action::ActionConf>::MIN_TX_TYPE }
        })
        .collect();

    // nested(): only container arms return Some (spec 4.1/4.2).
    let nested_arms: Vec<_> = items
        .iter()
        .filter_map(|item| match item {
            ListItem::Ast(t) if *t == "AstSelect" => Some(quote! {
                #enum_name::AstSelect(x) => Some(#base::action::NestedActions {
                    depth_inc: 1usize,
                    branches: vec![x.actions.iter().collect()],
                }),
            }),
            ListItem::Ast(t) if *t == "AstIf" => Some(quote! {
                #enum_name::AstIf(x) => Some(#base::action::NestedActions {
                    depth_inc: 2usize,
                    branches: vec![
                        x.cond.actions.iter().collect(),
                        x.br_if.actions.iter().collect(),
                        x.br_else.actions.iter().collect(),
                    ],
                }),
            }),
            _ => None,
        })
        .collect();

    let desc_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionDescribe::description(x) }
        })
        .collect();
    let schema_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionDescribe::schema(x) }
        })
        .collect();
    let json_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionDescribe::to_json(x, out) }
        })
        .collect();

    let kind_arms: Vec<_> = items
        .iter()
        .map(|item| {
            let ty = item.ty_tokens();
            let v = item.variant();
            quote! { <#ty as #base::action::ActionConf>::KIND => <#ty as #base::action::ActionDescribe>::from_json(json, depth, ctx).map(#enum_name::#v) }
        })
        .collect();
    let name_arms: Vec<_> = items
        .iter()
        .map(|item| {
            let ty = item.ty_tokens();
            let v = item.variant();
            quote! { <#ty as #base::action::ActionWire>::NAME => <#ty as #base::action::ActionDescribe>::from_json(json, depth, ctx).map(#enum_name::#v) }
        })
        .collect();
    let enum_str = enum_name.to_string();

    quote! {
        impl #base::action::ActionConf for #enum_name {
            // Placeholder consts (fail closed if generic code ever reads
            // them): the enum dispatches per instance through the trait
            // method overrides below (spec 4.2: kind/scope/min_tx_type/name
            // are static match forwards; no inherent shadowing).
            const KIND: u16 = 0;
            const SCOPE: #base::action::ActScope = #base::action::ActScope::CALL_ONLY;
            const MIN_TX_TYPE: u8 = u8::MAX;

            fn declared_intent(&self) -> Option<#base::action::TransferIntent> {
                match self {
                    #(#conf_forwards,)*
                }
            }
            fn req_sign(&self, addrs: &[#field::Address]) -> #sys::Ret<Vec<#field::Address>> {
                match self {
                    #(#req_forwards,)*
                }
            }
            fn extra9(&self) -> bool {
                match self {
                    #(#extra9_forwards,)*
                }
            }
            fn required_flags(&self) -> u64 {
                match self {
                    #(#flags_forwards,)*
                }
            }
            fn kind(&self) -> u16 {
                match self {
                    #(#kind_override_arms,)*
                }
            }
            fn scope(&self) -> #base::action::ActScope {
                match self {
                    #(#scope_override_arms,)*
                }
            }
            fn min_tx_type(&self) -> u8 {
                match self {
                    #(#min_override_arms,)*
                }
            }
            fn repeat_expand(&self) -> Option<#base::action::RepeatShape> {
                match self {
                    #(#repeat_forwards,)*
                }
            }
            fn extra_signers(&self, addrs: &[#field::Address], policy: &#base::ChainPolicy) -> #sys::Ret<Vec<#field::Address>> {
                match self {
                    #(#extra_signers_forwards,)*
                }
            }
            fn message_bytes(&self) -> Option<&[u8]> {
                match self {
                    #(#message_forwards,)*
                }
            }
            fn blob_bytes(&self) -> Option<&[u8]> {
                match self {
                    #(#blob_forwards,)*
                }
            }
            fn chain_id_guard(&self, chain_id: u32) -> Option<#sys::Rerr> {
                match self {
                    #(#chain_id_guard_forwards,)*
                }
            }
            fn nested(&self) -> Option<#base::action::NestedActions<'_, Self>> {
                match self {
                    #(#nested_arms)*
                    _ => None,
                }
            }
        }

        impl #base::action::ActionDescribe for #enum_name {
            fn description(&self) -> String {
                match self {
                    #(#desc_forwards,)*
                }
            }
            fn schema(&self) -> Option<&'static #field::ActionSchema> {
                match self {
                    #(#schema_forwards,)*
                }
            }
            fn to_json(&self, out: &mut #field::Json) {
                match self {
                    #(#json_forwards,)*
                }
            }
            /// Read `kind` (number or NAME, quoted or unquoted), match it to
            /// an arm, and let the arm's `from_json` re-validate (spec 10).
            fn from_json(json: &str, depth: u8, ctx: #base::DecodeContext) -> #sys::Ret<Self> {
                let entries = #field::json_object_entries(json)?;
                let mut raw: Option<&str> = None;
                for (key, value) in entries {
                    match key {
                        "kind" => raw = Some(value),
                        // Unknown fields are skipped; the arm validates its own.
                        _ => {}
                    }
                }
                let raw = match raw {
                    Some(v) => v,
                    None => return Err(#sys::errc(
                        #sys::codes::INVALID_FORMAT,
                        format!("action JSON missing required field kind for the {} list", #enum_str),
                    )),
                };
                let trimmed = raw.trim();
                let unq = trimmed
                    .strip_prefix('"')
                    .and_then(|r| r.strip_suffix('"'))
                    .unwrap_or(trimmed);
                if let Ok(n) = unq.parse::<u16>() {
                    match n {
                        #(#kind_arms,)*
                        other => Err(#sys::errc(
                            #sys::codes::INVALID_FORMAT,
                            format!("action kind {} is not on the {} list", other, #enum_str),
                        )),
                    }
                } else {
                    match unq {
                        #(#name_arms,)*
                        other => Err(#sys::errc(
                            #sys::codes::INVALID_FORMAT,
                            format!("action name {:?} is not on the {} list", other, #enum_str),
                        )),
                    }
                }
            }
        }
    }
}

pub(super) fn expand_enum_inherent(ctx: &Expansion, items: &[ListItem]) -> TokenStream {
    let Expansion {
        base,
        sys,
        enum_name,
        ..
    } = ctx;
    let _ = items;
    quote! {
        impl #enum_name {
            /// JSON entry of spec 10: depth 0. (The per-instance
            /// kind()/scope()/min_tx_type()/name() accessors live on the
            /// traits only — inherent copies would shadow the trait methods
            /// and trap generic callers.)
            pub fn from_json(json: &str, ctx: #base::DecodeContext) -> #sys::Ret<Self> {
                <Self as #base::action::ActionDescribe>::from_json(json, 0, ctx)
            }
        }
    }
}
