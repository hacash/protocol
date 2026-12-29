//! Generate typed transaction dispatch and host rows from the same list.
use super::{Binding, Expansion, ListItem};
use proc_macro2::TokenStream;
use quote::quote;

fn host_items(items: &[ListItem]) -> impl Iterator<Item = &ListItem> {
    items.iter().filter(|item| {
        item.scope()
            .is_some_and(|s| s == "CALL" || s == "CALL_ONLY")
    })
}

/// The table is built from declared CALL and CALL_ONLY entries. The VM
/// separately decides which rows are enabled and checks frame permissions.
fn host_table(
    ctx: &Expansion,
    items: &[ListItem],
    name: syn::Ident,
    map_error: Option<&syn::Path>,
) -> TokenStream {
    let Expansion {
        base, sys, ..
    } = ctx;
    let arms = host_items(items).filter_map(|item| {
        let ty = item.ty_tokens();
        let execute = match item {
            ListItem::Action {..} => quote!(<#ty as #base::action::ActionExec>::execute),
            ListItem::FnExec {fpath, binding: Binding::Ledger, ..} => quote!(#fpath),
            _ => return Some(quote!( _ => compile_error!("a host action must execute against the ledger alone"), )),
        };
        let kind = quote!(<#ty as #base::action::ActionConf>::KIND);
        let diagnostic = map_error.map(|mapper| quote!(.map_err(|e| #mapper(#kind, e))));
        Some(quote! {
            #kind => Some(|ledger, body| {
                let mut cur = #base::Cursor::new(body, ledger.env().decode_context());
                let action = <#ty>::decode_body(&mut cur)#diagnostic?;
                if cur.remaining() != 0 {
                    let used = cur.used() + 2;
                    let total = body.len() + 2;
                    return Err(#sys::errc(#sys::codes::INVALID_FORMAT,
                        format!("action parse length mismatch: consumed {used} but body length is {total}")));
                }
                #base::action_runtime::host(ledger, &action, #execute)
            }),
        })
    });
    quote! {
        pub fn #name(kind: u16) -> Option<fn(&mut dyn #base::ledger::Ledger, &[u8]) -> #sys::Ret<#base::action::ActOut>> {
            match kind {
                #(#arms)*
                _ => None,
            }
        }
    }
}

pub(super) fn expand_enum_exec(
    ctx: &Expansion,
    items: &[ListItem],
    tx_ext: &syn::Type,
) -> TokenStream {
    let Expansion {
        base,
        sys,
        enum_name,
        ..
    } = ctx;
    let arms = items.iter().map(|item| {
        let variant = item.variant();
        let ty = item.ty_tokens();
        let body = match item {
            ListItem::Action { .. } => {
                quote!(<#ty as #base::action::ActionExec>::execute(a, session.ledger_mut()))
            }
            ListItem::Ast(_) => {
                quote!(<#ty as #base::action::ActionDispatch>::dispatch(a, session))
            }
            ListItem::FnExec {
                fpath,
                binding: Binding::Ledger,
                ..
            } => quote!(#fpath(a, session.ledger_mut())),
            ListItem::FnExec {
                fpath,
                binding: Binding::Metered,
                ..
            } => quote!({
                let (ledger, gas, _) = session.split();
                #fpath(a, ledger, gas)
            }),
            ListItem::FnExec {
                fpath,
                binding: Binding::Extended,
                ..
            } => quote!({
                let (ledger, gas, ext) = session.split();
                #fpath(a, ledger, gas, ext)
            }),
        };
        quote!(Self::#variant(a) => #body)
    });
    quote! {
        #[cfg(feature = "execute")]
        impl #base::action::ActionDispatch for #enum_name {
            type TxExt = #tx_ext;
            fn dispatch(&self, session: &mut #base::exec_session::ExecSession<'_, Self::TxExt>) -> #sys::Ret<#base::action::ActOut> {
                match self {
                    #(#arms,)*
                }
            }
        }
    }
}

/// Only chains exposing action calls need a Host registry.
pub(super) fn expand_hosts(
    ctx: &Expansion,
    items: &[ListItem],
    map_error: Option<&syn::Path>,
) -> TokenStream {
    let Expansion {
        base, enum_name, ..
    } = ctx;
    let rows = host_items(items).map(|item| {
        let ty = item.ty_tokens();
        quote!((<#ty as #base::action::ActionConf>::KIND, <#ty as #base::action::ActionWire>::NAME))
    });
    let host = host_table(ctx, items, syn::parse_quote!(host_fn), None);
    let diagnostic = map_error
        .map(|map| host_table(ctx, items, syn::parse_quote!(diagnostic_host_fn), Some(map)));
    quote! {
        #[cfg(feature = "execute")]
        impl #enum_name {
            /// Validate the chain's external ABI against the very actions used for dispatch.
            pub const HOST_ACTIONS: &'static [(u16, &'static str)] = &[#(#rows,)*];
            #host
            #diagnostic
        }
    }
}
