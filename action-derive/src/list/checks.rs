//! Generate const checks in the consumer so action kinds and scopes are
//! compared using their actual associated constants.
use super::{Expansion, ListItem};
use proc_macro2::TokenStream;
use quote::quote;

pub(super) fn expand_checks(
    ctx: &Expansion,
    items: &[ListItem],
    assert_scopes: bool,
) -> TokenStream {
    let Expansion {
        base, enum_name, ..
    } = ctx;
    let mut out = TokenStream::new();

    // Compile-time duplicate-kind rejection (const-eval panic = compile error).
    if !items.is_empty() {
        let kind_paths: Vec<_> = items
            .iter()
            .map(|item| {
                let ty = item.ty_tokens();
                quote! { <#ty as #base::action::ActionConf>::KIND }
            })
            .collect();
        out.extend(quote! {
            // Duplicate kind values are a compile error: unlike a lint, const
            // evaluation is never suppressed inside macro expansion.
            const _: () = {
                const fn __hac_kinds_unique(kinds: &[u16]) -> bool {
                    let mut i = 0;
                    while i < kinds.len() {
                        let mut j = i + 1;
                        while j < kinds.len() {
                            if kinds[i] == kinds[j] {
                                return false;
                            }
                            j += 1;
                        }
                        i += 1;
                    }
                    true
                }
                if !__hac_kinds_unique(&[#(#kind_paths ,)*]) {
                    panic!(concat!("duplicate action kind in central list ", stringify!(#enum_name)));
                }
            };
        });
    }

    // Check that each annotation matches its type, including excluded actions
    // in the SDK profile. Unannotated actions must have a wallet-callable
    // scope. The public fields and is_guard() distinguish all scope constants.
    if assert_scopes {
        let mut checks = Vec::new();
        for item in items {
            let ty = item.ty_tokens();
            match item.scope() {
                Some(annot) => checks.push(quote! {
                    if !__hac_scope_eq(
                        <#ty as #base::action::ActionConf>::SCOPE,
                        #base::action::ActScope::#annot,
                    ) {
                        panic!(concat!(
                            "central list scope annotation mismatch for ",
                            stringify!(#ty),
                            ": the list annotates scope = ",
                            stringify!(#annot),
                            " but the type's ActionConf::SCOPE differs"
                        ));
                    }
                }),
                None => checks.push(quote! {
                    // CALL_ONLY = `allow_call && top.is_none()`; an unannotated
                    // list item must not resolve to it.
                    if <#ty as #base::action::ActionConf>::SCOPE.allow_call
                        && <#ty as #base::action::ActionConf>::SCOPE.top.is_none()
                    {
                        panic!(concat!(
                            "central list action ",
                            stringify!(#ty),
                            " is CALL_ONLY but carries no `scope = CALL_ONLY` annotation"
                        ));
                    }
                }),
            }
        }
        if !checks.is_empty() {
            out.extend(quote! {
                const _: () = {
                    const fn __hac_scope_eq(a: #base::action::ActScope, b: #base::action::ActScope) -> bool {
                        let top_eq = match (a.top, b.top) {
                            (None, None) => true,
                            (Some(x), Some(y)) => match (x, y) {
                                (#base::action::TopRule::None, #base::action::TopRule::None) => true,
                                (#base::action::TopRule::Only, #base::action::TopRule::Only) => true,
                                (#base::action::TopRule::OnlyCanWithGuard, #base::action::TopRule::OnlyCanWithGuard) => true,
                                (#base::action::TopRule::Unique, #base::action::TopRule::Unique) => true,
                                _ => false,
                            },
                            _ => false,
                        };
                        top_eq && a.allow_ast == b.allow_ast && a.allow_call == b.allow_call
                            && a.is_guard() == b.is_guard()
                    }
                    #(#checks)*
                };
            });
        }
    }

    out
}
