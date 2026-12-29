//! Resolve transfer endpoints and assets for the generated declared_intent method.

use super::{ActionDefinition, PayloadSpec};
use proc_macro2::TokenStream;
use quote::quote;

impl ActionDefinition {
    pub(super) fn intent(&self) -> syn::Result<TokenStream> {
        let Self {
            parsed,
            base,
            field,
            ..
        } = self;
        let intent_method = match &parsed.transfer {
            Some(spec) => {
                let to = match &spec.to {
                    Some(e) => endpoint_expr(e),
                    None => quote! { None },
                };
                let from = match &spec.from {
                    Some(e) => endpoint_expr(e),
                    None => quote! { None },
                };
                let (asset_prelude, asset) = asset_expr(
                    spec.payload
                        .as_ref()
                        .expect("transfer parser requires payload"),
                    base,
                    field,
                )?;
                quote! {
                    fn declared_intent(&self) -> Option<#base::action::TransferIntent> {
                        #asset_prelude
                        Some(#base::action::TransferIntent {
                            from: #from,
                            to: #to,
                            asset: #asset,
                        })
                    }
                }
            }
            None => quote! {},
        };
        Ok(intent_method)
    }
}

/// A plain identifier is a struct field access (`self.field`); any other
/// expression passes through verbatim.
fn field_or_expr(expr: &syn::Expr) -> TokenStream {
    if let syn::Expr::Path(p) = expr {
        if let Some(id) = p.path.get_ident() {
            return quote! { self.#id };
        }
    }
    quote! { #expr }
}

fn endpoint_expr(expr: &syn::Expr) -> TokenStream {
    // AddrOrPtr already carries either the inline address or its pointer.
    let value = field_or_expr(expr);
    quote! { Some(#value.clone()) }
}

/// Returns (prelude statements, asset expression) for the declared intent.
/// Payload fields are owned values inside `&self`, so the intent clones them
/// (field::Amount / AssetAmt / name lists are not Copy). The Hacd
/// payload wraps the named diamond(s) into `field`'s max-200 list; a payload
/// that fails the wrap declares NO intent (`return None`) — lossless.
fn asset_expr(
    payload: &PayloadSpec,
    base: &TokenStream,
    field: &TokenStream,
) -> syn::Result<(TokenStream, TokenStream)> {
    Ok(match payload {
        PayloadSpec::Hac(e) => {
            let v = field_or_expr(e);
            (
                quote! {},
                quote! { #base::action::TransferAsset::Hac(#v.clone()) },
            )
        }
        PayloadSpec::Sat(e) => {
            let v = field_or_expr(e);
            (
                quote! {},
                quote! { #base::action::TransferAsset::Sat(#v.clone()) },
            )
        }
        PayloadSpec::Asset(e) => {
            let v = field_or_expr(e);
            (
                quote! {},
                quote! { #base::action::TransferAsset::Asset(#v.clone()) },
            )
        }
        PayloadSpec::Hacd(_count, names) => {
            let v = field_or_expr(names);
            // The payload field is either a single `DiamondName` (the
            // single-diamond kinds 5-8-from variants) or already a
            // `DiamondNameListMax200` (the multi-name kinds). A local
            // adapter trait lets one emission serve both shapes; a payload
            // that fails the wrap declares NO intent (`return None`).
            let prelude = quote! {
                trait __IntoDiaList {
                    fn __into_dia_list(self)
                        -> ::core::result::Result<#field::DiamondNameListMax200, ()>;
                }
                impl __IntoDiaList for #field::DiamondName {
                    fn __into_dia_list(self)
                        -> ::core::result::Result<#field::DiamondNameListMax200, ()> {
                        <#field::DiamondNameListMax200>::one(self)
                            .map_err(|_| ())
                    }
                }
                impl __IntoDiaList for #field::DiamondNameListMax200 {
                    fn __into_dia_list(self)
                        -> ::core::result::Result<#field::DiamondNameListMax200, ()> {
                        ::core::result::Result::Ok(self)
                    }
                }
                let __dia_list = match (#v.clone()).__into_dia_list() {
                    ::core::result::Result::Ok(list) => list,
                    ::core::result::Result::Err(_) => {
                        return ::core::option::Option::None;
                    }
                };
            };
            (
                prelude,
                quote! { #base::action::TransferAsset::Diamond(__dia_list) },
            )
        }
    })
}
