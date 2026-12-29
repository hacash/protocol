//! Emit ActionConf methods and optional execution bindings.

use super::ActionDefinition;
use proc_macro2::TokenStream;
use quote::quote;

impl ActionDefinition {
    pub(super) fn configuration(&self) -> syn::Result<TokenStream> {
        let Self {
            item,
            parsed,
            base,
            field,
            sys,
            kind,
            scope_expr,
            tx_min,
            ..
        } = self;
        let ident = &item.ident;
        let intent_method = self.intent()?;
        let req_sign_method = match &parsed.req_sign {
            Some(expr) => {
                // A named AddrOrPtr resolves through the transaction address table.
                // Other expressions are callbacks that compute their own signers.
                let body = match plain_ident(expr) {
                    Some(f) => quote! { Ok(vec![self.#f.real(addrs)?]) },
                    None => quote! { (#expr)(self, addrs) },
                };
                quote! {
                    fn req_sign(&self, addrs: &[#field::Address]) -> #sys::Ret<Vec<#field::Address>> {
                        #body
                    }
                }
            }
            None => quote! {},
        };
        let extra9_method = match &parsed.extra9 {
            Some(expr) => {
                let body = match expr {
                    syn::Expr::Lit(_) => quote! { #expr },
                    _ => quote! { (#expr)(self) },
                };
                quote! { fn extra9(&self) -> bool { #body } }
            }
            None => quote! {},
        };
        // Optional instance-content readers (fn(&T) -> ... paths).
        let content_readers = [
            ("message_bytes", &parsed.message_bytes),
            ("blob_bytes", &parsed.blob_bytes),
        ];
        let mut content_methods = TokenStream::new();
        for (name, expr) in content_readers {
            if let Some(expr) = expr {
                let ident = syn::Ident::new(name, proc_macro2::Span::call_site());
                content_methods.extend(quote! {
                    fn #ident(&self) -> Option<&[u8]> { (#expr)(self) }
                });
            }
        }
        if let Some(expr) = &parsed.extra_signers {
            content_methods.extend(quote! {
                fn extra_signers(&self, addrs: &[#field::Address], policy: &#base::ChainPolicy) -> #sys::Ret<Vec<#field::Address>> {
                    (#expr)(self, addrs,policy)
                }
            });
        }
        if let Some(expr) = &parsed.chain_id_guard {
            content_methods.extend(quote! {
                fn chain_id_guard(&self, chain_id: u32) -> Option<#sys::Rerr> {
                    Some((#expr)(self, chain_id))
                }
            });
        }
        if let Some(expr) = &parsed.repeat_expand {
            content_methods.extend(quote! {
                fn repeat_expand(&self) -> Option<#base::action::RepeatShape> { (#expr)(self) }
            });
        }
        Ok(quote! {
            impl #base::action::ActionConf for #ident {
                const KIND: u16 = #kind;
                const SCOPE: #base::action::ActScope = #scope_expr;
                const MIN_TX_TYPE: u8 = #tx_min;
                #intent_method
                #req_sign_method
                #extra9_method
                #content_methods
            }
        })
    }
}

fn plain_ident(expr: &syn::Expr) -> Option<&syn::Ident> {
    match expr {
        syn::Expr::Path(p) => p.path.get_ident(),
        _ => None,
    }
}

impl ActionDefinition {
    pub(super) fn execution(&self) -> TokenStream {
        let Self {
            item,
            parsed,
            base,
            sys,
            ..
        } = self;
        let ident = &item.ident;
        match &parsed.exec {
            Some(l) => quote! {
                #[cfg(feature = "execute")]
                impl #base::action::ActionExec for #ident {
                    fn execute(&self, ctx: &mut dyn #base::ledger::Ledger) -> #sys::Ret<#base::action::ActOut> {
                        (#l)(self, ctx)
                    }
                }
            },
            // `exec = "own"` or no exec key: the type author writes the impl.
            _ => quote! {},
        }
    }
}
