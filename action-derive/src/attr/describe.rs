//! Emit the human description, schema lookup and JSON codec for a single action.

use super::ActionDefinition;
use proc_macro2::TokenStream;
use quote::quote;

impl ActionDefinition {
    pub(super) fn describe(&self) -> TokenStream {
        let Self {
            item,
            parsed,
            base,
            field,
            sys,
            kind,
            name_str,
            kind_str_lit,
            field_list_lit,
            field_name_lits,
            field_names,
            field_types,
            ..
        } = self;
        let ident = &item.ident;
        let description_method = match &parsed.description {
            Some(syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            })) => {
                let text = s.value();
                let lit = syn::LitStr::new(&text, s.span());
                quote! { fn description(&self) -> String { #lit.to_owned() } }
            }
            Some(other) => quote! { fn description(&self) -> String { (#other)(self) } },
            None => quote! {
                fn description(&self) -> String {
                    let mut s = String::new();
                    s.push_str(<Self as #base::action::ActionWire>::NAME);
                    s.push_str(" (kind ");
                    s.push_str(#kind_str_lit);
                    s.push_str("): ");
                    s.push_str(#field_list_lit);
                    s
                }
            },
        };
        let validate_call = self.validation();
        let schema_method = match &parsed.schema {
            Some(path) => quote! {
                fn schema(&self) -> Option<&'static #field::ActionSchema> { Some(&#path) }
            },
            None => quote! {
                fn schema(&self) -> Option<&'static #field::ActionSchema> { None }
            },
        };
        quote! {
            impl #base::action::ActionDescribe for #ident {
                #description_method
                #schema_method
                fn to_json(&self, out: &mut #field::Json) {
                    // Strict output (spec 10): kind first as a number, then the
                    // fields in declaration order, through the shared writer so
                    // keys are escaped and the format choices apply. `finish`
                    // closes the document; it is idempotent, so a caller that
                    // finishes again is still correct.
                    out.field("kind", &#field::Uint2::from(#kind));
                    #(
                        out.field(#field_name_lits, &self.#field_names);
                    )*
                    out.finish();
                }
                fn from_json(json: &str, depth: u8, ctx: #base::DecodeContext) -> #sys::Ret<Self> {
                    let _ = depth;
                    let entries = #field::json_object_entries(json)?;
                    let mut kind_raw: Option<&str> = None;
                    #(let mut #field_names: Option<#field_types> = None;)*
                    for (key, value) in entries {
                        match key {
                            "kind" => kind_raw = Some(value),
                            #( #field_name_lits => {
                                let mut v = <#field_types as ::core::default::Default>::default();
                                <#field_types as #field::FromJSON<#base::DecodeContext<'_>>>::from_json(&mut v, value, ctx)?;
                                #field_names = Some(v);
                            }, )*
                            // Spec 10: unknown fields are skipped.
                            _ => {}
                        }
                    }
                    let kind_raw = match kind_raw {
                        Some(v) => v,
                        None => return Err(#sys::errc(
                            #sys::codes::INVALID_FORMAT,
                            format!("action {} JSON missing required field kind", #name_str),
                        )),
                    };
                    // kind accepts the number or the NAME, quoted or unquoted.
                    let raw = kind_raw.trim();
                    let unq = raw.strip_prefix('"').and_then(|r| r.strip_suffix('"')).unwrap_or(raw);
                    let kind_ok = match unq.parse::<u16>() {
                        Ok(n) => n == #kind,
                        Err(_) => unq == #name_str,
                    };
                    if !kind_ok {
                        return Err(#sys::errc(
                            #sys::codes::INVALID_FORMAT,
                            format!("action {} JSON kind does not match: {:?}", #name_str, unq),
                        ));
                    }
                    #(
                        let #field_names = match #field_names {
                            Some(v) => v,
                            None => return Err(#sys::errc(
                                #sys::codes::INVALID_FORMAT,
                                format!("action {} JSON missing required field {}", #name_str, #field_name_lits),
                            )),
                        };
                    )*
                    let value = Self { #(#field_names ,)* };
                    #validate_call
                    Ok(value)
                }
            }
        }
    }
}
