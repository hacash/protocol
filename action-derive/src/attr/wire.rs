//! Emit the kind-prefixed binary codec and cursor-based ActionWire implementation.

use super::ActionDefinition;
use proc_macro2::TokenStream;
use quote::quote;

impl ActionDefinition {
    pub(super) fn wire(&self) -> TokenStream {
        let Self {
            item,
            parsed,
            base,
            field,
            sys,
            kind,
            name_str,
            field_names,
            field_types,
            ..
        } = self;
        let ident = &item.ident;
        let validate_call = self.validation();

        let wire_manual = parsed.wire_manual.unwrap_or(false);
        let wire_impls = if wire_manual {
            quote! {}
        } else {
            quote! {
                impl #field::Encode for #ident {
                    fn size(&self) -> usize {
                        2usize #(+ #field::Encode::size(&self.#field_names))*
                    }

                    fn encode_to(&self, out: &mut Vec<u8>) {
                        out.extend_from_slice(&u16::to_be_bytes(#kind));
                        #(#field::Encode::encode_to(&self.#field_names, out);)*
                    }
                }
                impl #field::Decode<#base::DecodeContext<'_>> for #ident {
                    fn validate(&self, ctx: #base::DecodeContext) -> #sys::Ret<()> {
                        #(#field::Decode::validate(&self.#field_names, ctx)?;)*
                        Ok(())
                    }
                    fn decode(buf: &[u8], ctx: #base::DecodeContext) -> #sys::Ret<(Self, usize)> {
                        let mut cur = #base::Cursor::new(buf, ctx);
                        let value = <Self as #base::action::ActionWire>::decode_in(&mut cur, 0)?;
                        Ok((value, cur.used()))
                    }
                }
            }
        };

        quote! {
            #wire_impls

            impl #base::action::ActionWire for #ident {
                const NAME: &'static str = #name_str;
                fn decode_in(cur: &mut #base::Cursor, depth: u8) -> #sys::Ret<Self> {
                    let _ = depth;
                    let kb: [u8; 2] = cur.read_bytes(2)?.try_into().expect("action kind prefix is two bytes");
                    let got = u16::from_be_bytes(kb);
                    if got != #kind {
                        return Err(#sys::errc(
                            #sys::codes::INVALID_FORMAT,
                            format!("action {} kind mismatch: expected {} got {}", #name_str, #kind, got),
                        ));
                    }
                    Self::decode_body(cur)
                }
            }

            impl #ident {
                /// The host table already selected the wire kind. Decode the
                /// exact same fields and validations as the prefixed codec.
                pub fn decode_body(cur: &mut #base::Cursor) -> #sys::Ret<Self> {
                    #(let #field_names: #field_types = cur.read()?;)*
                    let value = Self { #(#field_names ,)* };
                    #validate_call
                    Ok(value)
                }
            }
        }
    }
}
