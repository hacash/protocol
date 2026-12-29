//! Generate binary codecs, kind dispatch and depth checks for the central enum.

use super::{Expansion, ListItem};
use proc_macro2::TokenStream;
use quote::quote;

pub(super) fn expand_enum_codecs(ctx: &Expansion, items: &[ListItem]) -> TokenStream {
    let Expansion {
        base,
        field,
        sys,
        enum_name,
        ..
    } = ctx;
    let enum_str = enum_name.to_string();
    let validation = items.iter().map(|item| {
        let v = item.variant();
        quote! {#enum_name::#v(x)=>#field::Decode::validate(x, ctx)}
    });
    let arms_encode: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #field::Encode::size(x) }
        })
        .collect();
    let arms_encode_to: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #field::Encode::encode_to(x, out) }
        })
        .collect();
    let arms_decode_in: Vec<_> = items
        .iter()
        .map(|item| {
            let ty = item.ty_tokens();
            let v = item.variant();
            quote! { <#ty as #base::action::ActionConf>::KIND => <#ty as #base::action::ActionWire>::decode_in(&mut inner, depth).map(#enum_name::#v) }
        })
        .collect();

    let name_override_arms: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            let ty = item.ty_tokens();
            quote! { #enum_name::#v(_) => <#ty as #base::action::ActionWire>::NAME }
        })
        .collect();

    quote! {
        impl #field::Encode for #enum_name {
            fn size(&self) -> usize {
                match self {
                    #(#arms_encode,)*
                }
            }

            fn encode_to(&self, out: &mut Vec<u8>) {
                match self {
                    #(#arms_encode_to,)*
                }
            }
        }

        impl #field::Decode<#base::DecodeContext<'_>> for #enum_name {
            /// Decode one listed action (prefix decode; the caller checks for
            /// trailing bytes). Depth 0: this is a top-level action.
            fn validate(&self, ctx: #base::DecodeContext) -> #sys::Ret<()> {
                match self {#(#validation,)*}
            }
            fn decode(buf: &[u8], ctx: #base::DecodeContext) -> #sys::Ret<(Self, usize)> {
                let mut cur = #base::Cursor::new(buf, ctx);
                let value = <Self as #base::action::ActionWire>::decode_in(&mut cur, 0)?;
                Ok((value, cur.used()))
            }
        }

        impl #base::action::ActionWire for #enum_name {
            const NAME: &'static str = #enum_str;
            /// Peek the kind (the arm codecs read and validate it themselves,
            /// exactly like the old registry dispatch) and delegate. The
            /// peek does NOT advance: each arm codec re-reads its own kind
            /// prefix, and the outer cursor advances by the arm's consumed
            /// length through `read_with`.
            fn decode_in(cur: &mut #base::Cursor, depth: u8) -> #sys::Ret<Self> {
                let ctx = cur.context();
                cur.read_with(|rest| {
                    if rest.len() < 2 {
                        return Err(#sys::errc(
                            #sys::codes::INVALID_FORMAT,
                            "action kind prefix is truncated",
                        ));
                    }
                    let kind = u16::from_be_bytes([rest[0], rest[1]]);
                    let mut inner = #base::Cursor::new(rest, ctx);
                    let value = match kind {
                        #(#arms_decode_in,)*
                        other => {
                            return Err(#sys::errc(
                                #sys::codes::INVALID_FORMAT,
                                format!("action kind {} is not on the {} list", other, #enum_str),
                            ));
                        }
                    };
                    Ok((value?, inner.used()))
                })
            }
            /// Per-instance NAME accessor (spec 4.2): static forward to the
            /// arm type (no inherent shadowing).
            fn name(&self) -> &'static str {
                match self {
                    #(#name_override_arms,)*
                }
            }
        }
    }
}
