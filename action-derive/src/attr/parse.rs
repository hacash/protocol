//! Parse macro keys, validate the action kind and collect ordered fields.

use super::{ActionDefinition, AttrArgs, PayloadSpec, TransferSpec};
use proc_macro2::TokenStream;
use quote::{quote, ToTokens};
use syn::parse::Parser;
use syn::ItemStruct;

impl syn::parse::Parse for TransferSpec {
    fn parse(input: syn::parse::ParseStream) -> syn::Result<Self> {
        let content;
        syn::parenthesized!(content in input);
        let mut out = TransferSpec::default();
        while !content.is_empty() {
            let key: syn::Ident = content.parse()?;
            let _: syn::Token![=] = content.parse()?;
            if key == "to" || key == "from" {
                let expr: syn::Expr = content.parse()?;
                if key == "to" {
                    out.to = Some(expr);
                } else {
                    out.from = Some(expr);
                }
            } else if key == "payload" {
                let kind: syn::Ident = content.parse()?;
                let inner;
                syn::parenthesized!(inner in content);
                let payload = match kind.to_string().as_str() {
                    "Hac" => PayloadSpec::Hac(inner.parse()?),
                    "Sat" => PayloadSpec::Sat(inner.parse()?),
                    "Asset" => PayloadSpec::Asset(inner.parse()?),
                    "Hacd" => {
                        let a = inner.parse()?;
                        let _: syn::Token![,] = inner.parse()?;
                        PayloadSpec::Hacd(a, inner.parse()?)
                    }
                    _ => {
                        return Err(syn::Error::new(
                            kind.span(),
                            "payload must be Hac, Sat, Asset, or Hacd",
                        ))
                    }
                };
                out.payload = Some(payload);
            } else {
                return Err(syn::Error::new(
                    key.span(),
                    "transfer expects to, from, or payload",
                ));
            }
            if content.peek(syn::Token![,]) {
                let _: syn::Token![,] = content.parse()?;
            }
        }
        if out.payload.is_none() {
            return Err(syn::Error::new(input.span(), "transfer requires payload"));
        }
        Ok(out)
    }
}

fn parse_exec_binding(content: syn::parse::ParseStream) -> syn::Result<syn::Path> {
    let key: syn::Ident = content.parse()?;
    if key != "ledger" {
        return Err(syn::Error::new(key.span(), "exec expects ledger = <path>"));
    }
    content.parse::<syn::Token![=]>()?;
    let path = content.parse()?;
    if content.peek(syn::Token![,]) {
        content.parse::<syn::Token![,]>()?;
    }
    if !content.is_empty() {
        return Err(content.error("use the chain action list for extension execution bindings"));
    }
    Ok(path)
}

fn parse_args(args: TokenStream) -> syn::Result<AttrArgs> {
    let mut out = AttrArgs::default();
    syn::meta::parser(|meta| {
        if meta.path.is_ident("kind") {
            out.kind = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("tx_min") {
            out.tx_min = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("scope") {
            out.scope = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("name") {
            out.name = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("description") || meta.path.is_ident("desc") {
            out.description = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("req_sign") {
            out.req_sign = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("extra9") {
            out.extra9 = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("validate") {
            out.validate = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("schema") {
            out.schema = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("transfer") {
            if meta.input.peek(syn::Token![=]) {
                let _: syn::Token![=] = meta.input.parse()?;
                out.transfer = Some(meta.input.parse()?);
            } else if meta.input.peek(syn::token::Paren) {
                // Both `transfer = (...)` and `transfer(...)` spellings.
                out.transfer = Some(meta.input.parse()?);
            } else {
                return Err(meta.error("transfer requires a specification"));
            }
        } else if meta.path.is_ident("ctor") {
            let _: syn::Token![=] = meta.input.parse()?;
            let value: syn::Ident = meta.input.parse()?;
            out.ctor = Some(match value.to_string().as_str() {
                "auto" | "default" => true,
                "none" | "manual" => false,
                _ => {
                    return Err(syn::Error::new(
                        value.span(),
                        "ctor must be auto, default, manual, or none",
                    ))
                }
            });
        } else if meta.path.is_ident("wire") {
            let _: syn::Token![=] = meta.input.parse()?;
            let value: syn::Ident = meta.input.parse()?;
            out.wire_manual = Some(match value.to_string().as_str() {
                "derived" => false,
                "manual" => true,
                _ => {
                    return Err(syn::Error::new(
                        value.span(),
                        "wire must be derived or manual",
                    ))
                }
            });
        } else if meta.path.is_ident("exec") {
            if meta.input.peek(syn::Token![=]) {
                let _: syn::Token![=] = meta.input.parse()?;
                let lit: syn::LitStr = meta.input.parse()?;
                match lit.value().as_str() {
                    "own" => out.exec = None,
                    other => {
                        return Err(syn::Error::new(
                            lit.span(),
                            format!(
                                "exec must be \"own\" or a binding; unknown exec form {other:?}"
                            ),
                        ))
                    }
                }
            } else {
                let content;
                syn::parenthesized!(content in meta.input);
                out.exec = Some(parse_exec_binding(&content)?);
            }
        } else if meta.path.is_ident("base") {
            out.base = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("field") {
            out.field = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("sys") {
            out.sys = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("message_bytes") {
            out.message_bytes = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("blob_bytes") {
            out.blob_bytes = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("chain_id_guard") {
            out.chain_id_guard = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("extra_signers") {
            out.extra_signers = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("repeat_expand") {
            out.repeat_expand = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("nested") {
            return Err(meta.error(
                "nested is not an attribute key: nested() is generated by baseline_types! \
                 at the enum level (spec 4.1: only the Action enum returns Some)",
            ));
        } else {
            return Err(meta.error("unsupported action attribute key"));
        }
        Ok(())
    })
    .parse2(args)?;
    Ok(out)
}

pub(super) fn definition(args: TokenStream, mut item: ItemStruct) -> syn::Result<ActionDefinition> {
    let mut parsed = parse_args(args)?;
    let base = parsed
        .base
        .take()
        .map(|p| p.into_token_stream())
        .unwrap_or_else(|| quote! { ::base });
    let field = parsed
        .field
        .take()
        .map(|p| p.into_token_stream())
        .unwrap_or_else(|| quote! { ::field });
    let sys = parsed
        .sys
        .take()
        .map(|p| p.into_token_stream())
        .unwrap_or_else(|| quote! { ::sys });

    let ident = &item.ident;
    if !item.generics.params.is_empty() {
        return Err(syn::Error::new_spanned(
            &item.generics,
            "action structs must not be generic",
        ));
    }
    let kind = parsed
        .kind
        .take()
        .ok_or_else(|| syn::Error::new_spanned(ident, "action requires kind = <u16 literal>"))?;
    let tx_min = parsed
        .tx_min
        .take()
        .ok_or_else(|| syn::Error::new_spanned(ident, "action requires tx_min = <u8 literal>"))?;
    let scope = parsed.scope.take().ok_or_else(|| {
        syn::Error::new_spanned(ident, "action requires scope = <ActScope const path>")
    })?;
    let kind_num = kind
        .base10_parse::<u64>()
        .map_err(|_| syn::Error::new_spanned(&kind, "kind must be an integer literal"))?;
    if kind_num == 0 || kind_num > u16::MAX as u64 {
        return Err(syn::Error::new_spanned(
            &kind,
            "kind must be in 1..=65535 (0 is the reserved enum placeholder)",
        ));
    }
    let tx_min_num = tx_min
        .base10_parse::<u64>()
        .map_err(|_| syn::Error::new_spanned(&tx_min, "tx_min must be an integer literal"))?;
    if tx_min_num > u8::MAX as u64 {
        return Err(syn::Error::new_spanned(&tx_min, "tx_min must fit in u8"));
    }
    // Resolve a bare ident against `<base>::action::ActScope`. Keep longer paths verbatim.
    let scope_expr = if scope.segments.len() == 1 {
        let seg = &scope.segments[0].ident;
        quote! { #base::action::ActScope::#seg }
    } else {
        quote! { #scope }
    };

    let name_lit = match &parsed.name {
        Some(n) => n.value(),
        None => ident.to_string(),
    };
    let name_str = syn::LitStr::new(&name_lit, ident.span());
    let kind_str_lit = syn::LitStr::new(&(kind_num as u16).to_string(), ident.span());

    let syn::Fields::Named(fields) = &mut item.fields else {
        return Err(syn::Error::new_spanned(
            &item,
            "action requires named struct fields",
        ));
    };
    let field_names: Vec<_> = fields
        .named
        .iter()
        .filter_map(|f| f.ident.as_ref().cloned())
        .collect();
    let field_types: Vec<_> = fields.named.iter().map(|f| f.ty.clone()).collect();
    // The public JSON key may differ from a field's internal Rust identifier.
    let mut field_name_lits = Vec::new();
    for (field, ident) in fields.named.iter_mut().zip(&field_names) {
        let key = match field
            .attrs
            .iter()
            .position(|a| a.path().is_ident("action_json"))
        {
            Some(i) => field.attrs.remove(i).parse_args::<syn::LitStr>()?,
            None => syn::LitStr::new(&ident.to_string(), ident.span()),
        };
        field_name_lits.push(key);
    }
    let field_list_lit = syn::LitStr::new(
        &field_name_lits
            .iter()
            .map(syn::LitStr::value)
            .collect::<Vec<_>>()
            .join(", "),
        ident.span(),
    );

    Ok(ActionDefinition {
        item,
        parsed,
        base,
        field,
        sys,
        kind,
        tx_min,
        scope_expr,
        name_str,
        kind_str_lit,
        field_names,
        field_types,
        field_name_lits,
        field_list_lit,
    })
}
