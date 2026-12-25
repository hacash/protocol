//! `#[action(...)]` attribute expansion: per-action `Encode`/`Decode`,
//! `ActionWire`/`ActionConf`/`ActionDescribe` and (only on request)
//! `ActionExec` impls. All crate paths come from the invocation.

use proc_macro2::TokenStream;
use quote::{quote, ToTokens};
use syn::parse::Parser;
use syn::ItemStruct;

#[derive(Clone)]
enum PayloadSpec {
    Hac(syn::Expr),
    Sat(syn::Expr),
    Asset(syn::Expr),
    /// Grammar-compatible port of the old `Hacd(count, names)` form: `count`
    /// is accepted but not emitted — the names expression already carries the
    /// codec-validated diamond list.
    Hacd(syn::Expr, syn::Expr),
}

#[derive(Clone, Default)]
struct TransferSpec {
    to: Option<syn::Expr>,
    from: Option<syn::Expr>,
    payload: Option<PayloadSpec>,
}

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

struct ExecBinding {
    ledger: Option<syn::Path>,
    session: Option<syn::Path>,
}

#[derive(Default)]
struct AttrArgs {
    base: Option<syn::Path>,
    field: Option<syn::Path>,
    sys: Option<syn::Path>,
    kind: Option<syn::LitInt>,
    tx_min: Option<syn::LitInt>,
    scope: Option<syn::Path>,
    name: Option<syn::LitStr>,
    description: Option<syn::Expr>,
    req_sign: Option<syn::Expr>,
    extra9: Option<syn::Expr>,
    validate: Option<syn::Expr>,
    schema: Option<syn::Path>,
    transfer: Option<TransferSpec>,
    ctor: Option<bool>,
    wire_manual: Option<bool>,
    exec: Option<ExecBinding>,
    /// C7 seam: the spec §8.8 instance-content readers, emitted into the
    /// generated `ActionConf` impl as method overrides (each takes a fn
    /// path `fn(&T) -> ...`).
    message_bytes: Option<syn::Expr>,
    blob_bytes: Option<syn::Expr>,
    chain_id_guard: Option<syn::Expr>,
    extra_signers: Option<syn::Expr>,
    repeat_expand: Option<syn::Expr>,
}

fn parse_exec_binding(content: syn::parse::ParseStream) -> syn::Result<ExecBinding> {
    let mut out = ExecBinding {
        ledger: None,
        session: None,
    };
    while !content.is_empty() {
        let key: syn::Ident = content.parse()?;
        let _: syn::Token![=] = content.parse()?;
        let path: syn::Path = content.parse()?;
        match key.to_string().as_str() {
            "ledger" => out.ledger = Some(path),
            "session" => out.session = Some(path),
            _ => {
                return Err(syn::Error::new(
                    key.span(),
                    "exec expects ledger = <path> or session = <path>",
                ))
            }
        }
        if content.peek(syn::Token![,]) {
            let _: syn::Token![,] = content.parse()?;
        }
    }
    if out.ledger.is_none() || out.session.is_none() {
        return Err(syn::Error::new(
            content.span(),
            "exec binding requires both ledger = <path> and session = <path>",
        ));
    }
    Ok(out)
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
                    "own" => {
                        out.exec = Some(ExecBinding {
                            ledger: None,
                            session: None,
                        })
                    }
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

fn endpoint_expr(expr: &syn::Expr, field: &TokenStream) -> TokenStream {
    // C7 seam: endpoint fields are `field::AddrOrPtr` in CORE-TYPES (the
    // wire type carries inline-or-pointer itself), so the intent endpoint is
    // a clone of the field value — no re-wrap. (Skeleton-era fields were
    // bare `Address`, which is why the old code wrapped in `AddrOrPtr::Addr`.)
    let _ = field;
    let value = field_or_expr(expr);
    quote! { Some(#value.clone()) }
}

/// Returns (prelude statements, asset expression) for the declared intent.
/// Payload fields are owned values inside `&self`, so the intent clones them
/// (field::Amount / AssetAmt / name lists are not Copy). C7 seam: the Hacd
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

pub(crate) fn expand_action(args: TokenStream, mut item: ItemStruct) -> syn::Result<TokenStream> {
    let parsed = parse_args(args)?;
    let base = parsed
        .base
        .map(|p| p.into_token_stream())
        .unwrap_or_else(|| quote! { ::base });
    let field = parsed
        .field
        .map(|p| p.into_token_stream())
        .unwrap_or_else(|| quote! { ::field });
    let sys = parsed
        .sys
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
        .ok_or_else(|| syn::Error::new_spanned(ident, "action requires kind = <u16 literal>"))?;
    let tx_min = parsed
        .tx_min
        .ok_or_else(|| syn::Error::new_spanned(ident, "action requires tx_min = <u8 literal>"))?;
    let scope = parsed.scope.ok_or_else(|| {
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
    // A bare ident `X` addresses `<base>::ActScope::X`; longer paths verbatim.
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
        let key = match field.attrs.iter().position(|a| a.path().is_ident("action_json")) {
            Some(i) => field.attrs.remove(i).parse_args::<syn::LitStr>()?,
            None => syn::LitStr::new(&ident.to_string(), ident.span()),
        };
        field_name_lits.push(key);
    }
    let field_list_lit = syn::LitStr::new(
        &field_name_lits.iter().map(syn::LitStr::value).collect::<Vec<_>>().join(", "),
        ident.span(),
    );

    // --- declared_intent --------------------------------------------------
    let intent_method = match &parsed.transfer {
        Some(spec) => {
            let to = match &spec.to {
                Some(e) => endpoint_expr(e, &field),
                None => quote! { None },
            };
            let from = match &spec.from {
                Some(e) => endpoint_expr(e, &field),
                None => quote! { None },
            };
            let (asset_prelude, asset) = asset_expr(
                spec.payload
                    .as_ref()
                    .expect("transfer parser requires payload"),
                &base,
                &field,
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

    // --- req_sign / extra9 / description / validate / schema --------------
    let req_sign_method = match &parsed.req_sign {
        Some(expr) => {
            let body = match expr {
                e if is_plain_ident(e) => {
                    let f = plain_ident(e).expect("checked");
                    // C7 seam: endpoint fields are `field::AddrOrPtr`; the
                    // declared signer resolves Ptr forms through the tx
                    // address table (`addrs`) per the req_sign contract.
                    quote! { Ok(vec![self.#f.real(addrs)?]) }
                }
                other => quote! { (#other)(self, addrs) },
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
    // C7 seam: spec §8.8 instance-content readers (fn(&T) -> ... paths).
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
            fn extra_signers(&self, addrs: &[#field::Address]) -> #sys::Ret<Vec<#field::Address>> {
                (#expr)(self, addrs)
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
    let validate_call = match &parsed.validate {
        Some(v) => quote! { (#v)(&value)?; },
        None => quote! {},
    };
    let schema_method = match &parsed.schema {
        Some(path) => quote! {
            fn schema(&self) -> Option<&'static #field::ActionSchema> { Some(&#path) }
        },
        None => quote! {
            fn schema(&self) -> Option<&'static #field::ActionSchema> { None }
        },
    };

    // --- wire codecs --------------------------------------------------------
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
            impl #field::Decode for #ident {
                fn decode(buf: &[u8]) -> #sys::Ret<(Self, usize)> {
                    let mut cur = #field::Cursor::new(buf);
                    let value = <Self as #base::action::ActionWire>::decode_in(&mut cur, 0)?;
                    Ok((value, cur.used()))
                }
            }
        }
    };

    // --- exec binding -------------------------------------------------------
    let exec_impl = match &parsed.exec {
        Some(ExecBinding {
            ledger: Some(l),
            session: Some(s),
        }) => quote! {
            #[cfg(feature = "execute")]
            impl #base::action::ActionExec for #ident {
                fn execute(&self, ctx: &mut dyn #base::ledger::Ledger) -> #sys::Ret<#base::action::ActOut> {
                    (#l)(self, ctx)
                }
                fn execute_in(&self, session: &mut #base::exec_session::ExecSession<'_, '_>) -> #sys::Ret<#base::action::ActOut> {
                    (#s)(self, session)
                }
            }
        },
        // `exec = "own"` or no exec key: the type author writes the impl.
        _ => quote! {},
    };

    // --- struct re-emission with missing derives ----------------------------
    let attrs = &item.attrs;
    let derive_list = attrs
        .iter()
        .filter(|a| a.path().is_ident("derive"))
        .map(|a| a.to_token_stream().to_string())
        .collect::<Vec<_>>()
        .join(" ");
    let has_debug = derive_list.contains("Debug");
    let has_clone = derive_list.contains("Clone");
    let mut derive_attr = TokenStream::new();
    if !has_debug || !has_clone {
        let missing = match (has_debug, has_clone) {
            (true, false) => quote! { Clone },
            (false, true) => quote! { Debug },
            (false, false) => quote! { Debug, Clone },
            _ => unreachable!(),
        };
        derive_attr = quote! { #[derive(#missing)] };
    }

    // --- ctor ----------------------------------------------------------------
    let ctor_tokens = if parsed.ctor.unwrap_or(true) {
        let params: Vec<_> = field_names
            .iter()
            .zip(field_types.iter())
            .map(|(f, t)| quote! { #f: #t })
            .collect();
        let values: Vec<_> = field_names.iter().map(|f| quote! { #f }).collect();
        quote! {
            impl #ident {
                /// Plain field-order constructor (the kind lives on the wire only).
                pub fn new(#(#params ,)*) -> Self {
                    Self { #(#values ,)* }
                }
            }
        }
    } else {
        quote! {}
    };

    Ok(quote! {
        #derive_attr
        #item
        #ctor_tokens

        impl #ident {
            pub const KIND: u16 = #kind;
            pub const NAME: &'static str = #name_str;
            pub const SCOPE: #base::action::ActScope = #scope_expr;
            pub const MIN_TX_TYPE: u8 = #tx_min;
        }

        #wire_impls

        impl #base::action::ActionWire for #ident {
            const NAME: &'static str = #name_str;
            fn decode_in(cur: &mut #field::Cursor, depth: u8) -> #sys::Ret<Self> {
                let _ = depth;
                let kb: [u8; 2] = cur.read_bytes(2)?.try_into().expect("action kind prefix is two bytes");
                let got = u16::from_be_bytes(kb);
                if got != #kind {
                    return Err(#sys::errc(
                        #sys::codes::INVALID_FORMAT,
                        format!("action {} kind mismatch: expected {} got {}", #name_str, #kind, got),
                    ));
                }
                #(let #field_names: #field_types = cur.read()?;)*
                let value = Self { #(#field_names ,)* };
                #validate_call
                Ok(value)
            }
        }

        impl #base::action::ActionConf for #ident {
            const KIND: u16 = #kind;
            const SCOPE: #base::action::ActScope = #scope_expr;
            const MIN_TX_TYPE: u8 = #tx_min;
            #intent_method
            #req_sign_method
            #extra9_method
            #content_methods
        }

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
            fn from_json(json: &str, depth: u8) -> #sys::Ret<Self> {
                let _ = depth;
                let entries = #field::json_object_entries(json)?;
                let mut kind_raw: Option<&str> = None;
                #(let mut #field_names: Option<#field_types> = None;)*
                for (key, value) in entries {
                    match key {
                        "kind" => kind_raw = Some(value),
                        #( #field_name_lits => {
                            let mut v = <#field_types as ::core::default::Default>::default();
                            <#field_types as #field::FromJSON>::from_json(&mut v, value)?;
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

        #exec_impl
    })
}

fn is_plain_ident(expr: &syn::Expr) -> bool {
    matches!(
        expr,
        syn::Expr::Path(p) if p.path.get_ident().is_some()
    )
}

fn plain_ident(expr: &syn::Expr) -> Option<&syn::Ident> {
    match expr {
        syn::Expr::Path(p) => p.path.get_ident(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expand_struct(args: &str, item: &str) -> Result<String, String> {
        let args = syn::parse_str::<proc_macro2::TokenStream>(args).map_err(|e| e.to_string())?;
        let item = syn::parse_str::<ItemStruct>(item).map_err(|e| e.to_string())?;
        expand_action(args, item)
            .map(|t| t.to_string())
            .map_err(|e| e.to_string())
    }

    #[test]
    fn generates_the_pinned_impls() {
        let out = expand_struct(
            "kind = 1, tx_min = 2, scope = CALL, transfer = (to = to, payload = Hac(hacash))",
            "pub struct T { pub to: u8, pub hacash: u16 }",
        )
        .expect("expands");
        for marker in [
            ":: field :: Encode for T",
            ":: field :: Decode for T",
            ":: base :: action :: ActionWire for T",
            ":: base :: action :: ActionConf for T",
            ":: base :: action :: ActionDescribe for T",
            "declared_intent",
            "u16 :: to_be_bytes",
        ] {
            assert!(out.contains(marker), "missing {marker} in:\n{out}");
        }
        // No ActionExec without an exec binding.
        assert!(!out.contains("ActionExec"), "exec impl only on request");
    }

    #[test]
    fn required_keys_and_unknown_keys_are_policed() {
        let err = expand_struct("tx_min = 1, scope = TOP", "struct T { n: u8 }").unwrap_err();
        assert!(err.contains("requires kind"), "{err}");
        let err = expand_struct("kind = 1, scope = TOP", "struct T { n: u8 }").unwrap_err();
        assert!(err.contains("requires tx_min"), "{err}");
        let err = expand_struct("kind = 1, tx_min = 1", "struct T { n: u8 }").unwrap_err();
        assert!(err.contains("requires scope"), "{err}");
        let err = expand_struct(
            "kind = 1, tx_min = 1, scope = TOP, bogus = 1",
            "struct T { n: u8 }",
        )
        .unwrap_err();
        assert!(err.contains("unsupported"), "{err}");
    }

    #[test]
    fn nested_key_points_at_the_list_macro() {
        let err = expand_struct(
            "kind = 1, tx_min = 1, scope = TOP, nested = (1, n)",
            "struct T { n: u8 }",
        )
        .unwrap_err();
        assert!(err.contains("baseline_types"), "{err}");
    }

    #[test]
    fn kind_must_fit_u16_and_not_be_zero() {
        let err =
            expand_struct("kind = 0, tx_min = 1, scope = TOP", "struct T { n: u8 }").unwrap_err();
        assert!(err.contains("1..=65535"), "{err}");
        let err = expand_struct(
            "kind = 70000, tx_min = 1, scope = TOP",
            "struct T { n: u8 }",
        )
        .unwrap_err();
        assert!(err.contains("1..=65535"), "{err}");
    }

    #[test]
    fn exec_binding_generates_gated_impl() {
        let out = expand_struct(
            "kind = 3, tx_min = 1, scope = TOP, ctor = none, exec(ledger = run_l, session = run_s)",
            "struct T { n: u8 }",
        )
        .expect("expands");
        assert!(out.contains("# [cfg (feature = \"execute\")]"), "{out}");
        assert!(
            out.contains(":: base :: action :: ActionExec for T"),
            "{out}"
        );
        assert!(out.contains("(run_l) (self , ctx)"), "{out}");
    }
}
