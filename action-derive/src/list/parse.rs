//! Parse the inline action list and reject invalid container combinations.

use super::{Binding, ListInput, ListItem};
use proc_macro2::TokenStream;
use quote::quote;
use quote::ToTokens;
use syn::parse::{Parse, ParseStream};
use syn::{braced, Ident};

fn parse_path_value(input: ParseStream) -> syn::Result<TokenStream> {
    let path: syn::Path = input.parse()?;
    Ok(path.into_token_stream())
}

fn parse_items(content: ParseStream) -> syn::Result<Vec<ListItem>> {
    let mut items = Vec::new();
    while !content.is_empty() {
        // `fn` is a reserved keyword: peek it specially.
        let mode = if content.peek(syn::Token![fn]) {
            let _: syn::Token![fn] = content.parse()?;
            "fn".to_owned()
        } else {
            let ident: Ident = content.parse()?;
            ident.to_string()
        };
        match mode.as_str() {
            "action" => {
                let variant = content.parse()?;
                let ty = parse_item_type(content, &variant)?;
                let scope = parse_scope(content)?;
                let binding = match content
                    .fork()
                    .parse::<Ident>()
                    .ok()
                    .as_ref()
                    .map(Ident::to_string)
                    .as_deref()
                {
                    Some("exec") => Some(Binding::Ledger),
                    Some("metered") => Some(Binding::Metered),
                    Some("extended") => Some(Binding::Extended),
                    _ => None,
                };
                if let Some(binding) = binding {
                    content.parse::<Ident>()?;
                    content.parse::<syn::Token![=]>()?;
                    let fpath = content.parse()?;
                    items.push(ListItem::FnExec {
                        variant,
                        ty,
                        scope,
                        fpath,
                        binding,
                    });
                } else {
                    items.push(ListItem::Action { variant, ty, scope });
                }
            }
            "fn" => {
                let variant = content.parse()?;
                let ty = parse_item_type(content, &variant)?;
                let _: syn::Token![:] = content.parse()?;
                let fpath: syn::Path = content.parse()?;
                let scope = parse_scope(content)?;
                items.push(ListItem::FnExec {
                    variant,
                    ty,
                    fpath,
                    binding: Binding::Ledger,
                    scope,
                });
            }
            "ast" => {
                let ty: Ident = content.parse()?;
                items.push(ListItem::Ast(ty));
            }
            _ => return Err(syn::Error::new(
                content.span(),
                "items expect `action <Type>`, `fn <Type>: <exec path>`, or `ast AstSelect|AstIf`",
            )),
        }
        if content.peek(syn::Token![,]) {
            let _: syn::Token![,] = content.parse()?;
        }
    }
    Ok(items)
}

fn parse_item_type(input: ParseStream, variant: &Ident) -> syn::Result<syn::Path> {
    if input.peek(syn::Token![=]) {
        input.parse::<syn::Token![=]>()?;
        return input.parse();
    }
    Ok(syn::parse_quote!(#variant))
}

fn parse_scope(input: ParseStream) -> syn::Result<Option<Ident>> {
    let lookahead = input.fork();
    if !lookahead
        .parse::<Ident>()
        .is_ok_and(|ident| ident == "scope")
    {
        return Ok(None);
    }
    input.parse::<Ident>()?;
    input.parse::<syn::Token![=]>()?;
    input.parse().map(Some)
}

impl Parse for ListInput {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let mut base = None;
        let mut field = None;
        let mut sys = None;
        let mut enum_name = None;
        let mut local_items = None;
        let mut grouped_items = None;
        let mut exec_params_path = None;
        let mut exec_overrides = Vec::<(Ident, syn::Path, Binding)>::new();
        let mut tx_ext = syn::parse_quote!(());
        let mut host = false;
        let mut host_decode_error = None;
        let mut profile = None;
        let mut binding_name = None;
        while !input.is_empty() {
            // `enum` is a reserved keyword: peek it specially before the
            // general ident parse.
            let key = if input.peek(syn::Token![enum]) {
                let _: syn::Token![enum] = input.parse()?;
                "enum".to_owned()
            } else {
                let ident: Ident = input.parse()?;
                ident.to_string()
            };
            let _: syn::Token![:] = input.parse()?;
            match key.as_str() {
                "base" => base = Some(parse_path_value(input)?),
                "field" => field = Some(parse_path_value(input)?),
                "sys" => sys = Some(parse_path_value(input)?),
                "exec_params" => exec_params_path = Some(parse_path_value(input)?),
                "enum" => enum_name = Some(input.parse()?),
                "profile" => profile = Some(input.parse::<Ident>()?),
                "bindings" => binding_name = Some(input.parse()?),
                "items" => {
                    let content;
                    braced!(content in input);
                    local_items = Some(parse_items(&content)?);
                }
                "grouped_items" => {
                    let content;
                    braced!(content in input);
                    grouped_items = Some(parse_items(&content)?);
                }
                "tx_ext" => tx_ext = input.parse()?,
                "host" => host = input.parse::<syn::LitBool>()?.value,
                "host_decode_error" => host_decode_error = Some(input.parse()?),
                "exec" | "extended" | "metered" => {
                    let binding = match key.as_str() {
                        "extended" => Binding::Extended,
                        "metered" => Binding::Metered,
                        _ => Binding::Ledger,
                    };
                    let content;
                    braced!(content in input);
                    while !content.is_empty() {
                        let variant = content.parse()?;
                        content.parse::<syn::Token![=]>()?;
                        exec_overrides.push((variant, content.parse()?, binding));
                        if !content.is_empty() {
                            content.parse::<syn::Token![,]>()?;
                        }
                    }
                }
                _ => {
                    return Err(syn::Error::new(
                        input.span(),
                        format!("unknown baseline_types! option `{key}`"),
                    ))
                }
            }
            if input.peek(syn::Token![,]) {
                let _: syn::Token![,] = input.parse()?;
            }
        }
        let base = base.ok_or_else(|| {
            syn::Error::new(input.span(), "baseline_types! requires base: <path>")
        })?;
        let field = field.ok_or_else(|| {
            syn::Error::new(input.span(), "baseline_types! requires field: <path>")
        })?;
        let enum_name = enum_name.ok_or_else(|| {
            syn::Error::new(input.span(), "baseline_types! requires enum: <Ident>")
        })?;
        if local_items.is_none() && grouped_items.is_none() {
            return Err(syn::Error::new(
                input.span(),
                "baseline_types! requires items: { .. }",
            ));
        }
        let composed = grouped_items.is_some();
        let mut items = grouped_items.unwrap_or_default();
        items.extend(local_items.unwrap_or_default());
        for (name, fpath, binding) in exec_overrides {
            let item = items
                .iter_mut()
                .find(|item| item.variant() == &name)
                .ok_or_else(|| {
                    syn::Error::new(name.span(), "execution binding names an unlisted action")
                })?;
            let ListItem::Action { variant, ty, scope } = item else {
                return Err(syn::Error::new(
                    name.span(),
                    "execution binding requires an action with no existing binding",
                ));
            };
            *item = ListItem::FnExec {
                variant: variant.clone(),
                ty: ty.clone(),
                scope: scope.clone(),
                fpath,
                binding,
            };
        }
        let sys = sys.unwrap_or_else(|| quote! { ::sys });
        let sdk = match profile.as_ref() {
            Some(name) if name == "sdk" => true,
            Some(name) if name != "node" => {
                return Err(syn::Error::new(
                    name.span(),
                    "expected profile: node or sdk",
                ));
            }
            _ => false,
        };
        let assert_scopes =
            composed || profile.is_some() || items.iter().any(|item| item.scope().is_some());
        validate(&enum_name, &items)?;
        Ok(ListInput {
            tx_ext,
            host,
            host_decode_error,
            base,
            field,
            sys,
            enum_name,
            assert_scopes,
            items,
            exec_params: exec_params_path,
            sdk,
            binding_name,
        })
    }
}

fn validate(enum_name: &Ident, items: &[ListItem]) -> syn::Result<()> {
    for item in items {
        let name = match item {
            ListItem::Ast(t) => t.to_string(),
            other => {
                // Last segment of the action type path.
                let tokens = other.ty_tokens().to_string();
                tokens.rsplit("::").next().unwrap_or("").trim().to_owned()
            }
        };
        if name == "AstSelect" || name == "AstIf" {
            let mode = match item {
                ListItem::Action { .. } => "action",
                ListItem::FnExec { .. } => "fn",
                ListItem::Ast(_) => "ast",
            };
            if mode != "ast" {
                return Err(syn::Error::new(
                    item.ty_span(),
                    format!("{name} is a generated container; list it as `ast {name}`"),
                ));
            }
        }
        if let ListItem::Ast(t) = item {
            let name = t.to_string();
            if name != "AstSelect" && name != "AstIf" {
                return Err(syn::Error::new(
                    t.span(),
                    "ast items are the generated containers AstSelect and AstIf only",
                ));
            }
        }
    }
    for i in 0..items.len() {
        for j in (i + 1)..items.len() {
            if items[i].ty_tokens().to_string() == items[j].ty_tokens().to_string() {
                return Err(syn::Error::new(
                    items[j].ty_span(),
                    format!("type {} is listed more than once", items[i].ty_tokens()),
                ));
            }
        }
    }
    let has_select = items
        .iter()
        .any(|i| matches!(i, ListItem::Ast(t) if *t == "AstSelect"));
    let has_if = items
        .iter()
        .any(|i| matches!(i, ListItem::Ast(t) if *t == "AstIf"));
    if has_if && !has_select {
        return Err(syn::Error::new(
            enum_name.span(),
            "ast AstIf requires an ast AstSelect item (AstIf children are AstSelect values)",
        ));
    }
    Ok(())
}
