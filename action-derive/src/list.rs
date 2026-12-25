//! `baseline_types!` list-macro expansion: the closed action enum, the two
//! AST containers (spec §4.3), static match-forward trait impls, the
//! depth-64 guards, and the admitted execution entries (feature `execute`).

use proc_macro2::TokenStream;
use quote::{quote, ToTokens};
use syn::parse::{Parse, ParseStream};
use syn::{braced, Ident};

const AST_MAX_DEPTH: u8 = 64;
const AST_SELECT_KIND: u16 = 25;
const AST_IF_KIND: u16 = 26;
const AST_TX_MIN: u8 = 3;

pub(crate) struct ListInput {
    pub(crate) base: TokenStream,
    pub(crate) field: TokenStream,
    pub(crate) sys: TokenStream,
    pub(crate) enum_name: Ident,
    pub(crate) items: Vec<ListItem>,
    /// C7 seam: optional path to `fn(&dyn base::Ledger) -> Ret<P>` whose
    /// `P` carries `{ tx_actions_max: usize, ast_snapshot_try_gas: i64 }` —
    /// the per-execution parameter slice the generated AST entries read.
    /// Absent: the emission stays `session.ledger().exec_params()` (the
    /// pre-batch-2 mock surface).
    pub(crate) exec_params: Option<TokenStream>,
    /// The SDK profile omits `CALL_ONLY` variants and all execution impls.
    /// An externally bound action can still supply its wire type.
    pub(crate) sdk: bool,
    /// Check annotated scopes and reject unannotated `CALL_ONLY` actions.
    pub(crate) assert_scopes: bool,
    pub(crate) binding_name: Option<Ident>,
}

pub(crate) enum ListItem {
    /// Type-owned execution (`<T as ActionExec>`).
    Action {
        variant: Ident,
        ty: syn::Path,
        /// List annotation `scope = <SCOPE_CONST>` (manifest variant).
        scope: Option<Ident>,
    },
    /// External fn binding: `fn(&T, &mut dyn Ledger) -> Ret<ActOut>`.
    FnExec {
        variant: Ident,
        ty: syn::Path,
        fpath: syn::Path,
        scope: Option<Ident>,
    },
    /// Container item; the macro generates the struct.
    Ast(Ident),
}

impl ListItem {
    /// The action TYPE as interpolation tokens (a verbatim path in the
    /// manifest variant, a bare ident in the inline form and for the
    /// generated containers).
    fn ty_tokens(&self) -> TokenStream {
        match self {
            ListItem::Action { ty, .. } => quote! { #ty },
            ListItem::FnExec { ty, .. } => quote! { #ty },
            ListItem::Ast(t) => quote! { #t },
        }
    }

    /// The enum VARIANT name of this item (may differ from the type in the
    /// manifest variant; NAME still comes from the type's ActionConf).
    fn variant(&self) -> &Ident {
        match self {
            ListItem::Action { variant, .. } => variant,
            ListItem::FnExec { variant, .. } => variant,
            ListItem::Ast(t) => t,
        }
    }

    /// Span of the type (grammar-error reporting).
    fn ty_span(&self) -> proc_macro2::Span {
        match self {
            ListItem::Action { ty, .. } => ty.segments.first().map(|s| s.ident.span()),
            ListItem::FnExec { ty, .. } => ty.segments.first().map(|s| s.ident.span()),
            ListItem::Ast(t) => Some(t.span()),
        }
        .unwrap_or_else(proc_macro2::Span::call_site)
    }

    /// The `scope = ...` list annotation (containers carry none).
    fn scope(&self) -> Option<&Ident> {
        match self {
            ListItem::Action { scope, .. } => scope.as_ref(),
            ListItem::FnExec { scope, .. } => scope.as_ref(),
            ListItem::Ast(_) => None,
        }
    }

    pub(crate) fn is_call_only(&self) -> bool {
        self.scope().is_some_and(|scope| scope == "CALL_ONLY")
    }
}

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
                items.push(ListItem::Action { variant, ty, scope });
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
        let mut exec_overrides = Vec::<(Ident, syn::Path)>::new();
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
                "exec" => {
                    let content;
                    braced!(content in input);
                    while !content.is_empty() {
                        let variant = content.parse()?;
                        content.parse::<syn::Token![=]>()?;
                        exec_overrides.push((variant, content.parse()?));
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
        for (name, fpath) in exec_overrides {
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

struct Ctx<'a> {
    base: &'a TokenStream,
    field: &'a TokenStream,
    sys: &'a TokenStream,
    enum_name: &'a Ident,
    exec_params: Option<&'a TokenStream>,
}

pub(crate) fn expand_baseline(input: ListInput) -> syn::Result<TokenStream> {
    let ListInput {
        base,
        field,
        sys,
        enum_name,
        mut items,
        exec_params,
        sdk,
        assert_scopes,
        binding_name,
    } = input;
    let ctx = Ctx {
        base: &base,
        field: &field,
        sys: &sys,
        enum_name: &enum_name,
        exec_params: exec_params.as_ref(),
    };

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
        for item in &items {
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

    if sdk {
        items.retain(|item| !item.is_call_only());
    }

    let variants = items.iter().map(|item| {
        let ty = item.ty_tokens();
        let variant = item.variant();
        quote! { #variant(#ty) }
    });
    out.extend(quote! {
        /// Closed action set, with each variant using its action type's wire codec.
        #[derive(Clone, Debug)]
        pub enum #enum_name {
            #(#variants,)*
        }
    });

    for item in &items {
        if let ListItem::Ast(name) = item {
            match name.to_string().as_str() {
                "AstSelect" => out.extend(expand_ast_select(&ctx)),
                "AstIf" => out.extend(expand_ast_if(&ctx)),
                _ => unreachable!("validated"),
            }
        }
    }
    if let Some(binding_name) = binding_name {
        out.extend(expand_bindings(&ctx, &items, &binding_name));
    }

    out.extend(expand_enum_codecs(&ctx, &items));
    out.extend(expand_enum_describe(&ctx, &items));
    out.extend(expand_enum_inherent(&ctx, &items));
    // Execution machinery is NODE-leaf only (D2: sdk never emits the
    // execute-gated impls, regardless of features).
    if !sdk {
        out.extend(expand_enum_exec(&ctx, &items));
    }
    for item in &items {
        if let ListItem::Ast(t) = item {
            match t.to_string().as_str() {
                "AstSelect" => out.extend(expand_ast_select_impls(&ctx, sdk)),
                "AstIf" => out.extend(expand_ast_if_impls(&ctx, sdk)),
                _ => unreachable!("validated"),
            }
        }
    }
    Ok(out)
}

fn expand_bindings(ctx: &Ctx, items: &[ListItem], binding_name: &Ident) -> TokenStream {
    let Ctx {
        base, enum_name, ..
    } = ctx;
    let entries: Vec<_> = items
        .iter()
        .map(|item| {
            let ty = item.ty_tokens();
            quote! {
                #binding_name {
                    kind: <#ty as #base::action::ActionConf>::KIND,
                    name: <#ty as #base::action::ActionWire>::NAME,
                    scope: <#ty as #base::action::ActionConf>::SCOPE,
                }
            }
        })
        .collect();
    let variants = items.iter().map(ListItem::variant);
    quote! {
        /// Wire metadata for one action variant.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct #binding_name {
            /// Big-endian kind prefix.
            pub kind: u16,
            /// Name declared by the action wire codec.
            pub name: &'static str,
            /// Execution scope declared by the action type.
            pub scope: #base::action::ActScope,
        }

        impl #enum_name {
            /// Wire metadata for all variants in declaration order.
            pub const BINDINGS: &'static [#binding_name] = &[#(#entries,)*];

            /// Wire metadata for this variant.
            pub const fn binding(&self) -> #binding_name {
                match self {
                    #(Self::#variants(_) => #entries,)*
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Enum: codecs (Encode / Decode / ActionWire)
// ---------------------------------------------------------------------------

fn expand_enum_codecs(ctx: &Ctx, items: &[ListItem]) -> TokenStream {
    let Ctx {
        base,
        field,
        sys,
        enum_name,
        ..
    } = ctx;
    let enum_str = enum_name.to_string();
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

        impl #field::Decode for #enum_name {
            /// Decode one listed action (prefix decode; the caller checks for
            /// trailing bytes). Depth 0: this is a top-level action.
            fn decode(buf: &[u8]) -> #sys::Ret<(Self, usize)> {
                let mut cur = #field::Cursor::new(buf);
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
            fn decode_in(cur: &mut #field::Cursor, depth: u8) -> #sys::Ret<Self> {
                cur.read_with(|rest| {
                    if rest.len() < 2 {
                        return Err(#sys::errc(
                            #sys::codes::INVALID_FORMAT,
                            "action kind prefix is truncated",
                        ));
                    }
                    let kind = u16::from_be_bytes([rest[0], rest[1]]);
                    let mut inner = #field::Cursor::new(rest);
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

// ---------------------------------------------------------------------------
// Enum: ActionConf / ActionDescribe
// ---------------------------------------------------------------------------

fn expand_enum_describe(ctx: &Ctx, items: &[ListItem]) -> TokenStream {
    let Ctx {
        base,
        field,
        sys,
        enum_name,
        ..
    } = ctx;

    let conf_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionConf::declared_intent(x) }
        })
        .collect();
    let req_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionConf::req_sign(x, addrs) }
        })
        .collect();
    let extra9_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionConf::extra9(x) }
        })
        .collect();
    let flags_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionConf::required_flags(x) }
        })
        .collect();
    // The §8.8 typed downcast replacements forward per instance too — the
    // flow (repeat precheck, sibling reads, the type-3 signer set) reads
    // them off the enum, never off the concrete types.
    let repeat_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionConf::repeat_expand(x) }
        })
        .collect();
    let extra_signers_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionConf::extra_signers(x, addrs) }
        })
        .collect();
    let message_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionConf::message_bytes(x) }
        })
        .collect();
    let blob_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionConf::blob_bytes(x) }
        })
        .collect();
    let chain_id_guard_forwards = items.iter().map(|item| {
        let v = item.variant();
        quote! { #enum_name::#v(x) => #base::action::ActionConf::chain_id_guard(x, chain_id) }
    });
    // Per-instance accessors (spec 4.2 table): the enum OVERRIDES the trait
    // defaults with static match forwards to each arm's consts.
    let kind_override_arms: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            let ty = item.ty_tokens();
            quote! { #enum_name::#v(_) => <#ty as #base::action::ActionConf>::KIND }
        })
        .collect();
    let scope_override_arms: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            let ty = item.ty_tokens();
            quote! { #enum_name::#v(_) => <#ty as #base::action::ActionConf>::SCOPE }
        })
        .collect();
    let min_override_arms: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            let ty = item.ty_tokens();
            quote! { #enum_name::#v(_) => <#ty as #base::action::ActionConf>::MIN_TX_TYPE }
        })
        .collect();

    // nested(): only container arms return Some (spec 4.1/4.2).
    let nested_arms: Vec<_> = items
        .iter()
        .filter_map(|item| match item {
            ListItem::Ast(t) if *t == "AstSelect" => Some(quote! {
                #enum_name::AstSelect(x) => Some(#base::action::NestedActions {
                    depth_inc: 1usize,
                    branches: vec![x.actions.iter().collect()],
                }),
            }),
            ListItem::Ast(t) if *t == "AstIf" => Some(quote! {
                #enum_name::AstIf(x) => Some(#base::action::NestedActions {
                    depth_inc: 2usize,
                    branches: vec![
                        x.cond.actions.iter().collect(),
                        x.br_if.actions.iter().collect(),
                        x.br_else.actions.iter().collect(),
                    ],
                }),
            }),
            _ => None,
        })
        .collect();

    let desc_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionDescribe::description(x) }
        })
        .collect();
    let schema_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionDescribe::schema(x) }
        })
        .collect();
    let json_forwards: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            quote! { #enum_name::#v(x) => #base::action::ActionDescribe::to_json(x, out) }
        })
        .collect();

    let kind_arms: Vec<_> = items
        .iter()
        .map(|item| {
            let ty = item.ty_tokens();
            let v = item.variant();
            quote! { <#ty as #base::action::ActionConf>::KIND => <#ty as #base::action::ActionDescribe>::from_json(json, depth).map(#enum_name::#v) }
        })
        .collect();
    let name_arms: Vec<_> = items
        .iter()
        .map(|item| {
            let ty = item.ty_tokens();
            let v = item.variant();
            quote! { <#ty as #base::action::ActionWire>::NAME => <#ty as #base::action::ActionDescribe>::from_json(json, depth).map(#enum_name::#v) }
        })
        .collect();
    let enum_str = enum_name.to_string();

    quote! {
        impl #base::action::ActionConf for #enum_name {
            // Placeholder consts (fail closed if generic code ever reads
            // them): the enum dispatches per instance through the trait
            // method overrides below (spec 4.2: kind/scope/min_tx_type/name
            // are static match forwards; no inherent shadowing).
            const KIND: u16 = 0;
            const SCOPE: #base::action::ActScope = #base::action::ActScope::CALL_ONLY;
            const MIN_TX_TYPE: u8 = u8::MAX;

            fn declared_intent(&self) -> Option<#base::action::TransferIntent> {
                match self {
                    #(#conf_forwards,)*
                }
            }
            fn req_sign(&self, addrs: &[#field::Address]) -> #sys::Ret<Vec<#field::Address>> {
                match self {
                    #(#req_forwards,)*
                }
            }
            fn extra9(&self) -> bool {
                match self {
                    #(#extra9_forwards,)*
                }
            }
            fn required_flags(&self) -> u64 {
                match self {
                    #(#flags_forwards,)*
                }
            }
            fn kind(&self) -> u16 {
                match self {
                    #(#kind_override_arms,)*
                }
            }
            fn scope(&self) -> #base::action::ActScope {
                match self {
                    #(#scope_override_arms,)*
                }
            }
            fn min_tx_type(&self) -> u8 {
                match self {
                    #(#min_override_arms,)*
                }
            }
            fn repeat_expand(&self) -> Option<#base::action::RepeatShape> {
                match self {
                    #(#repeat_forwards,)*
                }
            }
            fn extra_signers(&self, addrs: &[#field::Address]) -> #sys::Ret<Vec<#field::Address>> {
                match self {
                    #(#extra_signers_forwards,)*
                }
            }
            fn message_bytes(&self) -> Option<&[u8]> {
                match self {
                    #(#message_forwards,)*
                }
            }
            fn blob_bytes(&self) -> Option<&[u8]> {
                match self {
                    #(#blob_forwards,)*
                }
            }
            fn chain_id_guard(&self, chain_id: u32) -> Option<#sys::Rerr> {
                match self {
                    #(#chain_id_guard_forwards,)*
                }
            }
            fn nested(&self) -> Option<#base::action::NestedActions<'_, Self>> {
                match self {
                    #(#nested_arms)*
                    _ => None,
                }
            }
        }

        impl #base::action::ActionDescribe for #enum_name {
            fn description(&self) -> String {
                match self {
                    #(#desc_forwards,)*
                }
            }
            fn schema(&self) -> Option<&'static #field::ActionSchema> {
                match self {
                    #(#schema_forwards,)*
                }
            }
            fn to_json(&self, out: &mut #field::Json) {
                match self {
                    #(#json_forwards,)*
                }
            }
            /// Read `kind` (number or NAME, quoted or unquoted), match it to
            /// an arm, and let the arm's `from_json` re-validate (spec 10).
            fn from_json(json: &str, depth: u8) -> #sys::Ret<Self> {
                let entries = #field::json_object_entries(json)?;
                let mut raw: Option<&str> = None;
                for (key, value) in entries {
                    match key {
                        "kind" => raw = Some(value),
                        // Unknown fields are skipped; the arm validates its own.
                        _ => {}
                    }
                }
                let raw = match raw {
                    Some(v) => v,
                    None => return Err(#sys::errc(
                        #sys::codes::INVALID_FORMAT,
                        format!("action JSON missing required field kind for the {} list", #enum_str),
                    )),
                };
                let trimmed = raw.trim();
                let unq = trimmed
                    .strip_prefix('"')
                    .and_then(|r| r.strip_suffix('"'))
                    .unwrap_or(trimmed);
                if let Ok(n) = unq.parse::<u16>() {
                    match n {
                        #(#kind_arms,)*
                        other => Err(#sys::errc(
                            #sys::codes::INVALID_FORMAT,
                            format!("action kind {} is not on the {} list", other, #enum_str),
                        )),
                    }
                } else {
                    match unq {
                        #(#name_arms,)*
                        other => Err(#sys::errc(
                            #sys::codes::INVALID_FORMAT,
                            format!("action name {:?} is not on the {} list", other, #enum_str),
                        )),
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Enum: inherent accessors
// ---------------------------------------------------------------------------

fn expand_enum_inherent(ctx: &Ctx, items: &[ListItem]) -> TokenStream {
    let Ctx {
        base,
        sys,
        enum_name,
        ..
    } = ctx;
    let _ = items;
    quote! {
        impl #enum_name {
            /// JSON entry of spec 10: depth 0. (The per-instance
            /// kind()/scope()/min_tx_type()/name() accessors live on the
            /// traits only — inherent copies would shadow the trait methods
            /// and trap generic callers.)
            pub fn from_json(json: &str) -> #sys::Ret<Self> {
                <Self as #base::action::ActionDescribe>::from_json(json, 0)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Enum: execution (feature `execute`)
// ---------------------------------------------------------------------------

/// Session-path execution tokens for one arm (inside the admitted entries).
fn arm_session_exec(item: &ListItem, base: &TokenStream) -> TokenStream {
    match item {
        ListItem::Action { .. } | ListItem::Ast(_) => {
            let ty = item.ty_tokens();
            quote! { <#ty as #base::action::ActionExec>::execute_in(x, session) }
        }
        ListItem::FnExec { fpath, .. } => {
            quote! { #fpath(x, session.ledger_mut()) }
        }
    }
}

fn expand_enum_exec(ctx: &Ctx, items: &[ListItem]) -> TokenStream {
    let Ctx {
        base,
        sys,
        enum_name,
        ..
    } = ctx;

    // Trait impls: pure static forwards, no admission. Admission lives in the
    // inherent entries below (spec 8.2/8.3).
    let arms_ledger: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            match item {
                ListItem::Action { ty, .. } => {
                    quote! { #enum_name::#v(x) => <#ty as #base::action::ActionExec>::execute(x, ctx) }
                }
                ListItem::FnExec { fpath, .. } => {
                    quote! { #enum_name::#v(x) => #fpath(x, ctx) }
                }
                ListItem::Ast(ty) => {
                    let name = ty.to_string();
                    quote! { #enum_name::#v(_) => Err(#sys::errc(
                        #sys::codes::UNSUPPORTED,
                        format!("{} runs through ExecSession, not the host ledger path", #name),
                    )) }
                }
            }
        })
        .collect();
    let arms_session: Vec<_> = items
        .iter()
        .map(|item| {
            let v = item.variant();
            let exec = arm_session_exec(item, base);
            quote! { #enum_name::#v(x) => #exec }
        })
        .collect();
    let trait_impl = quote! {
        #[cfg(feature = "execute")]
        impl #base::action::ActionExec for #enum_name {
            fn execute(&self, ctx: &mut dyn #base::ledger::Ledger) -> #sys::Ret<#base::action::ActOut> {
                match self {
                    #(#arms_ledger,)*
                }
            }
            fn execute_in(&self, session: &mut #base::exec_session::ExecSession<'_, '_>) -> #sys::Ret<#base::action::ActOut> {
                match self {
                    #(#arms_session,)*
                }
            }
        }
    };

    let call_arms = items.iter().map(|item| {
        let v = item.variant();
        match item {
            ListItem::Action { .. } => quote! {
                #enum_name::#v(x) => #base::action_runtime::host(ctx, x)
            },
            // Cross-crate functions own their host admission.
            ListItem::FnExec { fpath, .. } => quote! { #enum_name::#v(x) => #fpath(x, ctx) },
            ListItem::Ast(ty) => {
                let name = ty.to_string();
                quote! {
                    #enum_name::#v(_) => Err(#sys::errc(
                        #sys::codes::UNSUPPORTED,
                        format!("{} runs through ExecSession, not the host ledger path", #name),
                    ))
                }
            }
        }
    });

    quote! {
        #trait_impl

        #[cfg(feature = "execute")]
        impl #enum_name {
            pub fn execute_in(&self, session: &mut #base::exec_session::ExecSession<'_, '_>) -> #sys::Ret<#base::action::ActOut> {
                #base::action_runtime::from_session(session, self)
            }
            pub fn execute_ledger(&self, ctx: &mut dyn #base::ledger::Ledger) -> #sys::Ret<#base::action::ActOut> {
                match self {
                    #(#call_arms,)*
                }
            }
            pub fn run_ast(&self, session: &mut #base::exec_session::ExecSession<'_, '_>) -> #sys::Ret<#base::action::ActOut> {
                #base::action_runtime::ast(session, self)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Containers (spec 4.3)
// ---------------------------------------------------------------------------

fn expand_ast_select(ctx: &Ctx) -> TokenStream {
    let Ctx { enum_name, sys, .. } = ctx;
    quote! {
        #[doc = "AST container generated by baseline_types! (spec 4.3)."]
        #[derive(Clone, Debug)]
        pub struct AstSelect {
            pub exe_min: u8,
            pub exe_max: u8,
            pub actions: Vec<#enum_name>,
        }

        impl AstSelect {
            /// Checked constructor: the wire child count is a `Uint1`.
            pub fn new(exe_min: u8, exe_max: u8, actions: Vec<#enum_name>) -> #sys::Ret<Self> {
                if actions.len() > u8::MAX as usize {
                    return Err(#sys::errc(
                        #sys::codes::INVALID_FORMAT,
                        "AstSelect child count exceeds u8",
                    ));
                }
                Ok(Self {
                    exe_min,
                    exe_max,
                    actions,
                })
            }
        }
    }
}

fn expand_ast_if(_ctx: &Ctx) -> TokenStream {
    quote! {
        #[doc = "AST container generated by baseline_types! (spec 4.3)."]
        #[derive(Clone, Debug)]
        pub struct AstIf {
            pub cond: AstSelect,
            pub br_if: AstSelect,
            pub br_else: AstSelect,
        }

        impl AstIf {
            pub fn new(cond: AstSelect, br_if: AstSelect, br_else: AstSelect) -> Self {
                Self {
                    cond,
                    br_if,
                    br_else,
                }
            }
        }
    }
}

fn expand_ast_select_impls(ctx: &Ctx, sdk: bool) -> TokenStream {
    let Ctx {
        base,
        field,
        sys,
        enum_name,
        exec_params,
    } = ctx;

    let kind = AST_SELECT_KIND;
    let params_read = match exec_params {
        Some(p) => quote! { let params = (#p)(session.ledger())?; },
        None => quote! { let params = session.ledger().exec_params(); },
    };

    let main_impls = quote! {
        impl #field::Encode for AstSelect {
            fn size(&self) -> usize {
                // kind(2) + exe_min(1) + exe_max(1) + Uint1 count + children.
                let mut n = 5usize;
                for child in &self.actions {
                    n += #field::Encode::size(child);
                }
                n
            }
            fn encode_to(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&u16::to_be_bytes(<AstSelect as #base::action::ActionConf>::KIND));
                out.push(self.exe_min);
                out.push(self.exe_max);
                let count = u8::try_from(self.actions.len())
                    .expect("AstSelect child count exceeds u8");
                out.push(count);
                for child in &self.actions {
                    #field::Encode::encode_to(child, out);
                }
            }
        }

        impl #field::Decode for AstSelect {
            fn decode(buf: &[u8]) -> #sys::Ret<(Self, usize)> {
                let mut cur = #field::Cursor::new(buf);
                let value = <AstSelect as #base::action::ActionWire>::decode_in(&mut cur, 0)?;
                Ok((value, cur.used()))
            }
        }

        impl #base::action::ActionWire for AstSelect {
            const NAME: &'static str = "AstSelect";
            /// Depth is the number of container levels already entered
            /// (spec 4.3): entering at depth >= 64 is `invalid_format`,
            /// children decode at depth + 1.
            fn decode_in(cur: &mut #field::Cursor, depth: u8) -> #sys::Ret<Self> {
                if depth >= #AST_MAX_DEPTH {
                    return Err(#sys::errc(
                        #sys::codes::INVALID_FORMAT,
                        format!("AST action nesting exceeds {} levels", #AST_MAX_DEPTH),
                    ));
                }
                let kb: [u8; 2] = cur.read_bytes(2)?.try_into().expect("action kind prefix is two bytes");
                let got = u16::from_be_bytes(kb);
                if got != <AstSelect as #base::action::ActionConf>::KIND {
                    return Err(#sys::errc(
                        #sys::codes::INVALID_FORMAT,
                        format!("action AstSelect kind mismatch: expected {} got {}", <AstSelect as #base::action::ActionConf>::KIND, got),
                    ));
                }
                let exe_min = cur.read_bytes(1)?[0];
                let exe_max = cur.read_bytes(1)?[0];
                let count = cur.read_bytes(1)?[0] as usize;
                let mut actions = Vec::new();
                for _ in 0..count {
                    let child = cur.read_with(|rest| {
                        let mut child_cur = #field::Reader::new(rest);
                        let a = <#enum_name as #base::action::ActionWire>::decode_in(&mut child_cur, depth + 1)?;
                        Ok((a, child_cur.used()))
                    })?;
                    actions.push(child);
                }
                Ok(AstSelect {
                    exe_min,
                    exe_max,
                    actions,
                })
            }
        }

        impl #base::action::ActionConf for AstSelect {
            const KIND: u16 = #kind;
            const SCOPE: #base::action::ActScope = #base::action::ActScope::AST;
            const MIN_TX_TYPE: u8 = #AST_TX_MIN;
            fn req_sign(&self, addrs: &[#field::Address]) -> #sys::Ret<Vec<#field::Address>> {
                let mut out = Vec::new();
                for child in &self.actions {
                    out.extend(<#enum_name as #base::action::ActionConf>::req_sign(child, addrs)?);
                }
                Ok(out)
            }
        }

        impl #base::action::ActionDescribe for AstSelect {
            fn description(&self) -> String {
                format!(
                    "Execute between {} and {} of {} listed actions in order; reverted actions are skipped",
                    self.exe_min,
                    self.exe_max,
                    self.actions.len(),
                )
            }
            fn schema(&self) -> Option<&'static #field::ActionSchema> {
                None
            }
            fn to_json(&self, out: &mut #field::Json) {
                out.field("kind", &#field::Uint2::from(<AstSelect as #base::action::ActionConf>::KIND));
                out.raw_field("exe_min", &self.exe_min.to_string());
                out.raw_field("exe_max", &self.exe_max.to_string());
                // Children render into child writers sharing this writer's
                // formatter, then join into one raw array member.
                let mut actions_json = String::from("[");
                for (i, child) in self.actions.iter().enumerate() {
                    if i > 0 {
                        actions_json.push(',');
                    }
                    let mut child_json = #field::Json::with_formater(out.formater().clone());
                    <#enum_name as #base::action::ActionDescribe>::to_json(child, &mut child_json);
                    actions_json.push_str(&child_json.into_string());
                }
                actions_json.push(']');
                out.raw_field("actions", &actions_json);
                out.finish();
            }
            fn from_json(json: &str, depth: u8) -> #sys::Ret<Self> {
                if depth >= #AST_MAX_DEPTH {
                    return Err(#sys::errc(
                        #sys::codes::INVALID_FORMAT,
                        format!("AST action nesting exceeds {} levels", #AST_MAX_DEPTH),
                    ));
                }
                let entries = #field::json_object_entries(json)?;
                let mut kind_raw: Option<&str> = None;
                let mut exe_min: Option<u8> = None;
                let mut exe_max: Option<u8> = None;
                let mut actions_raw: Option<&str> = None;
                for (key, value) in entries {
                    match key {
                        "kind" => kind_raw = Some(value),
                        "exe_min" => exe_min = Some(#field::json_expect_uint_text(value)?.parse::<u8>().map_err(|_| #sys::errc(#sys::codes::INVALID_FORMAT, "AstSelect exe_min out of range"))?),
                        "exe_max" => exe_max = Some(#field::json_expect_uint_text(value)?.parse::<u8>().map_err(|_| #sys::errc(#sys::codes::INVALID_FORMAT, "AstSelect exe_max out of range"))?),
                        "actions" => actions_raw = Some(value),
                        _ => {}
                    }
                }
                let kind_raw = kind_raw.ok_or_else(|| #sys::errc(
                    #sys::codes::INVALID_FORMAT,
                    "AstSelect JSON missing required field kind",
                ))?;
                let trimmed = kind_raw.trim();
                let unq = trimmed.strip_prefix('"').and_then(|r| r.strip_suffix('"')).unwrap_or(trimmed);
                let kind_ok = match unq.parse::<u16>() {
                    Ok(n) => n == <AstSelect as #base::action::ActionConf>::KIND,
                    Err(_) => unq == <AstSelect as #base::action::ActionWire>::NAME,
                };
                if !kind_ok {
                    return Err(#sys::errc(
                        #sys::codes::INVALID_FORMAT,
                        format!("AstSelect JSON kind does not match: {:?}", unq),
                    ));
                }
                let exe_min = exe_min.ok_or_else(|| #sys::errc(
                    #sys::codes::INVALID_FORMAT,
                    "AstSelect JSON missing required field exe_min",
                ))?;
                let exe_max = exe_max.ok_or_else(|| #sys::errc(
                    #sys::codes::INVALID_FORMAT,
                    "AstSelect JSON missing required field exe_max",
                ))?;
                let actions_json = actions_raw.ok_or_else(|| #sys::errc(
                    #sys::codes::INVALID_FORMAT,
                    "AstSelect JSON missing required field actions",
                ))?;
                let mut actions = Vec::new();
                for child in #field::json_split_array(actions_json)? {
                    actions.push(<#enum_name as #base::action::ActionDescribe>::from_json(child, depth + 1)?);
                }
                if actions.len() > u8::MAX as usize {
                    return Err(#sys::errc(
                        #sys::codes::INVALID_FORMAT,
                        "AstSelect child count exceeds u8",
                    ));
                }
                Ok(AstSelect {
                    exe_min,
                    exe_max,
                    actions,
                })
            }
        }
    };

    // Execution impl (feature `execute` of the CONSUMING crate): never emitted
    // for the SDK leaf (D2: the sdk profile is codec-only).
    let exec_impl = quote! {
        #[cfg(feature = "execute")]
        impl #base::action::ActionExec for AstSelect {
            fn execute(&self, _ctx: &mut dyn #base::ledger::Ledger) -> #sys::Ret<#base::action::ActOut> {
                Err(#sys::errc(
                    #sys::codes::UNSUPPORTED,
                    "AstSelect runs through ExecSession, not the host ledger path",
                ))
            }
            /// Port of the old AstSelect execution: try children in order,
            /// stop at `exe_max` successes, skip reverts, fail the whole
            /// transaction on any other error or on fewer than `exe_min`
            /// successes. Returns the last successful child's `ret`, gas 0.
            fn execute_in(&self, session: &mut #base::exec_session::ExecSession<'_, '_>) -> #sys::Ret<#base::action::ActOut> {
                #params_read
                #base::action_runtime::select(
                    session, &self.actions, self.exe_min, self.exe_max,
                    params.tx_actions_max, params.ast_snapshot_try_gas,
                )
            }
        }
    };
    let mut out = main_impls;
    if !sdk {
        out.extend(exec_impl);
    }
    out
}

fn expand_ast_if_impls(ctx: &Ctx, sdk: bool) -> TokenStream {
    let Ctx {
        base,
        field,
        sys,
        enum_name: _,
        exec_params,
    } = ctx;
    let kind = AST_IF_KIND;
    let params_read = match exec_params {
        Some(p) => quote! { let params = (#p)(session.ledger())?; },
        None => quote! { let params = session.ledger().exec_params(); },
    };

    let main_impls = quote! {
        impl #field::Encode for AstIf {
            fn size(&self) -> usize {
                // kind(2) + three AstSelects.
                2usize + #field::Encode::size(&self.cond)
                    + #field::Encode::size(&self.br_if)
                    + #field::Encode::size(&self.br_else)
            }
            fn encode_to(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&u16::to_be_bytes(<AstIf as #base::action::ActionConf>::KIND));
                #field::Encode::encode_to(&self.cond, out);
                #field::Encode::encode_to(&self.br_if, out);
                #field::Encode::encode_to(&self.br_else, out);
            }
        }

        impl #field::Decode for AstIf {
            fn decode(buf: &[u8]) -> #sys::Ret<(Self, usize)> {
                let mut cur = #field::Cursor::new(buf);
                let value = <AstIf as #base::action::ActionWire>::decode_in(&mut cur, 0)?;
                Ok((value, cur.used()))
            }
        }

        impl #base::action::ActionWire for AstIf {
            const NAME: &'static str = "AstIf";
            /// AstIf occupies two depth levels: its three AstSelect children
            /// decode at depth + 1 and cost one more level each (spec 4.3).
            fn decode_in(cur: &mut #field::Cursor, depth: u8) -> #sys::Ret<Self> {
                if depth >= #AST_MAX_DEPTH {
                    return Err(#sys::errc(
                        #sys::codes::INVALID_FORMAT,
                        format!("AST action nesting exceeds {} levels", #AST_MAX_DEPTH),
                    ));
                }
                let kb: [u8; 2] = cur.read_bytes(2)?.try_into().expect("action kind prefix is two bytes");
                let got = u16::from_be_bytes(kb);
                if got != <AstIf as #base::action::ActionConf>::KIND {
                    return Err(#sys::errc(
                        #sys::codes::INVALID_FORMAT,
                        format!("action AstIf kind mismatch: expected {} got {}", <AstIf as #base::action::ActionConf>::KIND, got),
                    ));
                }
                let cond = cur.read_with(|rest| {
                    let mut child_cur = #field::Reader::new(rest);
                    let a = <AstSelect as #base::action::ActionWire>::decode_in(&mut child_cur, depth + 1)?;
                    Ok((a, child_cur.used()))
                })?;
                let br_if = cur.read_with(|rest| {
                    let mut child_cur = #field::Reader::new(rest);
                    let a = <AstSelect as #base::action::ActionWire>::decode_in(&mut child_cur, depth + 1)?;
                    Ok((a, child_cur.used()))
                })?;
                let br_else = cur.read_with(|rest| {
                    let mut child_cur = #field::Reader::new(rest);
                    let a = <AstSelect as #base::action::ActionWire>::decode_in(&mut child_cur, depth + 1)?;
                    Ok((a, child_cur.used()))
                })?;
                Ok(AstIf {
                    cond,
                    br_if,
                    br_else,
                })
            }
        }

        impl #base::action::ActionConf for AstIf {
            const KIND: u16 = #kind;
            const SCOPE: #base::action::ActScope = #base::action::ActScope::AST;
            const MIN_TX_TYPE: u8 = #AST_TX_MIN;
            fn req_sign(&self, addrs: &[#field::Address]) -> #sys::Ret<Vec<#field::Address>> {
                let mut out = <AstSelect as #base::action::ActionConf>::req_sign(&self.cond, addrs)?;
                out.extend(<AstSelect as #base::action::ActionConf>::req_sign(&self.br_if, addrs)?);
                out.extend(<AstSelect as #base::action::ActionConf>::req_sign(&self.br_else, addrs)?);
                Ok(out)
            }
        }

        impl #base::action::ActionDescribe for AstIf {
            fn description(&self) -> String {
                format!(
                    "If condition select executes {}..{} of {} actions, execute if-branch select {}..{} of {} actions; otherwise execute else-branch select {}..{} of {} actions",
                    self.cond.exe_min, self.cond.exe_max, self.cond.actions.len(),
                    self.br_if.exe_min, self.br_if.exe_max, self.br_if.actions.len(),
                    self.br_else.exe_min, self.br_else.exe_max, self.br_else.actions.len(),
                )
            }
            fn schema(&self) -> Option<&'static #field::ActionSchema> {
                None
            }
            fn to_json(&self, out: &mut #field::Json) {
                out.field("kind", &#field::Uint2::from(<AstIf as #base::action::ActionConf>::KIND));
                out.object_field("cond", |c| {
                    <AstSelect as #base::action::ActionDescribe>::to_json(&self.cond, c)
                });
                out.object_field("br_if", |c| {
                    <AstSelect as #base::action::ActionDescribe>::to_json(&self.br_if, c)
                });
                out.object_field("br_else", |c| {
                    <AstSelect as #base::action::ActionDescribe>::to_json(&self.br_else, c)
                });
                out.finish();
            }
            fn from_json(json: &str, depth: u8) -> #sys::Ret<Self> {
                if depth >= #AST_MAX_DEPTH {
                    return Err(#sys::errc(
                        #sys::codes::INVALID_FORMAT,
                        format!("AST action nesting exceeds {} levels", #AST_MAX_DEPTH),
                    ));
                }
                let entries = #field::json_object_entries(json)?;
                let mut kind_raw: Option<&str> = None;
                let mut cond_raw: Option<&str> = None;
                let mut br_if_raw: Option<&str> = None;
                let mut br_else_raw: Option<&str> = None;
                for (key, value) in entries {
                    match key {
                        "kind" => kind_raw = Some(value),
                        "cond" => cond_raw = Some(value),
                        "br_if" => br_if_raw = Some(value),
                        "br_else" => br_else_raw = Some(value),
                        _ => {}
                    }
                }
                let kind_raw = kind_raw.ok_or_else(|| #sys::errc(
                    #sys::codes::INVALID_FORMAT,
                    "AstIf JSON missing required field kind",
                ))?;
                let trimmed = kind_raw.trim();
                let unq = trimmed.strip_prefix('"').and_then(|r| r.strip_suffix('"')).unwrap_or(trimmed);
                let kind_ok = match unq.parse::<u16>() {
                    Ok(n) => n == <AstIf as #base::action::ActionConf>::KIND,
                    Err(_) => unq == <AstIf as #base::action::ActionWire>::NAME,
                };
                if !kind_ok {
                    return Err(#sys::errc(
                        #sys::codes::INVALID_FORMAT,
                        format!("AstIf JSON kind does not match: {:?}", unq),
                    ));
                }
                let cond_json = cond_raw.ok_or_else(|| #sys::errc(
                    #sys::codes::INVALID_FORMAT,
                    "AstIf JSON missing required field cond",
                ))?;
                let br_if_json = br_if_raw.ok_or_else(|| #sys::errc(
                    #sys::codes::INVALID_FORMAT,
                    "AstIf JSON missing required field br_if",
                ))?;
                let br_else_json = br_else_raw.ok_or_else(|| #sys::errc(
                    #sys::codes::INVALID_FORMAT,
                    "AstIf JSON missing required field br_else",
                ))?;
                Ok(AstIf {
                    cond: <AstSelect as #base::action::ActionDescribe>::from_json(cond_json, depth + 1)?,
                    br_if: <AstSelect as #base::action::ActionDescribe>::from_json(br_if_json, depth + 1)?,
                    br_else: <AstSelect as #base::action::ActionDescribe>::from_json(br_else_json, depth + 1)?,
                })
            }
        }
    };

    // Execution impl (feature `execute` of the CONSUMING crate): never emitted
    // for the SDK leaf (D2: the sdk profile is codec-only).
    let exec_impl = quote! {
        #[cfg(feature = "execute")]
        impl #base::action::ActionExec for AstIf {
            fn execute(&self, _ctx: &mut dyn #base::ledger::Ledger) -> #sys::Ret<#base::action::ActOut> {
                Err(#sys::errc(
                    #sys::codes::UNSUPPORTED,
                    "AstIf runs through ExecSession, not the host ledger path",
                ))
            }
            /// Port of the old AstIf execution: run the condition select as an
            /// AST child; a revert means false. Run the taken branch as an AST
            /// child and return its `ret`, gas 0.
            fn execute_in(&self, session: &mut #base::exec_session::ExecSession<'_, '_>) -> #sys::Ret<#base::action::ActOut> {
                #params_read
                #base::action_runtime::branch(
                    session, &self.cond, &self.br_if, &self.br_else, params.ast_snapshot_try_gas,
                )
            }
        }
    };
    let mut out = main_impls;
    if !sdk {
        out.extend(exec_impl);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expand(input: &str) -> Result<String, String> {
        let parsed = syn::parse_str::<ListInput>(input).map_err(|e| e.to_string())?;
        expand_baseline(parsed)
            .map(|t| t.to_string())
            .map_err(|e| e.to_string())
    }

    fn sample() -> String {
        "base: base, field: field, sys: sys, enum: Action, items: {
            action Pay,
            fn HostFn: exec::host_fn_exec,
            ast AstSelect,
            ast AstIf,
        }"
        .to_owned()
    }

    #[test]
    fn full_invocation_carries_the_pinned_machinery() {
        let out = expand(&sample()).expect("expands");
        assert!(out.contains("__hac_kinds_unique"), "const-eval kind check");
        assert!(out.contains("pub enum Action"), "generated enum");
        assert!(
            out.contains("depth + 1"),
            "children decode one level deeper"
        );
        assert!(out.contains("nesting exceeds"), "depth guard");
        assert!(out.contains("AstSelect"), "container struct generated");
        assert!(out.contains("execute_ledger"), "host-call entry (gated)");
    }

    #[test]
    fn container_via_action_mode_is_refused() {
        let err =
            expand("base: base, field: field, enum: E, items: { action AstSelect }").unwrap_err();
        assert!(err.contains("ast AstSelect"), "{err}");
    }

    #[test]
    fn ast_if_without_ast_select_is_refused() {
        let err = expand("base: base, field: field, enum: E, items: { ast AstIf }").unwrap_err();
        assert!(err.contains("ast AstSelect item"), "{err}");
    }

    #[test]
    fn duplicate_items_are_refused() {
        let err =
            expand("base: base, field: field, enum: E, items: { action T, action T }").unwrap_err();
        assert!(err.contains("more than once"), "{err}");
    }

    #[test]
    fn non_ast_containers_are_refused() {
        let err = expand("base: base, field: field, enum: E, items: { ast Weird }").unwrap_err();
        assert!(err.contains("AstSelect and AstIf only"), "{err}");
    }

    #[test]
    fn enum_keyword_key_parses() {
        // `enum:` is a reserved keyword; the parser must accept it as a key.
        let out = expand(&sample()).expect("expands");
        assert!(out.contains("__hac_kinds_unique"));
    }
}
