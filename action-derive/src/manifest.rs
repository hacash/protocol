//! `baseline_types_from_manifest!`: the manifest-file variant of the
//! central-list macro (D2, spec §11). ONE text manifest, read at expansion
//! time by two leaves (node + SDK).
//!
//! The `path:` string resolves against the INVOKING crate's
//! `CARGO_MANIFEST_DIR` (proc macros run inside the invoking crate's rustc
//! process, where cargo exports that variable). The file is canonicalized,
//! read with `std::fs`, and pinned into the expansion as
//! `const _: &str = include_str!("<absolute path>")` so cargo's dep-info
//! tracks it and the leaf re-expands on manifest edits.

use proc_macro2::{Span, TokenStream};
use quote::{quote, ToTokens};
use syn::parse::{Parse, ParseStream};
use syn::{Ident, LitStr, Token};

use crate::list::{expand_baseline, ListInput, ListItem};

pub(crate) struct ManifestInput {
    path: String,
    base: TokenStream,
    field: TokenStream,
    sys: TokenStream,
    enum_name: Ident,
    exec_params: Option<TokenStream>,
    sdk: bool,
}

/// One manifest line's grammar after the leading `action` keyword:
/// `<Variant> = <TypePath> [scope = <SCOPE_CONST>]`.
struct ActionLine {
    variant: Ident,
    ty: syn::Path,
    scope: Option<Ident>,
}

impl Parse for ActionLine {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let variant: Ident = input.parse()?;
        let _: Token![=] = input.parse()?;
        let ty: syn::Path = input.parse()?;
        let mut scope = None;
        if !input.is_empty() {
            let key: Ident = input.parse()?;
            if key != "scope" {
                return Err(syn::Error::new(
                    key.span(),
                    "expected `scope = <SCOPE_CONST>` (the scope annotation key)",
                ));
            }
            let _: Token![=] = input.parse()?;
            scope = Some(input.parse::<Ident>()?);
        }
        if !input.is_empty() {
            return Err(syn::Error::new(
                input.span(),
                "unexpected tokens after the action item",
            ));
        }
        Ok(ActionLine { variant, ty, scope })
    }
}

/// One manifest line's grammar after the leading `fn` keyword:
/// `<Variant> = <TypePath> exec = <fn path> [scope = <SCOPE_CONST>]`.
struct FnLine {
    variant: Ident,
    ty: syn::Path,
    exec: syn::Path,
    scope: Option<Ident>,
}

impl Parse for FnLine {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let variant: Ident = input.parse()?;
        let _: Token![=] = input.parse()?;
        let ty: syn::Path = input.parse()?;
        let key: Ident = input.parse()?;
        if key != "exec" {
            return Err(syn::Error::new(
                key.span(),
                "expected `exec = <fn path>` (the cross-layer execution binding)",
            ));
        }
        let _: Token![=] = input.parse()?;
        let exec: syn::Path = input.parse()?;
        let mut scope = None;
        if !input.is_empty() {
            let skey: Ident = input.parse()?;
            if skey != "scope" {
                return Err(syn::Error::new(
                    skey.span(),
                    "expected `scope = <SCOPE_CONST>` (the scope annotation key)",
                ));
            }
            let _: Token![=] = input.parse()?;
            scope = Some(input.parse::<Ident>()?);
        }
        if !input.is_empty() {
            return Err(syn::Error::new(
                input.span(),
                "unexpected tokens after the fn item",
            ));
        }
        Ok(FnLine {
            variant,
            ty,
            exec,
            scope,
        })
    }
}

impl Parse for ManifestInput {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let mut path = None;
        let mut base = None;
        let mut field = None;
        let mut sys = None;
        let mut enum_name = None;
        let mut exec_params = None;
        let mut sdk = false;
        while !input.is_empty() {
            // `enum` is a reserved keyword: peek it specially first.
            let key = if input.peek(Token![enum]) {
                let _: Token![enum] = input.parse()?;
                "enum".to_owned()
            } else {
                let ident: Ident = input.parse()?;
                ident.to_string()
            };
            // The bare `sdk` flag takes no value (D2: `[, sdk]`).
            if key == "sdk" {
                sdk = true;
                if input.peek(Token![,]) {
                    let _: Token![,] = input.parse()?;
                }
                continue;
            }
            // D2 pins `path:` / `enum:` (colon) and `base =` (equals); both
            // separators are accepted for every valued key.
            if input.peek(Token![:]) {
                let _: Token![:] = input.parse()?;
            } else {
                let _: Token![=] = input.parse()?;
            }
            match key.as_str() {
                "path" => path = Some(input.parse::<LitStr>()?.value()),
                "base" => base = Some(input.parse::<syn::Path>()?.into_token_stream()),
                "field" => field = Some(input.parse::<syn::Path>()?.into_token_stream()),
                "sys" => sys = Some(input.parse::<syn::Path>()?.into_token_stream()),
                "exec_params" => {
                    exec_params = Some(input.parse::<syn::Path>()?.into_token_stream())
                }
                "enum" => enum_name = Some(input.parse::<Ident>()?),
                other => {
                    return Err(syn::Error::new(
                        Span::call_site(),
                        format!(
                            "baseline_types_from_manifest! expects path:, enum:, \
                             base =, field =, sys =, exec_params =, or the bare `sdk` \
                             flag (got {other})"
                        ),
                    ))
                }
            }
            if input.peek(Token![,]) {
                let _: Token![,] = input.parse()?;
            }
        }
        let path = path.ok_or_else(|| {
            syn::Error::new(
                input.span(),
                "baseline_types_from_manifest! requires path: \"<manifest path>\" \
                 (relative to the invoking crate's CARGO_MANIFEST_DIR)",
            )
        })?;
        let enum_name = enum_name.ok_or_else(|| {
            syn::Error::new(
                input.span(),
                "baseline_types_from_manifest! requires enum: <Ident>",
            )
        })?;
        Ok(ManifestInput {
            path,
            base: base.unwrap_or_else(|| quote! { ::base }),
            field: field.unwrap_or_else(|| quote! { ::field }),
            sys: sys.unwrap_or_else(|| quote! { ::sys }),
            enum_name,
            exec_params,
            sdk,
        })
    }
}

/// Resolve + read the manifest file (kept testable: the environment lookup
/// is injected). Returns the canonical absolute path and the file contents.
fn read_manifest(manifest_dir: Option<&str>, rel: &str) -> Result<(String, String), String> {
    let dir = match manifest_dir {
        Some(d) => d.to_owned(),
        None => std::env::var("CARGO_MANIFEST_DIR").map_err(|_| {
            "CARGO_MANIFEST_DIR is not set: baseline_types_from_manifest! must run \
             under a cargo build (it resolves `path:` against the invoking crate's \
             manifest directory)"
                .to_owned()
        })?,
    };
    let joined = std::path::Path::new(&dir).join(rel);
    let canonical = joined.canonicalize().map_err(|e| {
        format!(
            "central-list manifest {:?} (relative to CARGO_MANIFEST_DIR {:?}) \
             cannot be opened: {}",
            rel, dir, e
        )
    })?;
    let text = std::fs::read_to_string(&canonical).map_err(|e| {
        format!(
            "central-list manifest {:?} cannot be read: {}",
            canonical.display(),
            e
        )
    })?;
    Ok((canonical.to_string_lossy().into_owned(), text))
}

/// Parse the manifest text into list items. `#` starts a comment (full line
/// or trailing); blank lines are skipped. Every item line carries its
/// 1-based line number in errors.
pub(crate) fn parse_manifest_lines(text: &str) -> syn::Result<Vec<ListItem>> {
    let mut items = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let lineno = idx + 1;
        // `#` starts a comment (full or trailing); Rust paths never contain it.
        let line = match raw.find('#') {
            Some(i) => &raw[..i],
            None => raw,
        }
        .trim();
        if line.is_empty() {
            continue;
        }
        let ts: TokenStream = line.parse().map_err(|e| {
            syn::Error::new(
                Span::call_site(),
                format!("manifest line {lineno} does not tokenize: {e}"),
            )
        })?;
        // Split off the leading keyword token, then parse the remainder.
        let mut iter = ts.into_iter();
        let first = match iter.next() {
            Some(proc_macro2::TokenTree::Ident(i)) => i.to_string(),
            Some(other) => {
                return Err(syn::Error::new(
                    Span::call_site(),
                    format!(
                        "manifest line {lineno}: items start with the keyword \
                         `action`, `fn`, or `ast` (got {other})"
                    ),
                ));
            }
            None => continue,
        };
        let rest: TokenStream = iter.collect();
        match first.as_str() {
            "action" => {
                let parsed: ActionLine = syn::parse2(rest).map_err(|e| {
                    syn::Error::new(
                        e.span(),
                        format!(
                            "manifest line {lineno}: expected \
                             `action <Variant> = <TypePath> [scope = <SCOPE_CONST>]`: {}",
                            e
                        ),
                    )
                })?;
                items.push(ListItem::Action {
                    variant: parsed.variant,
                    ty: parsed.ty,
                    scope: parsed.scope,
                });
            }
            "fn" => {
                let parsed: FnLine = syn::parse2(rest).map_err(|e| {
                    syn::Error::new(
                        e.span(),
                        format!(
                            "manifest line {lineno}: expected \
                             `fn <Variant> = <TypePath> exec = <fn path> [scope = <SCOPE_CONST>]`: {}",
                            e
                        ),
                    )
                })?;
                items.push(ListItem::FnExec {
                    variant: parsed.variant,
                    ty: parsed.ty,
                    fpath: parsed.exec,
                    scope: parsed.scope,
                });
            }
            "ast" => {
                let ident: Ident = syn::parse2(rest).map_err(|e| {
                    syn::Error::new(
                        e.span(),
                        format!(
                            "manifest line {lineno}: expected `ast AstSelect` or `ast AstIf`: {e}"
                        ),
                    )
                })?;
                items.push(ListItem::Ast(ident));
            }
            other => {
                return Err(syn::Error::new(
                    Span::call_site(),
                    format!(
                        "manifest line {lineno}: unknown item keyword {other:?} \
                         (expected `action`, `fn`, or `ast`)"
                    ),
                ));
            }
        }
    }
    Ok(items)
}

pub(crate) fn expand_manifest(input: ManifestInput) -> syn::Result<TokenStream> {
    let ManifestInput {
        path,
        base,
        field,
        sys,
        enum_name,
        exec_params,
        sdk,
    } = input;

    // Resolve against the INVOKING crate (macro execution happens inside its
    // rustc process, where cargo exports CARGO_MANIFEST_DIR).
    let (abs_path, text) =
        read_manifest(None, &path).map_err(|e| syn::Error::new(Span::call_site(), e))?;
    let mut items = parse_manifest_lines(&text)?;
    if sdk {
        // Keep the legacy macro usable by readers without the excluded types.
        items.retain(|item| !item.is_call_only());
    }
    let list = ListInput {
        base,
        field,
        sys,
        enum_name,
        items,
        exec_params,
        sdk,
        assert_scopes: true,
        binding_name: None,
    };
    let mut out = TokenStream::new();
    // Pin the manifest into dep-info: editing the file re-runs this crate's
    // build and re-expands the macro (D2).
    out.extend(quote! {
        const _: &str = include_str!(#abs_path);
    });
    out.extend(expand_baseline(list)?);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Path resolution joins against the injected manifest dir and
    /// canonicalizes — cwd-independent by construction (D2).
    #[test]
    fn resolves_relative_to_the_invoking_crate_dir() {
        let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
        let (abs, text) =
            read_manifest(Some(&dir), "tests/data/manifest_mock.list").expect("resolves");
        assert!(abs.starts_with(&dir), "anchored at the crate dir: {abs}");
        assert!(abs.ends_with("tests/data/manifest_mock.list"));
        assert!(text.contains("action"), "mock manifest content read");
    }

    /// A missing file is a macro-time error naming the path.
    #[test]
    fn missing_manifest_is_a_macro_error() {
        let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
        let err = read_manifest(Some(&dir), "tests/data/does_not_exist.list").unwrap_err();
        assert!(err.contains("cannot be opened"), "{err}");
    }

    /// The line grammar: comments, blank lines, action/fn/ast items, scope
    /// annotations, and variant names that differ from type names.
    #[test]
    fn parses_the_pinned_line_grammar() {
        let text = r#"
# full-line comment

action Pay = mock::actions::Pay scope = TOP   # trailing comment
fn Mint = mock::actions::HacdMint exec = mock::exec::hacd scope = TOP_ONLY
action Quiet = mock::actions::Quiet
ast AstSelect
"#;
        let items = parse_manifest_lines(text).expect("parses");
        assert_eq!(items.len(), 4, "comment and blank lines skipped");
        match &items[0] {
            ListItem::Action { variant, ty, scope } => {
                assert_eq!(variant.to_string(), "Pay");
                assert_eq!(ty.to_token_stream().to_string(), "mock :: actions :: Pay");
                assert_eq!(scope.as_ref().unwrap().to_string(), "TOP");
            }
            _ => panic!("first item must be an action"),
        }
        match &items[1] {
            ListItem::FnExec {
                variant,
                ty,
                fpath,
                scope,
            } => {
                assert_eq!(variant.to_string(), "Mint");
                assert_eq!(
                    ty.to_token_stream().to_string(),
                    "mock :: actions :: HacdMint"
                );
                assert_eq!(fpath.to_token_stream().to_string(), "mock :: exec :: hacd");
                assert_eq!(scope.as_ref().unwrap().to_string(), "TOP_ONLY");
            }
            _ => panic!("second item must be a fn"),
        }
        match &items[2] {
            ListItem::Action { variant, scope, .. } => {
                assert_eq!(variant.to_string(), "Quiet");
                assert!(scope.is_none(), "unannotated item");
            }
            _ => panic!("third item must be an action"),
        }
        assert!(matches!(&items[3], ListItem::Ast(t) if *t == "AstSelect"));
    }

    /// Grammar errors carry the manifest line number.
    #[test]
    fn line_errors_carry_the_line_number() {
        let err = parse_manifest_lines("action = mock::Pay\n")
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(err.contains("line 1"), "{err}");
        let err = parse_manifest_lines("frobnicate X\n")
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(err.contains("frobnicate"), "{err}");
        let err = parse_manifest_lines("fn A = mock::A exec\n")
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(err.contains("line 1"), "{err}");
    }
}
