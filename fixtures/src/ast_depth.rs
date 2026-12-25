//! AST nesting depth acceptance data (64 accepted / 65 rejected).
//!
//! Provenance: the old test `ast_wire_nesting_hard_capped_at_max_depth`
//! (`old/protocol/src/codec/action/ast.rs:594-622`) and its JSON twin
//! `ast_json_nesting_is_bounded` (`old/protocol/src/codec/action/ast.rs:
//! 624-643`), with the cap constant at `old/protocol/src/codec/action/
//! ast.rs:19` and the JSON engine bracket cap at `old/field/src/json.rs:369`.
//!
//! There are no fixed byte vectors here (the old tests build the payloads
//! programmatically), so this module pins the *construction recipe* as
//! constants plus documentation; the acceptance suite regenerates the
//! payloads from it.
//!
//! # Recipe
//!
//! Wire: an `AstSelect` level is 5 bytes — kind prefix Uint2 big-endian
//! (`00 19` for kind 25), `exe_min` (Uint1), `exe_max` (Uint1), child count
//! (Uint1) — followed by that many child actions. Build depth `d` by starting
//! from the empty select [`AST_SELECT_EMPTY_WIRE_HEX`] and wrapping it
//! `d - 1` times with the one-child prefix [`AST_SELECT_ONE_CHILD_PREFIX_HEX`]
//! (old ast.rs:599-607). Then:
//!
//! - depth 64 = [`AST_MAX_DEPTH`]: decode must succeed, consume the whole
//!   payload, and re-encode to identical bytes;
//! - depth 65: decode must fail on both the direct codec path and the
//!   registry dispatch path, and a later shallow decode must still succeed
//!   (no depth leakage from a rejected decode).
//!
//! Depth accounting (spec section 4.3, matching old counting): `AstSelect`
//! occupies 1 level, `AstIf` 2 levels; the limit check fires when entering a
//! container at `depth >= 64`.
//!
//! JSON: the same nesting written as
//! [`AST_SELECT_EMPTY_JSON`] wrapped by repeating the prefix/suffix pair of
//! [`AST_SELECT_ONE_CHILD_JSON_PREFIX`] / [`AST_SELECT_ONE_CHILD_JSON_SUFFIX`]
//! (old ast.rs:627-633). The handwritten JSON engine caps bracket nesting at
//! 128 (`old/field/src/json.rs:369`) and one AST level costs two brackets, so
//! the engine bound, not the AST guard, rejects deep JSON input: depth 60
//! decodes, depth 200 is rejected outright by the engine (old ast.rs:635-640).

/// Maximum accepted AST nesting depth (old ast.rs:19).
pub const AST_MAX_DEPTH: usize = 64;

/// `AstSelect` action kind (old ast.rs test uses `AstSelect::KIND` = 25).
pub const AST_SELECT_KIND: u16 = 25;

/// Kind prefix on wire: Uint2 big-endian encoding of [`AST_SELECT_KIND`].
pub const AST_SELECT_KIND_PREFIX_HEX: &str = "0019";

/// Innermost empty select on wire (5 bytes): kind + `exe_min=0` +
/// `exe_max=0` + child count 0 (old ast.rs:600).
pub const AST_SELECT_EMPTY_WIRE_HEX: &str = "0019000000";

/// One-child select prefix on wire (5 bytes): kind + `exe_min=1` +
/// `exe_max=1` + child count 1, followed by the child bytes (old ast.rs:602).
pub const AST_SELECT_ONE_CHILD_PREFIX_HEX: &str = "0019010101";

/// Innermost empty select as JSON (old ast.rs:628).
pub const AST_SELECT_EMPTY_JSON: &str = r#"{"kind":25,"exe_min":0,"exe_max":0,"actions":[]}"#;

/// JSON prefix wrapped around a child to add one level (old ast.rs:630).
pub const AST_SELECT_ONE_CHILD_JSON_PREFIX: &str =
    r#"{"kind":25,"exe_min":1,"exe_max":1,"actions":["#;

/// JSON suffix closing a wrapped child (old ast.rs:630).
pub const AST_SELECT_ONE_CHILD_JSON_SUFFIX: &str = "]}";

/// Builds the depth-`d` nested wire payload (old ast.rs:599-607).
///
/// `d >= 1`; depth 1 is the bare empty select. Each added level prepends
/// [`AST_SELECT_ONE_CHILD_PREFIX_HEX`].
pub fn nested_select_wire_hex(depth: usize) -> String {
    assert!(depth >= 1, "AST depth must be at least 1");
    let mut out = String::with_capacity(depth * 10);
    for _ in 1..depth {
        out.push_str(AST_SELECT_ONE_CHILD_PREFIX_HEX);
    }
    out.push_str(AST_SELECT_EMPTY_WIRE_HEX);
    out
}

/// Builds the depth-`d` nested JSON payload (old ast.rs:627-633).
pub fn nested_select_json(depth: usize) -> String {
    assert!(depth >= 1, "AST depth must be at least 1");
    let mut out = String::from(AST_SELECT_EMPTY_JSON);
    for _ in 1..depth {
        out = format!("{}{}{}", AST_SELECT_ONE_CHILD_JSON_PREFIX, out, AST_SELECT_ONE_CHILD_JSON_SUFFIX);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex_decode;

    #[test]
    fn templates_match_the_old_test_bytes() {
        // old ast.rs:600 and 602, including the big-endian kind prefix 00 19.
        assert_eq!(hex_decode(AST_SELECT_EMPTY_WIRE_HEX), vec![0, 25, 0, 0, 0]);
        assert_eq!(
            hex_decode(AST_SELECT_ONE_CHILD_PREFIX_HEX),
            vec![0, 25, 1, 1, 1]
        );
        assert_eq!(hex_decode(AST_SELECT_KIND_PREFIX_HEX), vec![0, 25]);
    }

    #[test]
    fn nested_wire_grows_five_bytes_per_level() {
        assert_eq!(hex_decode(&nested_select_wire_hex(1)).len(), 5);
        assert_eq!(hex_decode(&nested_select_wire_hex(64)).len(), 5 * 64);
        assert_eq!(hex_decode(&nested_select_wire_hex(65)).len(), 5 * 65);
        assert!(nested_select_wire_hex(65).starts_with(AST_SELECT_ONE_CHILD_PREFIX_HEX));
        assert!(nested_select_wire_hex(65).ends_with(AST_SELECT_EMPTY_WIRE_HEX));
    }

    #[test]
    fn nested_json_nests_the_documented_way() {
        assert_eq!(nested_select_json(1), AST_SELECT_EMPTY_JSON);
        assert_eq!(
            nested_select_json(2),
            format!(
                "{}{}{}",
                AST_SELECT_ONE_CHILD_JSON_PREFIX,
                AST_SELECT_EMPTY_JSON,
                AST_SELECT_ONE_CHILD_JSON_SUFFIX
            )
        );
        // Two brackets per level: depth 64 costs 128 brackets, exactly the
        // old JSON engine cap (old field/src/json.rs:369, old ast.rs:635-638).
        assert_eq!(nested_select_json(64).matches('{').count(), 64);
    }
}
