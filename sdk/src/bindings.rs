//! Wire metadata from the same action groups as the SDK enum.

use crate::SdkAction;
pub use crate::SdkBinding;

/// All SDK codec bindings in action group order.
pub const ACTION_BINDINGS: &[SdkBinding] = SdkAction::BINDINGS;

/// Return the wire metadata for an SDK action.
pub fn binding_of(action: &SdkAction) -> SdkBinding {
    action.binding()
}

/// All SDK action bindings in deterministic kind order.
pub fn action_bindings() -> Vec<SdkBinding> {
    let mut bindings = ACTION_BINDINGS.to_vec();
    bindings.sort_by_key(|binding| binding.kind);
    bindings
}

/// Look up one codec-only action binding by wire kind.
pub fn action_binding(kind: u16) -> Option<SdkBinding> {
    ACTION_BINDINGS
        .iter()
        .copied()
        .find(|binding| binding.kind == kind)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action_from_json;
    use base::action::ActScope;

    /// The binding table is deterministic, kind-sorted, unique, carries 36
    /// entries (the 62-action mainnet set minus the 26 CALL_ONLY items), and
    /// never exposes a CALL_ONLY scope. The `fn` HacdMint type (kind 4) is
    /// present as a codec-only member.
    #[test]
    fn action_bindings_are_the_sdk_selection() {
        let bindings = action_bindings();
        assert_eq!(bindings.len(), 36, "62 mainnet actions - 26 CALL_ONLY");
        assert_eq!(ACTION_BINDINGS.len(), 36);

        let kinds: Vec<u16> = bindings.iter().map(|b| b.kind).collect();
        let mut sorted = kinds.clone();
        sorted.sort_unstable();
        assert_eq!(kinds, sorted, "bindings sorted by kind");
        let mut unique = kinds.clone();
        unique.dedup();
        assert_eq!(unique.len(), kinds.len(), "unique kinds");
        for binding in &bindings {
            assert_ne!(
                binding.scope,
                ActScope::CALL_ONLY,
                "CALL_ONLY actions are filtered from the SDK set"
            );
            assert!(!binding.name.is_empty());
        }

        // Cross-layer fn item KEPT (type codec-only).
        let hacd = action_binding(4).expect("HacdMint kind 4 kept");
        assert_eq!(hacd.name, "hacd_mint");
        assert_eq!(hacd.scope, ActScope::TOP_ONLY);

        // Representative kept items across classes.
        assert_eq!(action_binding(1).unwrap().name, "TransferHacTo");
        assert_eq!(action_binding(25).unwrap().name, "AstSelect");
        assert_eq!(action_binding(26).unwrap().name, "AstIf");
        assert_eq!(action_binding(40).unwrap().name, "ContractDeploy");
        assert_eq!(action_binding(44).unwrap().name, "ContractMainCall");
        assert_eq!(action_binding(16).unwrap().name, "asset_create");
        // CALL_ONLY envfunc kinds are absent.
        assert!(action_binding(0x0701).is_none());
        assert!(action_binding(0x0601).is_none());
        assert!(action_binding(0xDEAD).is_none());
    }

    /// `binding_of` (the exhaustive match over the enum) agrees with the
    /// static kind lookup for decoded actions.
    #[test]
    fn binding_of_agrees_with_the_enum() {
        let transfer = action_from_json(
            r#"{"kind":1,"to":"1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9","hacash":"12:244"}"#,
        )
        .unwrap();
        let hacd = action_from_json(
            r#"{"kind":4,"mint":{"diamond":"WTYUIA","number":100,"prev_hash":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","nonce":"0xbbbbbbbbbbbbbbbb","address":"1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9"}}"#,
        )
        .unwrap();
        let ast = action_from_json(r#"{"kind":25,"exe_min":0,"exe_max":0,"actions":[]}"#).unwrap();
        for action in [transfer, hacd, ast] {
            let got = binding_of(&action);
            let want = action_binding(got.kind).expect("binding listed");
            assert_eq!(got, want);
            assert_eq!(got.kind, crate::action_kind(&action));
            assert_eq!(got.name, crate::action_name(&action));
        }
    }
}
