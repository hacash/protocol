//! SDK transaction-type policy (spec §11, old `selection.rs` rule).
//!
//! The SDK profile builds only the live envelopes type 2 and type 3.
//! Type-0 has no body in the SDK (`PreludeStub` rejects it on decode) and
//! type 1 is deprecated after mainnet height 33,033: its wire layout is
//! identical to type 2 and still DECODES, but construction and policy reject
//! it. The rule is exactly the old `selection.rs` predicate
//! `is_sdk_tx_type(ty) = ty != 1`.

use base::action::ActionConf;
use base::types::{Transaction, TxProtocol, TX_TYPE_1};
use sys::{codes, errc, Ret};

use crate::{SdkAction, SdkTransaction};

/// Old `selection.rs` envelope rule: every tx type except the deprecated
/// type 1. (The construction layer additionally accepts only the standard
/// types 1/2/3, so a type byte outside that set fails there.)
pub fn is_sdk_tx_type(ty: u8) -> bool {
    ty != TX_TYPE_1
}

/// Reject a transaction type outside the SDK envelope rule with an
/// `unsupported` error.
pub fn check_sdk_tx_type(ty: u8) -> Ret<()> {
    if is_sdk_tx_type(ty) {
        return Ok(());
    }
    Err(errc(
        codes::UNSUPPORTED,
        "transaction type 1 is excluded by the SDK profile (deprecated envelope)",
    ))
}

/// Check whether a transaction can be built or signed by the SDK.
pub fn check_sdk_transaction(tx: &SdkTransaction) -> Ret<()> {
    match tx {
        Transaction::Prelude(_) => Err(errc(
            codes::UNSUPPORTED,
            "type 0 is not supported by the SDK profile",
        )),
        Transaction::Standard(std) => {
            check_sdk_tx_type(std.ty())?;
            check_action_protocol_costs(std.actions())
        }
    }
}

/// The mainnet codec preserves historical fee bytes. Require canonical
/// fees when creating a transaction, including actions supplied inside ASTs.
pub(crate) fn check_action_protocol_costs(actions: &[SdkAction]) -> Ret<()> {
    check_action_tree(actions, |action| match action {
        SdkAction::HacdInscPush(push) => Some(push),
        _ => None,
    })
}

/// Apply the same construction policy to the SDK and node action sets.
pub fn check_action_tree<A: ActionConf>(
    actions: &[A],
    push: fn(&A) -> Option<&protocol::mainnet::inscription::HacdInscPush>,
) -> Ret<()> {
    let mut pending: Vec<_> = actions.iter().rev().collect();
    while let Some(action) = pending.pop() {
        if let Some(push) = push(action) {
            push.protocol_cost.require_canonical_wire()?;
        }
        if let Some(nested) = action.nested() {
            pending.extend(nested.branches.into_iter().flatten().rev());
        }
    }
    Ok(())
}

/// Type-role check helper: a standard SDK transaction (`Standard`) carries
/// the policy-checked envelope; the placeholder prelude never passes.
pub fn standard_tx_is_sdk_supported(tx: &SdkTransaction) -> bool {
    check_sdk_transaction(tx).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_rule_excludes_only_type_one() {
        assert!(!is_sdk_tx_type(1));
        assert!(is_sdk_tx_type(2));
        assert!(is_sdk_tx_type(3));
        assert!(check_sdk_tx_type(2).is_ok());
        assert!(check_sdk_tx_type(3).is_ok());
        let e = check_sdk_tx_type(1).unwrap_err();
        assert!(e.is(codes::UNSUPPORTED), "got {e:?}");
        assert!(e.msg.contains("type 1"), "{e:?}");
    }
}
