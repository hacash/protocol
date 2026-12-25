#![forbid(unsafe_code)]

//! sdk: the wallet-side action set, account keys and transaction
//! construction (CORE-TYPES spec §10/§11, L5/L6).
//!
//! The SDK action set is derived from the mainnet action groups through
//! `protocol::mainnet_actions!` with the SDK profile:
//! `scope = CALL_ONLY` items are filtered out, and the
//! generated enum is codec-only (`Encode`/`Decode`/`ActionWire`/
//! `ActionConf`/`ActionDescribe`/`from_json` plus the AST containers).
//! HACD minting is represented by its wire type.
//!
//! `PreludeStub` is the SDK's placeholder type-0 body (spec §11): decoding
//! wire type 0 fails with "type 0 is not supported by the SDK profile".
//! Type-1 envelopes decode with the same wire layout as type 2/3 but are
//! rejected by the construction/policy layer (`is_sdk_tx_type(ty) = ty != 1`,
//! the old `selection.rs` rule).
//!
//! Dependencies are sys, field, base and protocol.
//! `fixtures` is a dev-dependency. No execution feature exists in its
//! manifest.

use base::action::{ActionConf, ActionDescribe};
use base::types::{Transaction, TxProtocol, TxSign};
use field::{Address, Amount, Decode, Encode, Fixed16, Hash};
use sys::{codes, errc, Rerr, Ret};

pub mod account;
pub mod bindings;
pub mod policy;
pub mod txbuild;

pub use account::{
    address_from_public_key, verify_digest_signature, verify_sign, Keypair, SignatureDomain,
    SIGN_DOMAIN_TX,
};
pub use bindings::{
    action_binding, action_bindings, binding_of, ACTION_BINDINGS,
};
pub use policy::{check_sdk_transaction, check_sdk_tx_type, is_sdk_tx_type};
pub use txbuild::{build_transaction, decode_transaction, sign_transaction, TxSpec};

protocol::mainnet_actions! {
    enum: SdkAction,
    profile: sdk,
    bindings: SdkBinding,
}

/// SDK placeholder type-0 prelude body (spec §11): wire type 0 is NOT
/// registered in the SDK profile, so decode always fails. It cannot use
/// `DefaultPreludeTx`, whose wire differs from mainnet's `CoinbaseTx`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct PreludeStub;

impl PreludeStub {
    /// Wire type byte this placeholder represents (always 0).
    pub const TYPE: u8 = 0;
}

impl Encode for PreludeStub {
    fn size(&self) -> usize {
        0
    }

    fn encode_to(&self, _out: &mut Vec<u8>) {}
}

impl Decode for PreludeStub {
    fn decode(_buf: &[u8]) -> Ret<(Self, usize)> {
        Err(errc(
            codes::INVALID_FORMAT,
            "type 0 is not supported by the SDK profile",
        ))
    }
}

impl TxProtocol for PreludeStub {
    type Action = SdkAction;

    fn ty(&self) -> u8 {
        Self::TYPE
    }

    fn main(&self) -> Address {
        Address::default()
    }

    fn addrs(&self) -> Vec<Address> {
        vec![Address::default()]
    }

    fn fee(&self) -> &Amount {
        Amount::zero_ref()
    }

    fn fee_pay(&self) -> Amount {
        Amount::zero()
    }

    fn fee_got(&self) -> Amount {
        Amount::zero()
    }

    fn timestamp(&self) -> &field::Timestamp {
        field::Timestamp::zero_ref()
    }

    fn author(&self) -> Option<Address> {
        None
    }

    fn fee_receiver(&self) -> Option<Address> {
        None
    }

    fn block_message(&self) -> Option<&Fixed16> {
        None
    }

    fn is_block_prelude(&self) -> bool {
        true
    }
}

impl TxSign for PreludeStub {
    fn hash(&self) -> Hash {
        Hash::from(sys::calculate_hash(self.encode()))
    }

    fn hash_with_fee(&self) -> Hash {
        self.hash()
    }

    fn req_sign(&self) -> Ret<Vec<Address>> {
        Ok(Vec::new())
    }

    fn verify_signature(&self) -> Rerr {
        Err(sys::errf!("type 0 is not supported by the SDK profile"))
    }
}

/// The SDK transaction type (spec §11): the SDK `Action` enum with the
/// placeholder type-0 body. Distinct from the node leaf's transaction type;
/// the two exchange bytes only.
pub type SdkTransaction = Transaction<SdkAction, PreludeStub>;

/// Decode a full `SdkTransaction` from a slice; trailing bytes are rejected.
pub fn decode_sdk_transaction(buf: &[u8]) -> Ret<SdkTransaction> {
    let (tx, used) = SdkTransaction::decode(buf)?;
    if used != buf.len() {
        return Err(errc(
            codes::INVALID_FORMAT,
            "trailing bytes after transaction",
        ));
    }
    Ok(tx)
}

/// Convenience re-export of the SDK action codec entry at depth 0
/// (`SdkAction::from_json` inherent wrapper already enforces depth 0).
pub fn action_from_json(json: &str) -> Ret<SdkAction> {
    <SdkAction as ActionDescribe>::from_json(json, 0)
}

/// Convenience re-export of an action's per-instance wire kind through the
/// `ActionConf` trait (the enum's const is a fail-closed placeholder).
pub fn action_kind(action: &SdkAction) -> u16 {
    <SdkAction as ActionConf>::kind(action)
}

/// Convenience re-export of an action's per-instance wire NAME.
pub fn action_name(action: &SdkAction) -> &'static str {
    <SdkAction as base::action::ActionWire>::name(action)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wire type 0 is rejected by the placeholder body with the spec §11
    /// message.
    #[test]
    fn type_zero_decode_is_rejected() {
        let e = SdkTransaction::decode(&[0u8]).unwrap_err();
        assert_eq!(e.msg, "type 0 is not supported by the SDK profile");
        // The placeholder itself reports the same error.
        let e = PreludeStub::decode(&[0u8]).unwrap_err();
        assert_eq!(e.msg, "type 0 is not supported by the SDK profile");
    }

    /// Type-1 wire decodes (same layout as type 2) but the policy layer
    /// rejects it; type 2/3 pass the policy.
    #[test]
    fn type_one_wire_decodes_but_policy_rejects() {
        // Build a minimal type-1 wire transaction through the base builder
        // (bypassing the SDK construction policy on purpose).
        let main = Address::from([0u8; 21]);
        let mut builder = base::types::TxBuilder::<SdkAction, PreludeStub>::standard_by(
            1,
            main,
            Amount::mei(1),
            123,
        )
        .unwrap();
        let action = action_from_json(
            r#"{"kind":1,"to":"0x000000000000000000000000000000000000000001","hacash":"1"}"#,
        )
        .unwrap();
        builder.push_action(action).unwrap();
        let tx = builder.build();
        let bytes = tx.encode();
        let decoded = decode_sdk_transaction(&bytes).expect("wire decodes type 1");
        assert_eq!(decoded.ty(), 1);
        assert!(!is_sdk_tx_type(1));
        assert!(check_sdk_tx_type(1).is_err());
        assert!(check_sdk_transaction(&decoded).is_err());
        assert!(is_sdk_tx_type(2));
        assert!(is_sdk_tx_type(3));
    }

    /// The mainnet SDK enum keeps 36 kinds. HacdMint (kind 4) stays decodable.
    #[test]
    fn grouped_enum_keeps_non_call_only_actions() {
        assert_eq!(bindings::action_bindings().len(), 36);
        for binding in bindings::action_bindings() {
            assert_ne!(binding.scope, base::action::ActScope::CALL_ONLY);
        }
        assert!(fixtures::sdk_seed::SDK_GOLDEN_SEED_JSON.contains("hacd_mint"));
        // Number 100 uses the wire form without a custom message.
        let mint = action_from_json(
            r#"{"kind":4,"mint":{"diamond":"WTYUIA","number":100,"prev_hash":"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","nonce":"0xbbbbbbbbbbbbbbbb","address":"1MzNY1oA3kfgYi75zquj3SRUPYztzXHzK9"}}"#,
        )
        .unwrap();
        let bytes = mint.encode();
        let (hacd, used) = SdkAction::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert!(matches!(hacd, SdkAction::HacdMint(_)));
        assert_eq!(action_kind(&hacd), 4);
    }

    /// A12: the mainnet SDK closed list refuses a second-chain kind.
    #[test]
    fn second_chain_kind_is_rejected() {
        let e = SdkAction::decode(&[0x0A, 0x01, 0x00]).unwrap_err();
        assert!(!e.msg.is_empty(), "{}", e.msg);
    }
}
