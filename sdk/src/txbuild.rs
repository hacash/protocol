//! Transaction construction on the real base builder (D8).
//!
//! Every transaction is built through `base::types::TxBuilder<SdkAction,
//! PreludeStub>` and signed with real `field::Sign` objects (`Sign::create_by`
//! over the canonical digest rule `sign_hash_for`) derived from
//! `sys::Account` keys. Type-1 envelopes are rejected by the SDK policy here
//! (wire decode still accepts them, spec §11).

use base::types::{sign_hash_for, Transaction, TxBuilder, TX_TYPE_1};
use field::{Address, Amount, Decode, Encode, Sign};
use sys::{codes, errc, Account, Ret};

use crate::policy::{check_action_protocol_costs, check_sdk_transaction, check_sdk_tx_type};
use crate::{PreludeStub, SdkAction, SdkTransaction};

/// Flat description of a transaction to build (the SDK build entry's input).
#[derive(Clone, Debug)]
pub struct TxSpec {
    /// Wire transaction type (2 or 3; type 1 is rejected by policy).
    pub tx_type: u8,
    /// Main address (tx signer / default endpoints).
    pub main: Address,
    /// Offered fee.
    pub fee: Amount,
    /// Transaction timestamp.
    pub timestamp: u64,
    /// Raw `gas_max` byte (type-3 budget).
    pub gas_max: u8,
    /// Typed action list in order.
    pub actions: Vec<SdkAction>,
}

impl TxSpec {
    /// Plain field-order constructor.
    pub fn new(
        tx_type: u8,
        main: Address,
        fee: Amount,
        timestamp: u64,
        gas_max: u8,
        actions: Vec<SdkAction>,
    ) -> Self {
        TxSpec {
            tx_type,
            main,
            fee,
            timestamp,
            gas_max,
            actions,
        }
    }
}

/// Build an unsigned SDK transaction from `spec` through
/// `base::types::TxBuilder`. Type 1 is rejected by policy; type 0 fails in
/// the base constructor (unsupported standard type).
pub fn build_transaction(spec: &TxSpec) -> Ret<SdkTransaction> {
    check_sdk_tx_type(spec.tx_type)?;
    check_action_protocol_costs(&spec.actions)?;
    let mut builder = TxBuilder::<SdkAction, PreludeStub>::standard_by(
        spec.tx_type,
        spec.main,
        spec.fee.clone(),
        spec.timestamp,
    )?;
    builder.set_gas_max(spec.gas_max)?;
    for action in spec.actions.clone() {
        builder.push_action(action)?;
    }
    Ok(builder.build())
}

/// Attach real `field::Sign` signatures from `signers` to `tx`, using the
/// canonical digest rule `sign_hash_for` (main signer of type 2/3 signs
/// `hash_with_fee`, every other signer signs `hash`). Returns the rebuilt
/// transaction; each signature is verified as it is inserted.
pub fn sign_transaction(tx: &SdkTransaction, signers: &[&Account]) -> Ret<SdkTransaction> {
    if !matches!(tx, Transaction::Standard(_)) {
        return Err(errc(
            codes::UNSUPPORTED,
            "only standard SDK transactions can be signed",
        ));
    }
    check_sdk_transaction(tx)?;
    let mut builder = TxBuilder::<SdkAction, PreludeStub>::from_transaction(tx.clone());
    for account in signers {
        let address = Address::from(*account.address());
        let digest = sign_hash_for(tx, &address);
        let sign = Sign::create_by(account, &digest);
        builder.push_sign_checked(sign)?;
    }
    Ok(builder.build())
}

/// Build and sign in one step: [`build_transaction`] followed by
/// [`sign_transaction`].
pub fn build_and_sign(spec: &TxSpec, signers: &[&Account]) -> Ret<SdkTransaction> {
    let unsigned = build_transaction(spec)?;
    sign_transaction(&unsigned, signers)
}

/// Decode a complete wire transaction, including historical type-1 envelopes
/// and older inscription fee encodings.
pub fn decode_transaction(buf: &[u8]) -> Ret<SdkTransaction> {
    let (tx, used) = SdkTransaction::decode(buf)?;
    if used != buf.len() {
        return Err(errc(
            codes::INVALID_FORMAT,
            "trailing bytes after transaction",
        ));
    }
    Ok(tx)
}

/// Build a standard type-2 HAC transfer action `main -> to` and sign it
/// with the sender's real account.
pub fn build_hac_transfer(
    from: &Account,
    to: Address,
    amount: Amount,
    fee: Amount,
    timestamp: u64,
) -> Ret<SdkTransaction> {
    let action = SdkAction::TransferHacTo(protocol::transfer::TransferHacTo {
        to: field::AddrOrPtr::Addr(to),
        hacash: amount,
    });
    let spec = TxSpec::new(
        2,
        Address::from(*from.address()),
        fee,
        timestamp,
        0,
        vec![action],
    );
    build_and_sign(&spec, &[from])
}

/// The deprecated type-1 envelope constant re-exported for policy callers.
pub const DEPRECATED_TX_TYPE: u8 = TX_TYPE_1;

/// Encode a built transaction (convenience for callers holding only bytes).
pub fn encode_transaction(tx: &SdkTransaction) -> Vec<u8> {
    tx.encode()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::Keypair;
    use crate::is_sdk_tx_type;
    use base::types::{TxProtocol as _, TxSign as _};

    fn main_account(seed: u64) -> Account {
        Keypair::generate(seed).account().clone()
    }

    fn sample_spec(from: &Account) -> TxSpec {
        let action = SdkAction::TransferHacTo(protocol::transfer::TransferHacTo {
            to: field::AddrOrPtr::Addr(Address::from(*from.address())),
            hacash: Amount::mei(5),
        });
        TxSpec::new(
            2,
            Address::from(*from.address()),
            Amount::mei(1),
            1_755_223_764,
            0,
            vec![action],
        )
    }

    /// Real signatures: the built transaction verifies with the real
    /// account, and `req_sign` resolves to the main account.
    #[test]
    fn build_and_sign_with_real_signatures() {
        let from = main_account(11);
        let spec = sample_spec(&from);
        let signed = build_and_sign(&spec, &[&from]).expect("builds and signs");
        assert_eq!(signed.ty(), 2);
        assert_eq!(signed.signs().len(), 1);
        assert_eq!(signed.signs()[0].size(), field::Sign::SIZE);
        signed.verify_signature().expect("real signature verifies");
        let req = signed.req_sign().expect("req_sign resolves");
        assert_eq!(req, vec![Address::from(*from.address())]);

        let bytes = encode_transaction(&signed);
        let back = decode_transaction(&bytes).expect("wire decodes");
        assert_eq!(back.encode(), bytes, "encode == decode round-trip");
        back.verify_signature().expect("decoded signature verifies");
    }

    /// Type 1 is rejected by build/policy while its wire still decodes.
    #[test]
    fn type_one_is_rejected_by_build_policy() {
        let from = main_account(12);
        let mut spec = sample_spec(&from);
        spec.tx_type = 1;
        let e = build_transaction(&spec).unwrap_err();
        assert!(e.is(codes::UNSUPPORTED), "got {e:?}");
        assert!(!is_sdk_tx_type(1));

        // Build a type-1 wire tx with the raw base builder (bypassing the
        // SDK policy) and confirm the SDK decoder accepts the wire.
        let mut builder = TxBuilder::<SdkAction, PreludeStub>::standard_by(
            1,
            spec.main,
            Amount::mei(1),
            spec.timestamp,
        )
        .unwrap();
        builder.push_action(spec.actions[0].clone()).unwrap();
        let raw = builder.build();
        let decoded = decode_transaction(&raw.encode()).expect("type 1 wire decodes");
        assert_eq!(decoded.ty(), 1);
        assert!(crate::check_sdk_transaction(&decoded).is_err());
    }

    /// Missing `protocol.params` is no longer part of the builder; a zero
    /// action list still builds cleanly and signs.
    #[test]
    fn empty_action_list_builds_and_signs() {
        let from = main_account(13);
        let spec = TxSpec::new(
            2,
            Address::from(*from.address()),
            Amount::mei(1),
            1,
            0,
            Vec::new(),
        );
        let tx = build_and_sign(&spec, &[&from]).unwrap();
        tx.verify_signature().unwrap();
        assert!(tx.actions().is_empty());
    }

    /// HAC transfer builder: one TransferHacTo action, real signature.
    /// `to` is the main address so the action's `req_sign` set is exactly the
    /// single signer the helper holds.
    #[test]
    fn hac_transfer_shape_and_signature() {
        let from_pair = Keypair::generate(19);
        let from = from_pair.account().clone();
        let to = from_pair.address();
        let tx = build_hac_transfer(&from, to, Amount::mei(7), Amount::mei(1), 42).unwrap();
        assert_eq!(tx.ty(), 2);
        assert_eq!(tx.main(), from_pair.address());
        assert_eq!(tx.timestamp().value(), 42);
        assert_eq!(tx.actions().len(), 1);
        assert_eq!(tx.signs().len(), 1);
        tx.verify_signature().unwrap();
        let req = tx.req_sign().unwrap();
        assert_eq!(req, vec![from_pair.address()]);
    }
}
