use base::types::{TxProtocol, TxSign};
use field::{Amount, Decode, Encode};
use fixtures::hex_decode;
use fixtures::wire_amount::*;
use protocol::mainnet::action_sets::Inscriptions;
use sdk::{
    build_transaction, check_sdk_transaction, decode_transaction, sign_transaction, AstSelect,
    SdkAction, TxSpec,
};
use sys::ToHex;

protocol::compose_actions! {
    groups: [Inscriptions],
    enum: CanonicalAction,
    profile: sdk,
}

#[test]
fn historical_inscription_decodes_but_new_transactions_require_canonical_fee() {
    let bytes = hex_decode(MAINNET_606895_BLOCK_HEX);
    let raw = &bytes[MAINNET_606895_TX_OFFSET..];
    let tx = decode_transaction(raw).unwrap();
    assert_eq!(tx.encode(), raw);
    assert_eq!(tx.hash().as_ref().to_hex(), MAINNET_606895_TX_HASH);
    assert_eq!(
        tx.hash_with_fee().as_ref().to_hex(),
        MAINNET_606895_TX_HASH_WITH_FEE
    );
    tx.verify_signature().unwrap();

    let [SdkAction::HacdInscPush(push)] = tx.actions() else {
        panic!("expected one inscription action");
    };
    assert_eq!(push.protocol_cost.amount(), &Amount::zero());
    assert_eq!(push.protocol_cost.wire(), &[0, 1, 0]);
    assert!(Amount::decode(push.protocol_cost.wire()).is_err());
    assert!(CanonicalAction::decode(&push.encode()).is_err());

    let mut spec = TxSpec::new(
        tx.ty(),
        tx.main(),
        tx.fee().clone(),
        tx.timestamp().value(),
        0,
        tx.actions().to_vec(),
    );
    assert!(check_sdk_transaction(&tx).is_err());
    assert!(sign_transaction(&tx, &[]).is_err());
    assert!(build_transaction(&spec).is_err());
    spec.actions = vec![SdkAction::AstSelect(
        AstSelect::new(1, 1, tx.actions().to_vec()).unwrap(),
    )];
    assert!(build_transaction(&spec).is_err());

    let mut push = push.clone();
    push.protocol_cost = Amount::zero().into();
    let bytes = push.encode();
    let (action, used) = CanonicalAction::decode(&bytes).unwrap();
    assert_eq!(used, bytes.len());
    assert_eq!(action.encode(), bytes);
    spec.actions = vec![SdkAction::HacdInscPush(push)];
    let canonical = build_transaction(&spec).unwrap();
    check_sdk_transaction(&canonical).unwrap();
    sign_transaction(&canonical, &[]).unwrap();
}
