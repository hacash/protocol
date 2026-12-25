//! Golden standard-transaction wire vectors from the old implementation's
//! `std_tx_golden_vectors` test (old protocol/src/codec/tx.rs). They pin the
//! std-tx field layout through the ported primitives alone — the tx struct
//! itself lands later (base, spec §5) — and prove the §7.5 invariant on real
//! bytes: every decoded field re-encodes to exactly the original slice.
//!
//! Layout (hand-parsed here, spec §5.1): ty(1) ‖ Timestamp(Uint5) ‖
//! AddrOrList ‖ Amount fee ‖ Uint2 action count ‖ action (kind Uint2 ‖
//! Address ‖ Amount — TransferHacTo, kind 1) ‖ SignW2 ‖ gas_max(Uint1) ‖
//! ano_mark(Fixed1). gas_max/ano_mark are on the wire for every type
//! (t1/t2 carry 00/00, t3 carries 08/00).

use crate::types::addr_or_list::AddrOrList;
use crate::types::address::Address;
use crate::types::amount::Amount;
use crate::types::sign::{Sign, SignW2};
use crate::Fixed1;
use crate::Timestamp;
use crate::{Encode, Reader};
use crate::{Uint1, Uint2};

const TX1_UNSIGNED: &str = "0100689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100000000";
const TX1_SIGNED: &str = "0100689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100010231745adae24044ff09c3541537160abb8d5d720275bbaeed0b3d035b1e8b263cd82e71e372d1309493c12789730efee19c93be3dd0f8c21d83012dfd56b61bdb7fc6e526fa93acae092eb13387d332fe8b74ab3b7a9162c0f664e42d8d1308a70000";
const TX2_UNSIGNED: &str = "0200689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100000000";
const TX2_SIGNED: &str = "0200689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100010231745adae24044ff09c3541537160abb8d5d720275bbaeed0b3d035b1e8b263ce786aa6d1bf37bc185661a28a27835ca28f400d7af348cd60abd75f3b0f484ad62a0ce5d6b47262ac53bed6c010fbc59ab4aa1ad2689c2097b0cfe34a3b600b50000";
const TX3_UNSIGNED: &str = "0300689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100000800";
const TX3_SIGNED: &str = "0300689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100010231745adae24044ff09c3541537160abb8d5d720275bbaeed0b3d035b1e8b263c72bf4a192a8cfb7f03a7e2aae6d645fc3f1ac94878b9177b56b0e29346364c315c814fae040b4017762504b759418d1d456850b0f911ba6cea0670e8f01611ff0800";

/// Hand decode of the std-tx layout through the ported primitives, field by
/// field, checking each re-encoding against the original byte slice.
fn assert_std_tx_golden(hex_str: &str) {
    let raw = hex::decode(hex_str).expect("golden vector is valid hex");
    let mut r = Reader::new(&raw);

    let ty = r.read_bytes(1).expect("ty").to_vec();
    let timestamp: Timestamp = r.read().expect("timestamp");
    let addrlist: AddrOrList = r.read().expect("addrlist");
    let fee: Amount = r.read().expect("fee");
    let action_count: Uint2 = r.read().expect("action count");
    let kind: Uint2 = r.read().expect("action kind");
    let action_addr: Address = r.read().expect("action address");
    let action_amount: Amount = r.read().expect("action amount");
    let signs: SignW2 = r.read().expect("signs");
    let gas_max: Uint1 = r.read().expect("gas_max");
    let ano_mark: Fixed1 = r.read().expect("ano_mark");
    assert_eq!(r.remaining(), 0, "vector must decode to its last byte");

    // Semantic checks against the values the old test constructed.
    assert_eq!(ty, vec![hex_str[..2].parse::<u8>().expect("ty byte")]);
    assert_eq!(timestamp.value(), 1_755_223_764);
    assert_eq!(fee, Amount::from("1:244").expect("fee value"));
    assert_eq!(action_count.uint(), 1);
    assert_eq!(kind.uint(), 1, "TransferHacTo kind");
    assert_eq!(action_amount, Amount::from("1:244").expect("action amount"));
    let addresses = addrlist.to_list();
    assert_eq!(addresses.len(), 1);
    assert_eq!(addresses[0], action_addr, "main == transfer target");

    // The re-encoded whole must reproduce the original bytes field by field.
    let mut rebuilt = Vec::with_capacity(raw.len());
    rebuilt.extend_from_slice(&ty);
    timestamp.encode_to(&mut rebuilt);
    addrlist.encode_to(&mut rebuilt);
    fee.encode_to(&mut rebuilt);
    action_count.encode_to(&mut rebuilt);
    kind.encode_to(&mut rebuilt);
    action_addr.encode_to(&mut rebuilt);
    action_amount.encode_to(&mut rebuilt);
    signs.encode_to(&mut rebuilt);
    gas_max.encode_to(&mut rebuilt);
    ano_mark.encode_to(&mut rebuilt);
    assert_eq!(rebuilt, raw, "field-wise re-encode must equal the vector");

    // Address readable form round-trips (base58check, version-prefixed body).
    assert_eq!(
        Address::from_readable(&action_addr.to_readable()).expect("readable roundtrip"),
        action_addr
    );
}

#[test]
fn golden_std_tx_unsigned_decode_and_reencode() {
    assert_std_tx_golden(TX1_UNSIGNED);
    assert_std_tx_golden(TX2_UNSIGNED);
    assert_std_tx_golden(TX3_UNSIGNED);
}

#[test]
fn golden_std_tx_signed_decode_and_reencode() {
    assert_std_tx_golden(TX1_SIGNED);
    assert_std_tx_golden(TX2_SIGNED);
    assert_std_tx_golden(TX3_SIGNED);
}

/// The signed vectors carry exactly one Sign (33-byte compressed public key
/// + 64-byte signature), and its own re-encoding reproduces its slice.
#[test]
fn golden_std_tx_sign_item_decode_and_reencode() {
    let raw = hex::decode(TX1_SIGNED).expect("hex");
    let mut r = Reader::new(&raw);
    let _ty = r.read_bytes(1).expect("ty");
    let _timestamp: Timestamp = r.read().expect("timestamp");
    let _addrlist: AddrOrList = r.read().expect("addrlist");
    let _fee: Amount = r.read().expect("fee");
    let _count: Uint2 = r.read().expect("count");
    let _kind: Uint2 = r.read().expect("kind");
    let _addr: Address = r.read().expect("address");
    let _amount: Amount = r.read().expect("amount");
    let sign_count: Uint2 = r.read().expect("sign count");
    assert_eq!(sign_count.uint(), 1);
    let sign: Sign = r.read().expect("sign item");
    let _gas_max: Uint1 = r.read().expect("gas_max");
    let _ano_mark: Fixed1 = r.read().expect("ano_mark");
    assert_eq!(r.remaining(), 0);

    assert_eq!(sign.publickey.size(), 33);
    assert_eq!(sign.signature.size(), 64);
    assert_eq!(sign.encode(), &raw[60..60 + Sign::SIZE]);
}
