//! Standard transaction golden vectors (types 1, 2, 3).
//!
//! Provenance: the literal hex strings below are copied verbatim from the old
//! test `std_tx_golden_vectors` (`old/protocol/src/codec/tx.rs:1024-1103`).
//! That test built the transactions from `Account::create_by("123456")` and
//! locked the full wire encoding plus both hashes; this module captures the
//! bytes and digests only, so the new implementation needs no account code to
//! consume them.
//!
//! # Vector parameters (identical for all three types)
//!
//! - main account: secret phrase `"123456"` (old tx.rs:1025; derivation is
//!   secp256k1 + address hashing and is NOT part of the fixture — the public
//!   results are pinned in [`STD_TX_MAIN_ADDRESS_HEX`] and
//!   [`STD_TX_PUBLIC_KEY_HEX`]),
//! - fee: `Amount::from("1:244")` = 0.0001 HAC, wire `f4 01 01`
//!   ([`STD_TX_FEE_HEX`]),
//! - timestamp: 1_755_223_764 ([`STD_TX_TIMESTAMP`]),
//! - single action: `TransferHacTo` (kind 1) paying `"1:244"` to the main
//!   address itself ([`STD_TX_ACTION_PAYLOAD_HEX`]),
//! - type 3 additionally sets `gas_max = 8`.
//!
//! # Wire layout of the unsigned encodings (62 bytes)
//!
//! | offset | size | field |
//! |--------|------|-------|
//! | 0 | 1 | `ty` (`01`/`02`/`03`) |
//! | 1 | 5 | `timestamp` (Uint5, big-endian) |
//! | 6 | 21 | `addrlist` = single 21-byte address (version `00` + 20-byte body) |
//! | 27 | 3 | `fee` = Amount `1:244` |
//! | 30 | 2 | action count (Uint2 big-endian) = 1 |
//! | 32 | 26 | [`STD_TX_ACTION_PAYLOAD_HEX`]: kind Uint2 BE `0001`, `to` AddrOrPtr::Addr (21), `hacash` Amount (3) |
//! | 58 | 2 | signs count (SignW2 Uint2 prefix) = `0000` |
//! | 60 | 1 | `gas_max` (`08` in the type-3 vector, else `00`) |
//! | 61 | 1 | `ano_mark` = `00` |
//!
//! The signed encodings are 159 bytes: same prefix up to offset 58, then the
//! signs count `0001` followed by one 97-byte sign item (compressed public
//! key 33 + signature 64), then the same `gas_max`/`ano_mark` tail. Signing
//! digests follow the canonical rule (old tx.rs:526-532 and 306-317): the main
//! signer signs `hash_with_fee()` for types 2 and 3, `hash()` for type 1.
//!
//! Hash mirrors (old tx.rs:236-256, spec section 7.1): `hash()` covers
//! `ty || timestamp || addrlist || action_list`; `hash_with_fee()` inserts the
//! fee before the action list; type 3 appends `gas_max || ano_mark` to both.
//! Hash-mirror tests can rebuild both mirrors from the typed objects using the
//! component consts in this module.

/// One locked standard-transaction vector.
///
/// All hex fields are lowercase, even-length hex strings. `unsigned_hex` is
/// the full wire encoding with the empty sign list; `signed_hex` is the same
/// transaction with the single main-account signature attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxGoldenVector {
    /// Short label, e.g. `"std_tx_type2_unsigned_sign_roundtrip"`.
    pub name: &'static str,
    /// Wire transaction type: 1, 2 or 3.
    pub tx_type: u8,
    /// Full unsigned wire encoding (empty sign list).
    pub unsigned_hex: &'static str,
    /// Full wire encoding with the main-account signature attached.
    pub signed_hex: &'static str,
    /// Expected `hash()` (basic mirror, no fee, no signs).
    pub hash_hex: &'static str,
    /// Expected `hash_with_fee()` (mirror with the fee inserted; type 3 also
    /// carries the `gas_max`/`ano_mark` tail).
    pub hash_with_fee_hex: &'static str,
    /// Digest the main signer signs (old `sign_hash_for`, tx.rs:526-532):
    /// equals `hash_hex` for type 1 and `hash_with_fee_hex` for types 2/3.
    pub main_sign_digest_hex: &'static str,
    /// Raw single-action payload with kind prefix (26 bytes); identical in all
    /// three vectors, duplicated per vector so each row is self-contained.
    pub action_payload_hex: &'static str,
}

/// Main account address (21 bytes: version `00` + 20-byte body), bytes 6..27
/// of every unsigned vector below. Old tx.rs:1026 via the locked hex.
pub const STD_TX_MAIN_ADDRESS_HEX: &str = "00e63c33a796b3032ce6b856f68fccf06608d9ed18";

/// Compressed public key of the signing account (33 bytes), bytes 60..93 of
/// every signed vector below. Old tx.rs:1045-1094 via the locked hex.
pub const STD_TX_PUBLIC_KEY_HEX: &str =
    "0231745adae24044ff09c3541537160abb8d5d720275bbaeed0b3d035b1e8b263c";

/// Shared timestamp as an integer: 1_755_223_764 (old tx.rs:1028).
pub const STD_TX_TIMESTAMP: u64 = 1_755_223_764;

/// Shared timestamp on wire: Uint5 big-endian, bytes 1..6 of every vector.
pub const STD_TX_TIMESTAMP_HEX: &str = "00689e96d4";

/// Shared fee on wire: Amount `"1:244"` = 0.0001 HAC (unit 244, dist 1,
/// mantissa `[01]`), bytes 27..30 of every vector (old tx.rs:1027).
pub const STD_TX_FEE_HEX: &str = "f40101";

/// Shared single action on wire (26 bytes, bytes 32..58 of every vector):
/// kind prefix Uint2 BE `0001` (TransferHacTo, kind 1) + `to`
/// AddrOrPtr::Addr (21 bytes = [`STD_TX_MAIN_ADDRESS_HEX`]) + `hacash`
/// Amount `1:244` (`f40101`). Old tx.rs:1029 with the action-derive encoder
/// (`old/action-derive/src/lib.rs:1153-1158`).
pub const STD_TX_ACTION_PAYLOAD_HEX: &str =
    "000100e63c33a796b3032ce6b856f68fccf06608d9ed18f40101";

/// The single-action list section: Uint2 count `0001` followed by
/// [`STD_TX_ACTION_PAYLOAD_HEX`] (28 bytes, bytes 30..58 of every vector).
/// This is exactly the `actions` slice of both hash mirrors.
pub const STD_TX_ACTION_LIST_HEX: &str = "0001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f40101";

/// Type-3 `gas_max` byte: the old test sets `gas_max = 8` (old tx.rs:1080).
pub const STD_TX_TYPE3_GAS_MAX: u8 = 8;

/// Types 1/2/3 golden vectors, in type order.
///
/// Provenance per field (old/protocol/src/codec/tx.rs):
/// - type 1: unsigned 1034-1036, hash 1038-1040, hash_with_fee 1042-1044,
///   signed 1046-1049, main sign digest 1050-1053.
/// - type 2: unsigned 1057-1060, hash 1061-1064, hash_with_fee 1065-1068,
///   signed 1069-1073, main sign digest 1074-1077.
/// - type 3: unsigned 1082-1085, hash 1086-1089, hash_with_fee 1090-1093,
///   signed 1094-1098, main sign digest 1099-1102.
pub const STD_TX_VECTORS: &[TxGoldenVector] = &[
    TxGoldenVector {
        name: "std_tx_type1_transfer_hac_to",
        tx_type: 1,
        unsigned_hex: "0100689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100000000",
        signed_hex: "0100689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100010231745adae24044ff09c3541537160abb8d5d720275bbaeed0b3d035b1e8b263cd82e71e372d1309493c12789730efee19c93be3dd0f8c21d83012dfd56b61bdb7fc6e526fa93acae092eb13387d332fe8b74ab3b7a9162c0f664e42d8d1308a70000",
        hash_hex: "1bab63647f5ded3b68b735157dc4da2e06edc4034451292ee549bc10748016fa",
        hash_with_fee_hex: "8d4cd2288ae0cc095a94e0f870efcd24677a2ff0e8352a39c2ea6eb03aeab465",
        main_sign_digest_hex: "1bab63647f5ded3b68b735157dc4da2e06edc4034451292ee549bc10748016fa",
        action_payload_hex: STD_TX_ACTION_PAYLOAD_HEX,
    },
    TxGoldenVector {
        name: "std_tx_type2_transfer_hac_to",
        tx_type: 2,
        unsigned_hex: "0200689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100000000",
        signed_hex: "0200689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100010231745adae24044ff09c3541537160abb8d5d720275bbaeed0b3d035b1e8b263ce786aa6d1bf37bc185661a28a27835ca28f400d7af348cd60abd75f3b0f484ad62a0ce5d6b47262ac53bed6c010fbc59ab4aa1ad2689c2097b0cfe34a3b600b50000",
        hash_hex: "b22e61f3e6ebef5e35f6b2885965109ae410f08abf6060173b8e30565f8ec181",
        hash_with_fee_hex: "c82b6f0e2cd75f9e450cb6750d6f95b1eced0decb360c4e26d476c9d380e5496",
        main_sign_digest_hex: "c82b6f0e2cd75f9e450cb6750d6f95b1eced0decb360c4e26d476c9d380e5496",
        action_payload_hex: STD_TX_ACTION_PAYLOAD_HEX,
    },
    TxGoldenVector {
        name: "std_tx_type3_transfer_hac_to",
        tx_type: 3,
        unsigned_hex: "0300689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100000800",
        signed_hex: "0300689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100010231745adae24044ff09c3541537160abb8d5d720275bbaeed0b3d035b1e8b263c72bf4a192a8cfb7f03a7e2aae6d645fc3f1ac94878b9177b56b0e29346364c315c814fae040b4017762504b759418d1d456850b0f911ba6cea0670e8f01611ff0800",
        hash_hex: "b493df21802eb0541f51903fa4c1bc4f1f192f8d667e48659c4e4b682063975d",
        hash_with_fee_hex: "d54ffea812748050fcbf4dcacd8ed0a1571a9b4080ed20c0d9f105252a8305dd",
        main_sign_digest_hex: "d54ffea812748050fcbf4dcacd8ed0a1571a9b4080ed20c0d9f105252a8305dd",
        action_payload_hex: STD_TX_ACTION_PAYLOAD_HEX,
    },
];

/// Byte offset of the signs section inside the unsigned encodings (count
/// prefix starts here; 58 = 1 + 5 + 21 + 3 + 2 + 26).
pub const UNSIGNED_SIGNS_OFFSET: usize = 58;

/// Byte length of every unsigned vector (62).
pub const UNSIGNED_LEN: usize = 62;

/// Byte length of every signed vector (62 - 2 + 2 + 97 = 159).
pub const SIGNED_LEN: usize = 159;

/// Byte length of one sign item (compressed public key 33 + signature 64).
pub const SIGN_ITEM_LEN: usize = 97;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex_decode;

    #[test]
    fn vectors_have_expected_byte_lengths() {
        for vector in STD_TX_VECTORS {
            assert_eq!(
                hex_decode(vector.unsigned_hex).len(),
                UNSIGNED_LEN,
                "{} unsigned length",
                vector.name
            );
            assert_eq!(
                hex_decode(vector.signed_hex).len(),
                SIGNED_LEN,
                "{} signed length",
                vector.name
            );
            assert_eq!(hex_decode(vector.hash_hex).len(), 32);
            assert_eq!(hex_decode(vector.hash_with_fee_hex).len(), 32);
            assert_eq!(hex_decode(vector.main_sign_digest_hex).len(), 32);
            assert_eq!(hex_decode(vector.action_payload_hex).len(), 26);
        }
    }

    #[test]
    fn component_consts_are_consistent() {
        assert_eq!(hex_decode(STD_TX_MAIN_ADDRESS_HEX).len(), 21);
        assert_eq!(hex_decode(STD_TX_PUBLIC_KEY_HEX).len(), 33);
        assert_eq!(hex_decode(STD_TX_TIMESTAMP_HEX).len(), 5);
        assert_eq!(hex_decode(STD_TX_FEE_HEX).len(), 3);
        assert_eq!(hex_decode(STD_TX_ACTION_PAYLOAD_HEX).len(), 26);
        assert_eq!(hex_decode(STD_TX_ACTION_LIST_HEX).len(), 28);
        let list = hex_decode(STD_TX_ACTION_LIST_HEX);
        let payload = hex_decode(STD_TX_ACTION_PAYLOAD_HEX);
        assert_eq!(&list[..2], &[0x00, 0x01]);
        assert_eq!(&list[2..], &payload[..]);
    }

    #[test]
    fn unsigned_vectors_decode_into_documented_fields() {
        for vector in STD_TX_VECTORS {
            let bytes = hex_decode(vector.unsigned_hex);
            assert_eq!(bytes[0], vector.tx_type, "{} ty", vector.name);
            assert_eq!(&bytes[1..6], &hex_decode(STD_TX_TIMESTAMP_HEX));
            assert_eq!(&bytes[6..27], &hex_decode(STD_TX_MAIN_ADDRESS_HEX));
            assert_eq!(&bytes[27..30], &hex_decode(STD_TX_FEE_HEX));
            assert_eq!(&bytes[30..32], &[0x00, 0x01], "{} action count", vector.name);
            assert_eq!(&bytes[32..58], &hex_decode(STD_TX_ACTION_PAYLOAD_HEX));
            assert_eq!(&bytes[58..60], &[0x00, 0x00], "{} empty signs", vector.name);
            let want_gas = if vector.tx_type == 3 { STD_TX_TYPE3_GAS_MAX } else { 0 };
            assert_eq!(bytes[60], want_gas, "{} gas_max", vector.name);
            assert_eq!(bytes[61], 0x00, "{} ano_mark", vector.name);
        }
    }

    #[test]
    fn signed_vectors_are_unsigned_plus_one_sign_item() {
        for vector in STD_TX_VECTORS {
            let unsigned = hex_decode(vector.unsigned_hex);
            let signed = hex_decode(vector.signed_hex);
            // Identical body before the signs section.
            assert_eq!(&signed[..UNSIGNED_SIGNS_OFFSET], &unsigned[..UNSIGNED_SIGNS_OFFSET]);
            // Sign section: Uint2 count 1 + one 97-byte item
            // (33-byte compressed public key + 64-byte signature).
            assert_eq!(&signed[58..60], &[0x00, 0x01]);
            assert_eq!(signed[60..60 + SIGN_ITEM_LEN].len(), SIGN_ITEM_LEN);
            assert_eq!(&signed[60..93], &hex_decode(STD_TX_PUBLIC_KEY_HEX));
            assert_eq!(signed[93..157].len(), 64);
            // Same gas_max/ano_mark tail as the unsigned form.
            assert_eq!(signed[157], unsigned[60]);
            assert_eq!(signed[158], unsigned[61]);
        }
    }

    #[test]
    fn sign_digest_follows_the_canonical_rule() {
        for vector in STD_TX_VECTORS {
            let expected = if vector.tx_type == 1 {
                vector.hash_hex
            } else {
                vector.hash_with_fee_hex
            };
            assert_eq!(vector.main_sign_digest_hex, expected, "{}", vector.name);
        }
    }

    #[test]
    fn types_share_body_and_differ_only_where_documented() {
        let (t1, t2, t3) = (
            &STD_TX_VECTORS[0],
            &STD_TX_VECTORS[1],
            &STD_TX_VECTORS[2],
        );
        let u1 = hex_decode(t1.unsigned_hex);
        let u2 = hex_decode(t2.unsigned_hex);
        let u3 = hex_decode(t3.unsigned_hex);
        // Types 1/2 differ only in the leading ty byte.
        assert_eq!(&u1[1..], &u2[1..]);
        // Type 3 differs in ty and in gas_max only.
        assert_eq!(&u3[1..60], &u1[1..60]);
        assert_eq!(u3[60], STD_TX_TYPE3_GAS_MAX);
        assert_eq!(u3[61], u1[61]);
        // All three lock different hashes and different signatures.
        assert_ne!(t1.hash_hex, t2.hash_hex);
        assert_ne!(t1.hash_hex, t3.hash_hex);
        assert_ne!(
            hex_decode(t1.signed_hex)[93..157],
            hex_decode(t2.signed_hex)[93..157]
        );
    }
}
