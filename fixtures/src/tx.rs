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
//! signer signs `hash()` for types 2 and 3, `id()` for type 1.
//!
//! Hash mirrors (old tx.rs:236-256, spec section 7.1): `id()` covers
//! `ty || timestamp || addrlist || action_list`; `hash()` inserts the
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
    /// Expected `id()` (basic mirror, no fee, no signs).
    pub id_hex: &'static str,
    /// Expected `hash()` (mirror with the fee inserted; type 3 also
    /// carries the `gas_max`/`ano_mark` tail).
    pub hash_hex: &'static str,
    /// Digest the main signer signs (old `sign_hash_for`, tx.rs:526-532):
    /// equals `id_hex` for type 1 and `hash_hex` for types 2/3.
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
pub const STD_TX_ACTION_PAYLOAD_HEX: &str = "000100e63c33a796b3032ce6b856f68fccf06608d9ed18f40101";

/// The single-action list section: Uint2 count `0001` followed by
/// [`STD_TX_ACTION_PAYLOAD_HEX`] (28 bytes, bytes 30..58 of every vector).
/// This is exactly the `actions` slice of both hash mirrors.
pub const STD_TX_ACTION_LIST_HEX: &str = "0001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f40101";

/// Type-3 `gas_max` byte: the old test sets `gas_max = 8` (old tx.rs:1080).
pub const STD_TX_TYPE3_GAS_MAX: u8 = 8;

/// Types 1/2/3 golden vectors, in type order.
///
/// Provenance per field (old/protocol/src/codec/tx.rs):
/// - type 1: unsigned 1034-1036, id 1038-1040, hash 1042-1044,
///   signed 1046-1049, main sign digest 1050-1053.
/// - type 2: unsigned 1057-1060, id 1061-1064, hash 1065-1068,
///   signed 1069-1073, main sign digest 1074-1077.
/// - type 3: unsigned 1082-1085, id 1086-1089, hash 1090-1093,
///   signed 1094-1098, main sign digest 1099-1102.
pub const STD_TX_VECTORS: &[TxGoldenVector] = &[
    TxGoldenVector {
        name: "std_tx_type1_transfer_hac_to",
        tx_type: 1,
        unsigned_hex: "0100689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100000000",
        signed_hex: "0100689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100010231745adae24044ff09c3541537160abb8d5d720275bbaeed0b3d035b1e8b263cd82e71e372d1309493c12789730efee19c93be3dd0f8c21d83012dfd56b61bdb7fc6e526fa93acae092eb13387d332fe8b74ab3b7a9162c0f664e42d8d1308a70000",
        id_hex: "1bab63647f5ded3b68b735157dc4da2e06edc4034451292ee549bc10748016fa",
        hash_hex: "8d4cd2288ae0cc095a94e0f870efcd24677a2ff0e8352a39c2ea6eb03aeab465",
        main_sign_digest_hex: "1bab63647f5ded3b68b735157dc4da2e06edc4034451292ee549bc10748016fa",
        action_payload_hex: STD_TX_ACTION_PAYLOAD_HEX,
    },
    TxGoldenVector {
        name: "std_tx_type2_transfer_hac_to",
        tx_type: 2,
        unsigned_hex: "0200689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100000000",
        signed_hex: "0200689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100010231745adae24044ff09c3541537160abb8d5d720275bbaeed0b3d035b1e8b263ce786aa6d1bf37bc185661a28a27835ca28f400d7af348cd60abd75f3b0f484ad62a0ce5d6b47262ac53bed6c010fbc59ab4aa1ad2689c2097b0cfe34a3b600b50000",
        id_hex: "b22e61f3e6ebef5e35f6b2885965109ae410f08abf6060173b8e30565f8ec181",
        hash_hex: "c82b6f0e2cd75f9e450cb6750d6f95b1eced0decb360c4e26d476c9d380e5496",
        main_sign_digest_hex: "c82b6f0e2cd75f9e450cb6750d6f95b1eced0decb360c4e26d476c9d380e5496",
        action_payload_hex: STD_TX_ACTION_PAYLOAD_HEX,
    },
    TxGoldenVector {
        name: "std_tx_type3_transfer_hac_to",
        tx_type: 3,
        unsigned_hex: "0300689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100000800",
        signed_hex: "0300689e96d400e63c33a796b3032ce6b856f68fccf06608d9ed18f401010001000100e63c33a796b3032ce6b856f68fccf06608d9ed18f4010100010231745adae24044ff09c3541537160abb8d5d720275bbaeed0b3d035b1e8b263c72bf4a192a8cfb7f03a7e2aae6d645fc3f1ac94878b9177b56b0e29346364c315c814fae040b4017762504b759418d1d456850b0f911ba6cea0670e8f01611ff0800",
        id_hex: "b493df21802eb0541f51903fa4c1bc4f1f192f8d667e48659c4e4b682063975d",
        hash_hex: "d54ffea812748050fcbf4dcacd8ed0a1571a9b4080ed20c0d9f105252a8305dd",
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
