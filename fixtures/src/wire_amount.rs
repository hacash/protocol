//! Amount / WireAmount wire encodings, including non-canonical semantic zeros.
//!
//! Provenance: the byte cases below are the locked expectations of the old
//! field tests (`old/field/src/types/amount.rs:1535-1578`, test
//! `decode_rejects_non_canonical_and_wireamount_zero_fallback`) and of the
//! decode rules themselves (`old/field/src/types/amount.rs:602-610` for the
//! `[unit][dist][mantissa]` layout, `613-634` for Amount's canonical-form
//! rejection, `704-732` for the WireAmount fallback).
//!
//! # Semantics the new implementation must reproduce
//!
//! - Wire layout: `unit: u8 || dist: u8 || mantissa: dist.unsigned_abs()
//!   bytes`; `dist` is an `i8` whose absolute value is the mantissa length.
//! - Canonical zero: `00 00` (unit 0, dist 0, no mantissa). `Amount::decode`
//!   accepts nothing else that means zero: it rejects semantic zeros written
//!   with a nonzero unit or a zero mantissa byte.
//! - `WireAmount::decode` additionally accepts two non-canonical semantic
//!   zeros — [`WIRE_AMOUNT_SEMANTIC_ZERO_UNIT_ONLY_HEX`] and
//!   [`WIRE_AMOUNT_SEMANTIC_ZERO_PADDED_MANTISSA_HEX`] — and keeps the raw
//!   wire bytes verbatim (`is_canonical_wire() == false`). Re-encoding a
//!   `WireAmount` writes the original bytes back, which is why historical
//!   transaction hashes stay stable; `HacdInscPush.protocol_cost` must use
//!   `WireAmount` for exactly this reason (spec section 3 table; consumer at
//!   `old/mint-core/src/inscription.rs:22`).
//! - Both decoders reject: leading-zero mantissas, multi-byte all-zero
//!   mantissas, and `dist == i8::MIN` (`old/field/src/types/amount.rs:618-629,
//!   719-727`).
//!
//! The full block fixture comes from the archived mainnet height index.
//! See `kit/docs/history/amount.md` for its provenance.

/// Archived mainnet block at height 606,895. Transaction 2, action 0 is
/// a kind 32 inscription with the raw protocol fee `000100`.
pub const MAINNET_606895_BLOCK_HEX: &str = concat!(
    "0100000942af00674df10600000000001d68f16fdff3b3c8fd1b92b69dbdaf27",
    "a744eee8e24f602cdf31dfc9b815a2114a273ffd07a12880f29aa98366236649",
    "ed3145ca0f60763b8fcda300000003b72c8c15d4f57bf80000000052d06d40b4",
    "4e0e38746f9e2188102ee48ff1c96bf80108577568616e42696f546563680000",
    "04e0010000000000000000000000000000000000000000000000000000000000",
    "000000000200674de7a900a954351fd934dedac8f3c0c47b2268f29cb1488cf6",
    "02084300010004415953485642019044000000000014fec039faa4e720a31271",
    "89f4768d998c108266a908c1fbca502300000000c1cd3a6b00a954351fd934de",
    "dac8f3c0c47b2268f29cb1488c9dbef1d8d44670f6f725ec89f11a625e448d99",
    "fccc852d160fa1474baa706f1d0001026ded07267f6872f1cc322fe17060600f",
    "6e6266d4e0a36ab52a8004d6251c23c3b08eb4328a68f8558ead480fcda6b3a9",
    "23652454f2faaba15ee4a9da8360e1864de3bbe29a8b33807213f4bd171d46bd",
    "61533b3814dcdadb21a5585be75148da00000200674df0af009a339723cac644",
    "9acb32b67e3b9061735ac90c3bf5011200010020014e55454545550001000030",
    "68747470733a2f2f782e636f6d2f686163646172742f7374617475732f313836",
    "32373437343734313433393635323631000103cf8953a68104cb3489d8e40fce",
    "ed683bc84b6d406a27a0968a6f3da3a825014851b96173f60b0380d1caab7399",
    "2ac30ef7354b908b9970fa7c5c6222097c874c12107e10e64ab4e5a2ba6e6969",
    "9f6bd0e923224dc1fa8a7a72b59567757a677e0000",
);
pub const MAINNET_606895_BLOCK_HASH: &str =
    "000000000002d018e305d79935d7815c114c7d21f9a61bf727b6ec3fb25c3d60";
/// Third (final) transaction in the archived block, starting at byte 402.
pub const MAINNET_606895_TX_OFFSET: usize = 402;
pub const MAINNET_606895_TX_HASH: &str =
    "663cf3cc13b1dc74d558e829b40eb6018b8e119c59ff10d732a08ef1b2398128";
pub const MAINNET_606895_TX_HASH_WITH_FEE: &str =
    "db83bb0583524f8aea862e64f700381daf73fc8040554f6c1b717932710336b7";
pub const MAINNET_606895_PROTOCOL_COST_OFFSET: usize = 41;

/// Canonical zero on wire (2 bytes): unit 0, dist 0, empty mantissa.
/// Accepted by both `Amount::decode` and `WireAmount::decode`, consumed length 2.
pub const WIRE_AMOUNT_CANONICAL_ZERO_HEX: &str = "0000";

/// Canonical 1 HAC on wire (3 bytes): unit 248 (MEI anchor), dist 1, mantissa
/// `[01]` — `Amount::small(1, UNIT_MEI)` (old amount.rs:1541-1542).
pub const WIRE_AMOUNT_CANONICAL_ONE_HAC_HEX: &str = "f80101";

/// Non-canonical semantic zero (2 bytes): unit 248, dist 0, empty mantissa.
/// Rejected by `Amount::decode`, accepted by `WireAmount::decode` with
/// consumed length 2 and `wire() == [248, 0]` (old amount.rs:1558-1563).
pub const WIRE_AMOUNT_SEMANTIC_ZERO_UNIT_ONLY_HEX: &str = "f800";

/// Non-canonical semantic zero (3 bytes): unit 248, dist 1, mantissa `[00]`.
/// Rejected by `Amount::decode`, accepted by `WireAmount::decode` with
/// consumed length 3 and `wire() == [248, 1, 0]` (old amount.rs:1565-1568).
pub const WIRE_AMOUNT_SEMANTIC_ZERO_PADDED_MANTISSA_HEX: &str = "f80100";

/// Rejected shape (4 bytes): leading zero mantissa `[248, 2, 0, 1]`
/// (old amount.rs:1545).
pub const WIRE_AMOUNT_REJECT_LEADING_ZERO_HEX: &str = "f8020001";

/// Rejected shape (4 bytes): multi-byte all-zero mantissa `[248, 2, 0, 0]`
/// (old amount.rs:1546).
pub const WIRE_AMOUNT_REJECT_MULTIBYTE_ALL_ZERO_HEX: &str = "f8020000";

/// Rejected shape (2 bytes): `dist` byte 128 = `i8::MIN` `[0, 128]`
/// (old amount.rs:1549, 618-620 and 710-712).
pub const WIRE_AMOUNT_REJECT_DIST_MIN_HEX: &str = "0080";

/// Declared wire length of an Amount/WireAmount encoding: `2 +
/// dist.unsigned_abs()` bytes, i.e. how many bytes the prefix claims.
///
/// Returns `None` when the hex is shorter than the 2-byte prefix or `dist`
/// is `i8::MIN` (never legal). Helper for round-trip tests that check a
/// decoder consumed exactly the declared length.
pub fn amount_wire_declared_len(hex: &str) -> Option<usize> {
    let bytes = crate::hex_decode(hex);
    if bytes.len() < 2 {
        return None;
    }
    let dist = i8::from_be_bytes([bytes[1]]);
    if dist == i8::MIN {
        return None;
    }
    Some(2 + dist.unsigned_abs() as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex_decode;

    #[test]
    fn case_lengths_match_the_old_tests() {
        assert_eq!(hex_decode(WIRE_AMOUNT_CANONICAL_ZERO_HEX).len(), 2);
        assert_eq!(hex_decode(WIRE_AMOUNT_CANONICAL_ONE_HAC_HEX).len(), 3);
        assert_eq!(hex_decode(WIRE_AMOUNT_SEMANTIC_ZERO_UNIT_ONLY_HEX).len(), 2);
        assert_eq!(
            hex_decode(WIRE_AMOUNT_SEMANTIC_ZERO_PADDED_MANTISSA_HEX).len(),
            3
        );
        assert_eq!(hex_decode(WIRE_AMOUNT_REJECT_LEADING_ZERO_HEX).len(), 4);
        assert_eq!(
            hex_decode(WIRE_AMOUNT_REJECT_MULTIBYTE_ALL_ZERO_HEX).len(),
            4
        );
        assert_eq!(hex_decode(WIRE_AMOUNT_REJECT_DIST_MIN_HEX).len(), 2);
    }

    #[test]
    fn declared_len_matches_consumed_lengths_locked_by_the_old_tests() {
        // Consumed lengths asserted at old amount.rs:1539, 1560 and 1567.
        assert_eq!(
            amount_wire_declared_len(WIRE_AMOUNT_CANONICAL_ZERO_HEX),
            Some(2)
        );
        assert_eq!(
            amount_wire_declared_len(WIRE_AMOUNT_SEMANTIC_ZERO_UNIT_ONLY_HEX),
            Some(2)
        );
        assert_eq!(
            amount_wire_declared_len(WIRE_AMOUNT_SEMANTIC_ZERO_PADDED_MANTISSA_HEX),
            Some(3)
        );
        assert_eq!(
            amount_wire_declared_len(WIRE_AMOUNT_CANONICAL_ONE_HAC_HEX),
            Some(3)
        );
        assert_eq!(
            amount_wire_declared_len(WIRE_AMOUNT_REJECT_DIST_MIN_HEX),
            None
        );
        assert_eq!(amount_wire_declared_len("00"), None);
    }

    #[test]
    fn canonical_one_decodes_to_unit_248_dist_1() {
        let bytes = hex_decode(WIRE_AMOUNT_CANONICAL_ONE_HAC_HEX);
        assert_eq!(bytes[0], 248);
        assert_eq!(bytes[1], 1);
        assert_eq!(&bytes[2..], &[1]);
    }
}
