//! Byte-compat golden fixtures for the Hacash protocol rewrite.
//!
//! Everything the new CORE-TYPES implementation needs for byte-compat
//! acceptance (spec `docs/CORE-TYPES-SPEC.md` v0.4, section 13 "hash locked
//! vectors" row) lives here as plain `pub const` data. This crate is
//! dependency-free: no workspace or external dependencies, no `unsafe`, only
//! data plus a few tiny hex parsing helpers.
//!
//! # Provenance convention
//!
//! Each vector cites the legacy full node source as `old/<crate>/...`.
//! Line numbers refer to the December 2026 snapshot.
//!
//! # Modules
//!
//! - [`tx`]: unsigned/signed wire hex for standard transaction types 1/2/3
//!   with expected `hash()`, `hash_with_fee()` and main-signer digest per
//!   type, plus the raw action payload slices for hash-mirror tests.
//! - [`genesis`]: mainnet genesis block bytes and hash (the only block-level
//!   vector the old repo locks as literal hex).
//! - [`block`]: documented absence of any other real serialized mainnet block
//!   fixture, with the search performed.
//! - [`wire_amount`]: Amount / WireAmount wire encodings, including the
//!   non-canonical semantic-zero forms only `WireAmount` accepts.
//! - [`sdk_seed`]: the SDK golden seed JSON (26 action vectors) embedded as a
//!   string constant.
//! - [`ast_depth`]: construction recipe and wire/JSON templates for the
//!   64/65-level AST nesting acceptance cases.
//!
//! # Byte layout references (old implementation)
//!
//! The fixture annotations rely on these old-code facts, each verified against
//! the old sources:
//!
//! - `Uint2` is 2 bytes big-endian (`old/field/src/types/uint.rs:74-79`), so
//!   action kind prefixes and the action/sign list counts are big-endian.
//! - `Amount` wire is `[unit: u8][dist: u8][mantissa: dist.unsigned_abs()
//!   bytes]` (`old/field/src/types/amount.rs:602-610`); `"1:244"` encodes as
//!   `f4 01 01` and `"1:248"` as `f8 01 01`.
//! - `Address` wire is 21 bytes: version byte + 20-byte body
//!   (`old/field/src/types/address.rs:9,18`); `AddrOrList::Single` and
//!   `AddrOrPtr::Addr` encode exactly that (`old/field/src/types/
//!   addr_or_ptr.rs:71-99`).
//! - Standard transaction field order: `ty, timestamp, addrlist, fee,
//!   actions, signs, gas_max, ano_mark` (`old/protocol/src/codec/tx.rs:
//!   717-739`); action list = `Uint2` count + kind-prefixed actions
//!   (`old/protocol/src/codec/tx.rs:210-221`); `SignW2` count prefix is
//!   `Uint2` (empty signs encode as `0000`).
//! - Transaction hash mirrors (`old/protocol/src/codec/tx.rs:236-256`): `ty ||
//!   timestamp || addrlist || [fee] || action_list || [gas_max || ano_mark]`
//!   where the fee bytes are present only for `hash_with_fee` and the gas tail
//!   only for type 3, hashed with sha3-256 (`sys::calculate_hash`).
//! - Sign digest rule (`old/protocol/src/codec/tx.rs:526-532`): the main
//!   signer of a type 2/3 transaction signs `hash_with_fee()`; the main signer
//!   of type 1 and every non-main signer signs `hash()`.

#![deny(unsafe_code)]

pub mod ast_depth;
pub mod block;
pub mod genesis;
pub mod sdk_seed;
pub mod tx;
pub mod wire_amount;

/// Decode an even-length hex string into bytes.
///
/// Panics on odd length or non-hex digits: every input this crate feeds it is
/// a compile-time constant, so a panic can only mean an authoring bug, and
/// acceptance tests can rely on the decode never failing silently.
pub fn hex_decode(hex: &str) -> Vec<u8> {
    fn val(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("fixtures: invalid hex digit {c:#04x}"),
        }
    }
    let bytes = hex.as_bytes();
    assert!(
        bytes.len() % 2 == 0,
        "fixtures: hex string has odd length {}",
        bytes.len()
    );
    bytes
        .chunks_exact(2)
        .map(|pair| (val(pair[0]) << 4) | val(pair[1]))
        .collect()
}

/// Lowercase hex encoding of a byte slice (acceptance-test convenience).
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
        out.push(char::from_digit((byte & 0x0f) as u32, 16).unwrap_or('0'));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_helpers_round_trip() {
        let bytes = hex_decode("00f80101FF");
        assert_eq!(bytes, vec![0x00, 0xf8, 0x01, 0x01, 0xff]);
        assert_eq!(hex_encode(&bytes), "00f80101ff");
    }

    #[test]
    #[should_panic(expected = "odd length")]
    fn hex_decode_rejects_odd_length() {
        hex_decode("abc");
    }

    #[test]
    #[should_panic(expected = "invalid hex digit")]
    fn hex_decode_rejects_bad_digit() {
        hex_decode("zz");
    }
}
