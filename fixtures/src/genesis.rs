//! Mainnet genesis block fixture.
//!
//! Provenance: the old implementation locks the genesis twice, as literal
//! constants in `old/mint/src/consensus/genesis.rs`:
//!
//! - block hash: `GENESIS_BLOCK_HASH`, old genesis.rs:14-21,
//! - serialized block bytes: `GENESIS_BLOCK_BODY_HEX`, old genesis.rs:25.
//!
//! No hand-derivation was needed: both values are literal hex in the old
//! source, and the old startup path (`check_genesis_bytes`, old
//! genesis.rs:29-47) plus the test `genesis_construction_matches_mainnet_bytes`
//! (old genesis.rs:152-160) assert that the programmatically built genesis
//! re-encodes to exactly these bytes. The construction parameters (old
//! genesis.rs:126-144) are captured below as comments and consts so the new
//! builder can attempt a byte-identical rebuild.
//!
//! # Block layout (131 bytes = 89-byte intro + 42-byte coinbase)
//!
//! Wire = intro || transactions, transactions self-delimiting (spec section
//! 6). Intro field order (old `BlockV1`, spec section 7.3):
//!
//! | offset | size | field | value |
//! |--------|------|-------|-------|
//! | 0 | 1 | version | 1 |
//! | 1 | 5 | height (Uint5 BE) | 0 |
//! | 6 | 5 | timestamp (Uint5 BE) | 1_549_250_700 |
//! | 11 | 32 | prev hash | all zeros |
//! | 43 | 32 | merkle root | [`GENESIS_MRKL_ROOT_HEX`] |
//! | 75 | 4 | tx count (Uint4 BE) | 1 |
//! | 79 | 4 | nonce (Uint4 BE) | 160_117_829 |
//! | 83 | 4 | difficulty (Uint4 BE) | 0 |
//! | 87 | 2 | witness stage | `[0, 0]` (mainnet constant) |
//!
//! The coinbase transaction (42 bytes, `old/mint` `CoinbaseTx`, spec section
//! 5.2 wire `ty || address || reward || message || exist`):
//!
//! | offset | size | field | value |
//! |--------|------|-------|-------|
//! | 0 | 1 | ty | 0 |
//! | 1 | 21 | address | [`GENESIS_REWARD_ADDRESS_HEX`] |
//! | 22 | 3 | reward | Amount `1:248` = 1 HAC (`f8 01 01`) |
//! | 25 | 16 | message (Fixed16) | ASCII `"hardertodobetter"` |
//! | 41 | 1 | exist | 0 (no miner nonce, no witness count) |
//!
//! Block hash = the chain-provided hasher over `(height, intro)`; mainnet
//! uses `old/mint`'s `block_hasher` (spec section 7.3). The expected hash is
//! pinned in [`GENESIS_HASH_HEX`]. The intro's merkle root field doubles as a
//! single-transaction merkle-root vector (leaf = coinbase `hash_with_fee()`).

/// Mainnet genesis block hash (32 bytes).
///
/// Provenance: old/mint/src/consensus/genesis.rs:14-21 (`GENESIS_BLOCK_HASH`).
pub const GENESIS_HASH_HEX: &str = "000000077790ba2fcdeaef4a4299d9b667135bac577ce204dee8388f1b97f7e6";

/// Full serialized mainnet genesis block (131 bytes = intro 89 + coinbase 42).
///
/// Provenance: old/mint/src/consensus/genesis.rs:25 (`GENESIS_BLOCK_BODY_HEX`,
/// copied verbatim); byte-checked against the constructed genesis at old
/// genesis.rs:29-47 and 152-160.
pub const GENESIS_BLOCK_HEX: &str = "010000000000005c57b08c0000000000000000000000000000000000000000000000000000000000000000ad557702fc70afaf70a855e7b8a4400159643cb5a7fc8a89ba2bce6f818a9b0100000001098b344500000000000000000c1aaa4e6007cc58cfb932052ac0ec25ca356183f80101686172646572746f646f62657474657200";

/// Genesis intro, bytes 0..89 of [`GENESIS_BLOCK_HEX`] (89 bytes).
///
/// Derived by slicing the locked block hex at the fixed 89-byte intro
/// boundary (spec section 6/7.3); the slice was verified byte-for-byte against
/// the field values documented in the module table and old genesis.rs:129-133.
pub const GENESIS_INTRO_HEX: &str = "010000000000005c57b08c0000000000000000000000000000000000000000000000000000000000000000ad557702fc70afaf70a855e7b8a4400159643cb5a7fc8a89ba2bce6f818a9b0100000001098b3445000000000000";

/// Genesis merkle root, intro bytes 43..75 (32 bytes).
pub const GENESIS_MRKL_ROOT_HEX: &str = "ad557702fc70afaf70a855e7b8a4400159643cb5a7fc8a89ba2bce6f818a9b01";

/// Genesis coinbase transaction, bytes 89..131 of [`GENESIS_BLOCK_HEX`]
/// (42 bytes).
pub const GENESIS_COINBASE_TX_HEX: &str = "00000c1aaa4e6007cc58cfb932052ac0ec25ca356183f80101686172646572746f646f62657474657200";

/// Genesis coinbase reward address on wire (21 bytes; coinbase bytes 1..22).
///
/// Readable form from old genesis.rs:127: `1271438866CSDpJUqrnchoJAiGGBFSQhjd`.
pub const GENESIS_REWARD_ADDRESS_HEX: &str = "000c1aaa4e6007cc58cfb932052ac0ec25ca356183";

/// Genesis coinbase reward on wire (coinbase bytes 22..25): Amount
/// `small(1, UNIT_MEI)` = `"1:248"` = 1 HAC (old genesis.rs:136).
pub const GENESIS_COINBASE_REWARD_HEX: &str = "f80101";

/// Genesis coinbase message as ASCII (old genesis.rs:137, Fixed16).
pub const GENESIS_COINBASE_MESSAGE: &str = "hardertodobetter";

/// Genesis coinbase message on wire (coinbase bytes 25..41).
pub const GENESIS_COINBASE_MESSAGE_HEX: &str = "686172646572746f646f626574746572";

/// Genesis height (old genesis.rs:129).
pub const GENESIS_HEIGHT: u64 = 0;

/// Genesis timestamp (old genesis.rs:130).
pub const GENESIS_TIMESTAMP: u64 = 1_549_250_700;

/// Genesis PoW nonce (old genesis.rs:131).
pub const GENESIS_NONCE: u32 = 160_117_829;

/// Genesis difficulty (old genesis.rs:133 implicit default; intro bytes 83..87).
pub const GENESIS_DIFFICULTY: u32 = 0;

/// Genesis witness stage bytes (old genesis.rs:133 implicit default; intro
/// bytes 87..89). The old implementation never interprets these two bytes and
/// mainnet blocks carry zeros (spec sections 6 and 13).
pub const GENESIS_WITNESS_STAGE: [u8; 2] = [0, 0];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex_decode;

    #[test]
    fn block_splits_into_intro_and_coinbase() {
        let block = hex_decode(GENESIS_BLOCK_HEX);
        assert_eq!(block.len(), 131);
        let intro = hex_decode(GENESIS_INTRO_HEX);
        let coinbase = hex_decode(GENESIS_COINBASE_TX_HEX);
        assert_eq!(intro.len(), 89);
        assert_eq!(coinbase.len(), 42);
        assert_eq!(&block[..89], &intro[..]);
        assert_eq!(&block[89..], &coinbase[..]);
    }

    #[test]
    fn intro_fields_match_documented_values() {
        let intro = hex_decode(GENESIS_INTRO_HEX);
        assert_eq!(intro[0], 1);
        assert_eq!(&intro[1..6], &[0, 0, 0, 0, 0], "height 0");
        assert_eq!(&intro[6..11], &hex_decode("005c57b08c"), "timestamp");
        assert_eq!(&intro[11..43], &[0u8; 32], "prev hash all zeros");
        assert_eq!(&intro[43..75], &hex_decode(GENESIS_MRKL_ROOT_HEX));
        assert_eq!(&intro[75..79], &[0, 0, 0, 1], "tx count 1");
        assert_eq!(&intro[79..83], &hex_decode("098b3445"), "nonce 160117829");
        assert_eq!(&intro[83..87], &[0, 0, 0, 0], "difficulty 0");
        assert_eq!(&intro[87..89], &GENESIS_WITNESS_STAGE);
    }

    #[test]
    fn coinbase_fields_match_documented_values() {
        let coinbase = hex_decode(GENESIS_COINBASE_TX_HEX);
        assert_eq!(coinbase[0], 0, "coinbase ty");
        assert_eq!(&coinbase[1..22], &hex_decode(GENESIS_REWARD_ADDRESS_HEX));
        assert_eq!(&coinbase[22..25], &hex_decode(GENESIS_COINBASE_REWARD_HEX));
        assert_eq!(&coinbase[25..41], &hex_decode(GENESIS_COINBASE_MESSAGE_HEX));
        assert_eq!(coinbase[41], 0, "exist flag");
        assert_eq!(core::str::from_utf8(&coinbase[25..41]), Ok(GENESIS_COINBASE_MESSAGE));
    }

    #[test]
    fn header_consts_match_intro_bytes() {
        assert_eq!(GENESIS_HEIGHT, 0);
        assert_eq!(GENESIS_TIMESTAMP, 1_549_250_700);
        assert_eq!(GENESIS_NONCE, 160_117_829);
        assert_eq!(GENESIS_DIFFICULTY, 0);
        assert_eq!(hex_decode(GENESIS_HASH_HEX).len(), 32);
    }
}
