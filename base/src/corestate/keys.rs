//! Consensus key layout and checked reads of persisted bytes.

use crate::state::StateRead;
use field::{Address, Decode, DiamondName, DiamondNumber, Encode, Fold64, Hash};
use sys::Ret;

/// First byte reserved for human-readable persistent keys.
pub const TEXT_KEY_PREFIX: u8 = b'_';

/// Validate a numeric state namespace byte.
pub const fn numeric_state_prefix(prefix: u8) -> u8 {
    assert!(prefix != 0, "0x00 is reserved in the state key space");
    assert!(
        prefix != TEXT_KEY_PREFIX,
        "0x5f is reserved for textual state keys"
    );
    prefix
}

pub fn numeric_state_key(prefix: u8, key: &impl Encode) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + key.size());
    out.push(numeric_state_prefix(prefix));
    key.encode_to(&mut out);
    out
}

pub fn numeric_state_empty_key(prefix: u8) -> [u8; 1] {
    [numeric_state_prefix(prefix)]
}

/// Decode a typed value via the shared read helper (old `state/typed.rs`
/// `read_typed`): backend failures propagate, undecodable bytes surface as a
/// fatal `state_decode_failed`, a missing key stays `Ok(None)`.
pub fn read_typed<T: for<'p> Decode<chain_policy::DecodeContext<'p>>>(
    state: &dyn StateRead,
    key: &[u8],
) -> Ret<Option<T>> {
    state
        .get(key)?
        .as_deref()
        .map(|bytes| decode_value(bytes, state.decode_context()))
        .transpose()
}

pub(super) fn decode_value<T: for<'p> Decode<chain_policy::DecodeContext<'p>>>(
    bytes: &[u8],
    ctx: chain_policy::DecodeContext,
) -> Ret<T> {
    T::decode(bytes, ctx).map(|(value, _)| value).map_err(|e| {
        sys::Error::from_class(
            sys::codes::STATE_DECODE_FAILED,
            format!("state decode failed: {}", e.msg),
        )
    })
}

// ---------------------------------------------------------------------------
// Key indexes (old `ledger/state.rs` consts — byte-exact)
// ---------------------------------------------------------------------------

const KEY_BASE_TOTAL: u8 = numeric_state_prefix(0x01);
const KEY_LATEST_DIAMOND: u8 = numeric_state_prefix(0x02);
const KEY_TX_EXIST: u8 = numeric_state_prefix(0x0a);
pub const KEY_BALANCE: u8 = numeric_state_prefix(0x0b);
const KEY_DIAMOND: u8 = numeric_state_prefix(0x0d);
const KEY_DIAMOND_NAME: u8 = numeric_state_prefix(0x0e);
const KEY_DIAMOND_SMELT: u8 = numeric_state_prefix(0x0f);
pub const KEY_DIAMOND_OWNED: u8 = numeric_state_prefix(0x10);
const KEY_ASSET: u8 = numeric_state_prefix(0x11);

// ---------------------------------------------------------------------------
// Per-table key builders (single source of every fixed-shape key).
// ---------------------------------------------------------------------------

/// Key of the base-totals record: `0x01` (empty suffix).
pub fn base_total_key() -> [u8; 1] {
    numeric_state_empty_key(KEY_BASE_TOTAL)
}

/// Key of the latest-diamond record: `0x02` (empty suffix).
pub fn latest_diamond_key() -> [u8; 1] {
    numeric_state_empty_key(KEY_LATEST_DIAMOND)
}

/// Key of the transaction existence marker.
pub(super) fn tx_exist_key(tx_id: &Hash) -> [u8; 1 + Hash::SIZE] {
    fixed_key(KEY_TX_EXIST, tx_id)
}

/// Key of a composite balance record: `0x0B ‖ address`.
pub fn balance_key(addr: &Address) -> [u8; 1 + Address::SIZE] {
    fixed_key(KEY_BALANCE, addr)
}

/// Key of a diamond record: `0x0D ‖ name`.
pub fn diamond_key(name: &DiamondName) -> [u8; 1 + DiamondName::SIZE] {
    fixed_key(KEY_DIAMOND, name)
}

/// Key of a diamond-name-by-number record: `0x0E ‖ number` — the suffix is
/// the number's 3-byte `Uint3` encoding (NOT the u32 BE image).
pub fn diamond_name_key(number: DiamondNumber) -> [u8; 4] {
    numeric_state_key(KEY_DIAMOND_NAME, &number)
        .try_into()
        .expect("a Uint3-encoded suffix is exactly 3 bytes")
}

/// Key of a diamond-smelt record: `0x0F ‖ name`.
pub fn diamond_smelt_key(name: &DiamondName) -> [u8; 1 + DiamondName::SIZE] {
    fixed_key(KEY_DIAMOND_SMELT, name)
}

/// Key of a diamond-owned record: `0x10 ‖ address`.
pub fn diamond_owned_key(addr: &Address) -> [u8; 1 + Address::SIZE] {
    fixed_key(KEY_DIAMOND_OWNED, addr)
}

/// Key of an asset-smelt record: `0x11 ‖ Fold64(serial)` — the suffix is
/// the FOLD-ENCODED serial (variable width), exactly as the old
/// `numeric_state_key(KEY_ASSET, serial)` wrote it.
pub fn asset_key(serial: &Fold64) -> Vec<u8> {
    numeric_state_key(KEY_ASSET, serial)
}

/// For fixed byte fields whose raw content is their entire wire image.
/// Numeric suffixes such as Uint3 and Fold64 use their own codecs above.
fn fixed_key<const N: usize>(prefix: u8, key: &impl AsRef<[u8]>) -> [u8; N] {
    let mut out = [0; N];
    out[0] = numeric_state_prefix(prefix);
    out[1..].copy_from_slice(key.as_ref());
    out
}
