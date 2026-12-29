//! Transfer a serial-numbered asset with an explicit amount.

use base::action::AddrOrPtr;
use field::AssetAmt;

/// Main address pays asset atoms to `to` (kind 17, extra9).
#[action_derive::action(
    kind = 17,
    tx_min = 2,
    scope = CALL,
    extra9 = true,
    transfer(to = to, payload = Asset(asset)),
    name = "TransferAssetTo",
)]
pub struct TransferAssetTo {
    /// Destination.
    pub to: AddrOrPtr,
    /// (serial, atoms) bucket.
    pub asset: AssetAmt,
}

/// `from` pays asset atoms to the transaction main address (kind 18, extra9).
#[action_derive::action(
    kind = 18,
    tx_min = 2,
    scope = CALL,
    extra9 = true,
    transfer(from = from, payload = Asset(asset)),
    req_sign = from,
    name = "TransferAssetFrom",
)]
pub struct TransferAssetFrom {
    /// Source.
    pub from: AddrOrPtr,
    /// (serial, atoms) bucket.
    pub asset: AssetAmt,
}

/// `from` pays asset atoms to `to` (kind 19, extra9).
#[action_derive::action(
    kind = 19,
    tx_min = 2,
    scope = CALL,
    extra9 = true,
    transfer(to = to, from = from, payload = Asset(asset)),
    req_sign = from,
    name = "TransferAssetFromTo",
)]
pub struct TransferAssetFromTo {
    /// Source.
    pub from: AddrOrPtr,
    /// Destination.
    pub to: AddrOrPtr,
    /// (serial, atoms) bucket.
    pub asset: AssetAmt,
}
