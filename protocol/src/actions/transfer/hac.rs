//! HAC transfers from the main address, to it, or between explicit endpoints.

use base::action::AddrOrPtr;
use field::Amount;

/// Main address pays HAC to `to` (kind 1).
#[action_derive::action(
    kind = 1,
    tx_min = 1,
    scope = CALL,
    transfer(to = to, payload = Hac(hacash)),
    name = "TransferHacTo",
)]
pub struct TransferHacTo {
    /// Destination (inline address or address-table pointer).
    pub to: AddrOrPtr,
    /// HAC amount.
    pub hacash: Amount,
}

/// `from` pays HAC to the transaction main address (kind 13).
#[action_derive::action(
    kind = 13,
    tx_min = 1,
    scope = CALL,
    transfer(from = from, payload = Hac(hacash)),
    req_sign = from,
    name = "TransferHacFrom",
)]
pub struct TransferHacFrom {
    /// Source (must be a tx signer through `req_sign`).
    pub from: AddrOrPtr,
    /// HAC amount.
    pub hacash: Amount,
}

/// `from` pays HAC to `to` (kind 14).
#[action_derive::action(
    kind = 14,
    tx_min = 1,
    scope = CALL,
    transfer(to = to, from = from, payload = Hac(hacash)),
    req_sign = from,
    name = "TransferHacFromTo",
)]
pub struct TransferHacFromTo {
    /// Source.
    pub from: AddrOrPtr,
    /// Destination.
    pub to: AddrOrPtr,
    /// HAC amount.
    pub hacash: Amount,
}
