//! Satoshi transfer declarations for wire kinds 10–12.

use base::action::AddrOrPtr;
use field::Satoshi;

/// Main address pays SAT to `to` (kind 10).
#[action_derive::action(
    kind = 10,
    tx_min = 2,
    scope = CALL,
    transfer(to = to, payload = Sat(satoshi)),
    name = "TransferSatTo",
)]
pub struct TransferSatTo {
    /// Destination.
    pub to: AddrOrPtr,
    /// Satoshi amount.
    pub satoshi: Satoshi,
}

/// `from` pays SAT to the transaction main address (kind 11).
#[action_derive::action(
    kind = 11,
    tx_min = 2,
    scope = CALL,
    transfer(from = from, payload = Sat(satoshi)),
    req_sign = from,
    name = "TransferSatFrom",
)]
pub struct TransferSatFrom {
    /// Source.
    pub from: AddrOrPtr,
    /// Satoshi amount.
    pub satoshi: Satoshi,
}

/// `from` pays SAT to `to` (kind 12).
#[action_derive::action(
    kind = 12,
    tx_min = 2,
    scope = CALL,
    transfer(to = to, from = from, payload = Sat(satoshi)),
    req_sign = from,
    name = "TransferSatFromTo",
)]
pub struct TransferSatFromTo {
    /// Source.
    pub from: AddrOrPtr,
    /// Destination.
    pub to: AddrOrPtr,
    /// Satoshi amount.
    pub satoshi: Satoshi,
}
