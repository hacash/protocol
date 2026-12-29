//! Transfer named diamonds singly or in a bounded list.

use base::action::AddrOrPtr;
use field::{DiamondName, DiamondNameListMax200};
use sys::Ret;

/// Main address pays one diamond to `to` (kind 5).
#[action_derive::action(
    kind = 5,
    tx_min = 2,
    scope = CALL,
    validate = self::validate_diamond_single,
    transfer(to = to, payload = Hacd(1, diamond)),
    name = "TransferHacdSingleTo",
)]
pub struct TransferHacdSingleTo {
    /// The single diamond name.
    pub diamond: DiamondName,
    /// Destination.
    pub to: AddrOrPtr,
}

/// `from` pays diamonds to `to` (kind 6).
#[action_derive::action(
    kind = 6,
    tx_min = 2,
    scope = CALL,
    transfer(to = to, from = from, payload = Hacd(1, diamonds)),
    req_sign = from,
    name = "TransferHacdFromTo",
)]
pub struct TransferHacdFromTo {
    /// Source.
    pub from: AddrOrPtr,
    /// Destination.
    pub to: AddrOrPtr,
    /// Up to 200 diamond names.
    pub diamonds: DiamondNameListMax200,
}

/// Main address pays diamonds to `to` (kind 7).
#[action_derive::action(
    kind = 7,
    tx_min = 2,
    scope = CALL,
    transfer(to = to, payload = Hacd(1, diamonds)),
    name = "TransferHacdTo",
)]
pub struct TransferHacdTo {
    /// Destination.
    pub to: AddrOrPtr,
    /// Up to 200 diamond names.
    pub diamonds: DiamondNameListMax200,
}

/// `from` pays diamonds to the transaction main address (kind 8).
#[action_derive::action(
    kind = 8,
    tx_min = 2,
    scope = CALL,
    transfer(from = from, payload = Hacd(1, diamonds)),
    req_sign = from,
    name = "TransferHacdFrom",
)]
pub struct TransferHacdFrom {
    /// Source.
    pub from: AddrOrPtr,
    /// Up to 200 diamond names.
    pub diamonds: DiamondNameListMax200,
}

/// Keep the single-name action check. Kinds 6–8 decode a checked list
/// in both wire and JSON codecs, including nonempty and unique names.
fn validate_diamond_single(action: &TransferHacdSingleTo) -> Ret<()> {
    DiamondName::check_bytes(action.diamond.as_ref())
}
