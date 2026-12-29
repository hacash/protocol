//! Format constants owned by the protocol crate (D12): these are part of the
//! wire format and the registry key space, NEVER chain parameters — a chain
//! cannot retune them through a param section.

/// Fullnode kind of `TransferHacTo` (main address pays HAC).
pub const KIND_TRANSFER_HAC_TO: u16 = 1;
/// Fullnode kind of `TransferHacdSingleTo` (main address pays one diamond).
pub const KIND_TRANSFER_HACD_SINGLE_TO: u16 = 5;
/// Live kind of `AstSelect` (25). Nested lists stay `ActionBox`; the leaf
/// `ast` arm dispatches children through the `AstExecute` seam. Not a
/// protocol `ActionExecute`.
pub const KIND_AST_SELECT: u16 = 25;
/// Live kind of `AstIf` (26). Nested lists stay `ActionBox`; the leaf `ast`
/// arm dispatches children through the `AstExecute` seam. Not a protocol
/// `ActionExecute`.
pub const KIND_AST_IF: u16 = 26;
