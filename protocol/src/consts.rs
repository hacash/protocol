//! Format constants owned by the protocol crate (D12): these are part of the
//! wire format and the registry key space, NEVER chain parameters — a chain
//! cannot retune them through a param section.

/// Fullnode kind of `TransferHacTo` (main address pays HAC).
pub const KIND_TRANSFER_HAC_TO: u16 = 1;
/// Fullnode kind of `TransferHacdSingleTo` (main address pays one diamond).
pub const KIND_TRANSFER_HACD_SINGLE_TO: u16 = 5;
/// Live kind of `ContractDeploy`.
pub const KIND_CONTRACT_DEPLOY: u16 = 40;
/// Live kind of `ContractUpdate` (replace existing contract code via the port).
pub const KIND_CONTRACT_UPDATE: u16 = 41;
/// Live kind of `ContractMainCall`.
pub const KIND_CONTRACT_MAIN_CALL: u16 = 44;
/// Live kind of `P2SHScriptProve`.
pub const KIND_P2SH_SCRIPT_PROVE: u16 = 46;
/// Live kind of `AstSelect` (25). Nested lists stay `ActionBox`; the leaf
/// `ast` arm dispatches children through the `AstExecute` seam. Not a
/// protocol `ActionExecute`.
pub const KIND_AST_SELECT: u16 = 25;
/// Live kind of `AstIf` (26). Nested lists stay `ActionBox`; the leaf `ast`
/// arm dispatches children through the `AstExecute` seam. Not a protocol
/// `ActionExecute`.
pub const KIND_AST_IF: u16 = 26;

#[cfg(test)]
mod tests {
    use super::*;

    /// Live contract/ast kinds keep their fullnode numbers.
    #[test]
    fn kind_block_layout() {
        assert_eq!(KIND_TRANSFER_HAC_TO, 1);
        assert_eq!(KIND_TRANSFER_HACD_SINGLE_TO, 5);
        assert_eq!(KIND_AST_SELECT, 25);
        assert_eq!(KIND_AST_IF, 26);
        assert_eq!(KIND_CONTRACT_DEPLOY, 40);
        assert_eq!(KIND_CONTRACT_UPDATE, 41);
        assert_eq!(KIND_CONTRACT_MAIN_CALL, 44);
        assert_eq!(KIND_P2SH_SCRIPT_PROVE, 46);
    }
}
