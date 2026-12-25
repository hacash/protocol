//! Chain identity and signature-domain types (design section 7.2): these
//! live in the protocol crate so wallets and the SDK speak one identity
//! vocabulary; the concrete values stay chain-supplied (D12).

/// Chain identifier wrapper: which chain a message/tx belongs to. The value
/// itself is injected by the chain spec — no default profile here (D12).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainId(pub u32);

/// Signature domain separator: tags the bytes that get signed so a signature
/// for one purpose never verifies for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureDomain(pub u8);

/// Domain for transaction signatures (the only skeleton domain in use).
pub const SIGN_DOMAIN_TX: u8 = 0x01;

#[cfg(test)]
mod tests {
    use super::*;

    /// Identity types are plain newtype wrappers; the tx domain is 0x01.
    #[test]
    fn identity_shape() {
        let id = ChainId(0x0000_de00);
        let dom = SignatureDomain(SIGN_DOMAIN_TX);
        assert_eq!(id.0, 0x0000de00);
        assert_eq!(dom.0, 1);
        assert_ne!(ChainId(1), ChainId(2));
    }
}
