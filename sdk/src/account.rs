//! Real secp256k1 account keys and signatures (D8).
//!
//! The skeleton's toy 32-byte scheme is gone: keys come from `sys::Account`
//! (secp256k1 + sha2/ripemd160 address derivation), signatures are real
//! 64-byte ECDSA signatures over a 32-byte digest, and domain separation is a
//! SHA3-256 preimage tag (`domain byte || message`). This module keeps the
//! old sdk account surface adapted to those primitives:
//! [`Keypair::generate`] derives a key from a seed string through
//! `Account::create_by`, [`Keypair::address`] exposes the privkey address,
//! [`Keypair::sign`] signs a message with a [`SignatureDomain`], and
//! [`Keypair::verify`] / [`verify_sign`] verify against the real public key.

pub use protocol::{SignatureDomain, SIGN_DOMAIN_TX};
pub use sys::Account;

use field::Address;
use sys::Ret;

/// A real secp256k1 keypair wrapper around [`sys::Account`].
#[derive(Clone)]
pub struct Keypair {
    account: Account,
}

impl Keypair {
    /// Deterministically derive a keypair from `seed` through
    /// `Account::create_by(&seed.to_string())` (the decimal seed is a
    /// password string; the account derivation is deterministic).
    pub fn generate(seed: u64) -> Self {
        let pass = seed.to_string();
        let account =
            Account::create_by(&pass).expect("decimal seed derives a valid secp256k1 account");
        Keypair { account }
    }

    /// Wrap an existing account.
    pub fn from_account(account: Account) -> Self {
        Keypair { account }
    }

    /// The underlying real account.
    pub fn account(&self) -> &Account {
        &self.account
    }

    /// The privkey-version address (`version 0` + 20-byte hash suffix).
    pub fn address(&self) -> Address {
        Address::from(*self.account.address())
    }

    /// The 33-byte compressed secp256k1 public key.
    pub fn public_key(&self) -> [u8; 33] {
        self.account.public_key().serialize_compressed()
    }

    /// Sign `msg` under `domain`: the digest is
    /// `sha3_256(domain byte || msg)`, signed with the real ECDSA key.
    /// Returns the 64-byte compact signature.
    pub fn sign(&self, msg: &[u8], domain: SignatureDomain) -> Vec<u8> {
        self.account.do_sign(&domain_digest(msg, domain)).to_vec()
    }

    /// Verify a signature for `msg` under `domain` with this keypair's
    /// public key and address.
    pub fn verify(&self, msg: &[u8], domain: SignatureDomain, sign: &[u8]) -> bool {
        verify_sign(&self.public_key(), &self.address(), msg, domain, sign)
    }
}

/// The domain-tagged digest signed by [`Keypair::sign`]:
/// `sha3_256([domain.0] || msg)`.
pub fn domain_digest(msg: &[u8], domain: SignatureDomain) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + msg.len());
    buf.push(domain.0);
    buf.extend_from_slice(msg);
    sys::calculate_hash(buf)
}

/// Derive the address of a valid 33-byte compressed public key.
pub fn address_from_public_key(public_key: &[u8; 33]) -> Ret<Address> {
    if !Account::compressed_public_key_valid(public_key) {
        return Err(sys::errc(
            sys::codes::INVALID_FORMAT,
            "public key is not a valid secp256k1 compressed point",
        ));
    }
    Ok(Address::from(Account::get_address_by_public_key(*public_key)))
}

/// Verify a real signature over `msg` under `domain` against a compressed
/// public key and that key's address. A malformed length, a key/address
/// mismatch, or a failed ECDSA verification all return `false`.
pub fn verify_sign(
    public_key: &[u8; 33],
    address: &Address,
    msg: &[u8],
    domain: SignatureDomain,
    sign: &[u8],
) -> bool {
    if sign.len() != 64 {
        return false;
    }
    let derived = Address::from(Account::get_address_by_public_key(*public_key));
    if derived != *address {
        return false;
    }
    let digest = domain_digest(msg, domain);
    verify_digest_signature(public_key, &digest, sign)
}

/// Verify a real signature over a raw 32-byte digest with a compressed
/// public key (the tx-signing primitive used by `field::Sign`).
pub fn verify_digest_signature(public_key: &[u8; 33], digest: &[u8; 32], sign: &[u8]) -> bool {
    let Ok(sig) = <[u8; 64]>::try_from(sign) else {
        return false;
    };
    Account::verify_signature(digest, public_key, &sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `generate` is deterministic: same seed, same address and public key;
    /// different seed, different address.
    #[test]
    fn generate_is_deterministic() {
        let a = Keypair::generate(1);
        let b = Keypair::generate(1);
        let c = Keypair::generate(2);
        assert_eq!(a.address(), b.address(), "same seed => same address");
        assert_eq!(a.public_key(), b.public_key());
        assert_ne!(a.address(), c.address(), "different seed => different address");
        assert_eq!(a.public_key().len(), 33);
    }

    /// Addresses are privkey-version, stable and match the account's
    /// derivation.
    #[test]
    fn address_is_stable_privkey() {
        let a = Keypair::generate(7);
        let addr = a.address();
        assert!(addr.is_privkey(), "sdk addresses are privkey version");
        assert_eq!(addr, a.address(), "address is stable across calls");
        assert_ne!(addr, Keypair::generate(8).address());
        assert_eq!(
            address_from_public_key(&a.public_key()).unwrap(),
            addr,
            "public key derives the same address"
        );
    }

    /// Signatures are 64-byte real ECDSA signatures, deterministic across
    /// calls, and change with message, domain and secret.
    #[test]
    fn sign_is_deterministic_and_domain_separated() {
        let k = Keypair::generate(42);
        let msg = b"preimage-bytes";
        let domain = SignatureDomain(SIGN_DOMAIN_TX);
        let sig = k.sign(msg, domain);
        assert_eq!(sig.len(), 64);
        assert_eq!(sig, k.sign(msg, domain), "deterministic re-sign");
        assert_ne!(sig, k.sign(b"other", domain), "msg matters");
        assert_ne!(sig, k.sign(msg, SignatureDomain(0x02)), "domain matters");
        assert_ne!(
            sig,
            Keypair::generate(43).sign(msg, domain),
            "secret matters"
        );
    }

    /// Verification uses the real public key: own signature passes, tampered
    /// bytes, wrong message/domain, wrong key and wrong address fail.
    #[test]
    fn verify_checks_real_signature() {
        let k = Keypair::generate(9);
        let other = Keypair::generate(10);
        let msg = b"payload";
        let domain = SignatureDomain(SIGN_DOMAIN_TX);
        let sig = k.sign(msg, domain);
        assert!(k.verify(msg, domain, &sig));
        assert!(verify_sign(&k.public_key(), &k.address(), msg, domain, &sig));
        assert!(!k.verify(b"tampered", domain, &sig));
        assert!(!k.verify(msg, SignatureDomain(0x02), &sig));
        assert!(!k.verify(msg, domain, &sig[..63]));
        let mut flipped = sig.clone();
        flipped[0] ^= 0x01;
        assert!(!k.verify(msg, domain, &flipped), "bit flip detected");
        assert!(
            !verify_sign(&other.public_key(), &k.address(), msg, domain, &sig),
            "public key / address mismatch fails"
        );
        // A signature from another key does not verify under k's key.
        let other_sig = other.sign(msg, domain);
        assert!(!verify_sign(&k.public_key(), &k.address(), msg, domain, &other_sig));
    }

    /// Real `Sign`-style digest verification matches `Account::verify_signature`.
    #[test]
    fn digest_verification_uses_real_ecdsa() {
        let k = Keypair::generate(3);
        let digest = sys::calculate_hash(b"exchange-api-challenge");
        let sig = k.account().do_sign(&digest);
        assert!(verify_digest_signature(&k.public_key(), &digest, &sig));
        let other_digest = sys::calculate_hash(b"other");
        assert!(!verify_digest_signature(&k.public_key(), &other_digest, &sig));
        assert!(address_from_public_key(&[0u8; 33]).is_err());
    }
}
