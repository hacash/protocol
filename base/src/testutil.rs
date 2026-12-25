//! Test-only helpers (compiled under `cfg(test)` only): versioned address
//! builders and signature fixtures against the ported `field`/`sys` types.

use field::{Address, Hash, Sign};
use sys::Account;


/// Build a versioned address: `version || suffix || zero pad` over the
/// 20-byte body.
fn build(version: u8, suffix: &[u8; 19]) -> Address {
    let mut out = [0u8; Address::SIZE];
    out[0] = version;
    out[1..20].copy_from_slice(suffix);
    Address::from(out)
}

/// PRIVAKEY-version test address.
pub(crate) fn privkey(n: u8) -> Address {
    build(Address::VERSION_PRIVAKEY, &[n; 19])
}

/// CONTRACT-version test address.
pub(crate) fn contract(n: u8) -> Address {
    build(Address::VERSION_CONTRACT, &[n; 19])
}

/// SCRIPTMH-version test address.
pub(crate) fn scriptmh(n: u8) -> Address {
    build(Address::VERSION_SCRIPTMH, &[n; 19])
}

/// Zero public key / zero signature placeholder. Passes
/// shape-sensitive toy checks, never a real ECDSA verification.
pub(crate) fn dummy_sign() -> Sign {
    Sign {
        publickey: field::Fixed::from([0u8; 33]),
        signature: field::Fixed::from([0u8; 64]),
    }
}

/// A REAL signing fixture: an account from `seed` plus its signature over
/// `msg`. The derived address is `account.address()`.
pub(crate) fn account_sign(seed: [u8; 32], msg: &Hash) -> (Account, Sign) {
    let account = Account::create_by_secret_key_value(seed).expect("valid seed");
    let sign = Sign::create_by(&account, msg);
    (account, sign)
}
