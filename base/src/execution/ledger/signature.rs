use field::{Address, Hash, Sign};
use sys::{codes, errc, Rerr};

/// Real verification of one standalone (bundle-style) signature: the
/// address derived from the public key must match the signer address and
/// the ECDSA must verify over the message bytes (old
/// `verify_standalone_sign`). Shared by [`super::Ledger::check_bundle_sign`]
/// implementors.
pub fn verify_standalone_sign(
    msg: &Hash,
    addr: &Address,
    sign: &Sign,
    policy: &chain_policy::ChainPolicy,
) -> Rerr {
    let got = policy.account_address(sys::Account::get_address_by_public_key(
        *sign.publickey.as_array(),
    ));
    if !policy.is_signer(addr) || got != *addr {
        return Err(errc(
            codes::LEDGER_RULE,
            format!(
                "address {} signature verification failed",
                addr.to_readable()
            ),
        ));
    }
    if !sys::Account::verify_signature(
        msg.as_array(),
        sign.publickey.as_array(),
        sign.signature.as_array(),
    ) {
        return Err(errc(
            codes::LEDGER_RULE,
            format!(
                "address {} signature verification failed",
                addr.to_readable()
            ),
        ));
    }
    Ok(())
}
