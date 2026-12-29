//! Resolve additional signer declarations and check the type 3 signer set.

use base::action::AddrOrPtr;
use field::{Address, ListW2};
use sys::Ret;

/// Explicit extra required signers beyond the intrinsic req_sign set
/// (kind 0x0414). Type 3 uses the validated list as E in D = R0 ∪ E with
/// the exact-match SignW2 verification (old `RequiredSigners`).
#[action_derive::action(
    kind = 0x0414,
    tx_min = 2,
    scope = TOP_GUARD_UNIQUE,
    name = "RequiredSigners",
    req_sign = self::resolve_signers,
    extra_signers = self::required_signers_validated,
    ctor = none,
    validate = validate_required_signers,
)]
pub struct RequiredSigners {
    /// Declared extra signers (addresses or address-table pointers).
    pub signers: ListW2<AddrOrPtr>,
}

impl RequiredSigners {
    /// Construct from pointers, re-checking the decode rule.
    pub fn create_by(signers: Vec<AddrOrPtr>) -> Ret<Self> {
        let value = RequiredSigners {
            signers: ListW2::from(signers)?,
        };
        validate_required_signers(&value)?;
        Ok(value)
    }

    /// Construct from concrete addresses.
    pub fn create_by_addrs(addrs: Vec<Address>) -> Ret<Self> {
        let ptrs = addrs.into_iter().map(AddrOrPtr::Addr).collect();
        Self::create_by(ptrs)
    }

    /// Resolve and validate E: non-empty, unique, PRIVAKEY, not unknown
    /// system (old `validate_against`). Signer lists are short; a `Vec`
    /// with a linear duplicate scan keeps the hash-table machinery out.
    pub fn validate_against(
        &self,
        addrs: &[Address],
        policy: &chain_policy::ChainPolicy,
    ) -> Ret<Vec<Address>> {
        if self.signers.as_list().is_empty() {
            return Err(sys::errf!("RequiredSigners cannot be empty"));
        }
        let mut e: Vec<Address> = Vec::new();
        for ptr in self.signers.as_list() {
            let adr = ptr.real(addrs)?;
            if !policy.is_signer(&adr) {
                return Err(sys::errf!(
                    "RequiredSigners address {} must be PRIVAKEY type",
                    adr.to_readable()
                ));
            }
            if policy.is_unknown(&adr) {
                return Err(sys::errf!(
                    "RequiredSigners address {} is a system address with unknown private key",
                    adr.to_readable()
                ));
            }
            if e.contains(&adr) {
                return Err(sys::errf!(
                    "RequiredSigners address {} is duplicated",
                    adr.to_readable()
                ));
            }
            e.push(adr);
        }
        Ok(e)
    }
}

/// Decode rule: the list cannot be empty (old `validate_codec`).
fn validate_required_signers(action: &RequiredSigners) -> Ret<()> {
    if action.signers.as_list().is_empty() {
        return Err(sys::errf!("RequiredSigners cannot be empty"));
    }
    Ok(())
}

/// Admission req_sign: resolve every pointer against the tx address table
/// (the dispatcher dedups and checks the privkey members).
fn resolve_signers(action: &RequiredSigners, addrs: &[Address]) -> Ret<Vec<Address>> {
    let mut out = Vec::with_capacity(action.signers.length());
    for ptr in action.signers.as_list() {
        out.push(ptr.real(addrs)?);
    }
    Ok(out)
}

/// The §8.8 read: the validated resolved list E (type-3 deterministic set).
/// The trait amendment (base 141c7b5) hands the tx address table in, so
/// `AddrOrPtr` entries resolve exactly like the old
/// `validate_against(&addrs)` downcast point (tx.rs:362).
fn required_signers_validated(
    action: &RequiredSigners,
    addrs: &[Address],
    policy: &chain_policy::ChainPolicy,
) -> Ret<Vec<Address>> {
    action.validate_against(addrs, policy)
}
