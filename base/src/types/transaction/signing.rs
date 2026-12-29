//! Resolve required signers, choose fee-aware digests and verify the signature set.

use super::{StandardTx, TxProtocol, TxSign, SIGN_ITEM_SIZE, TX_TYPE_1, TX_TYPE_3};
use crate::ActionConf;
use field::{Address, Encode, Hash, Sign, SignW2};
use sys::{errf, Account, Rerr, Ret};

impl<A: ActionConf> StandardTx<A> {
    /// Intrinsic signer set R0 of a type-3 transaction (old
    /// `intrinsic_req_sign`): main plus every action's resolved
    /// `req_sign`, keeping only privkey addresses in insertion order,
    /// SKIPPING actions that DECLARE extra signers through
    /// [`ActionConf::extra_signers`] (old kind-0x0414
    /// `RequiredSigners` check: their signers arrive via the declared
    /// set, not the intrinsic one — re-checking them here would raise
    /// a false overlap). The skip is per INSTANCE because the leaf
    /// enum's `KIND` const is a fail-closed placeholder (contract #3).
    pub fn intrinsic_req_sign(&self, policy: &chain_policy::ChainPolicy) -> Ret<Vec<Address>> {
        let addrs = self.address_slice();
        let mut adrsets = vec![self.main()];
        for act in &self.actions {
            if matches!(act.extra_signers(addrs,policy), Ok(list) if !list.is_empty()) {
                continue;
            }
            for adr in act.req_sign(addrs)? {
                if policy.is_signer(&adr) && !adrsets.contains(&adr) {
                    adrsets.push(adr);
                }
            }
        }
        Ok(adrsets)
    }

    /// Declared extra signers E (old `declared_extra_signers`): the
    /// resolved list of the single `RequiredSigners` action, read
    /// through [`ActionConf::extra_signers`]. Two actions declaring
    /// extras are the old duplicate-instance error (the scope is
    /// TOP_GUARD_UNIQUE); per-action validation (non-empty, unique,
    /// privkey, known) is the action impl's job.
    pub fn declared_extra_signers(&self, policy: &chain_policy::ChainPolicy) -> Ret<Vec<Address>> {
        let addrs = self.address_slice();
        let mut found = false;
        let mut e: Vec<Address> = Vec::new();
        for act in &self.actions {
            let list = act.extra_signers(addrs, policy)?;
            if list.is_empty() {
                continue;
            }
            if found {
                return Err(errf!(
                    "RequiredSigners must be TOP_GUARD_UNIQUE (duplicate found)"
                ));
            }
            found = true;
            e = list;
        }
        Ok(e)
    }

    /// Deterministic signer set D = R0 ∪ E with the overlap rule
    /// (old `deterministic_signers`).
    pub fn deterministic_signers(&self, policy: &chain_policy::ChainPolicy) -> Ret<Vec<Address>> {
        let mut d = self.intrinsic_req_sign(policy)?;
        let e = self.declared_extra_signers(policy)?;
        for adr in &e {
            if d.contains(adr) {
                return Err(errf!(
                    "RequiredSigners address {} overlaps intrinsic req_sign",
                    adr.to_readable()
                ));
            }
        }
        d.extend(e);
        Ok(d)
    }

    /// D sorted and deduplicated — the exact-match verification
    /// target (old `deterministic_signers_vec`).
    pub fn deterministic_signers_vec(
        &self,
        policy: &chain_policy::ChainPolicy,
    ) -> Ret<Vec<Address>> {
        let mut v = self.deterministic_signers(policy)?;
        sort_addresses(&mut v);
        Ok(v)
    }

    /// Protocol signer-cap rule: only type 3 caps its required signer
    /// set D at `max` (execute-time precheck; old
    /// `validate_signer_limit`).
    pub fn validate_signer_limit(&self, max: usize, policy: &chain_policy::ChainPolicy) -> Rerr {
        let count = self.deterministic_signers(policy)?.len();
        if count > max {
            return Err(errf!(
                "Type3 signer count {} exceeds maximum {}",
                count,
                max
            ));
        }
        Ok(())
    }

    /// Legacy required-signer resolution for types 1/2 (old
    /// `req_sign_for`, codec/tx.rs:259-273): main first, then each
    /// action's resolved `req_sign`, keeping only privkey addresses
    /// (a SCRIPTMH target cannot sign), insertion-order dedup.
    fn legacy_req_sign(&self, policy: &chain_policy::ChainPolicy) -> Ret<Vec<Address>> {
        let addrs = self.address_slice();
        let mut required = vec![self.main()];
        for act in &self.actions {
            for addr in act.req_sign(addrs)? {
                if policy.is_signer(&addr) && !required.contains(&addr) {
                    required.push(addr);
                }
            }
        }
        Ok(required)
    }

    pub(in crate::types) fn verify_signature_with(
        &self,
        digest_for: impl Fn(&Address) -> Hash,
        policy: &chain_policy::ChainPolicy,
    ) -> Rerr {
        if self.ty == TX_TYPE_3 {
            return verify_type3_signatures_with(self, digest_for, policy);
        }
        for adr in self.legacy_req_sign(policy)? {
            verify_one_sign(&digest_for(&adr), &adr, self.signs(), policy)?;
        }
        Ok(())
    }
}

/// Sort + dedup an address list (old `sort_addresses`).
pub(crate) fn sort_addresses(addrs: &mut Vec<Address>) {
    addrs.sort();
    addrs.dedup();
}

/// Address behind a signature item: derived from the compressed
/// public key (old `sign_address`).
pub fn sign_address(sign: &Sign, policy: &chain_policy::ChainPolicy) -> Ret<Address> {
    policy.derive_signer(Account::get_address_by_public_key(
        sign.publickey.into_array(),
    ))
}

/// Canonical per-signer digest (old `sign_hash_for`, codec/tx.rs
/// 526-532): the main signer of a type-2/3 transaction signs
/// `hash()`, everyone else (and every type-1 signer) signs
/// `id()`.
pub fn sign_hash_for<T: TxSign + ?Sized>(tx: &T, adr: &Address) -> Hash {
    if signer_uses_fee(tx, adr) {
        tx.hash()
    } else {
        tx.id()
    }
}

pub(in crate::types) fn signer_uses_fee<T: TxProtocol + ?Sized>(tx: &T, adr: &Address) -> bool {
    *adr == tx.main() && tx.ty() != TX_TYPE_1
}

/// Verify one required signer against a sign list (old
/// `verify_one_sign`): any item whose derived address matches and
/// whose ECDSA verifies wins; otherwise an error.
pub fn verify_one_sign(
    hash: &Hash,
    addr: &Address,
    signs: &[Sign],
    policy: &chain_policy::ChainPolicy,
) -> Ret<bool> {
    for sig in signs {
        if sign_address(sig, policy)? == *addr
            && Account::verify_signature(
                &hash.0,
                sig.publickey.as_array(),
                sig.signature.as_array(),
            )
        {
            return Ok(true);
        }
    }
    Err(errf!("{:?} signature verification failed", addr))
}

/// Insert-or-replace a signature by public key; the later signature
/// replaces the earlier one for the same key (spec §7.2; old
/// `insert_sign`). Returns the address the signature claims.
pub fn insert_sign(
    signs: &mut SignW2,
    signobj: Sign,
    policy: &chain_policy::ChainPolicy,
) -> Ret<Address> {
    if signs.length() >= u16::MAX as usize - 1 {
        return Err(errf!("too many sign objects"));
    }
    let curaddr = sign_address(&signobj, policy)?;
    let istid = signs
        .as_list()
        .iter()
        .position(|sg| sg.publickey == signobj.publickey);
    if let Some(i) = istid {
        signs.as_mut()[i] = signobj;
    } else {
        signs.push(signobj)?;
    }
    Ok(curaddr)
}

/// Exact type-3 signature verification (old
/// `verify_type3_signatures_exact`): the sign list must be exactly D —
/// same length, no duplicate public key, no duplicate address, every
/// signer declared, every digest verified per the type-3 digest rule,
/// and the sorted address set equal to D.
pub fn verify_type3_signatures_exact<A: ActionConf>(
    tx: &StandardTx<A>,
    policy: &chain_policy::ChainPolicy,
) -> Rerr {
    verify_type3_signatures_with(tx, |adr| sign_hash_for(tx, adr), policy)
}

fn verify_type3_signatures_with<A: ActionConf>(
    tx: &StandardTx<A>,
    digest_for: impl Fn(&Address) -> Hash,
    policy: &chain_policy::ChainPolicy,
) -> Rerr {
    let d = tx.deterministic_signers_vec(policy)?;
    if tx.signs.length() != d.len() {
        return Err(errf!(
            "Type3 SignW2 length {} != deterministic signer count {}",
            tx.signs.length(),
            d.len()
        ));
    }
    let mut present_keys: Vec<[u8; Sign::PUBLICKEY_SIZE]> = Vec::new();
    for sig in tx.signs.as_list() {
        if sig.size() != SIGN_ITEM_SIZE {
            return Err(errf!(
                "Type3 Sign encoding size must be {}, got {}",
                SIGN_ITEM_SIZE,
                sig.size()
            ));
        }
        if present_keys.contains(sig.publickey.as_array()) {
            return Err(errf!("Type3 SignW2 contains duplicate public key"));
        }
        present_keys.push(*sig.publickey.as_array());
    }
    let mut present_addrs: Vec<Address> = Vec::new();
    for sig in tx.signs.as_list() {
        let adr = sign_address(sig, policy)?;
        if present_addrs.contains(&adr) {
            return Err(errf!(
                "Type3 SignW2 contains duplicate signer address {}",
                adr.to_readable()
            ));
        }
        present_addrs.push(adr);
        if !d.contains(&adr) {
            return Err(errf!("undeclared Type3 signer {}", adr.to_readable()));
        }
        let hx = digest_for(&adr);
        if !Account::verify_signature(&hx.0, sig.publickey.as_array(), sig.signature.as_array()) {
            return Err(errf!("{:?} signature verification failed", adr));
        }
    }
    sort_addresses(&mut present_addrs);
    if present_addrs != d {
        return Err(errf!(
            "Type3 signer address set does not equal deterministic set D"
        ));
    }
    Ok(())
}

impl<A: ActionConf> TxSign for StandardTx<A> {
    fn id(&self) -> Hash {
        self.hash_ex(false)
    }

    fn hash(&self) -> Hash {
        self.hash_ex(true)
    }

    fn req_sign(&self, policy: &chain_policy::ChainPolicy) -> Ret<Vec<Address>> {
        if self.ty == TX_TYPE_3 {
            return self.deterministic_signers_vec(policy);
        }
        self.legacy_req_sign(policy)
    }

    fn verify_signature(&self, policy: &chain_policy::ChainPolicy) -> Rerr {
        self.verify_signature_with(|adr| sign_hash_for(self, adr), policy)
    }
}
