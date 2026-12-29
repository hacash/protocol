//! Compute the canonical signature size and fee purity for type 3 transactions.

use super::{StandardTx, SIGN_ITEM_SIZE};
use crate::ActionConf;
use field::{Encode, Sign, SignW2, UNIT_SHUO};
use sys::{errf, Ret};

impl<A: ActionConf> StandardTx<A> {
    /// Canonical billing size of a type-3 transaction (old
    /// `canonical_billing_size`): encoded size with the observed sign
    /// list replaced by the canonical `SignW2` over D (2-byte prefix
    /// + |D| x 97).
    pub(super) fn canonical_billing_size(&self, policy: &chain_policy::ChainPolicy) -> Ret<usize> {
        let d = self.deterministic_signers(policy)?;
        let base_size = self
            .size()
            .checked_sub(self.signs.size())
            .ok_or_else(|| sys::Error::fault("Type3 billing size underflow"))?;
        let sign_item_size = Sign::SIZE;
        if sign_item_size != SIGN_ITEM_SIZE {
            return Err(errf!(
                "Type3 Sign encoding size must be {}, got {}",
                SIGN_ITEM_SIZE,
                sign_item_size
            ));
        }
        let prefix_size = SignW2::default().size();
        let canonical_signs_size = prefix_size
            .checked_add(
                d.len()
                    .checked_mul(sign_item_size)
                    .ok_or_else(|| sys::Error::fault("Type3 canonical signs size overflow"))?,
            )
            .ok_or_else(|| sys::Error::fault("Type3 canonical signs size overflow"))?;
        base_size
            .checked_add(canonical_signs_size)
            .ok_or_else(|| sys::Error::fault("Type3 billing size overflow"))
    }

    /// Type-3 fee purity numerator (old `type3_fee_purity_u128`):
    /// fee in the chain pricing unit (u232) over the canonical billing
    /// size, exact u128.
    pub(super) fn type3_fee_purity_u128(&self, policy: &chain_policy::ChainPolicy) -> Ret<u128> {
        let txsz = self.canonical_billing_size(policy)?;
        if txsz == 0 {
            return Ok(0);
        }
        let fee = self.fee.to_unit_u128(UNIT_SHUO)?;
        Ok(fee / txsz as u128)
    }
}
