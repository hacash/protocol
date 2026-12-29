//! Implement transaction reads, fee rules and author information for types 1–3.

use super::{StandardTx, TxProtocol, TX_TYPE_3};
use crate::ActionConf;
use field::{AddrOrList, Address, Amount, Encode, Sign, Timestamp, UNIT_SHUO};
use sys::Ret;

impl<A: ActionConf> StandardTx<A> {
    /// Borrow the miner fee unless the legacy extra9 rule changes the unit.
    /// Re-evaluate action callbacks at each original observation point.
    pub fn fee_got_view(&self) -> std::borrow::Cow<'_, Amount> {
        if self.ty != TX_TYPE_3
            && self.actions.iter().any(|action| action.extra9())
            && self.fee.unit() > 1
        {
            return std::borrow::Cow::Owned(
                self.fee.unit_sub(1).expect("fee unit is greater than one"),
            );
        }
        std::borrow::Cow::Borrowed(&self.fee)
    }
}

impl<A: ActionConf> TxProtocol for StandardTx<A> {
    type Action = A;

    fn ty(&self) -> u8 {
        self.ty
    }

    fn main(&self) -> Address {
        // AddrOrList is never empty (Single or a non-empty list).
        self.address_slice()[0]
    }

    fn addrs(&self) -> Vec<Address> {
        self.addrlist.to_list()
    }

    fn addrlist(&self) -> Option<AddrOrList> {
        Some(self.addrlist.clone())
    }

    fn fee(&self) -> &Amount {
        &self.fee
    }

    fn fee_got(&self) -> Amount {
        self.fee_got_view().into_owned()
    }

    fn required_flags(&self) -> u64 {
        self.actions
            .iter()
            .fold(0u64, |acc, a| acc | a.required_flags())
    }

    fn timestamp(&self) -> &Timestamp {
        &self.timestamp
    }

    fn gas_max_byte(&self) -> Option<u8> {
        // Raw wire byte for EVERY type (old facts.rs wire_gas_max):
        // the "must be zero for non-type-3" rule is a precheck
        // finding on top of this reader, not a reader gate.
        Some(self.gas_max)
    }

    fn ano_mark_byte(&self) -> Option<u8> {
        // Same raw-wire convention as gas_max_byte (old facts.rs
        // wire_ano_mark).
        Some(self.ano_mark)
    }

    fn actions(&self) -> &[A] {
        &self.actions
    }

    fn signs(&self) -> &[Sign] {
        self.signs.as_list()
    }

    fn author(&self) -> Option<Address> {
        Some(self.main())
    }

    fn fee_receiver(&self) -> Option<Address> {
        Some(self.main())
    }

    fn is_block_prelude(&self) -> bool {
        false
    }

    fn billing_size(&self, policy: &chain_policy::ChainPolicy) -> Ret<usize> {
        if self.ty == TX_TYPE_3 {
            return self.canonical_billing_size(policy);
        }
        Ok(Encode::size(self))
    }

    fn fee_purity(&self, policy: &chain_policy::ChainPolicy) -> u64 {
        if self.ty == TX_TYPE_3 {
            // Saturating mempool view (old type3_fee_purity).
            return match self.type3_fee_purity_u128(policy) {
                Ok(p) => p.min(u64::MAX as u128) as u64,
                Err(_) => 0,
            };
        }
        // Match TxProtocol::fee_purity_in, observing extra9 only after billing.
        // Only StandardTx can borrow the ordinary fee from fee_got_view.
        let Ok(size) = self.billing_size(policy) else {
            return 0;
        };
        if size == 0 {
            return 0;
        }
        let fee = self
            .fee_got_view()
            .to_unit_u128(UNIT_SHUO)
            .unwrap_or(u128::MAX);
        (fee / size as u128).min(u64::MAX as u128) as u64
    }

    fn fee_purity_checked(&self, policy: &chain_policy::ChainPolicy) -> Ret<u64> {
        // Consensus protocol-fee pricing: exact, overflow errors
        // (old fee_purity_checked, codec/tx.rs:802-819).
        let purity = if self.ty == TX_TYPE_3 {
            self.type3_fee_purity_u128(policy)?
        } else {
            let size = self.billing_size(policy)?;
            if size == 0 {
                return Ok(0);
            }
            self.fee_got().to_unit_u128(UNIT_SHUO)? / size as u128
        };
        u64::try_from(purity).map_err(|_| {
            sys::Error::fault(format!(
                "tx fee purity {} overflows u64 (unit {})",
                purity, UNIT_SHUO
            ))
        })
    }
}
