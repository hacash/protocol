//! Build a transaction, attach signatures and seal it into a shared package.

use super::{
    insert_sign, sign_hash_for, verify_one_sign, StandardTx, Transaction, TxProtocol, TxSign,
};
use crate::types::TxRef;
use crate::ActionConf;
use field::{AddrOrList, Address, Amount, Sign, Timestamp, Uint2};
use sys::{codes, errc, errf, Account, Rerr, Ret};

/// Transaction builder (spec §9.1): the ONLY mutation path. Built
/// blank, from a [`Transaction`], or from an existing [`TxRef`]
/// (that is how signing works: clone through the ref, push the
/// signature, finalize re-encodes once).
///
/// Sealing manually assembled transactions requires a policy.
pub struct TxBuilder<A: ActionConf, T0> {
    tx: Transaction<A, T0>,
}

impl<A: ActionConf, T0> TxBuilder<A, T0> {
    /// Wrap a prelude body.
    pub fn prelude(t0: T0) -> Self {
        Self {
            tx: Transaction::Prelude(t0),
        }
    }

    /// Wrap any transaction (encode happens at finalize).
    pub fn from_transaction(tx: Transaction<A, T0>) -> Self {
        Self { tx }
    }

    /// Clone an existing ref for modification (signing path).
    pub fn from_tx_ref(tx: &TxRef<A, T0>) -> Self
    where
        A: Clone,
        T0: Clone,
    {
        Self {
            tx: tx.tx().clone(),
        }
    }

    /// Take the built transaction without encoding.
    pub fn build(self) -> Transaction<A, T0> {
        self.tx
    }
}

impl<A: ActionConf, T0> TxBuilder<A, T0> {
    fn standard_mut(&mut self) -> Ret<&mut StandardTx<A>> {
        match &mut self.tx {
            Transaction::Standard(tx) => Ok(tx),
            Transaction::Prelude(_) => Err(errc(
                codes::UNSUPPORTED,
                "prelude tx does not support this build step",
            )),
        }
    }

    /// New blank standard transaction (types 1/2/3 only).
    pub fn standard(ty: u8, main: Address, fee: Amount) -> Ret<Self> {
        Ok(Self {
            tx: Transaction::Standard(StandardTx::new(ty, main, fee)?),
        })
    }

    /// [`Self::standard`] with a timestamp.
    pub fn standard_by(ty: u8, main: Address, fee: Amount, ts: u64) -> Ret<Self> {
        Ok(Self {
            tx: Transaction::Standard(StandardTx::new_by(ty, main, fee, ts)?),
        })
    }

    /// Push a typed action (up to the u16 wire count).
    pub fn push_action(&mut self, act: A) -> Rerr {
        let tx = self.standard_mut()?;
        Uint2::from_usize(tx.actions.len() + 1)?;
        tx.actions.push(act);
        Ok(())
    }

    /// Set the fee.
    pub fn set_fee(&mut self, fee: Amount) -> Ret<()> {
        self.standard_mut()?.fee = fee;
        Ok(())
    }

    /// Set the timestamp.
    pub fn set_timestamp(&mut self, ts: u64) -> Ret<()> {
        self.standard_mut()?.timestamp = Timestamp::from(ts);
        Ok(())
    }

    /// Set the raw `gas_max` byte (wire-legal on any type; the
    /// type-1/2 zero rule is an execute-time finding).
    pub fn set_gas_max(&mut self, gas_max: u8) -> Ret<()> {
        self.standard_mut()?.gas_max = gas_max;
        Ok(())
    }

    /// Set the raw `ano_mark` byte.
    pub fn set_ano_mark(&mut self, ano_mark: u8) -> Ret<()> {
        self.standard_mut()?.ano_mark = ano_mark;
        Ok(())
    }

    /// Set the address list shape.
    pub fn set_addrlist(&mut self, addrlist: AddrOrList) -> Ret<()> {
        self.standard_mut()?.addrlist = addrlist;
        Ok(())
    }

    /// Insert or replace a signature by public key WITHOUT digest
    /// verification (old `insert_sign`). Returns the signer address.
    pub fn push_sign(&mut self, sign: Sign, policy: &chain_policy::ChainPolicy) -> Ret<Address> {
        let tx = self.standard_mut()?;
        insert_sign(&mut tx.signs, sign, policy)
    }

    /// Insert and then verify the digest for the signer (old
    /// `push_sign`): fails when the signature does not answer the
    /// canonical digest rule for its address.
    pub fn push_sign_checked(&mut self, sign: Sign, policy: &chain_policy::ChainPolicy) -> Rerr {
        let addr = self.push_sign(sign, policy)?;
        let tx = self.standard_mut()?;
        if verify_one_sign(&sign_hash_for(tx, &addr), &addr, tx.signs(), policy).unwrap_or(false) {
            return Ok(());
        }
        Err(errf!("address {:?} signature verification failed", addr))
    }

    /// Mechanically sign with `acc` (old `fill_sign_account`): the
    /// digest follows the canonical rule (main of a type-2/3 tx signs
    /// `hash()`, everything else `id`), the signature is
    /// inserted (pubkey replacement) and returned.
    pub fn fill_sign_account(
        &mut self,
        acc: &Account,
        policy: &chain_policy::ChainPolicy,
    ) -> Ret<Sign> {
        let tx = self.standard_mut()?;
        let digest = sign_hash_for(tx, &policy.account_address(*acc.address()));
        let signobj = Sign::create_by(acc, &digest);
        insert_sign(&mut tx.signs, signobj.clone(), policy)?;
        Ok(signobj)
    }
}

impl<A: ActionConf, T0: TxSign> TxBuilder<A, T0> {
    /// Finalize: encode once and seal into a [`TxRef`] (hashes and
    /// fee purity computed at construction, spec §7.5/§9.1).
    pub fn finalize(self, ctx: chain_policy::DecodeContext) -> Ret<TxRef<A, T0>> {
        TxRef::from_transaction(self.tx, ctx)
    }
}
