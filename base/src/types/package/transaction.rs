//! Seal transaction bytes and cached hashes and expose immutable shared handles.

use super::TxPkgView;
use field::{Address, Decode, Encode, Hash};
use std::sync::Arc;
use sys::{codes, errc, Bytes, Rerr, Ret};

use crate::types::{StandardTx, Transaction, TxProtocol, TxSign};
use crate::ActionConf;

/// Sealed transaction package (spec §9): the typed transaction plus
/// both hashes, fee purity and bytes, all computed at construction.
pub struct TxPkg<A, T0> {
    tx: Transaction<A, T0>,
    id: Hash,
    hash: Hash,
    policy: chain_policy::ChainPolicy,
    fee_purity: u64,
    bytes: Bytes,
}

/// A typed transaction borrowed from a sealed [`TxRef`].
pub enum TransactionView<'a, A, T0> {
    /// The chain's prelude body.
    Prelude(&'a T0),
    /// A standard transaction and its cached digests.
    Standard(SealedStandardTx<'a, A>),
}

/// An immutable standard transaction and the digests from its own package.
pub struct SealedStandardTx<'a, A> {
    tx: &'a StandardTx<A>,
    id: &'a Hash,
    hash: &'a Hash,
}

impl<'a, A> SealedStandardTx<'a, A> {
    /// The standard transaction in the package.
    pub fn tx(&self) -> &'a StandardTx<A> {
        self.tx
    }

    /// The cached transaction ID.
    pub fn id(&self) -> Hash {
        *self.id
    }

    /// The cached fee-carrying hash.
    pub fn hash(&self) -> Hash {
        *self.hash
    }
}

impl<A: ActionConf> SealedStandardTx<'_, A> {
    /// Select the signer's canonical digest from the cached hashes.
    pub fn sign_hash_for(&self, adr: &Address) -> Hash {
        if crate::types::transaction::signer_uses_fee(self.tx, adr) {
            self.hash()
        } else {
            self.id()
        }
    }

    /// Verify the attached signatures using the cached hashes.
    pub fn verify_signature(&self, policy: &chain_policy::ChainPolicy) -> Rerr {
        self.tx
            .verify_signature_with(|adr| self.sign_hash_for(adr), policy)
    }
}

impl<A, T0> TxPkg<A, T0> {
    /// The typed transaction.
    pub fn tx(&self) -> &Transaction<A, T0> {
        &self.tx
    }
    /// Transaction ID (basic mirror).
    pub fn id(&self) -> Hash {
        self.id
    }
    /// Merkle-leaf hash.
    pub fn hash(&self) -> Hash {
        self.hash
    }
    /// Saturated u232 fee purity.
    pub fn fee_purity(&self) -> u64 {
        self.fee_purity
    }
    /// Sealed wire bytes.
    pub fn bytes(&self) -> Bytes {
        self.bytes.clone()
    }
}

impl<A: ActionConf, T0: TxSign> TxPkg<A, T0> {
    /// Seal a typed transaction: encode once, hash twice, price once
    /// (spec §7.5 invariant).
    fn from_transaction(tx: Transaction<A, T0>, policy: &chain_policy::ChainPolicy) -> Self {
        Self::seal(tx, None, policy)
    }

    /// Seal a decoded transaction whose bytes slice already exists
    /// (block decode path: tx bytes are sub-ranges of the block
    /// buffer, spec §9.3 — no per-tx copy).
    pub(crate) fn from_decoded(
        tx: Transaction<A, T0>,
        bytes: Bytes,
        policy: &chain_policy::ChainPolicy,
    ) -> Self {
        Self::seal(tx, Some(bytes), policy)
    }

    fn seal(
        tx: Transaction<A, T0>,
        original_bytes: Option<Bytes>,
        policy: &chain_policy::ChainPolicy,
    ) -> Self {
        let (bytes, id, hash) = match &tx {
            Transaction::Standard(standard) => standard.seal(original_bytes),
            Transaction::Prelude(_) => (
                original_bytes.unwrap_or_else(|| Bytes::from_vec(tx.encode())),
                tx.id(),
                tx.hash(),
            ),
        };
        TxPkg {
            id,
            hash,
            policy: policy.clone(),
            fee_purity: tx.fee_purity(policy),
            bytes,
            tx,
        }
    }
}

impl<A: ActionConf, T0: TxSign> TxPkgView for TxPkg<A, T0> {
    fn id(&self) -> Hash {
        TxPkg::id(self)
    }
    fn hash(&self) -> Hash {
        TxPkg::hash(self)
    }
    fn fee_purity(&self) -> u64 {
        TxPkg::fee_purity(self)
    }
    fn bytes(&self) -> Bytes {
        TxPkg::bytes(self)
    }
}

/// Shared immutable transaction handle (spec §9): `Arc<TxPkg>` with
/// cheap clone. Construction checks the supplied policy before sealing.
pub struct TxRef<A, T0>(Arc<TxPkg<A, T0>>);

impl<A, T0> Clone for TxRef<A, T0> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<A, T0> TxRef<A, T0> {
    /// The typed transaction.
    pub fn tx(&self) -> &Transaction<A, T0> {
        self.0.tx()
    }
    /// Borrow the typed transaction with its cached digests for standard transactions.
    pub fn transaction_view(&self) -> TransactionView<'_, A, T0> {
        match self.tx() {
            Transaction::Prelude(tx) => TransactionView::Prelude(tx),
            Transaction::Standard(tx) => TransactionView::Standard(SealedStandardTx {
                tx,
                id: &self.0.id,
                hash: &self.0.hash,
            }),
        }
    }
    /// Transaction ID (basic mirror).
    pub fn id(&self) -> Hash {
        self.0.id()
    }
    /// Merkle-leaf hash.
    pub fn hash(&self) -> Hash {
        self.0.hash()
    }
    /// Saturated u232 fee purity.
    pub fn fee_purity(&self) -> u64 {
        self.0.fee_purity()
    }
    /// Sealed wire bytes.
    pub fn bytes(&self) -> Bytes {
        self.0.bytes()
    }
    /// Borrow the sealed range during block assembly.
    pub(in crate::types) fn wire_slice(&self) -> &[u8] {
        self.0.bytes.as_ref()
    }
    /// The inner pkg (rare structural access).
    pub fn pkg(&self) -> &Arc<TxPkg<A, T0>> {
        &self.0
    }
}

impl<A: ActionConf, T0: TxSign> TxRef<A, T0> {
    /// Select the canonical signer digest from the package's cached hashes.
    pub fn sign_hash_for(&self, adr: &Address) -> Hash {
        if crate::types::transaction::signer_uses_fee(self.tx(), adr) {
            self.hash()
        } else {
            self.id()
        }
    }

    /// Signer selection and cached fee purity belong to the sealing chain.
    /// Decode the wire bytes again to use this transaction on another chain.
    pub fn validate_for(&self, ctx: chain_policy::DecodeContext) -> Rerr {
        self.tx().validate(ctx)?;
        if &self.0.policy != ctx.address_policy {
            return Err(errc(
                codes::INVALID_FORMAT,
                "sealed transaction address policy mismatch",
            ));
        }
        Ok(())
    }

    /// Validate a manually constructed transaction before computing its hashes.
    pub fn from_transaction(tx: Transaction<A, T0>, ctx: chain_policy::DecodeContext) -> Ret<Self> {
        tx.validate(ctx)?;
        Ok(Self(Arc::new(TxPkg::from_transaction(
            tx,
            ctx.address_policy,
        ))))
    }
    /// Decode a transaction occupying the entire buffer.
    pub fn decode(bytes: Bytes, ctx: chain_policy::DecodeContext) -> Ret<Self> {
        let tx = field::decode_exact::<Transaction<A, T0>, _, _>(bytes.as_ref(), ctx, |_, _| {
            errc(codes::INVALID_FORMAT, "trailing bytes after transaction")
        })?;
        Ok(Self(Arc::new(TxPkg::from_decoded(
            tx,
            bytes,
            ctx.address_policy,
        ))))
    }

    /// Erased view handle for dyn consumers.
    pub fn as_view(&self) -> Arc<dyn TxPkgView>
    where
        A: 'static,
        T0: 'static,
    {
        Arc::clone(&self.0) as Arc<dyn TxPkgView>
    }

    /// Seal with an existing bytes slice (block decode path).
    pub(crate) fn from_decoded(
        tx: Transaction<A, T0>,
        bytes: Bytes,
        policy: &chain_policy::ChainPolicy,
    ) -> Self {
        Self(Arc::new(TxPkg::from_decoded(tx, bytes, policy)))
    }
}

impl<A: ActionConf, T0: TxSign> TxPkgView for TxRef<A, T0> {
    fn id(&self) -> Hash {
        TxRef::id(self)
    }
    fn hash(&self) -> Hash {
        TxRef::hash(self)
    }
    fn fee_purity(&self) -> u64 {
        TxRef::fee_purity(self)
    }
    fn bytes(&self) -> Bytes {
        TxRef::bytes(self)
    }
}
