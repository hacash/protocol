//! Transactions use a chain-specific prelude (type 0) or a standard body
//! (types 1–3). Start with [`TxProtocol`] for read access and [`TxBuilder`]
//! for changes. The main signer includes the fee for types 2 and 3.

mod billing;
mod builder;
mod codec;
mod envelope;
mod signing;
mod standard;
mod traits;

pub use builder::TxBuilder;
pub use envelope::Transaction;
pub(super) use signing::signer_uses_fee;

pub use signing::{
    insert_sign, sign_address, sign_hash_for, verify_one_sign, verify_type3_signatures_exact,
};
#[cfg(feature = "execute")]
pub use traits::TxExec;
pub use traits::{TxProtocol, TxSign};

use field::{AddrOrList, Address, Amount, Sign, SignW2, Timestamp};
use sys::{codes, errc, Ret};

use crate::ActionConf;

/// Wire type of the block prelude (coinbase on PoW chains).
pub const TX_TYPE_PRELUDE: u8 = 0;
/// Wire type of the deprecated transfer format.
pub const TX_TYPE_1: u8 = 1;
/// Wire type of the standard transaction.
pub const TX_TYPE_2: u8 = 2;
/// Wire type of the contract transaction.
pub const TX_TYPE_3: u8 = 3;

/// Wire kind of the `RequiredSigners` guard action: the type-3
/// intrinsic signer set skips it (its signers arrive through
/// [`ActionConf::extra_signers`] instead). Old RequiredSigners::KIND.
pub const REQUIRED_SIGNERS_KIND: u16 = 0x0414;

/// One sign item on the wire: compressed public key (33) + signature
/// (64). Kept as a checked constant (old `SIGN_ITEM_SIZE`).
pub const SIGN_ITEM_SIZE: usize = Sign::PUBLICKEY_SIZE + Sign::SIGNATURE_SIZE;

/// Mempool admission policy of a transaction (old base
/// `MempoolPolicy`): the prelude is [`MempoolPolicy::Forbidden`],
/// everything standard is [`MempoolPolicy::Allowed`]; `OnlyLocal`
/// stays reserved for chain policies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MempoolPolicy {
    /// May enter the mempool.
    Allowed,
    /// Must never enter the mempool (block prelude).
    Forbidden,
    /// Local submission only (reserved).
    OnlyLocal,
}

/// The standard user transaction (wire types 1/2/3, spec §5.1). `ty`
/// is a data field set at construct/decode time; all semantics branch
/// on it. Fields are private: every modification goes through
/// [`TxBuilder`] (spec §9.1) and every read through the
/// [`TxProtocol`] trait accessors. (The `ActionConf` bound lives on
/// the impls, not the struct, so `Transaction<A, T0>` keeps the
/// spec §5 bound-free shape.)
#[derive(Clone, Debug)]
pub struct StandardTx<A> {
    ty: u8,
    timestamp: Timestamp,
    addrlist: AddrOrList,
    fee: Amount,
    actions: Vec<A>,
    signs: SignW2,
    gas_max: u8,
    ano_mark: u8,
}

impl<A: PartialEq> PartialEq for StandardTx<A> {
    fn eq(&self, other: &Self) -> bool {
        self.ty == other.ty
            && self.timestamp == other.timestamp
            && self.addrlist == other.addrlist
            && self.fee == other.fee
            && self.actions == other.actions
            && self.signs == other.signs
            && self.gas_max == other.gas_max
            && self.ano_mark == other.ano_mark
    }
}

impl<A: Eq> Eq for StandardTx<A> {}

impl<A: ActionConf> StandardTx<A> {
    /// Borrow the original wire address table in declaration order.
    pub fn address_slice(&self) -> &[Address] {
        match &self.addrlist {
            AddrOrList::Single(addr) => std::slice::from_ref(addr),
            AddrOrList::List(list) => list.as_list(),
        }
    }

    /// Create an empty standard transaction of wire type `ty`
    /// (1/2/3), address list = single `main` (old `StdTransaction::new`).
    pub fn new(ty: u8, main: Address, fee: Amount) -> Ret<Self> {
        Self::new_by(ty, main, fee, 0)
    }

    /// [`Self::new`] with a timestamp (old `new_by`).
    pub fn new_by(ty: u8, main: Address, fee: Amount, ts: u64) -> Ret<Self> {
        if !matches!(ty, TX_TYPE_1 | TX_TYPE_2 | TX_TYPE_3) {
            return Err(errc(
                codes::INVALID_FORMAT,
                format!("unsupported standard user transaction type {}", ty),
            ));
        }
        Ok(Self {
            ty,
            timestamp: Timestamp::from(ts),
            addrlist: AddrOrList::from_addr(main),
            fee,
            actions: Vec::new(),
            signs: SignW2::default(),
            gas_max: 0,
            ano_mark: 0,
        })
    }
}
